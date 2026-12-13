"""[Microsoft Entra ID] MFA method inventory + registration lifecycle on a Username node.

Lightweight sibling of username_to_reset_evidence: answers "what MFA does
this account have, and did anyone REGISTER or UNREGISTER methods in the
window?" — the attacker-registered-own-MFA signal. The createdDateTime view
(to_reset_evidence's mfa_registered_in_window) shows THAT a method appeared;
the directoryAudits lifecycle rows written here show WHO registered it,
WHEN and FROM WHICH IP (initiatedBy + ipAddress).

Same hard design rules as the sibling (owner decisions): facts are node
PROPERTIES only, never nodeColor, never freeform judgement; validated
negatives are explicit values ("none in window Xd") and only ever from a
fully drained audit window; the node is MERGE-upserted (created_at kept,
properties merge). Inventory parsing is SHARED with username_to_reset_evidence
via custom/entra/mfa_facts — overlapping property names
(mfa_method_types, mfa_method_count, mfa_newest_registration,
mfa_phone_types, mfa_sms_signin_state, ...) carry identical semantics, so
re-running either enricher merges cleanly.

Endpoints (live-probed 12.12/13. app-only client-credentials via
custom/entra/client.py):

1. GET /v1.0/users/<upn>?$select=id,displayName — resolve the object Guid
   (User.Read.All). Guest `#EXT#` UPNs are handled by encode_path.

2. GET /v1.0/users/<guid>/authentication/methods
   -> UserAuthenticationMethod.Read.All. Probed: BOTH UPN and GUID keys work
   for this endpoint (no signInActivity-style key quirk); guest #EXT# UPNs
   work too. We still resolve the Guid first (needed for endpoint 3).
   -> inventory props: mfa_method_types, mfa_method_count,
      mfa_newest_registration, mfa_oldest_registration, mfa_fido2_count,
      mfa_fido2_newest_created, mfa_passkey_types, mfa_phone_types,
      mfa_sms_signin_state, mfa_phone_country_codes, mfa_phone_masked,
      mfa_authenticator_devices (displayName + deviceTag only).
      PRIVACY (owner rule 12.12 refined): full phone numbers, email
      addresses and password-method fields are NEVER stored; E.164 country
      codes stay visible (foreign code on a domestic account = SIM signal):
      mfa_phone_country_codes ("+41,+49"), mfa_phone_masked
      ("+49 1**********").

3. GET /v1.0/auditLogs/directoryAudits?$filter=activityDateTime gt <ISO> and
     activityDateTime lt <ISO> and targetResources/any(t:t/id eq '<guid>')
     and (activityDisplayName eq '...' or ...)  &$top=100 (+ nextLink paging)
   -> AuditLog.Read.All (live role list; the least-privileged grant — no
      scoped directory-audit permission exists). Facts probed 12.12:
      - the server-side activityDisplayName eq / or-filter IS honored
        (bogus-name control returned 0 rows) — unlike the BROKEN
        activityType filter (400), so lifecycle rows are pre-filtered
        SERVER-side here: AADConnect sync noise ('Import',
        'Synchronization rule action' — 4982 of 5000 sampled rows!) would
        otherwise eat the paging cap and destroy the validated negative;
      - time window MUST be in $filter on activityDateTime (query params
        ignored); the API rejects ranges older than ~31 days ("Minimum
        allowed time for activityDateTime is ...") — retention floor;
      - INVENTORY HONESTY: none of the six lifecycle activityDisplayName
        candidates below occurred anywhere in this tenant's visible 31-day
        audit history at probe time (all eq-filters returned 0, while three
        members had methods with in-window createdDateTime — those flows
        emit no directoryAudits rows here). The enricher still filters the
        MS-documented names, but on THIS tenant expect validated negatives;
        'Registration method start' (ceremony starts) is deliberately NOT
        counted as a registration.
   -> lifecycle props: mfa_registrations_in_window (int, or "none in window
      Xd"), mfa_unregistrations_in_window (same), mfa_last_registration
      (ISO, or "none in window Xd"), mfa_last_registration_ip,
      mfa_last_unregistration (ISO, or "none in window Xd"),
      mfa_last_unregistration_ip, mfa_recovery_resets_in_window (count of
      'Reset user credentials for recovery' — admin MFA wipe for recovery,
      attacker-adjacent, kept separate from unregistrations),
      mfa_lifecycle_window_days (the window every derived value refers to).
      SEMANTICS: counts are emitted audit ROWS, result field NOT filtered —
      a result=failure 'Registered method' row is still an attacker
      registration ATTEMPT and counts as a signal. App-initiated rows carry
      no initiatedBy.user, so the *_ip properties simply stay absent.
      NOTE the one-letter naming pair on shared nodes: the sibling's
      mfa_registered_in_window is the createdDateTime VIEW (what appeared),
      this one's mfa_registrations_in_window is the AUDIT VIEW (who/when/
      from where) — different semantics by design, both explained here.

UPN input: normalized via custom/entra/normalize.upn_lookup (user@domain
passes through, fqdn\\user is converted, bare DOMAIN\\user / bare names are
reported unresolvable — no query run, no facts written).
"""

import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.username import Username

from ..entra.client import EntraError, MsEntraClient
from ..entra.mfa_facts import build_inventory_facts, parse_iso
from ..entra.normalize import upn_lookup
from ..entra.params import entra_params
from ..entra.vault import resolve_entra_creds
from ..xdr.vault import missing_vault_keys, missing_vault_keys_message

# The directoryAudits API serves at most a 30-day range per query (and
# rejects anything older than ~31 days — live-probed retention floor).
MAX_WINDOW_DAYS = 30
# Three Graph calls per account — stay polite against tenant throttling.
MIN_REQUEST_INTERVAL_SECONDS = 1.0
# Audit paging cap per account; hitting it disables validated negatives.
MAX_AUDIT_ROWS = 1000

USER_SELECT_RESOLVE = "id,displayName"

# MFA registration-lifecycle activityDisplayName values (MS-documented;
# server-side eq/or filtering verified working, occurrence inventory for
# THIS tenant: zero in the visible 31-day window — see module docstring).
REGISTRATION_EVENTS = (
    "Registered method",
    "Registered mobile phone successfully",
)
UNREGISTRATION_EVENTS = (
    "Unregistered method",
    "Unregistered mobile phone successfully",
)
RECOVERY_RESET_EVENT = "Reset user credentials for recovery"
# 'Registration method start' = SSPR/registration ceremony start, NOT a
# completed registration — deliberately not counted anywhere.


@flowsint_enricher
class UsernameToMfaMethodsEnricher(Enricher):
    """[Microsoft Entra ID] Stamp MFA method inventory and registration-lifecycle facts on the account node."""

    InputType = Username
    # No new nodes: the SAME Username node is re-emitted with fact properties.
    OutputType = Username

    def __init__(
        self,
        sketch_id: Optional[str] = None,
        scan_id: Optional[str] = None,
        vault=None,
        params: Optional[Dict[str, Any]] = None,
        graph_service=None,
    ):
        # Production instantiates enrichers through the registry WITHOUT
        # params_schema; upstream param-carrying enrichers inject their own
        # schema here. Without it async_init() resets params to {}.
        super().__init__(
            sketch_id=sketch_id,
            scan_id=scan_id,
            params_schema=self.get_params_schema(),
            vault=vault,
            params=params,
            graph_service=graph_service,
        )

    @classmethod
    def required_params(cls) -> bool:
        # All launch-form params have defaults; vault keys resolve by name and
        # are not form params (see custom/entra/params.py).
        return False

    @classmethod
    def name(cls) -> str:
        return "username_to_mfa_methods"

    @classmethod
    def category(cls) -> str:
        return "Username"

    @classmethod
    def key(cls) -> str:
        return "value"

    @classmethod
    def icon(cls) -> Optional[str]:
        return "shield-check"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return entra_params(
            [
                {
                    "name": "days",
                    "type": "number",
                    "required": False,
                    "default": "30",
                    "description": (
                        f"Lifecycle window in days (max {MAX_WINDOW_DAYS}, "
                        "directoryAudits API range limit)."
                    ),
                },
            ]
        )

    async def scan(self, data: List[InputType]) -> List[OutputType]:  # noqa: F821
        days = self._bounded_int("days", default=30, low=1, high=MAX_WINDOW_DAYS)
        window_start_iso = (datetime.now(timezone.utc) - timedelta(days=days)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        window_end_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        self._window_days = days
        self._state: Dict[str, Dict[str, Any]] = {}
        results: List[OutputType] = []

        # Pre-flight: vault keys resolve by name, NOT from the launch form;
        # validate before ANY token/HTTP call so a misconfigured vault is
        # reported as FAILED, not "no MFA events".
        creds = resolve_entra_creds(
            self.sketch_id, self.vault, self.get_secret, "username_to_mfa_methods"
        )
        missing = missing_vault_keys(creds)
        if missing:
            msg = missing_vault_keys_message(missing)
            Logger.error(self.sketch_id, {"message": f"username_to_mfa_methods: {msg}"})
            self.log_graph_message(f"username_to_mfa_methods FAILED: {msg}")
            for username in data:
                self._state[username.value] = {"resolution": "vault-missing"}
            return results

        client = MsEntraClient(
            creds["ENTRA_TENANT_ID"], creds["ENTRA_CLIENT_ID"], creds["ENTRA_CLIENT_SECRET"]
        )

        # Dedupe by username value — same value means the same graph node
        # (nodeLabel), and the per-account state dict is value-keyed.
        unique: Dict[str, InputType] = {}
        for username in data:
            unique.setdefault(username.value, username)
        users = list(unique.values())

        calls = 0
        for username in users:
            state: Dict[str, Any] = {"resolution": "ok", "user": None, "user_error": None,
                                     "methods": None, "audits": None, "audits_complete": True}
            self._state[username.value] = state

            upn = upn_lookup(username.value)
            if not upn:
                state["resolution"] = "invalid"
                continue

            if calls:
                time.sleep(MIN_REQUEST_INTERVAL_SECONDS)
            calls += 1
            user = self._resolve_user(client, upn, state)
            if user is None:
                state["resolution"] = (
                    "not-found" if state["user_error"] == "not-found" else "failed"
                )
                continue
            state["user"] = user
            object_id = str(user.get("id") or "")
            if not object_id:
                # Without the guid the audit scoping cannot run.
                state["user_error"] = "no-object-id"
                continue

            time.sleep(MIN_REQUEST_INTERVAL_SECONDS)
            calls += 1
            try:
                # Both key shapes work on this endpoint (live-probed); the
                # Guid is used because endpoint 3 needs it anyway.
                methods, _exhausted = client.graph_get_collection(
                    f"/users/{object_id}/authentication/methods", max_items=100
                )
                state["methods"] = methods
            except EntraError as e:
                Logger.error(
                    self.sketch_id,
                    {"message": f"username_to_mfa_methods: authentication/methods failed "
                                f"for '{username.value}': {e}"},
                )

            time.sleep(MIN_REQUEST_INTERVAL_SECONDS)
            calls += 1
            names = REGISTRATION_EVENTS + UNREGISTRATION_EVENTS + (RECOVERY_RESET_EVENT,)
            name_filter = " or ".join(f"activityDisplayName eq '{n}'" for n in names)
            audit_filter = (
                f"activityDateTime gt {window_start_iso} and activityDateTime lt {window_end_iso} "
                f"and targetResources/any(t:t/id eq '{object_id}') and ({name_filter})"
            )
            try:
                rows, exhausted = client.graph_get_collection(
                    "/auditLogs/directoryAudits",
                    {"$filter": audit_filter, "$top": "100"},
                    max_items=MAX_AUDIT_ROWS,
                )
                state["audits"] = rows
                state["audits_complete"] = exhausted
            except EntraError as e:
                Logger.error(
                    self.sketch_id,
                    {"message": f"username_to_mfa_methods: directoryAudits lifecycle query "
                                f"failed for '{username.value}': {e}"},
                )

        for username in users:
            state = self._state[username.value]
            props = self._facts(state)
            if props:
                results.append(self._stamped(username, props))

        return results

    def postprocess(
        self, results: List[OutputType], input_data: Optional[List[InputType]] = None  # noqa: F821
    ) -> List[OutputType]:
        """Re-MERGE the Username nodes with the fact properties attached."""
        state_map: Dict[str, Dict[str, Any]] = getattr(self, "_state", {})
        days = getattr(self, "_window_days", 30)

        for username in input_data or []:
            state = state_map.get(username.value) or {"resolution": "failed"}
            props = self._facts(state)
            # Facts ride on the re-emitted node; the node itself is always
            # re-MERGEd so a FAILED run never loses it (properties untouched).
            self.create_node(self._stamped(username, props))
            self._log_evidence(username, state, days)

        return results

    # -- endpoint helpers ----------------------------------------------------

    def _resolve_user(
        self, client: MsEntraClient, upn: str, state: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """Resolve UPN -> object record (only id/displayName needed)."""
        try:
            body = client.graph_get(f"/users/{upn}", {"$select": USER_SELECT_RESOLVE})
        except EntraError as e:
            Logger.error(
                self.sketch_id,
                {"message": f"username_to_mfa_methods: user lookup failed for "
                            f"'{upn}': {e}"},
            )
            state["user_error"] = "failed"
            return None
        if body is None:
            state["user_error"] = "not-found"
        return body

    # -- fact derivation -------------------------------------------------------

    def _facts(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """Node properties for one account. Absent endpoints contribute
        nothing; succeeded endpoints contribute explicit negatives."""
        props: Dict[str, Any] = {}
        if state.get("methods") is not None:
            props.update(build_inventory_facts(state["methods"]))
        if state.get("audits") is not None:
            props.update(
                self._lifecycle_facts(state["audits"], state.get("audits_complete", True))
            )
        return props

    def _lifecycle_facts(self, rows: List[Dict[str, Any]], complete: bool) -> Dict[str, Any]:
        days = getattr(self, "_window_days", 30)
        props: Dict[str, Any] = {"mfa_lifecycle_window_days": days}

        def latest(names: tuple):
            best_iso, best_row = None, None
            for row in rows:
                if str(row.get("activityDisplayName")) not in names:
                    continue
                parsed = parse_iso(row.get("activityDateTime"))
                if parsed and (best_iso is None or parsed > parse_iso(best_iso)):
                    best_iso, best_row = str(row.get("activityDateTime")), row
            return best_iso, best_row

        def count(names: tuple) -> int:
            return sum(1 for row in rows if str(row.get("activityDisplayName")) in names)

        registrations = count(REGISTRATION_EVENTS)
        unregistrations = count(UNREGISTRATION_EVENTS)
        if registrations:
            props["mfa_registrations_in_window"] = registrations
        elif complete:
            props["mfa_registrations_in_window"] = f"none in window {days}d"
        if unregistrations:
            props["mfa_unregistrations_in_window"] = unregistrations
        elif complete:
            props["mfa_unregistrations_in_window"] = f"none in window {days}d"
        props["mfa_recovery_resets_in_window"] = count((RECOVERY_RESET_EVENT,))

        reg_iso, reg_row = latest(REGISTRATION_EVENTS)
        if reg_iso:
            props["mfa_last_registration"] = reg_iso
            if (ip := self._initiator_ip(reg_row)):
                props["mfa_last_registration_ip"] = ip
        elif complete:
            props["mfa_last_registration"] = f"none in window {days}d"

        unreg_iso, unreg_row = latest(UNREGISTRATION_EVENTS)
        if unreg_iso:
            props["mfa_last_unregistration"] = unreg_iso
            if (ip := self._initiator_ip(unreg_row)):
                props["mfa_last_unregistration_ip"] = ip
        elif complete:
            props["mfa_last_unregistration"] = f"none in window {days}d"
        return props

    @staticmethod
    def _initiator_ip(row: Optional[Dict[str, Any]]) -> Optional[str]:
        """initiatedBy.user.ipAddress — WHO drove the event and FROM WHERE
        (the point of the audit view; app-initiated rows carry no user IP)."""
        if not row:
            return None
        user = (row.get("initiatedBy") or {}).get("user") or {}
        ip = str(user.get("ipAddress") or "").strip()
        return ip or None

    # -- writers / messages ------------------------------------------------------

    @staticmethod
    def _stamped(username: Username, props: Dict[str, Any]) -> Username:
        """Username re-emit carrying the fact properties (MERGE-upsert keeps
        created_at; unset model fields are never written over node values)."""
        data = username.model_dump(exclude={"nodeLabel"}, exclude_none=True)
        data.update(props)
        return Username(**data)

    def _log_evidence(self, username: Username, state: Dict[str, Any], days: int) -> None:
        resolution = state.get("resolution")
        if resolution == "vault-missing":
            return  # the FAILED message was already logged in scan()
        if resolution == "invalid":
            self.log_graph_message(
                f"username_to_mfa_methods: cannot derive a UPN from '{username.value}' "
                "(use user@domain or fqdn\\user) — no query run."
            )
            return
        if resolution == "not-found":
            self.log_graph_message(
                f"'{username.value}' not found in Entra ID (no user for that UPN) — "
                "no facts written."
            )
            return
        if resolution == "failed":
            self.log_graph_message(
                f"Entra ID user lookup FAILED for '{username.value}' — "
                "no statement about MFA methods or lifecycle (see worker log for the error)."
            )
            return

        if state.get("user_error") == "no-object-id":
            self.log_graph_message(
                f"Entra user record for '{username.value}' carries no object id — "
                "methods/audit endpoints not queried (no statement about MFA)."
            )
            return
        if state.get("methods") is None:
            self.log_graph_message(
                f"Entra authentication/methods query FAILED for '{username.value}' — "
                "no statement about the MFA inventory."
            )
        if state.get("audits") is None:
            self.log_graph_message(
                f"Entra directoryAudits lifecycle query FAILED for '{username.value}' — "
                "no statement about registration events (see worker log for the error)."
            )
            return
        if not state.get("audits_complete", True):
            self.log_graph_message(
                f"directoryAudits lifecycle window for '{username.value}' truncated at "
                f"{MAX_AUDIT_ROWS} rows — counts are lower bounds, no validated negative."
            )
        elif not state.get("audits"):
            self.log_graph_message(
                f"No MFA registration/unregistration audit events for '{username.value}' "
                f"in the last {days} days — validated negative."
            )

    def _bounded_int(self, name: str, default: int, low: int, high: int) -> int:
        raw = self.params.get(name, default)
        try:
            value = int(str(raw))
        except (TypeError, ValueError):
            value = default
        return max(low, min(value, high))


InputType = UsernameToMfaMethodsEnricher.InputType
OutputType = UsernameToMfaMethodsEnricher.OutputType
