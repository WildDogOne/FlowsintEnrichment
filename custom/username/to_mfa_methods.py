"""[Microsoft Entra ID] MFA methods as graph nodes + inventory/lifecycle facts on the account.

Lightweight sibling of username_to_reset_evidence: answers "what MFA does
this account have, and did anyone REGISTER or UNREGISTER methods in the
window?" — the attacker-registered-own-MFA signal. The createdDateTime view
(to_reset_evidence's mfa_registered_in_window) shows THAT a method appeared;
the directoryAudits lifecycle rows written here show WHO registered it,
WHEN and FROM WHICH IP (initiatedBy + ipAddress).

Two output shapes, both derived from the SAME /authentication/methods response:

* one `MfaMethod` node per non-password method + `Username -[HAS_MFA]-> MfaMethod`
  (owner decision 13.12 — the point of the enricher is to SEE the methods, not
  only their aggregate count). Each node carries its own registration date and
  is COLOR-CODED by its age: red = added within `red_days` (default 7), orange
  = within `orange_days` (default 14), green = older, grey = the method type
  reports no createdDateTime at all (phone, email, softwareOath — live-probed
  13.12; grey is "no age statement", never "old"). The cuts are EXACT elapsed
  time, not the floored `age_days` property the node stores for display: a
  7.9-day-old method is orange, not red. Colors live on the METHOD nodes only:
  the Username node keeps facts as plain properties, never colors. Node
  identity includes the Entra method id (labels are sketch-wide) and
  nodeProperties are MERGE-additive — see custom/entra/mfa_method_type.py.
* the aggregate `mfa_*` properties on the Username node, unchanged and SHARED
  with username_to_reset_evidence via custom/entra/mfa_facts, so overlapping
  property names (mfa_method_types, mfa_method_count, mfa_newest_registration,
  mfa_phone_types, mfa_sms_signin_state, ...) carry identical semantics and
  re-running either enricher merges cleanly. When the methods response was cut
  at its paging cap this enricher additionally stamps
  `mfa_inventory_truncated` — the counts on the node then say they are partial,
  they do not rely on the analyst having read the log chat.

Same hard design rules as the sibling (owner decisions): no freeform
judgement anywhere; validated negatives are explicit values ("none in window
Xd") and only ever from a fully drained audit window; the Username node is
MERGE-upserted (created_at kept, properties merge).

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
      PRIVACY (owner rule 12.12 refined, amended 15.12): full phone numbers
      and email addresses are NOT stored unless the `sms_cleartext` /
      `email_cleartext` launch toggles are on (both default OFF — the
      cleartext then lands on the METHOD nodes as phone_cleartext/
      email_cleartext AND drives their labels; nodeLabel is the MERGE key,
      so toggling produces parallel masked+cleartext nodes and nothing is
      ever deleted; with a toggle on, the age-alert graph messages embed
      nodeLabel and therefore carry the cleartext too); password-method
      fields and TOTP secrets are NEVER
      stored, no toggle exists. E.164 country
      codes stay visible (foreign code on a domestic account = SIM signal):
      mfa_phone_country_codes ("+41,+49"), mfa_phone_masked
      ("+49 1**********"). Since 14.12 the METHOD NODES additionally carry a
      phone_hash/email_hash correlation tag (label + property: same number or
      address on different accounts = same tag; accepted brute-force caveat
      documented in custom/entra/mfa_facts.phone_hash/email_hash).
   -> plus one MfaMethod node per non-password method (the password is not
      MFA) and a `HAS_MFA` edge from the account. Per-node facts:
      method_type, entra_method_id, registered_at, age_days (at scan time),
      last_used_at, display_name/device_tag,
      phone_type/phone_country_code/phone_masked/phone_hash/
      email_hash/sms_signin_state,
      phone_cleartext/email_cleartext (only with the cleartext toggles on),
      passkey_type/attestation_level/authenticator_model, key_strength,
      source. Re-probed 13.12: every method object carries a stable `id`;
      createdDateTime exists ONLY for password, microsoftAuthenticator, fido2
      and windowsHelloForBusiness — phone, email and softwareOath report none,
      which is exactly the grey case. softwareOath's secretKey and the
      password method's password are never read into the graph. The methods
      collection is paged up to 100 entries; a cut response is reported as a
      lower bound, never as the account's full inventory.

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
from ..entra.mfa_method_type import (
    DEFAULT_ORANGE_DAYS,
    DEFAULT_RED_DAYS,
    build_method_records,
    create_mfa_method_node,
    elapsed_days,
    registration_bucket,
)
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
# Edge from the account to each of its authentication methods.
MFA_RELATION = "HAS_MFA"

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
    """[Microsoft Entra ID] Graph an account's MFA methods (age-colored) + inventory/lifecycle facts."""

    InputType = Username
    # scan() returns the re-stamped Username nodes; the MfaMethod nodes and the
    # HAS_MFA edges are written in postprocess() (they need the color-carrying
    # GraphNode path, not the plain create_node one).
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
        # Enricher icons are resolved through the UI's TYPE_TO_ICON map
        # (useIcon(iconType) with no nodeIcon), so the value must be a Flowsint
        # TYPE key, not a lucide name: "credential" renders the Key glyph.
        # (The METHOD NODES carry the ScanFace nodeIcon instead — that one is a
        # lucide export name; see custom/entra/mfa_method_type.py.)
        return "credential"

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
                {
                    "name": "red_days",
                    "type": "number",
                    "required": False,
                    "default": str(DEFAULT_RED_DAYS),
                    "description": (
                        "Method nodes colored RED when the method was registered within this "
                        "many days (fresh registration = the signal to look at first)."
                    ),
                },
                {
                    "name": "orange_days",
                    "type": "number",
                    "required": False,
                    "default": str(DEFAULT_ORANGE_DAYS),
                    "description": (
                        "Method nodes colored ORANGE within this many days, GREEN beyond it. "
                        "red_days is clamped down to this value if it is larger."
                    ),
                },
                {
                    "name": "sms_cleartext",
                    "type": "select",
                    "required": False,
                    "default": "false",
                    "options": [
                        {"value": "false", "label": "No — phone methods stay masked (+ country code, #hash tag)"},
                        {"value": "true", "label": "Yes — write the full number as phone_cleartext on phone method nodes"},
                    ],
                    "description": (
                        "PII opt-in: write the FULL registered phone number "
                        "(E.164 when parseable, raw text otherwise) as "
                        "phone_cleartext on phone method nodes AND render it "
                        "in the node label. Default obfuscated (masked view + "
                        "#hash tag). NOTE: the label is the MERGE key — "
                        "flipping this toggle later creates a parallel "
                        "masked node; neither variant is ever deleted. "
                        "Cleartext also persists on properties through "
                        "obfuscated runs."
                    ),
                },
                {
                    "name": "email_cleartext",
                    "type": "select",
                    "required": False,
                    "default": "false",
                    "options": [
                        {"value": "false", "label": "No — email methods keep only the #hash correlation tag"},
                        {"value": "true", "label": "Yes — write the full address as email_cleartext on email method nodes"},
                    ],
                    "description": (
                        "PII opt-in: write the FULL registered email address "
                        "as email_cleartext on email method nodes AND render "
                        "it in the node label. Default obfuscated (#hash tag "
                        "only). Same label-variant and persistence caveats "
                        "as sms_cleartext."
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
                                     "methods": None, "methods_complete": True,
                                     "audits": None, "audits_complete": True}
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
                methods, methods_drained = client.graph_get_collection(
                    f"/users/{object_id}/authentication/methods", max_items=100
                )
                state["methods"] = methods
                state["methods_complete"] = methods_drained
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
        """Re-MERGE the Username nodes with the fact properties attached, and
        hang one color-coded MfaMethod node off each account."""
        state_map: Dict[str, Dict[str, Any]] = getattr(self, "_state", {})
        days = getattr(self, "_window_days", 30)

        # Same value = same graph node, so write it once even if the input
        # carried the account twice (scan() already dedupes the QUERIES; this
        # is the WRITE side — otherwise the method logs/edges are duplicated).
        seen: set = set()
        for username in input_data or []:
            if username.value in seen:
                continue
            seen.add(username.value)
            state = state_map.get(username.value) or {"resolution": "failed"}
            props = self._facts(state)
            # Facts ride on the re-emitted node; the node itself is always
            # re-MERGEd so a FAILED run never loses it (properties untouched).
            self.create_node(self._stamped(username, props))
            self._write_method_nodes(username, state)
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
            if not state.get("methods_complete", True):
                # the counts on this node are then a PARTIAL inventory: say so
                # where the numbers live, not only in the log chat
                props["mfa_inventory_truncated"] = (
                    "authentication/methods cut at 100 entries — counts are lower bounds"
                )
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

    def _write_method_nodes(self, username: Username, state: Dict[str, Any]) -> None:
        """One MfaMethod node + HAS_MFA edge per non-password method.

        A FAILED methods query contributes NOTHING (no nodes, no edges) — the
        absence of a method is only a statement when the endpoint actually
        answered. Methods that were REMOVED since an earlier run are never
        deleted from the graph here: the directoryAudits lifecycle properties
        carry that story, and silently deleting graph nodes the analyst put
        context on is not this enricher's call."""
        methods = state.get("methods")
        if methods is None:
            return
        sms_clear, email_clear = self._cleartext_flags()
        records = build_method_records(
            methods, sms_cleartext=sms_clear, email_cleartext=email_clear
        )
        if not records:
            self.log_graph_message(
                f"No MFA methods on '{username.value}' — Entra reports no non-password "
                "authentication method for that account."
            )
            return

        red_days, orange_days = self._color_thresholds()
        buckets: Dict[str, int] = {}
        for record in records:
            # nodeColor lives on the method node, never on the account node.
            create_mfa_method_node(self.graph_service, record, red_days, orange_days)
            self.create_relationship(username, record, MFA_RELATION)
            bucket = registration_bucket(
                elapsed_days(record.registered_at), red_days, orange_days
            )
            buckets[bucket] = buckets.get(bucket, 0) + 1
            if bucket in ("red", "orange"):
                # the case an analyst must not have to hunt for in the graph
                self.log_graph_message(
                    f"Recent MFA registration on '{username.value}': {record.nodeLabel} "
                    f"— registered {record.age_days} d ago ({record.registered_at})."
                )

        parts = []
        if buckets.get("red"):
            parts.append(f"{buckets['red']} red (registered within {red_days} d)")
        if buckets.get("orange"):
            parts.append(f"{buckets['orange']} orange (within {orange_days} d)")
        if buckets.get("green"):
            parts.append(f"{buckets['green']} green (older than {orange_days} d)")
        if buckets.get("grey"):
            parts.append(f"{buckets['grey']} grey (method type reports no registration date)")
        self.log_graph_message(
            f"{len(records)} MFA method node(s) on '{username.value}': "
            + ", ".join(parts)
            + "."
        )
        if not state.get("methods_complete", True):
            self.log_graph_message(
                f"Entra authentication/methods response for '{username.value}' was cut at "
                "100 entries — the method set above is a lower bound, not the full inventory."
            )
        if sms_clear or email_clear:
            # PII audit trail: say ON THE RECORD that cleartext was written,
            # and that later obfuscated runs do not erase it (MERGE-additive
            # properties — the toggle controls writing, never deleting).
            what = " and ".join(
                part
                for part in (
                    "full phone numbers (phone_cleartext)" if sms_clear else None,
                    "full email addresses (email_cleartext)" if email_clear else None,
                )
                if part
            )
            self.log_graph_message(
                f"Cleartext toggle ON for '{username.value}': {what} written to the "
                "method nodes AND their labels — PII; labels become "
                "toggle-dependent (a later obfuscated run adds parallel "
                "masked nodes, nothing is deleted), and the properties "
                "persist through later runs with the toggle off."
            )

    def _cleartext_flags(self):
        """(sms_cleartext, email_cleartext) launch toggles — both default OFF
        (obfuscated, owner rule). The form submits strings, so only explicit
        yes-values enable cleartext; anything else (junk, empty, missing)
        stays obfuscated — fail-safe towards privacy."""

        def on(name: str) -> bool:
            raw = str(self.params.get(name, "false")).strip().lower()
            return raw in ("true", "1", "yes", "on")

        return on("sms_cleartext"), on("email_cleartext")

    def _color_thresholds(self):
        """(red_days, orange_days) from the launch form, red never above orange."""
        orange = self._bounded_int("orange_days", default=DEFAULT_ORANGE_DAYS, low=1, high=3650)
        red = self._bounded_int("red_days", default=DEFAULT_RED_DAYS, low=1, high=3650)
        return min(red, orange), orange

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
