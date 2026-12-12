"""[Microsoft Entra ID] Password-reset / MFA evidence stamped onto a Username node.

Token-replay incident follow-up: after an account compromise, the triage
questions are "when was this account's password last reset, by whom, through
which channel, and did someone register new MFA methods in the window?".
This enricher answers them from Entra ID itself and writes the answers as
FACTS ON THE USERNAME NODE — no new nodes, no edges, no coloring.

HARD DESIGN RULE (owner decision 12.12): facts are node PROPERTIES only,
never nodeColor, never freeform judgement. Validated negatives are explicit
values, e.g. `password_last_admin_reset: "none in window 30d"` — a missing
property means "not looked up / lookup failed", an explicit negative means
"looked up, nothing there".

Re-emit semantics: the enricher MERGE-upserts the SAME Username node
(nodeLabel = value, sketch_id) — `created_at` is kept, properties merge.

Endpoints (all live-probed 12.12. app-only / client-credentials with the
tenant app registration, via custom/entra/client.py — required app
permissions with admin consent):

1. GET /v1.0/users/<upn-or-id>?$select=id,displayName,accountEnabled,
     passwordPolicies,onPremisesLastSyncDateTime,passwordProfile
   + GET /v1.0/users/<objectGuid>?$select=id,signInActivity
   -> User.Read.All. CAUGHT BY THE PROBE (12.12, exact body): requesting
      signInActivity with a UPN key answers
      HTTP 400 {"error":{"code":"400","message":"Get By Key only supports
      UserId and the key has to be a valid Guid",...}} — and the message is
      LITERALLY true: the same $select against the same user by object-Guid
      returns 200 with real signInActivity data. It is NOT a permission
      error (the tenant app's token roles include AuditLog.Read.All AND
      Policy.Read.All). Per MS docs the property requires AuditLog.Read.All
      (+ Entra P1/P2); note the live role list shows this app holds
      AuditLog.Read.All, not the scoped DirectoryAudit.Read.All — whether
      DirectoryAudit.Read.All alone satisfies signInActivity is UNPROVEN,
      do not swap grants on this code's authority. Implementation: fetch
      the user by UPN WITHOUT signInActivity, then signInActivity by the
      returned object Guid; if that second call fails (e.g. a tenant whose
      app lacks AuditLog.Read.All) the enricher degrades — entra_last_*
      stay absent and the graph message names AuditLog.Read.All.
   -> Guest UPNs contain `#EXT#`: the raw `#` truncates the request path
      (404 for an existing user) while percent-encoding the `@` makes Graph
      parse the key as a Guid (400). custom/entra/client.encode_path keeps
      `@` verbatim and encodes the rest — verified both directions.
   -> props: entra_object_id, entra_account_enabled (bool),
      entra_password_policies, entra_onpremises_last_sync (ISO),
      entra_force_change_password (bool), entra_force_change_password_with_mfa
      (bool), entra_last_sign_in (ISO), entra_last_successful_sign_in (ISO).
      passwordProfile is NULL for cloud-hash-synced (PHS) users — those two
      props then stay absent. signInActivity "never signed in" arrives as the
      1900-01-01 sentinel and is treated as absent, not stored.

2. GET /v1.0/users/<id>/authentication/methods
   -> UserAuthenticationMethod.Read.All. Verified live: password, email,
      phone (phoneNumber/phoneType/smsSignInState), microsoftAuthenticator
      (createdDateTime), fido2 (createdDateTime/model/attestationLevel) all
      occur. NOTE: phone/email methods carry NO createdDateTime — window
      facts only cover methods that report one.
   -> props: mfa_method_types (comma list, e.g. "email,fido2,
      microsoftAuthenticator,phone" — password excluded, it is not MFA),
      mfa_method_count, mfa_newest_registration (ISO),
      mfa_registered_in_window (comma ISO list, or "none in window Xd"
      validated negative — qualified with "(only methods reporting
      createdDateTime)" when some MFA methods lack that field) — THIS is the
      attacker-registered-MFA signal;
      mfa_phone_types, mfa_sms_signin_state.
      PRIVACY: phone numbers, email addresses and the password method's
      fields are NEVER stored — only phoneType/smsSignInState.

3. GET /v1.0/auditLogs/directoryAudits?$filter=activityDateTime gt <ISO> and
     activityDateTime lt <ISO> and targetResources/any(t:t/id eq '<guid>')
     &$top=100 (+ @odata.nextLink paging)
   -> AuditLog.Read.All (live-verified: the tenant app's token roles carry
      it; DirectoryAudit.Read.All is the scoped replacement but was NOT in
      the role list, so it is unproven here). Target-guid filter verified
      working.
      CAUGHT BY THE PROBE: an `activityType eq ...` filter 400s (BadRequest) —
      filter activityDisplayName client-side. The startedDateTime/
      endedDateTime query params are IGNORED by this API version — the time
      window must go into $filter on activityDateTime.
   -> relevant activityDisplayName values (verified in live tenant data):
      "Reset password (by admin)" (initiator = who reset it,
      initiatedBy.user.userPrincipalName + ipAddress; additionalDetails
      OnPremisesAgent=AADConnect for hybrid writeback),
      "Reset password (self-service)" (result success/failure, resultReason
      e.g. OnPremisesPolicyViolation = rejected ceremony attempt),
      "Change user password", "Update PasswordProfile",
      "Update StsRefreshTokenValidFrom Timestamp" (= session revocation),
      "Self-service password reset flow activity progress" (ceremony steps,
      success/failure rows), "Update user".
   -> props: password_last_admin_reset (ISO, or "none in window Xd"),
      password_last_admin_reset_by (initiator UPN), password_last_sspr_reset
      (ISO, or "none in window Xd"), sspr_failures_in_window (count of
      failure-result rows across self-service reset + ceremony progress),
      session_revocations_in_window (count of StsRefreshTokenValidFrom
      rows), reset_method ("admin" / "sspr" / "none-in-window", derived from
      the latest admin vs self-service reset row), reset_evidence_window_days
      (the window every derived value refers to).

DOMAIN SEMANTICS (learned the hard way during the incident — do not re-derive):
- Hybrid writeback users: an admin reset writes a MS-generated temp password
  ON-PREM ONLY; PHS never syncs temp/expired passwords, so the cloud hash can
  stay stale. The Entra portal's "Last password change datetime 1 Jan 1601"
  is pwdLastSet=0 and is NOT a usable Graph property — reset times come from
  directoryAudits, nowhere else.
- ForceChangePasswordNextSignIn is NOT enforced for cloud sign-ins of synced
  users (Entra Connect does not sync the flag by default) —
  entra_force_change_password=true does NOT mean the user must change at the
  next cloud sign-in. It stays a raw fact, no interpretation.
- SSPR != credential rotation: the user may re-set the SAME leaked password
  (AD history policy dependent). Only the reset EVENT is a fact here.
- IdentityInfo RiskLevelDetails rows are periodic SNAPSHOTS, not events —
  nothing is ever sourced from IdentityInfo; directoryAudits is event truth.
- A truncated audit window (nextLink cap) yields NO validated negatives and
  no reset_method — counts stay written but are lower bounds.

UPN input: Username.value is unvalidated upstream. `user@domain` (any case —
Graph lookup is case-insensitive) works directly; `fqdn.example\\user` is
converted to `user@fqdn.example`; bare `DOMAIN\\user` (NetBIOS) or bare
`user` cannot be mapped to a UPN and is reported as unresolvable — no query
is run, no facts are written.
"""

import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.username import Username

from ..entra.client import EntraError, MsEntraClient
from ..entra.params import entra_params
from ..entra.vault import resolve_entra_creds
from ..xdr.vault import missing_vault_keys, missing_vault_keys_message

# The directoryAudits API serves at most a 30-day range per query.
MAX_WINDOW_DAYS = 30
# Three Graph calls per account — stay polite against tenant throttling.
MIN_REQUEST_INTERVAL_SECONDS = 1.0
# Audit paging cap per account; hitting it disables validated negatives.
MAX_AUDIT_ROWS = 1000

# $select for the UPN-key call of endpoint 1. signInActivity is NOT in it:
# live-probed 12.12 it 400s against a UPN key ("Get By Key only supports
# UserId and the key has to be a valid Guid" — literally true, the same
# $select by object Guid returns 200) and is fetched separately by Guid.
USER_SELECT = (
    "id,displayName,accountEnabled,passwordPolicies,"
    "onPremisesLastSyncDateTime,passwordProfile"
)
SIGNIN_SELECT = "id,signInActivity"

# activityDisplayName values (client-side filter — activityType 400s).
ADMIN_RESET = "Reset password (by admin)"
SSPR_RESET = "Reset password (self-service)"
SSPR_PROGRESS = "Self-service password reset flow activity progress"
SESSION_REVOCATION = "Update StsRefreshTokenValidFrom Timestamp"

# signInActivity "never signed in" sentinel (also the pwdLastSet=0 analogue).
_NEVER_YEAR_LIMIT = 1901


def _parse_iso(value: Any) -> Optional[datetime]:
    """Parse a Graph ISO-8601 timestamp ('Z' tolerated); None when absent,
    unparseable, or the 1900 'never' sentinel."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.year < _NEVER_YEAR_LIMIT:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _clean_iso(value: Any) -> Optional[str]:
    parsed = _parse_iso(value)
    return value if parsed else None


def _method_short_name(method: Dict[str, Any]) -> str:
    """#microsoft.graph.fido2AuthenticationMethod -> fido2 (camelCase kept)."""
    raw = str(method.get("@odata.type", "")).rsplit(".", 1)[-1]
    if raw.endswith("AuthenticationMethod"):
        raw = raw[: -len("AuthenticationMethod")]
    return raw[:1].lower() + raw[1:]


def _is_password_method(method: Dict[str, Any]) -> bool:
    return str(method.get("@odata.type", "")).endswith("passwordAuthenticationMethod")


@flowsint_enricher
class UsernameToResetEvidenceEnricher(Enricher):
    """[Microsoft Entra ID] Stamp password-reset and MFA-window facts on the account node."""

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
        return "username_to_reset_evidence"

    @classmethod
    def category(cls) -> str:
        return "Username"

    @classmethod
    def key(cls) -> str:
        return "value"

    @classmethod
    def icon(cls) -> Optional[str]:
        return "shield-key"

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
                        f"Evidence window in days (max {MAX_WINDOW_DAYS}, "
                        "directoryAudits API range limit)."
                    ),
                },
            ]
        )

    async def scan(self, data: List[InputType]) -> List[OutputType]:  # noqa: F821
        days = self._bounded_int("days", default=30, low=1, high=MAX_WINDOW_DAYS)
        window_start = datetime.now(timezone.utc) - timedelta(days=days)
        window_start_iso = window_start.strftime("%Y-%m-%dT%H:%M:%SZ")
        window_end_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # Evidence state per username value; postprocess() turns it into node
        # properties and graph messages.
        self._window_days = days
        self._window_start = window_start
        self._state: Dict[str, Dict[str, Any]] = {}
        results: List[OutputType] = []

        # Pre-flight: vault keys resolve by name, NOT from the launch form;
        # validate before ANY token/HTTP call so a misconfigured vault is
        # reported as FAILED, not "no resets".
        creds = resolve_entra_creds(
            self.sketch_id, self.vault, self.get_secret, "username_to_reset_evidence"
        )
        missing = missing_vault_keys(creds)
        if missing:
            msg = missing_vault_keys_message(missing)
            Logger.error(self.sketch_id, {"message": f"username_to_reset_evidence: {msg}"})
            self.log_graph_message(f"username_to_reset_evidence FAILED: {msg}")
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

            upn = self._upn_lookup(username.value)
            if not upn:
                state["resolution"] = "invalid"
                continue

            if calls:
                time.sleep(MIN_REQUEST_INTERVAL_SECONDS)
            calls += 1
            user = self._fetch_user(client, upn, state)
            if user is None:
                if state["user_error"] == "not-found":
                    state["resolution"] = "not-found"
                else:
                    state["resolution"] = "failed"
                continue
            state["user"] = user
            object_id = str(user.get("id") or "")
            if not object_id:
                # Without the guid neither signInActivity nor endpoint 2/3
                # can be scoped.
                state["user_error"] = "no-object-id"
                continue

            # signInActivity ONLY resolves against the object Guid (UPN key
            # 400s — see module docstring); merge it onto the user facts.
            time.sleep(MIN_REQUEST_INTERVAL_SECONDS)
            calls += 1
            try:
                signin = client.graph_get(
                    f"/users/{object_id}", {"$select": SIGNIN_SELECT}
                )
                if signin and signin.get("signInActivity"):
                    user["signInActivity"] = signin["signInActivity"]
                elif signin is None:
                    # GUID 404 between the two calls (deleted/re-created
                    # account) — same degradation path as an error.
                    state["signin_activity_unavailable"] = True
            except EntraError as e:
                Logger.error(
                    self.sketch_id,
                    {"message": f"username_to_reset_evidence: signInActivity lookup failed "
                                f"for '{username.value}': {e} (missing AuditLog.Read.All?)"},
                )
                state["signin_activity_unavailable"] = True

            time.sleep(MIN_REQUEST_INTERVAL_SECONDS)
            calls += 1
            try:
                methods, _exhausted = client.graph_get_collection(
                    f"/users/{object_id}/authentication/methods", max_items=100
                )
                state["methods"] = methods
            except EntraError as e:
                Logger.error(
                    self.sketch_id,
                    {"message": f"username_to_reset_evidence: authentication/methods failed "
                                f"for '{username.value}': {e}"},
                )

            time.sleep(MIN_REQUEST_INTERVAL_SECONDS)
            calls += 1
            audit_filter = (
                f"activityDateTime gt {window_start_iso} and activityDateTime lt {window_end_iso} "
                f"and targetResources/any(t:t/id eq '{object_id}')"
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
                    {"message": f"username_to_reset_evidence: directoryAudits query failed "
                                f"for '{username.value}': {e}"},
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

    def _fetch_user(
        self, client: MsEntraClient, upn: str, state: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """Endpoint 1 by UPN key — WITHOUT signInActivity in the $select.

        Live-probed 12.12: signInActivity against a UPN key 400s with
        {"code":"400","message":"Get By Key only supports UserId and the key
        has to be a valid Guid"} — the message is literally true (the same
        $select by object Guid returns 200), so the property is fetched in
        a second call by Guid, not by retrying variants here.
        """
        try:
            body = client.graph_get(f"/users/{upn}", {"$select": USER_SELECT})
        except EntraError as e:
            Logger.error(
                self.sketch_id,
                {"message": f"username_to_reset_evidence: user lookup failed for "
                            f"'{upn}': {e}"},
            )
            state["user_error"] = "failed"
            return None
        if body is None:
            state["user_error"] = "not-found"
        return body

    @staticmethod
    def _upn_lookup(value: str) -> Optional[str]:
        """Normalize an unvalidated Username.value to a Graph user key.

        user@domain passes through (Graph lookup is case-insensitive);
        fqdn.example\\user becomes user@fqdn.example; bare DOMAIN\\user
        (NetBIOS domain) or a bare name cannot be mapped — returns None.
        """
        text = str(value or "").strip()
        if not text:
            return None
        if "\\" in text:
            domain, _, user = text.rpartition("\\")
            domain, user = domain.strip(), user.strip()
            if not user:
                return None
            if "." in domain:  # FQDN-style domain — plausible UPN suffix
                return f"{user}@{domain}"
            return None
        if "@" in text:
            return text
        return None

    # -- fact derivation -------------------------------------------------------

    def _facts(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """Node properties for one account. Absent endpoints contribute
        nothing; succeeded endpoints contribute explicit negatives."""
        props: Dict[str, Any] = {}
        user = state.get("user")
        if user:
            props.update(self._user_facts(user))
        days = getattr(self, "_window_days", 30)
        if state.get("methods") is not None:
            props.update(self._mfa_facts(state["methods"], getattr(self, "_window_start", None), days))
        if state.get("audits") is not None:
            props.update(
                self._audit_facts(state["audits"], state.get("audits_complete", True), days)
            )
        return props

    @staticmethod
    def _user_facts(user: Dict[str, Any]) -> Dict[str, Any]:
        props: Dict[str, Any] = {}
        object_id = str(user.get("id") or "").strip()
        if object_id:
            props["entra_object_id"] = object_id
        if isinstance(user.get("accountEnabled"), bool):
            props["entra_account_enabled"] = user["accountEnabled"]
        policies = str(user.get("passwordPolicies") or "").strip()
        if policies:
            props["entra_password_policies"] = policies
        sync_iso = _clean_iso(user.get("onPremisesLastSyncDateTime"))
        if sync_iso:
            props["entra_onpremises_last_sync"] = sync_iso
        profile = user.get("passwordProfile") or {}  # null for PHS-synced users
        for graph_key, prop in (
            ("forceChangePasswordNextSignIn", "entra_force_change_password"),
            ("forceChangePasswordNextSignInWithMfa", "entra_force_change_password_with_mfa"),
        ):
            if isinstance(profile.get(graph_key), bool):
                props[prop] = profile[graph_key]
        activity = user.get("signInActivity") or {}
        # Neutral property names: these timestamps include ATTACKER sign-ins.
        for graph_key, prop in (
            ("lastSignInDateTime", "entra_last_sign_in"),
            ("lastSuccessfulSignInDateTime", "entra_last_successful_sign_in"),
        ):
            iso = _clean_iso(activity.get(graph_key))
            if iso:
                props[prop] = iso
        return props

    @staticmethod
    def _mfa_facts(
        methods: List[Dict[str, Any]], window_start: Optional[datetime], days: int
    ) -> Dict[str, Any]:
        props: Dict[str, Any] = {}
        mfa = [m for m in methods if not _is_password_method(m)]
        types = sorted({_method_short_name(m) for m in mfa})
        if types:
            props["mfa_method_types"] = ",".join(types)
        props["mfa_method_count"] = len(mfa)
        # phone/email methods carry no createdDateTime — window facts only
        # cover what reports one, and the negative says so when coverage is
        # partial (an in-window phone registration would stay invisible).
        created = sorted(
            iso
            for m in mfa
            if (iso := _clean_iso(m.get("createdDateTime")))
        )
        if created:
            props["mfa_newest_registration"] = created[-1]
        in_window = [
            iso
            for iso in created
            if window_start is not None
            and (parsed := _parse_iso(iso)) is not None
            and parsed >= window_start
        ]
        if in_window:
            props["mfa_registered_in_window"] = ",".join(in_window)
        else:
            negative = f"none in window {days}d"
            if len(created) < len(mfa):
                negative += " (only methods reporting createdDateTime)"
            props["mfa_registered_in_window"] = negative
        # PRIVACY: never phoneNumber / emailAddress / password fields —
        # only the non-identifying attributes.
        phone_types = sorted({
            str(m["phoneType"]) for m in methods if m.get("phoneType")
        })
        if phone_types:
            props["mfa_phone_types"] = ",".join(phone_types)
        sms_states = sorted({
            str(m["smsSignInState"]) for m in methods if m.get("smsSignInState")
        })
        if sms_states:
            props["mfa_sms_signin_state"] = ",".join(sms_states)
        return props

    @staticmethod
    def _audit_facts(rows: List[Dict[str, Any]], complete: bool, days: int) -> Dict[str, Any]:
        props: Dict[str, Any] = {"reset_evidence_window_days": days}

        def latest(display: str, success_only: bool = False):
            best_iso, best_row = None, None
            for row in rows:
                if str(row.get("activityDisplayName")) != display:
                    continue
                if success_only and str(row.get("result")) != "success":
                    continue
                parsed = _parse_iso(row.get("activityDateTime"))
                if parsed and (best_iso is None or parsed > _parse_iso(best_iso)):
                    best_iso, best_row = str(row.get("activityDateTime")), row
            return best_iso, best_row

        admin_iso, admin_row = latest(ADMIN_RESET)
        sspr_iso, _sspr_row = latest(SSPR_RESET, success_only=True)

        if admin_iso:
            props["password_last_admin_reset"] = admin_iso
            initiator = ((admin_row or {}).get("initiatedBy") or {}).get("user") or {}
            by_upn = str(initiator.get("userPrincipalName") or "").strip()
            if by_upn:
                props["password_last_admin_reset_by"] = by_upn
        elif complete:
            props["password_last_admin_reset"] = f"none in window {days}d"

        if sspr_iso:
            props["password_last_sspr_reset"] = sspr_iso
        elif complete:
            props["password_last_sspr_reset"] = f"none in window {days}d"

        props["sspr_failures_in_window"] = sum(
            1
            for row in rows
            if str(row.get("activityDisplayName")) in (SSPR_RESET, SSPR_PROGRESS)
            and str(row.get("result")) == "failure"
        )
        props["session_revocations_in_window"] = sum(
            1 for row in rows if str(row.get("activityDisplayName")) == SESSION_REVOCATION
        )

        if admin_iso and sspr_iso:
            # both channels found — ranking them stands regardless of paging
            props["reset_method"] = (
                "admin" if _parse_iso(admin_iso) >= _parse_iso(sspr_iso) else "sspr"
            )
        elif complete:
            # one channel found, or none: the statement is only safe when the
            # window was fully drained (a cut window could hide the other).
            if admin_iso:
                props["reset_method"] = "admin"
            elif sspr_iso:
                props["reset_method"] = "sspr"
            else:
                props["reset_method"] = "none-in-window"
        return props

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
                f"username_to_reset_evidence: cannot derive a UPN from '{username.value}' "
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
                "no statement about resets or MFA (see worker log for the error)."
            )
            return

        if state.get("user_error") == "no-object-id":
            self.log_graph_message(
                f"Entra user record for '{username.value}' carries no object id — "
                "MFA/audit endpoints not queried (no statement about resets or MFA)."
            )
            return
        if state.get("signin_activity_unavailable"):
            self.log_graph_message(
                f"signInActivity unavailable for '{username.value}' (needs "
                "AuditLog.Read.All + Entra P1/P2) — entra_last_* stay open."
            )
        if state.get("methods") is None:
            self.log_graph_message(
                f"Entra authentication/methods query FAILED for '{username.value}' — "
                "no statement about MFA registration."
            )
        if state.get("audits") is None:
            self.log_graph_message(
                f"Entra directoryAudits query FAILED for '{username.value}' — "
                "no statement about password resets (see worker log for the error)."
            )
            return
        if not state.get("audits_complete", True):
            self.log_graph_message(
                f"directoryAudits window for '{username.value}' truncated at "
                f"{MAX_AUDIT_ROWS} rows — counts are lower bounds, no validated negative."
            )
        elif not state.get("audits"):
            self.log_graph_message(
                f"No directory audit events targeting '{username.value}' in the last "
                f"{days} days — validated negative."
            )

    def _bounded_int(self, name: str, default: int, low: int, high: int) -> int:
        raw = self.params.get(name, default)
        try:
            value = int(str(raw))
        except (TypeError, ValueError):
            value = default
        return max(low, min(value, high))


InputType = UsernameToResetEvidenceEnricher.InputType
OutputType = UsernameToResetEvidenceEnricher.OutputType
