"""[Microsoft Defender XDR] Devices an account logged on to (DeviceLogonEvents).

Runs an advanced-hunting KQL query per username, aggregated server-side
(summarize by DeviceName, top N) — never raw event rows. Adds one
`Device` node per hit plus a `LOGGED_ON_TO` edge from the Username node.

Vault keys XDR_TENANT_ID, XDR_CLIENT_ID, XDR_CLIENT_SECRET are resolved by
name from the user's Vault (app registration with Graph app permission
ThreatHunting.Read.All). Missing keys are reported as FAILED before any
HTTP call, never as zero logons.

Caveats baked into the query:
- Defender hunting retention is 30 days — the `days` param never exceeds that.
- Chatty accounts (service accounts can produce >100k logon events in 30 days)
  are always aggregated, capped by `max_devices`.
- Case variants and domain-qualified names (DOMAIN\\user, UPN) are matched
  via tolower()/suffix matching; the bare username is extracted from the input.
"""

import time
from typing import Any, Dict, List, Optional

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.device import Device
from flowsint_types.username import Username

from ..xdr.client import MsXdrClient, XdrError, kql_str
from ..xdr.params import XDR_VAULT_KEY_NAMES, xdr_params

# Defender advanced hunting retention.
MAX_RETENTION_DAYS = 30
# Stay below the ~45 hunting calls/min tenant limit when scanning many usernames.
MIN_QUERY_INTERVAL_SECONDS = 1.5

# KQL specifics, all verified live against the tenant schema:
# - \\" is the two-character escape for one literal backslash; the template is
#   a raw string so Python does not collapse it.
# - string concat must use strcat(); `+` is arithmetic in KQL and fails with
#   "Arithmetic expression cannot be carried-out between StringBuffer".
# - DeviceLogonEvents has NO AccountUpn column in this schema (AccountDomain/
#   AccountName/AccountSid only) — referencing it 400s the whole query. UPN
#   inputs are handled by extracting the bare username instead.
QUERY_TEMPLATE = r"""DeviceLogonEvents
| where Timestamp > ago({days}d)
| where tolower(AccountName) == target
     or tolower(AccountName) endswith strcat("\\", target)
{logon_filter}| summarize logons=count(), first_logon=min(Timestamp), last_logon=max(Timestamp), logon_types=make_set(LogonType, 5) by DeviceName
| top {top} by logons desc
| project DeviceName, logons, first_logon, last_logon, logon_types"""

LOGON_TYPE_FILTERS = {
    "interactive": '| where LogonType == "Interactive"\n',
    "interactive_remote": '| where LogonType in ("Interactive", "RemoteInteractive")\n',
}


@flowsint_enricher
class UsernameToDevicesEnricher(Enricher):
    """[Microsoft Defender XDR] Find which devices an account signed in to."""

    InputType = Username
    OutputType = Device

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
        # schema here. Without it async_init() resets params to {} and the
        # vault secrets never resolve.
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
        return True

    @classmethod
    def name(cls) -> str:
        return "username_to_devices"

    @classmethod
    def category(cls) -> str:
        return "Username"

    @classmethod
    def key(cls) -> str:
        return "value"

    @classmethod
    def icon(cls) -> Optional[str]:
        return "shield"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return xdr_params(
            [
                {
                    "name": "days",
                    "type": "number",
                    "required": False,
                    "default": "30",
                    "description": f"Hunting window in days (max {MAX_RETENTION_DAYS}, Defender retention limit).",
                },
                {
                    "name": "max_devices",
                    "type": "number",
                    "required": False,
                    "default": "200",
                    "description": "Max devices per user (top by logon count). Keeps chatty service accounts out of the graph.",
                },
                {
                    "name": "logon_types",
                    "type": "select",
                    "required": False,
                    "default": "all",
                    "options": [
                        {"label": "All logon types", "value": "all"},
                        {"label": "Interactive only", "value": "interactive"},
                        {"label": "Interactive + RemoteInteractive", "value": "interactive_remote"},
                    ],
                    "description": "Restrict to interactive logons when asking 'where did a human sign in'.",
                },
            ]
        )

    async def scan(self, data: List[InputType]) -> List[OutputType]:  # noqa: F821
        days = self._bounded_int("days", default=30, low=1, high=MAX_RETENTION_DAYS)
        top = self._bounded_int("max_devices", default=200, low=1, high=1000)
        logon_filter = LOGON_TYPE_FILTERS.get(self.params.get("logon_types", "all"), "")

        # Rows per username; postprocess() turns them into nodes/edges.
        # None marks a failed query (distinct from a genuine zero-hit list).
        self._logons: Dict[str, Optional[List[Dict[str, Any]]]] = {}
        results: List[OutputType] = []  # noqa: F821

        # Pre-flight: the vault keys are NOT launch-form params (the UI would
        # force a manual KeySelector pick on every run) — resolve them by name
        # from the starting user's vault, and validate before ANY token/HTTP
        # call so a misconfigured vault is reported as FAILED, not zero logons.
        creds: Dict[str, Any] = {}
        for name in XDR_VAULT_KEY_NAMES:
            value = self.get_secret(name)  # explicit param (test path only: async_init keeps schema fields only)
            if not value and self.vault is not None:
                try:
                    value = self.vault.get_secret(name)
                except Exception as e:
                    # e.g. MASTER_VAULT_KEY_V1 unset -> treat as missing key,
                    # still report FAILED per username instead of a dead scan.
                    Logger.error(
                        self.sketch_id,
                        {"message": f"username_to_devices: vault lookup for '{name}' failed: {e}"},
                    )
                    value = None
            creds[name] = value
        missing = [name for name, value in creds.items() if not value]
        if missing:
            msg = (
                f"Missing vault key(s): {', '.join(missing)}. "
                "Create them under Vault with exactly these names."
            )
            Logger.error(self.sketch_id, {"message": f"username_to_devices: {msg}"})
            self.log_graph_message(f"username_to_devices FAILED: {msg}")
            for username in data:
                self._logons[username.value] = None
            return results

        client = MsXdrClient(
            creds["XDR_TENANT_ID"], creds["XDR_CLIENT_ID"], creds["XDR_CLIENT_SECRET"]
        )

        for index, username in enumerate(data):
            bare = self._bare_username(username.value)
            if not bare:
                Logger.error(
                    self.sketch_id,
                    {"message": f"username_to_devices: cannot extract a username from '{username.value}'."},
                )
                continue

            try:
                rows: Optional[List[Dict[str, Any]]] = client.hunting_query(
                    self._build_query(bare, days, top, logon_filter)
                )
            except XdrError as e:
                Logger.error(
                    self.sketch_id,
                    {"message": f"username_to_devices: hunting query failed for '{username.value}': {e}"},
                )
                rows = None

            self._logons[username.value] = rows
            for row in rows or []:
                device = self._to_device(row, username.value)
                if device:
                    results.append(device)

            if index < len(data) - 1:
                time.sleep(MIN_QUERY_INTERVAL_SECONDS)

        return results

    def postprocess(
        self, results: List[OutputType], input_data: Optional[List[InputType]] = None  # noqa: F821
    ) -> List[OutputType]:
        """Create Device nodes and LOGGED_ON_TO edges per searched username."""
        logons: Dict[str, Optional[List[Dict[str, Any]]]] = getattr(self, "_logons", {})
        days = self._bounded_int("days", default=30, low=1, high=MAX_RETENTION_DAYS)

        for username in input_data or []:
            self.create_node(username)
            rows = logons.get(username.value)
            if rows is None:
                self.log_graph_message(
                    f"XDR hunting query FAILED for '{username.value}' — "
                    "no statement about logons (see worker log for the error)."
                )
                continue
            if not rows:
                self.log_graph_message(
                    f"No XDR logons for '{username.value}' in the last {days} days."
                )
                continue

            for row in rows:
                device = self._to_device(row, username.value)
                if not device:
                    continue
                self.create_node(device)
                self.create_relationship(username, device, "LOGGED_ON_TO")
                self.log_graph_message(
                    f"{username.value} logged on to {device.device_id} "
                    f"{row.get('logons', '?')} times "
                    f"({row.get('first_logon', '?')} – {row.get('last_logon', '?')})."
                )

        return results

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _bare_username(value: str) -> str:
        """Strip domain/forest prefixes and UPN suffixes: DOMAIN\\user, user@corp.ch -> user."""
        bare = value.strip()
        if "\\" in bare:
            bare = bare.rsplit("\\", 1)[-1]
        if "@" in bare:
            bare = bare.split("@", 1)[0]
        return bare.strip()

    @staticmethod
    def _build_query(bare: str, days: int, top: int, logon_filter: str) -> str:
        query = QUERY_TEMPLATE.format(days=days, top=top, logon_filter=logon_filter)
        # `let` must come first; keep the target literal out of f-string interpolation.
        return f"let target = {kql_str(bare.lower())};\n{query}"

    @staticmethod
    def _to_device(row: Dict[str, Any], username: str) -> Optional[Device]:
        # Normalize to lowercase FQDN, otherwise every case variant becomes a
        # duplicate Device node (device_id is the primary/MERGE key).
        device_id = str(row.get("DeviceName") or "").strip().lower()
        if not device_id:
            return None

        logon_types = sorted({str(t) for t in (row.get("logon_types") or []) if t})
        return Device(
            device_id=device_id,
            first_seen=str(row.get("first_logon") or "") or None,
            last_seen=str(row.get("last_logon") or "") or None,
            associated_users=[username],
            source="Defender XDR",
            # Device has no field for logon counts in 1.2.14; FlowsintType allows
            # extra properties, so they ride along on the node.
            logon_count=int(row.get("logons") or 0),
            logon_types=", ".join(logon_types) or None,
        )

    def _bounded_int(self, name: str, default: int, low: int, high: int) -> int:
        raw = self.params.get(name, default)
        try:
            value = int(str(raw))
        except (TypeError, ValueError):
            value = default
        return max(low, min(value, high))


InputType = UsernameToDevicesEnricher.InputType
OutputType = UsernameToDevicesEnricher.OutputType
