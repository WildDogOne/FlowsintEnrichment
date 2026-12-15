"""[Microsoft Defender XDR] Accounts that logged on to a device (DeviceLogonEvents).

Inverse of username_to_devices: one aggregated KQL per device (summarize by
AccountName, top N) — never raw event rows. Adds one `Username` node per
account plus the SAME `LOGGED_ON_TO` edge direction as the forward enricher
(Username -> Device), so both enrichers converge on one graph shape.

Existing Username nodes are reused, not duplicated: discovered accounts are
matched against the sketch's Username nodes by bare lowercase name
(DOMAIN\\user / user@corp.ch labels match XDR AccountName 'user').

Vault keys XDR_TENANT_ID, XDR_CLIENT_ID, XDR_CLIENT_SECRET are resolved by
name from the user's Vault. Missing keys are reported as FAILED before any
HTTP call, never as zero logons.

Caveats baked into the query (schema facts verified live, same table as
username_to_devices):
- Defender hunting retention is 30 days — the `days` param never exceeds that.
- DeviceLogonEvents has NO AccountUpn column — accounts come as
  AccountName/AccountDomain; domains ride along as a node property.
- Device nodes are lowercase FQDNs; short hostnames from the graph still
  match via the `startswith target + "."` fallback.

Query economy (15.12): selected devices are queried in COMBINED chunks —
one hunting query per MAX_TARGETS_PER_QUERY (25) device ids (design pattern
+ live-probed shape constraints: custom/xdr/batch.py). The fuzzy
`== target or startswith target + "."` matcher cannot be an `in~` list, so
the combined shape filters a superset (`dn in~` + first-label + startswith
clauses), partitions a BOUNDED key (`iif(dn in~ (targets), dn, first-label)`
— `partition by` hard-caps at 64 keys, hence the smaller chunk of 25), and
attributes every row to its true targets in Python from the projected `dn`.
A failed chunk query falls back to the per-device shape for exactly that
chunk, keeping the FAILED-vs-negative evidence gate per device.
"""

from typing import Any, Dict, List, Optional

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.device import Device
from flowsint_types.username import Username

# Shared with the forward enricher — same table, same matching semantics
# (edge direction is likewise kept identical: Username -> Device).
from ..username.to_devices import LOGON_TYPE_FILTERS, UsernameToDevicesEnricher
from ..xdr.batch import run_chunked_queries
from ..xdr.client import MsXdrClient, kql_str
from ..xdr.params import xdr_params
from ..xdr.vault import (
    missing_vault_keys,
    missing_vault_keys_message,
    resolve_xdr_creds,
)

# Defender advanced hunting retention.
MAX_RETENTION_DAYS = 30
# Device ids per COMBINED hunting query. The iif key can be a target OR a
# first label, so distinct partition keys are bounded by 2x the chunk size —
# `partition by` hard-caps at 64 keys (live-probed), so 25 is the ceiling.
MAX_TARGETS_PER_QUERY = 25

# tolower(DeviceName) == target covers the stored lowercase FQDN; the
# startswith fallback keeps short hostnames (srv01 -> srv01.corp.example)
# working. isnotempty(AccountName) drops the (occasional) empty-account rows.
QUERY_TEMPLATE = r"""let target = {target};
DeviceLogonEvents
| where Timestamp > ago({days}d)
| where tolower(DeviceName) == target or tolower(DeviceName) startswith strcat(target, ".")
{logon_filter}| summarize logons=count(), first_logon=min(Timestamp), last_logon=max(Timestamp), logon_types=make_set(LogonType, 5), domains=make_set(AccountDomain, 3) by AccountName
| where isnotempty(AccountName)
| top {top} by logons desc
| project AccountName, domains, logons, first_logon, last_logon, logon_types"""

# Combined shape (live-probed 15.12). Rows carry BOTH `key` (the bounded
# partition key) and `dn` (the telemetry device name) — Python attributes
# rows to targets by `dn` with the exact fallback predicate
# (`dn == target or dn startswith target + "."`), so multi-target overlaps
# (short + FQDN of one host both selected) stay sound. Devices with no
# attributed rows are the validated negatives.
BATCH_QUERY_TEMPLATE = r"""DeviceLogonEvents
| where Timestamp > ago({days}d)
| extend dn = tolower(DeviceName)
| where {match}
| extend key = iif(dn in~ ({targets}), dn, split(dn, ".")[0])
{logon_filter}| summarize logons=count(), first_logon=min(Timestamp), last_logon=max(Timestamp), logon_types=make_set(LogonType, 5), domains=make_set(AccountDomain, 3) by key, dn, AccountName
| where isnotempty(AccountName)
| partition by key (top {top} by logons desc)
| project key, dn, AccountName, logons, first_logon, last_logon, logon_types, domains"""


@flowsint_enricher
class DeviceToUsersEnricher(Enricher):
    """[Microsoft Defender XDR] Find which accounts signed in to a device."""

    InputType = Device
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
        return False

    @classmethod
    def name(cls) -> str:
        return "device_to_users"

    @classmethod
    def category(cls) -> str:
        # list_by_input_type matches the lowercased InputType class name
        # ("Device" -> "device" == the built-in node type key).
        return "Device"

    @classmethod
    def key(cls) -> str:
        return "device_id"

    @classmethod
    def icon(cls) -> Optional[str]:
        return "username"  # TYPE_TO_ICON key - output type (UserPlus glyph)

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
                    "name": "max_users",
                    "type": "number",
                    "required": False,
                    "default": "200",
                    "description": "Max accounts per device (top by logon count). Keeps service/computer accounts off the graph.",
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
                    "description": "Restrict to interactive logons when asking 'who signed in to this box'.",
                },
            ]
        )

    async def scan(self, data: List[InputType]) -> List[OutputType]:  # noqa: F821
        days = self._bounded_int("days", default=30, low=1, high=MAX_RETENTION_DAYS)
        top = self._bounded_int("max_users", default=200, low=1, high=1000)
        logon_filter = LOGON_TYPE_FILTERS.get(self.params.get("logon_types", "all"), "")

        # Rows per device; postprocess() turns them into nodes/edges.
        # None marks a failed query (distinct from a genuine zero-hit list).
        self._logons: Dict[str, Optional[List[Dict[str, Any]]]] = {}
        results: List[OutputType] = []  # noqa: F821

        # Pre-flight: vault keys resolve by name, NOT from the launch form;
        # validate before ANY token/HTTP call so a misconfigured vault is
        # reported as FAILED, not zero logons.
        creds = resolve_xdr_creds(
            self.sketch_id, self.vault, self.get_secret, "device_to_users"
        )
        missing = missing_vault_keys(creds)
        if missing:
            msg = missing_vault_keys_message(missing)
            Logger.error(self.sketch_id, {"message": f"device_to_users: {msg}"})
            self.log_graph_message(f"device_to_users FAILED: {msg}")
            for device in data:
                self._logons[device.device_id] = None
            return results

        client = MsXdrClient(
            creds["XDR_TENANT_ID"], creds["XDR_CLIENT_ID"], creds["XDR_CLIENT_SECRET"]
        )

        # Lowercase device ids are the query targets (device nodes store
        # lowercase FQDNs); _logons stays keyed by RAW device.device_id —
        # ALL raw spellings of one target share its rows, so a case-variant
        # duplicate selection never gets a false FAILED report.
        targets: Dict[str, List[str]] = {}  # lowercase target -> raw ids
        for device in data:
            device_id = str(device.device_id or "").strip().lower()
            if not device_id:
                Logger.error(
                    self.sketch_id,
                    {"message": "device_to_users: device node has no device_id."},
                )
                continue
            targets.setdefault(device_id, []).append(device.device_id)

        rows_by_target = run_chunked_queries(
            client,
            self.sketch_id,
            "device_to_users",
            sorted(targets),  # deterministic order, reproducible queries
            MAX_TARGETS_PER_QUERY,
            lambda chunk: BATCH_QUERY_TEMPLATE.format(
                days=days,
                top=top,
                logon_filter=logon_filter,
                targets=", ".join(kql_str(t) for t in chunk),
                match=self._build_match(chunk),
            ),
            lambda device_id: self._build_query(device_id, days, top, logon_filter),
            lambda row: self._owners(row, targets),
        )

        for device_id, raw_ids in targets.items():
            rows = rows_by_target.get(device_id)
            # _logons keeps RAW telemetry rows (the established contract),
            # keyed by ALL raw spellings postprocess() looks up; the
            # per-device merge+cap is applied wherever rows are READ.
            for raw_id in raw_ids:
                self._logons[raw_id] = rows
            for row in self._cap_accounts(rows, top) or []:
                username = self._to_username(row)
                if username:
                    results.append(username)

        return results

    def postprocess(
        self, results: List[OutputType], input_data: Optional[List[InputType]] = None  # noqa: F821
    ) -> List[OutputType]:
        """Create Username nodes and LOGGED_ON_TO edges per searched device."""
        logons: Dict[str, Optional[List[Dict[str, Any]]]] = getattr(self, "_logons", {})
        days = self._bounded_int("days", default=30, low=1, high=MAX_RETENTION_DAYS)
        top = self._bounded_int("max_users", default=200, low=1, high=1000)
        existing = self._existing_username_labels()

        for device in input_data or []:
            self.create_node(device)
            rows = logons.get(device.device_id)
            if rows is None:
                self.log_graph_message(
                    f"XDR hunting query FAILED for '{device.device_id}' — "
                    "no statement about logons (see worker log for the error)."
                )
                continue
            if not rows:
                self.log_graph_message(
                    f"No XDR logons for '{device.device_id}' in the last {days} days."
                )
                continue

            # merge case variants and apply the per-device top cap (the
            # combined query caps per partition KEY, live-probed constraint)
            for row in self._cap_accounts(rows, top):
                # Reuse an existing Username node when the bare names match
                # (nodeLabel is the MERGE key — 'user@corp.ch' nodes must not
                # be shadowed by a second 'user' node).
                label = existing.get(row["account"].lower(), row["account"])
                username = self._to_username(row, label=label)
                if not username:
                    continue
                self.create_node(username)
                self.create_relationship(username, device, "LOGGED_ON_TO")
                self.log_graph_message(
                    f"{username.value} logged on to {device.device_id} "
                    f"{row['logons']} times "
                    f"({row['first_logon'] or '?'} – {row['last_logon'] or '?'}).",
                )

        return results

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _build_query(device_id: str, days: int, top: int, logon_filter: str) -> str:
        # `let` must come first; keep the target literal out of f-string interpolation.
        query = QUERY_TEMPLATE.format(
            target=kql_str(device_id.lower()), days=days, top=top, logon_filter=logon_filter
        )
        return query

    @staticmethod
    def _build_match(chunk: List[str]) -> str:
        """Superset filter for the fuzzy device matcher: exact `dn`, plus
        first-label equality for short targets (`dn startswith target+"."`
        <=> first-label match when the target has no dot), plus explicit
        startswith clauses for dotted targets. Rows are attributed to their
        TRUE targets in Python (_owners) — this clause only bounds which
        rows the query scans."""
        clauses = [f"dn in~ ({', '.join(kql_str(t) for t in chunk)})"]
        shorts = [t for t in chunk if "." not in t]
        if shorts:
            clauses.append(
                f"split(dn, \".\")[0] in~ ({', '.join(kql_str(t) for t in shorts)})"
            )
        clauses.extend(
            f"dn startswith {kql_str(t + '.')}" for t in chunk if "." in t
        )
        return " or ".join(clauses)

    @staticmethod
    def _owners(row: Dict[str, Any], targets: Dict[str, Any]) -> List[str]:
        """Exact fallback predicate per projected telemetry name: a row
        belongs to every selected device it matches (short + FQDN of one
        host both selected -> the row counts for both)."""
        dn = str(row.get("dn") or "").strip()
        if not dn:
            return []
        return [t for t in targets if dn == t or dn.startswith(t + ".")]

    @classmethod
    def _cap_accounts(
        cls, rows: Optional[List[Dict[str, Any]]], top: int
    ) -> Optional[List[Dict[str, Any]]]:
        """Merge case variants and keep the per-device `top` by logon count
        (stable sort: ties keep first-seen spelling, like the fallback
        query's `top N by logons desc` over already-merged accounts)."""
        if rows is None:
            return None
        merged = cls._merge_accounts(rows)
        merged.sort(key=lambda row: row["logons"], reverse=True)
        return merged[:top]

    @staticmethod
    def _merge_accounts(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Collapse case variants of the same account into one entry (rows
        arrive top-N by logon count, so the first spelling wins)."""
        merged: Dict[str, Dict[str, Any]] = {}
        for row in rows:
            account = str(row.get("AccountName") or "").strip()
            if not account:
                continue
            key = account.lower()
            entry = merged.get(key)
            if entry is None:
                merged[key] = {
                    "account": account,
                    "logons": int(row.get("logons") or 0),
                    "first_logon": str(row.get("first_logon") or ""),
                    "last_logon": str(row.get("last_logon") or ""),
                    "logon_types": {str(t) for t in (row.get("logon_types") or []) if t},
                    "domains": {str(d) for d in (row.get("domains") or []) if d},
                }
                continue
            entry["logons"] += int(row.get("logons") or 0)
            first, last = str(row.get("first_logon") or ""), str(row.get("last_logon") or "")
            stamps = [x for x in (first, entry["first_logon"]) if x]
            entry["first_logon"] = min(stamps) if stamps else ""
            stamps = [x for x in (last, entry["last_logon"]) if x]
            entry["last_logon"] = max(stamps) if stamps else ""
            entry["logon_types"] |= {str(t) for t in (row.get("logon_types") or []) if t}
            entry["domains"] |= {str(d) for d in (row.get("domains") or []) if d}
        return list(merged.values())

    @staticmethod
    def _to_username(row: Dict[str, Any], label: Optional[str] = None) -> Optional[Username]:
        account = (label or str(row.get("account") or row.get("AccountName") or "")).strip()
        if not account:
            return None

        logon_types = sorted({str(t) for t in (row.get("logon_types") or []) if t})
        domains = sorted({str(d) for d in (row.get("domains") or []) if d})
        return Username(
            value=account,
            last_seen=str(row.get("last_logon") or "") or None,
            source="Defender XDR",
            # Username has no fields for logon detail in 1.2.14; FlowsintType
            # allows extra properties, so they ride along on the node.
            account_domains=", ".join(domains) or None,
            logon_count=int(row.get("logons") or 0),
            logon_types=", ".join(logon_types) or None,
            first_logon=str(row.get("first_logon") or "") or None,
        )

    def _existing_username_labels(self) -> Dict[str, str]:
        """Bare lowercase name -> nodeLabel of the sketch's Username nodes, so
        discovered accounts MERGE into existing nodes instead of duplicating
        them. Read failure degrades to no matching, never to a failed scan."""
        try:
            graph = self._graph_service.get_sketch_graph()
        except Exception as e:
            Logger.error(
                self.sketch_id,
                {"message": f"device_to_users: could not read sketch graph for node matching: {e}"},
            )
            return {}
        labels: Dict[str, str] = {}
        for node in getattr(graph, "nodes", None) or []:
            if str(getattr(node, "nodeType", "") or "").lower() != "username":
                continue
            label = str(getattr(node, "nodeLabel", "") or "").strip()
            bare = UsernameToDevicesEnricher._bare_username(label).lower()
            if bare:
                labels.setdefault(bare, label)
        return labels

    def _bounded_int(self, name: str, default: int, low: int, high: int) -> int:
        raw = self.params.get(name, default)
        try:
            value = int(str(raw))
        except (TypeError, ValueError):
            value = default
        return max(low, min(value, high))


InputType = DeviceToUsersEnricher.InputType
OutputType = DeviceToUsersEnricher.OutputType
