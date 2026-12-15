"""[Microsoft Defender XDR] Internal devices that talked to an IP (DeviceNetworkEvents).

Backlog name: `ip_to_xdr_contacts`. Runs one aggregated KQL per IP —
`RemoteIP == target` covers BOTH directions an endpoint sees: outbound
connections/beacons FROM a device TO the IP and inbound connection attempts
FROM it. Adds one `Device` node per hit plus a `Device -[CONTACTED]-> Ip`
edge (device is the actor; `CONTACTED` is our curated edge vocabulary).

Vault keys XDR_TENANT_ID, XDR_CLIENT_ID, XDR_CLIENT_SECRET are resolved by
name from the user's Vault (Graph app permission ThreatHunting.Read.All).
Missing keys are reported as FAILED before any HTTP call, never as zero
contacts.

Caveats baked into the query, all verified live against the tenant schema:
- Defender hunting retention is 30 days — the `days` param never exceeds that.
- This tenant's DeviceNetworkEvents has NO Direction/NetworkDirection
  column (referencing it 400s the whole query); InitiatingProcessAccountName
  is used instead — which account's process made the connection.
- The Graph hunting endpoint rejects word-form operators (`eq` -> 400);
  comparisons use ==. RemoteIP is a string column, so IPv6 literals work —
  but the compare is CASE-SENSITIVE and the tenant stores lowercase canonical
  forms, so targets are canonicalized via `ipaddress` before querying
  (`2001:0DB8::1` would otherwise match nothing and be misreported as a
  validated negative).
- The IP node itself is only re-MERGEd, never stamped: geo/ISP properties
  are ip_to_geo_internal's job, not evidence from this table.

Query economy (15.12): selected IPs are queried in COMBINED chunks — one
`in~`/`partition by RemoteIP` hunting query per MAX_TARGETS_PER_QUERY (50)
canonical addresses, not one per IP (design pattern + live-probed shape
constraints: custom/xdr/batch.py). A failed chunk query falls back to
per-address queries for exactly that chunk, keeping the FAILED-vs-negative
evidence gate per-IP.
"""

from ipaddress import ip_address
from typing import Any, Dict, List, Optional

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.device import Device
from flowsint_types.ip import Ip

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
# Canonical addresses per COMBINED hunting query. `partition by RemoteIP`
# hard-caps at 64 distinct partition keys (live-probed) — 50 keeps the margin.
MAX_TARGETS_PER_QUERY = 50

# One aggregated row set PER REMOTE IP — the combined shape (N IPs, ONE
# hunting query; live-probed 15.12): `in~` keys the filter, `partition by
# RemoteIP (top N by contacts desc)` keeps the per-IP device cap (a global
# top would let one noisy exit starve the other IPs out of the result and
# fake validated negatives). Addresses ABSENT from the rows are the
# validated negatives.
BATCH_QUERY_TEMPLATE = r"""DeviceNetworkEvents
| where Timestamp > ago({days}d)
| where RemoteIP in~ ({targets})
| summarize contacts=count(), first_seen=min(Timestamp), last_seen=max(Timestamp), ports=make_set(RemotePort, 10), protocols=make_set(Protocol, 5), accounts=make_set(InitiatingProcessAccountName, 5) by RemoteIP, DeviceName
| partition by RemoteIP (top {top} by contacts desc)
| project RemoteIP, DeviceName, contacts, first_seen, last_seen, ports, protocols, accounts"""

# Per-address fallback row — the original shape, used only for the addresses
# of a chunk whose combined query FAILED.
QUERY_TEMPLATE = r"""DeviceNetworkEvents
| where Timestamp > ago({days}d)
| where RemoteIP == target
| summarize contacts=count(), first_seen=min(Timestamp), last_seen=max(Timestamp), ports=make_set(RemotePort, 10), protocols=make_set(Protocol, 5), accounts=make_set(InitiatingProcessAccountName, 5) by DeviceName
| top {top} by contacts desc
| project DeviceName, contacts, first_seen, last_seen, ports, protocols, accounts"""


def _fmt_ports(values: List[Any]) -> str:
    """Render a make_set(RemotePort) list sorted numerically (lexicographic
    would order 443 before 80); non-numeric values fall back to string order."""
    values = [v for v in values if v not in (None, "")]
    try:
        values = sorted(values, key=int)
    except (TypeError, ValueError):
        values = sorted(values, key=str)
    return ", ".join(str(v) for v in values)


@flowsint_enricher
class IpToDevicesEnricher(Enricher):
    """[Microsoft Defender XDR] Find which internal devices contacted an IP."""

    InputType = Ip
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
        # are not form params (see custom/xdr/params.py).
        return False

    @classmethod
    def name(cls) -> str:
        return "ip_to_devices"

    @classmethod
    def category(cls) -> str:
        # list_by_input_type matches the lowercased InputType class name
        # ("Ip" -> "ip" == the built-in node type key).
        return "Ip"

    @classmethod
    def key(cls) -> str:
        return "address"

    @classmethod
    def icon(cls) -> Optional[str]:
        return "device"  # TYPE_TO_ICON key (enricher sidebar) - output type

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
                    "description": "Max devices per IP (top by contact count). Caps noisy shared exits/scan sources.",
                },
            ]
        )

    async def scan(self, data: List[InputType]) -> List[OutputType]:  # noqa: F821
        days = self._bounded_int("days", default=30, low=1, high=MAX_RETENTION_DAYS)
        top = self._bounded_int("max_devices", default=200, low=1, high=1000)

        # Rows per IP; postprocess() turns them into nodes/edges.
        # None marks a failed query (distinct from a genuine zero-hit list).
        self._contacts: Dict[str, Optional[List[Dict[str, Any]]]] = {}
        results: List[OutputType] = []  # noqa: F821

        # Pre-flight: vault keys resolve by name, NOT from the launch form;
        # validate before ANY token/HTTP call so a misconfigured vault is
        # reported as FAILED, not zero contacts.
        creds = resolve_xdr_creds(
            self.sketch_id, self.vault, self.get_secret, "ip_to_devices"
        )
        missing = missing_vault_keys(creds)
        if missing:
            msg = missing_vault_keys_message(missing)
            Logger.error(self.sketch_id, {"message": f"ip_to_devices: {msg}"})
            self.log_graph_message(f"ip_to_devices FAILED: {msg}")
            for ip in data:
                self._contacts[ip.address] = None
            return results

        client = MsXdrClient(
            creds["XDR_TENANT_ID"], creds["XDR_CLIENT_ID"], creds["XDR_CLIENT_SECRET"]
        )

        # Canonicalize FIRST (same rule as ip_to_geo): KQL string comparison on
        # the tenant's lowercase canonical forms, while the Ip validator
        # preserves any textual IPv6 form. An un-canonicalized target would
        # match nothing and be misreported as a validated negative — the one
        # thing the failure-vs-negative split exists to prevent. _contacts
        # stays keyed by the RAW input value (postprocess looks it up by
        # ip.address), so case-variant inputs share one query target and one
        # row set while each still gets its own edges.
        targets: Dict[str, List[str]] = {}
        for ip in data:
            try:
                address = str(ip_address(str(ip.address or "").strip()))
            except ValueError:
                Logger.error(
                    self.sketch_id,
                    {"message": f"ip_to_devices: '{ip.address}' is not a valid IP address."},
                )
                self._contacts[ip.address] = None
                continue
            targets.setdefault(address, []).append(ip.address)

        rows_by_address = run_chunked_queries(
            client,
            self.sketch_id,
            "ip_to_devices",
            sorted(targets),  # deterministic order, reproducible queries
            MAX_TARGETS_PER_QUERY,
            lambda chunk: BATCH_QUERY_TEMPLATE.format(
                days=days,
                top=top,
                targets=", ".join(kql_str(a) for a in chunk),
            ),
            lambda address: self._build_query(address, days, top),
            # `partition by RemoteIP` keys the rows; lowered so IPv6 case
            # drift never silently turns a hit into a negative.
            lambda row: [str(row.get("RemoteIP") or "").strip().lower()],
        )

        for address, raws in targets.items():
            rows = rows_by_address.get(address)
            for raw in raws:
                self._contacts[raw] = rows
                for row in rows or []:
                    device = self._to_device(row)
                    if device:
                        results.append(device)

        return results

    def postprocess(
        self, results: List[OutputType], input_data: Optional[List[InputType]] = None  # noqa: F821
    ) -> List[OutputType]:
        """Create Device nodes and CONTACTED edges per searched IP."""
        contacts: Dict[str, Optional[List[Dict[str, Any]]]] = getattr(self, "_contacts", {})
        days = self._bounded_int("days", default=30, low=1, high=MAX_RETENTION_DAYS)

        for ip in input_data or []:
            # Re-MERGE the input IP node untouched — DeviceNetworkEvents
            # carries no geo/ISP evidence to stamp on it.
            self.create_node(ip)
            rows = contacts.get(ip.address)
            if rows is None:
                self.log_graph_message(
                    f"XDR hunting query FAILED for '{ip.address}' — "
                    "no statement about contacts (see worker log for the error)."
                )
                continue
            if not rows:
                self.log_graph_message(
                    f"No internal device contacted '{ip.address}' in the last {days} days "
                    "(validated negative in tenant endpoint telemetry)."
                )
                continue

            for row in rows:
                device = self._to_device(row)
                if not device:
                    continue
                self.create_node(device)
                self.create_relationship(device, ip, "CONTACTED")
                ports = _fmt_ports(row.get("ports") or [])
                accounts = ", ".join(
                    sorted({str(a) for a in (row.get("accounts") or []) if a})
                )
                detail = ", ".join(
                    part
                    for part in (
                        f"ports {ports}" if ports else None,
                        f"as {accounts}" if accounts else None,
                    )
                    if part
                )
                self.log_graph_message(
                    f"{device.device_id} contacted {ip.address} "
                    f"{row.get('contacts', '?')} times "
                    f"({row.get('first_seen', '?')} – {row.get('last_seen', '?')})"
                    + (f" ({detail})." if detail else ".")
                )

        return results

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _build_query(address: str, days: int, top: int) -> str:
        # `let` must come first; keep the target literal out of f-string interpolation.
        query = QUERY_TEMPLATE.format(days=days, top=top)
        return f"let target = {kql_str(address)};\n{query}"

    @staticmethod
    def _to_device(row: Dict[str, Any]) -> Optional[Device]:
        # Normalize to lowercase FQDN, otherwise every case variant becomes a
        # duplicate Device node (device_id is the primary/MERGE key).
        device_id = str(row.get("DeviceName") or "").strip().lower()
        if not device_id:
            return None

        ports = [p for p in (row.get("ports") or []) if p not in (None, "")]
        protocols = sorted({str(p) for p in (row.get("protocols") or []) if p})
        accounts = sorted({str(a) for a in (row.get("accounts") or []) if a})

        # Only pass values the row actually carries: the serializer writes
        # every SET field (exclude_unset), so explicit Nones would null out
        # first_seen/last_seen a prior username_to_devices run stamped on the
        # same Device node (shared identity: label + nodeLabel).
        data: Dict[str, Any] = {
            "device_id": device_id,
            "source": "Defender XDR",
            # summarize always produces a count for a non-empty group.
            "xdr_contact_count": int(row.get("contacts") or 0),
        }
        for column in ("first_seen", "last_seen"):
            value = str(row.get(column) or "")
            if value:
                data[column] = value
        if ports:
            data["xdr_remote_ports"] = _fmt_ports(ports)
        if protocols:
            data["xdr_protocols"] = ", ".join(protocols)
        if accounts:
            data["xdr_initiating_accounts"] = ", ".join(accounts)
        return Device(**data)

    def _bounded_int(self, name: str, default: int, low: int, high: int) -> int:
        raw = self.params.get(name, default)
        try:
            value = int(str(raw))
        except (TypeError, ValueError):
            value = default
        return max(low, min(value, high))


InputType = IpToDevicesEnricher.InputType
OutputType = IpToDevicesEnricher.OutputType
