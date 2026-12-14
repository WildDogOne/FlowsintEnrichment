"""[Microsoft Defender XDR] Geo/ISP stamp on an IP node (CloudAppEvents).

Backlog name: `ip_to_geo_internal`. Internal replacement for the public
`ip_to_infos` enricher: geo comes from OUR OWN tenant's CloudAppEvents
telemetry (Office/Microsoft 365 traffic seen for that client IP), so no
IOC ever leaves the network — settles the geo/OPSEC decision from the
graph-conventions note.

Field stamping adds no new nodes or edges: it back-fills the existing `Ip`
node's upstream fields `country`/`city`/`isp` (they exist on the model).
The `create_country_node` launch toggle (default on) additionally MERGEs a
code-defined `Country` node per DISTINCT observed CountryCode and a
`GEOLOCATED_IN` edge from the IP (see custom/ip/country_type.py — the
built-in `Location` type demands address+ZIP the telemetry can never fill).
Country nodes display and merge on `"Name (CODE)"` (name + approximate
centroid derived from an embedded canonical table — telemetry only carries
the code). A country mix (VPN/roaming) is exactly what separate Country
nodes model honestly, so unlike field stamping the node mode is NOT
single-value gated.
Stamping is evidence-gated and conservative:
- a field is only written when the telemetry shows EXACTLY ONE distinct
  value for it (a country mix means "roaming", not a location — reported
  in the graph message instead of being flattened into one string);
- a field already set on the node is never overwritten (user data wins);
- zero hits or a failed query never stamp anything and never mint nodes.

Caveats verified live against the tenant schema:
- The client-IP column is `IPAddress` (there is NO `ClientIP` column —
  referencing it 400s the query); geo columns are `CountryCode`, `City`,
  `ISP`.
- The Graph hunting endpoint rejects word-form operators (`eq` -> 400);
  comparisons use ==. String compare is case-sensitive, so IPv6 targets
  are canonicalized via `ipaddress` (same as ip_to_devices).
- CloudAppEvents only covers Microsoft-cloud traffic — zero hits means
  "not observed in our M365 telemetry", not "the IP does not exist".
"""

import time
from ipaddress import ip_address
from typing import Any, Dict, List, Optional

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.ip import Ip

from ..xdr.client import MsXdrClient, XdrError, kql_str
from ..xdr.params import xdr_params
from ..xdr.vault import (
    missing_vault_keys,
    missing_vault_keys_message,
    resolve_xdr_creds,
)
from .country_type import Country, create_country_node

# Defender advanced hunting retention.
MAX_RETENTION_DAYS = 30
# Stay below the ~45 hunting calls/min tenant limit when scanning many IPs.
MIN_QUERY_INTERVAL_SECONDS = 1.5

# Single aggregated row — no `by`: one IP, one geo summary. make_set caps
# keep the row tiny; more than one distinct value already means "mixed".
QUERY_TEMPLATE = r"""let target = {target};
CloudAppEvents
| where Timestamp > ago({days}d)
| where IPAddress == target
| summarize events=count(), countries=make_set(CountryCode, 5), cities=make_set(City, 5), isps=make_set(ISP, 5)"""

# telemetry column -> Ip model field
GEO_FIELDS = (("countries", "country"), ("cities", "city"), ("isps", "isp"))

# Ip -> Country edge label (repo convention: SCREAMING_SNAKE, see README)
COUNTRY_RELATION = "GEOLOCATED_IN"


@flowsint_enricher
class IpToGeoEnricher(Enricher):
    """[Microsoft Defender XDR] Stamp geo/ISP on an IP node from CloudAppEvents."""

    InputType = Ip
    OutputType = Ip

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
        return "ip_to_geo"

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
        return "location"  # TYPE_TO_ICON key - MapPin glyph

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
                    "name": "create_country_node",
                    "type": "select",
                    "required": False,
                    "default": "true",
                    "options": [
                        {"value": "true", "label": "Yes — Country node + GEOLOCATED_IN per observed country"},
                        {"value": "false", "label": "No — stamp the IP node fields only"},
                    ],
                    "description": "Also create a Country entity node (ISO code, code-defined type) "
                    "with a GEOLOCATED_IN edge from the IP. One node per DISTINCT "
                    "CountryCode — VPN/roaming shows several. Requires the image "
                    "carrying the country type registration (see custom/ip/country_type.py).",
                },
            ]
        )

    async def scan(self, data: List[InputType]) -> List[OutputType]:  # noqa: F821
        days = self._bounded_int("days", default=30, low=1, high=MAX_RETENTION_DAYS)

        # Summary row per IP; postprocess() does the evidence-gated stamping.
        # None marks a failed query (distinct from a genuine zero-hit list).
        self._geo: Dict[str, Optional[Dict[str, Any]]] = {}
        results: List[OutputType] = []

        # Pre-flight: vault keys resolve by name, NOT from the launch form;
        # validate before ANY token/HTTP call so a misconfigured vault is
        # reported as FAILED, not "no geo".
        creds = resolve_xdr_creds(
            self.sketch_id, self.vault, self.get_secret, "ip_to_geo"
        )
        missing = missing_vault_keys(creds)
        if missing:
            msg = missing_vault_keys_message(missing)
            Logger.error(self.sketch_id, {"message": f"ip_to_geo: {msg}"})
            self.log_graph_message(f"ip_to_geo FAILED: {msg}")
            for ip in data:
                self._geo[ip.address] = None
            return results

        client = MsXdrClient(
            creds["XDR_TENANT_ID"], creds["XDR_CLIENT_ID"], creds["XDR_CLIENT_SECRET"]
        )

        for index, ip in enumerate(data):
            # Canonicalize: KQL string == is case-sensitive and the tenant
            # stores lowercase canonical IPs (see ip_to_devices).
            try:
                address = str(ip_address(str(ip.address or "").strip()))
            except ValueError:
                Logger.error(
                    self.sketch_id,
                    {"message": f"ip_to_geo: '{ip.address}' is not a valid IP address."},
                )
                self._geo[ip.address] = None
                continue

            try:
                rows = client.hunting_query(
                    QUERY_TEMPLATE.format(days=days, target=kql_str(address))
                )
                # summarize without `by` yields exactly one row when anything
                # matched; no rows = validated negative ({} — distinct from the
                # None that marks a FAILED query).
                row = rows[0] if rows else {}
            except XdrError as e:
                Logger.error(
                    self.sketch_id,
                    {"message": f"ip_to_geo: hunting query failed for '{ip.address}': {e}"},
                )
                row = None

            self._geo[ip.address] = row
            if row and int(row.get("events") or 0) > 0:
                stamped = self._stamped(ip, row)
                if stamped is not ip:
                    results.append(stamped)

            # Failed queries still consume tenant hunting quota — fall through
            # to the throttle (same as ip_to_devices), never `continue` past it.
            if index < len(data) - 1:
                time.sleep(MIN_QUERY_INTERVAL_SECONDS)

        return results

    def postprocess(
        self, results: List[OutputType], input_data: Optional[List[InputType]] = None  # noqa: F821
    ) -> List[OutputType]:
        """Back-fill country/city/isp on the input IP nodes (evidence-gated)."""
        geo: Dict[str, Optional[Dict[str, Any]]] = getattr(self, "_geo", {})
        days = self._bounded_int("days", default=30, low=1, high=MAX_RETENTION_DAYS)

        for ip in input_data or []:
            row = geo.get(ip.address)
            if row is None:
                # Re-MERGE the node as-is; FAILED must never stamp.
                self.create_node(ip)
                self.log_graph_message(
                    f"XDR hunting query FAILED for '{ip.address}' — "
                    "no statement about geo (see worker log for the error)."
                )
                continue

            stamped = self._stamped(ip, row)
            self.create_node(stamped)
            if int(row.get("events") or 0) == 0:
                self.log_graph_message(
                    f"No CloudAppEvents traffic from '{ip.address}' in the last {days} days "
                    "(geo stays open; M365 telemetry only, not a global negative)."
                )
                continue

            # Country nodes: one per DISTINCT code — unlike field stamping this
            # is not single-value gated, a mix is exactly what separate nodes
            # model honestly (edge MERGE dedups across IPs and runs). Nodes
            # carry the MapPin icon and merge on the "Name (CODE)" label
            # (custom/ip/country_type.py).
            country_part = None
            if self._country_nodes_enabled():
                unknown = []
                # normalize BEFORE dedup: telemetry "ch" and "CH" are one node
                codes = sorted(
                    {
                        Country(country_code=c).country_code
                        for c in self._values(row, "countries")
                    }
                )
                for code in codes:
                    country = Country(country_code=code)
                    create_country_node(self.graph_service, country)
                    self.create_relationship(stamped, country, COUNTRY_RELATION)
                    if not country.is_known_code:
                        unknown.append(code)
                if codes:
                    plural = "s" if len(codes) > 1 else ""
                    country_part = (
                        f"created country node{plural} {', '.join(codes)} "
                        f"+ {COUNTRY_RELATION}"
                    )
                if unknown:
                    # codes non-empty here, so country_part is always set
                    country_part = (
                        f"{country_part}; unrecognized country code(s): {', '.join(unknown)}"
                    )

            added = [
                f
                for f in ("country", "city", "isp")
                if getattr(stamped, f) and not getattr(ip, f)
            ]
            mixed = self._mixed(row)
            conflicts = [
                f"{field}: telemetry {values[0]} vs node {getattr(ip, field)} "
                "(not overwritten)"
                for column, field in GEO_FIELDS
                if len(values := self._values(row, column)) == 1
                and getattr(ip, field)
                and values[0] != getattr(ip, field)
            ]
            parts = [
                *filter(
                    None,
                    (
                        ", ".join(f"{f}={getattr(stamped, f)}" for f in added) or None,
                        f"mixed {mixed}" if mixed else None,
                        "; ".join(conflicts) if conflicts else None,
                    ),
                )
            ]
            if parts:
                self.log_graph_message(
                    f"{ip.address}: CloudAppEvents geo ({row.get('events', '?')} events)"
                    f" — {'; '.join(filter(None, (*parts, country_part)))}."
                )
            elif not any(self._values(row, column) for column, _ in GEO_FIELDS):
                # Traffic seen, telemetry just carries no geo for it.
                self.log_graph_message(
                    f"{ip.address}: {row.get('events', '?')} CloudAppEvents events "
                    "but no geo data in telemetry (geo stays open)."
                )
            else:
                # Every geo value on the node matches the telemetry exactly.
                self.log_graph_message(
                    f"{ip.address}: geo already set on the node, "
                    "telemetry confirms it"
                    + (f" — {country_part}." if country_part else ".")
                )

        return results

    # -- helpers -----------------------------------------------------------

    def _country_nodes_enabled(self) -> bool:
        """Launch-form select `create_country_node` (default on). The form
        submits strings, so compare lowercased text, not truthiness."""
        raw = str(self.params.get("create_country_node", "true")).strip().lower()
        return raw not in ("false", "0", "no", "off", "")

    @staticmethod
    def _values(row: Dict[str, Any], column: str) -> List[str]:
        return sorted({str(v) for v in (row.get(column) or []) if v})

    @classmethod
    def _stamped(cls, ip: Ip, row: Dict[str, Any]) -> Ip:
        """New Ip with unambiguous geo fields back-filled (existing values win).
        Returns the original object when nothing would change."""
        data = ip.model_dump(exclude={"nodeLabel"}, exclude_none=True)
        changed = False
        for column, field in GEO_FIELDS:
            values = cls._values(row, column)
            if len(values) == 1 and not data.get(field):
                data[field] = values[0]
                changed = True
        if not changed:
            return ip
        return Ip(**data)

    @classmethod
    def _mixed(cls, row: Dict[str, Any]) -> str:
        """Human-readable description of columns with >1 distinct value."""
        parts = []
        for column, _field in GEO_FIELDS:
            values = cls._values(row, column)
            if len(values) > 1:
                # column names (countries/cities/isps) are already plural
                parts.append(f"{column}={', '.join(values)}")
        return "; ".join(parts)

    def _bounded_int(self, name: str, default: int, low: int, high: int) -> int:
        raw = self.params.get(name, default)
        try:
            value = int(str(raw))
        except (TypeError, ValueError):
            value = default
        return max(low, min(value, high))


InputType = IpToGeoEnricher.InputType
OutputType = IpToGeoEnricher.OutputType
