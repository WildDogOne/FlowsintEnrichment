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
  comparisons use == (and the inline `in~ (...)` set operator for the
  combined shape — a `let`/`dynamic()` binding 400s too). Targets are
  canonicalized via `ipaddress` (same as ip_to_devices): the fallback `==`
  is case-sensitive, and `in~` tolerates case but not formatting drift
  (leading zeros, `::` variants) — canonical form is what the rows come
  keyed by.
- CloudAppEvents only covers Microsoft-cloud traffic — zero hits means
  "not observed in our M365 telemetry", not "the IP does not exist".

Query economy (15.12): selected IPs are queried in COMBINED chunks — one
`in~`/`summarize by IPAddress` hunting query per MAX_IPS_PER_QUERY (50)
canonical addresses, not one per IP — so a 500-IP selection costs 10
queries instead of 500 (Defender hunting quota and the throttle budget,
not scan logic, are the wall-clock constraint). A failed chunk query
falls back to per-address queries for exactly that chunk, keeping the
FAILED-vs-validated-negative evidence gate per-IP.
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
# Canonical addresses per COMBINED hunting query (KQL `in~` + summarize by
# IPAddress): N selected IPs cost ceil(N/this) hunting queries, not N. KQL
# `in` tolerates hundreds of values — the chunk size bounds the failure
# blast radius (a failed chunk re-queries at most this many addresses
# individually) and keeps the query readable, it is not an API limit.
MAX_IPS_PER_QUERY = 50

# One aggregated row PER ADDRESS — the combined shape: N IPs, ONE hunting
# query. make_set caps keep rows tiny; more than one distinct value already
# means "mixed". Addresses ABSENT from the result rows are the validated
# negatives (a summarize row exists exactly for addresses with traffic).
# LIVE-PROBED 15.12: the inline `in~ (...)` list is accepted; a
# `let targets = dynamic([...])` binding 400s this endpoint (and word-form
# operators do too) — keep the list inline.
BATCH_QUERY_TEMPLATE = r"""CloudAppEvents
| where Timestamp > ago({days}d)
| where IPAddress in~ ({targets})
| summarize events=count(), countries=make_set(CountryCode, 5), cities=make_set(City, 5), isps=make_set(ISP, 5) by IPAddress"""

# Per-address fallback row — no `by`: the original shape, used only for the
# addresses of a chunk whose combined query FAILED, so one transport failure
# never condemns a whole chunk's evidence gate.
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

        # Canonicalize FIRST: KQL string == is case-sensitive and the tenant
        # stores lowercase canonical IPs (see ip_to_devices). _geo stays keyed
        # by the RAW input value (postprocess looks it up by ip.address), so
        # duplicated or case-variant inputs share one query target and one
        # summary row while each still gets its own node stamped.
        targets: Dict[str, List[str]] = {}
        for ip in data:
            try:
                address = str(ip_address(str(ip.address or "").strip()))
            except ValueError:
                Logger.error(
                    self.sketch_id,
                    {"message": f"ip_to_geo: '{ip.address}' is not a valid IP address."},
                )
                self._geo[ip.address] = None
                continue
            targets.setdefault(address, []).append(ip.address)

        # ONE combined hunting query per chunk of canonical addresses. A
        # FAILED chunk query falls back to the per-address shape for exactly
        # that chunk, so the per-IP FAILED-vs-zero-hit evidence gate survives:
        # one transport failure never condemns the whole chunk.
        self._queries_run = 0
        addresses = sorted(targets)  # deterministic order, reproducible queries
        for start in range(0, len(addresses), MAX_IPS_PER_QUERY):
            chunk = addresses[start : start + MAX_IPS_PER_QUERY]
            if not self._run_batch(client, chunk, targets, days):
                for address in chunk:
                    self._run_single(client, address, targets, days)

        for ip in data:
            row = self._geo.get(ip.address)
            if row and int(row.get("events") or 0) > 0:
                stamped = self._stamped(ip, row)
                if stamped is not ip:
                    results.append(stamped)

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

    def _query(self, client, query: str) -> List[Dict[str, Any]]:
        """One hunting query with the throttle gap before every call after
        the first — failed queries still consume tenant hunting quota, so the
        gap is never skipped (same contract as ip_to_devices)."""
        if self._queries_run:
            time.sleep(MIN_QUERY_INTERVAL_SECONDS)
        self._queries_run += 1
        return client.hunting_query(query)

    def _run_batch(
        self,
        client,
        chunk: List[str],
        targets: Dict[str, List[str]],
        days: int,
    ) -> bool:
        """One combined query for a chunk of canonical addresses.

        True when the query ran: every address in the chunk gets a row, and
        an address ABSENT from the summarize output is a VALIDATED negative
        ({}). False on XdrError — nothing is recorded for the chunk, so the
        caller can retry it per-address before anything is marked FAILED."""
        query = BATCH_QUERY_TEMPLATE.format(
            days=days, targets=", ".join(kql_str(a) for a in chunk)
        )
        try:
            rows = self._query(client, query)
        except XdrError as e:
            Logger.error(
                self.sketch_id,
                {"message": f"ip_to_geo: combined hunting query failed for "
                            f"{len(chunk)} address(es): {e} — falling back to "
                            "per-address queries"},
            )
            return False
        # `by IPAddress` keys the rows; the tenant stores lowercase canonical
        # addresses, and both sides are lowered so IPv6 case drift never
        # silently turns a hit into a negative.
        by_address = {
            str(row.get("IPAddress") or "").strip().lower(): row for row in rows
        }
        for address in chunk:
            row = by_address.get(address.lower(), {})
            for raw in targets[address]:
                self._geo[raw] = row
        return True

    def _run_single(
        self,
        client,
        address: str,
        targets: Dict[str, List[str]],
        days: int,
    ) -> None:
        """Per-address fallback query (the original shape) for one canonical
        address of a chunk whose combined query failed."""
        try:
            rows = self._query(
                client, QUERY_TEMPLATE.format(days=days, target=kql_str(address))
            )
            # summarize without `by` yields exactly one row when anything
            # matched; no rows = validated negative ({} — distinct from the
            # None that marks a FAILED query).
            row = rows[0] if rows else {}
        except XdrError as e:
            Logger.error(
                self.sketch_id,
                {"message": f"ip_to_geo: hunting query failed for '{address}': {e}"},
            )
            row = None
        for raw in targets[address]:
            self._geo[raw] = row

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
