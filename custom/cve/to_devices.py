"""[Microsoft Defender XDR] Devices affected by a CVE (DeviceTvmSoftwareVulnerabilities).

Runs aggregated KQL queries over COMBINED CVE chunks: case-insensitive
`CveId in~` match, summarized per (CVE, device) server-side (a single common
CVE can have tens of thousands of raw rows in this tenant — verified live),
plus a `join kind=leftouter` against DeviceTvmSoftwareVulnerabilitiesKB
which adds CVSS score and exploit availability without a second round-trip.

Adds one `Device` node per affected device plus a `CVE -[AFFECTS]-> Device`
edge, and writes the KB metadata (severity/CVSS/exploit) back onto the CVE
node itself, color-coding it by severity (Critical red … Low green).

Caveats baked into the query, all verified live against the tenant schema:
- DeviceTvmSoftwareVulnerabilities is a STATE table — it has no
  TimeGenerated column (referencing it 400s the query), so there is no
  time-window param; rows reflect the current TVM snapshot.
- The column is `CveId` (not `CVEID`); KQL identifiers are case-sensitive.
- The Graph hunting endpoint rejects word-form operators (`eq` -> 400) AND
  bare `sort` ("Expected: by") — comparisons use == / =~, sorting uses `sort by`.
- leftouter join keeps device rows even when the KB has no entry for the
  CVE (cvss/exploit then stay empty).
- Input nodes are the `cve` entity type (required field `cve_id`), defined
  in code (custom/cve/cve_type.py, @flowsint_type-registered). Upstream
  1.2.14 additionally hides Python enrichers in the context menu of any
  node whose type matches a published DB custom type — while the old DB
  row still exists, custom/patches/enricher_listing.py restores the
  listing; flows and POST /api/enrichers/cve_to_devices/launch work either
  way.

Query economy (15.12): selected CVEs are queried in COMBINED chunks — one
`CveId in~`/`partition by CveId` hunting query per MAX_TARGETS_PER_QUERY
(10) CVE ids (design pattern + live-probed shape constraints:
custom/xdr/batch.py; the chunk is small because every row carries an
800-char KB description — response size is the limit, not the 64-key
`partition by` cap). `partition by CveId (top N by DeviceName asc)` keeps
the fallback query's per-CVE alphabetical device cap. A failed chunk query
falls back to the per-CVE shape for exactly that chunk, keeping the
FAILED-vs-negative evidence gate per CVE.
"""

from typing import Any, Dict, List, Optional

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.device import Device

from ..cve.cve_type import Cve, create_cve_node, title_from_description
from ..xdr.batch import run_chunked_queries
from ..xdr.client import MsXdrClient, kql_str
from ..xdr.params import xdr_params
from ..xdr.vault import (
    missing_vault_keys,
    missing_vault_keys_message,
    resolve_xdr_creds,
)

# CVE ids per COMBINED hunting query: every row carries an 800-char KB
# description, so this is a response-size budget (the 64-key partition cap
# would allow more).
MAX_TARGETS_PER_QUERY = 10

# Severity ranking for the roll-up written back onto the CVE node.
SEVERITY_RANK = {"Informational": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}

QUERY_TEMPLATE = r"""let target = {target};
let hits = DeviceTvmSoftwareVulnerabilities | where CveId =~ target;
let kb = DeviceTvmSoftwareVulnerabilitiesKB | where CveId =~ target | project CveId, CvssScore, IsExploitAvailable, CvssVector, EpssScore, PublishedDate, vulndesc=substring(VulnerabilityDescription, 0, 800);
hits | join kind=leftouter (kb) on CveId
| summarize sev=make_set(VulnerabilitySeverityLevel, 5), products=make_set(SoftwareName, 10), versions=make_set(SoftwareVersion, 10), kb_ids=make_set(RecommendedSecurityUpdateId, 10), cvss=any(CvssScore), exploit=any(IsExploitAvailable), osv=any(OSVersion), vector=any(CvssVector), epss=any(EpssScore), pub=any(PublishedDate), vulndesc=any(vulndesc) by DeviceName, OSPlatform
| project DeviceName, OSPlatform, osv, sev, products, versions, kb_ids, cvss, exploit, vector, epss, pub, vulndesc
| sort by DeviceName asc
| take {top}"""

# Combined shape (live-probed 15.12): `in~` is case-insensitive like the
# fallback's `=~`; rows are keyed by the projected CveId (lowercased for
# attribution). CVEs ABSENT from the rows are the validated negatives.
BATCH_QUERY_TEMPLATE = r"""let kb = DeviceTvmSoftwareVulnerabilitiesKB | where CveId in~ ({targets}) | project CveId, CvssScore, IsExploitAvailable, CvssVector, EpssScore, PublishedDate, vulndesc=substring(VulnerabilityDescription, 0, 800);
DeviceTvmSoftwareVulnerabilities
| where CveId in~ ({targets})
| join kind=leftouter (kb) on CveId
| summarize sev=make_set(VulnerabilitySeverityLevel, 5), products=make_set(SoftwareName, 10), versions=make_set(SoftwareVersion, 10), kb_ids=make_set(RecommendedSecurityUpdateId, 10), cvss=any(CvssScore), exploit=any(IsExploitAvailable), osv=any(OSVersion), vector=any(CvssVector), epss=any(EpssScore), pub=any(PublishedDate), vulndesc=any(vulndesc) by CveId, DeviceName, OSPlatform
| partition by CveId (top {top} by DeviceName asc)
| project CveId, DeviceName, OSPlatform, osv, sev, products, versions, kb_ids, cvss, exploit, vector, epss, pub, vulndesc"""


@flowsint_enricher
class CveToDevicesEnricher(Enricher):
    """[Microsoft Defender XDR] Find which devices are affected by a CVE."""

    InputType = Cve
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
        return False

    @classmethod
    def name(cls) -> str:
        return "cve_to_devices"

    @classmethod
    def category(cls) -> str:
        # list_by_input_type matches the lowercased InputType class name
        # ("Cve" -> "cve" == the custom node type key), which is what wires
        # this enricher to `cve` nodes in flow/API launches.
        return "Cve"

    @classmethod
    def key(cls) -> str:
        return "cve_id"

    @classmethod
    def icon(cls) -> Optional[str]:
        return "device"  # TYPE_TO_ICON key (enricher sidebar) - output type

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return xdr_params(
            [
                {
                    "name": "max_devices",
                    "type": "number",
                    "required": False,
                    "default": "200",
                    "description": "Max affected devices per CVE (alphabetical). A common CVE can affect thousands of devices.",
                },
            ]
        )

    async def scan(self, data: List[InputType]) -> List[OutputType]:  # noqa: F821
        top = self._bounded_int("max_devices", default=200, low=1, high=1000)

        # Rows per CVE; postprocess() turns them into nodes/edges.
        # None marks a failed query (distinct from a genuine zero-hit list).
        self._vulns: Dict[str, Optional[List[Dict[str, Any]]]] = {}
        # KB roll-up per CVE (severity/cvss/exploit) for the CVE node itself.
        self._kb_meta: Dict[str, Dict[str, Any]] = {}
        results: List[OutputType] = []  # noqa: F821

        # Pre-flight: vault keys resolve by name, NOT from the launch form;
        # validate before ANY token/HTTP call so a misconfigured vault is
        # reported as FAILED, not zero affected devices.
        creds = resolve_xdr_creds(
            self.sketch_id, self.vault, self.get_secret, "cve_to_devices"
        )
        missing = missing_vault_keys(creds)
        if missing:
            msg = missing_vault_keys_message(missing)
            Logger.error(self.sketch_id, {"message": f"cve_to_devices: {msg}"})
            self.log_graph_message(f"cve_to_devices FAILED: {msg}")
            for cve in data:
                self._vulns[cve.cve_id] = None
            return results

        client = MsXdrClient(
            creds["XDR_TENANT_ID"], creds["XDR_CLIENT_ID"], creds["XDR_CLIENT_SECRET"]
        )

        # Lowercased CVE id -> input ids sharing it (Cve canonicalizes to
        # uppercase; telemetry CveId casing drifts, `in~` is insensitive).
        targets: Dict[str, List[str]] = {}
        for cve in data:
            if not cve.is_well_formed:
                Logger.error(
                    self.sketch_id,
                    {"message": f"cve_to_devices: '{cve.cve_id}' is not a well-formed CVE id (expected CVE-YYYY-NNNN)."},
                )
                self._vulns[cve.cve_id] = None
                continue
            targets.setdefault(cve.cve_id.lower(), []).append(cve.cve_id)

        rows_by_target = run_chunked_queries(
            client,
            self.sketch_id,
            "cve_to_devices",
            sorted(targets),  # deterministic order, reproducible queries
            MAX_TARGETS_PER_QUERY,
            lambda chunk: BATCH_QUERY_TEMPLATE.format(
                top=top, targets=", ".join(kql_str(t) for t in chunk)
            ),
            lambda target: self._build_query(target, top),
            # `partition by CveId` keys the rows; lowered for attribution.
            lambda row: [str(row.get("CveId") or "").strip().lower()],
        )

        for target, cve_ids in targets.items():
            rows = rows_by_target.get(target)
            for cve_id in cve_ids:
                self._vulns[cve_id] = rows
                self._kb_meta[cve_id] = self._roll_up_kb_meta(rows)
                for row in rows or []:
                    device = self._to_device(row, cve_id)
                    if device:
                        results.append(device)

        return results

    def postprocess(
        self, results: List[OutputType], input_data: Optional[List[InputType]] = None  # noqa: F821
    ) -> List[OutputType]:
        """Create Device nodes and AFFECTS edges per searched CVE."""
        vulns: Dict[str, Optional[List[Dict[str, Any]]]] = getattr(self, "_vulns", {})
        kb_meta: Dict[str, Dict[str, Any]] = getattr(self, "_kb_meta", {})

        for cve in input_data or []:
            rows = vulns.get(cve.cve_id)
            meta = kb_meta.get(cve.cve_id) or {}
            # Re-MERGE the input CVE node (identity: label + nodeLabel). The
            # KB roll-up + source are only stamped when there is actual XDR
            # evidence — a FAILED or zero-hit scan must not rewrite the
            # user's node as sourced from Defender XDR.
            cve_node = self._with_kb_meta(cve, meta) if rows else cve
            # Color-coded by severity (nodeColor) — see create_cve_node.
            create_cve_node(self.graph_service, cve_node)

            if rows is None:
                self.log_graph_message(
                    f"XDR hunting query FAILED for '{cve.cve_id}' — "
                    "no statement about affected devices (see worker log for the error)."
                )
                continue
            if not rows:
                self.log_graph_message(
                    f"No affected devices for '{cve.cve_id}' in the tenant's TVM data."
                )
                continue

            for row in rows:
                device = self._to_device(row, cve.cve_id)
                if not device:
                    continue
                self.create_node(device)
                self.create_relationship(cve_node, device, "AFFECTS")
                detail = ", ".join(
                    part
                    for part in (
                        device.xdr_affected_products,
                        device.xdr_vuln_severity,
                        f"KB {device.xdr_kb_ids}" if device.xdr_kb_ids else None,
                    )
                    if part
                )
                self.log_graph_message(
                    f"{cve.cve_id} affects {device.device_id}"
                    + (f" ({detail})." if detail else ".")
                )

        return results

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _build_query(cve_id: str, top: int) -> str:
        # `let` must come first; keep the target literal out of f-string interpolation.
        return QUERY_TEMPLATE.format(target=kql_str(cve_id), top=top)

    @staticmethod
    def _roll_up_kb_meta(rows: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
        """Aggregate the per-device KB columns into one roll-up for the CVE node."""
        if not rows:
            return {}
        severities = [s for row in rows for s in (row.get("sev") or []) if s]
        meta: Dict[str, Any] = {}
        if severities:
            meta["severity"] = max(severities, key=lambda s: SEVERITY_RANK.get(s, -1))
        for key, column in (("cvss_score", "cvss"), ("exploit_available", "exploit")):
            values = [row.get(column) for row in rows if row.get(column) is not None]
            if values:
                meta[key] = any(values) if key == "exploit_available" else str(values[0])
        # KB metadata columns (live-probed): identical per CVE across device
        # rows, so first non-empty wins. Omit absent ones — never clobber.
        for key, column in (("cvss_vector", "vector"), ("published_date", "pub")):
            values = [str(row.get(column) or "").strip() for row in rows]
            values = [v for v in values if v]
            if values:
                meta[key] = values[0]
        epss = [row.get("epss") for row in rows if row.get("epss") is not None]
        if epss:
            meta["epss_score"] = str(epss[0])
        descs = [str(row.get("vulndesc") or "").strip() for row in rows]
        descs = [d for d in descs if d]
        if descs:
            meta["description"] = descs[0]
            title = title_from_description(descs[0])
            if title:
                meta["title"] = title
        return meta

    @staticmethod
    def _with_kb_meta(cve: Cve, meta: Dict[str, Any]) -> Cve:
        data = cve.model_dump(exclude={"nodeLabel"}, exclude_none=True)
        data.update(meta, source="Defender XDR")
        return Cve(**data)

    @staticmethod
    def _to_device(row: Dict[str, Any], cve_id: str) -> Optional[Device]:
        # Normalize to lowercase FQDN, otherwise every case variant becomes a
        # duplicate Device node (nodeLabel/device_id is the MERGE key and must
        # match what username_to_devices wrote).
        device_id = str(row.get("DeviceName") or "").strip().lower()
        if not device_id:
            return None

        products = [str(p) for p in (row.get("products") or []) if p]
        versions = [str(v) for v in (row.get("versions") or []) if v]
        kb_ids = [str(k) for k in (row.get("kb_ids") or []) if k]
        severities = [str(s) for s in (row.get("sev") or []) if s]

        return Device(
            device_id=device_id,
            os=str(row.get("OSPlatform") or "") or None,
            os_version=str(row.get("osv") or "") or None,
            source="Defender XDR",
            # Device has no fields for TVM detail in 1.2.14; FlowsintType
            # allows extra properties, so they ride along on the node.
            affected_by_cve=cve_id,
            xdr_affected_products=", ".join(products) or None,
            xdr_affected_versions=", ".join(versions) or None,
            xdr_kb_ids=", ".join(kb_ids) or None,
            xdr_vuln_severity=", ".join(severities) or None,
        )

    def _bounded_int(self, name: str, default: int, low: int, high: int) -> int:
        raw = self.params.get(name, default)
        try:
            value = int(str(raw))
        except (TypeError, ValueError):
            value = default
        return max(low, min(value, high))


InputType = CveToDevicesEnricher.InputType
OutputType = CveToDevicesEnricher.OutputType
