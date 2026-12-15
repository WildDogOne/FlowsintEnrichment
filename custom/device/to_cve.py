"""[Microsoft Defender XDR] CVEs affecting a device (DeviceTvmSoftwareVulnerabilities).

Inverse of cve_to_devices: one aggregated KQL per device — summarize per
CveId server-side, `join kind=leftouter` against
DeviceTvmSoftwareVulnerabilitiesKB for CVSS/exploit in the same round-trip,
sorted by CVSS desc so the `take` cap keeps the most dangerous findings.

Adds one `Cve` node per finding plus the SAME `CVE -[AFFECTS]-> Device` edge
direction as the forward enricher, stamps the KB metadata (severity/CVSS/
exploit) on the CVE node, color-codes the CVE node by severity (Critical red
… Low green), and back-fills os/os_version on the device node — so both
directions converge on one graph shape.

Caveats baked into the query, all verified live against the tenant schema:
- DeviceTvmSoftwareVulnerabilities is a STATE table — no TimeGenerated
  column, no time-window param; rows reflect the current TVM snapshot.
- The column is `CveId` (not `CVEID`); KQL identifiers are case-sensitive.
- The Graph hunting endpoint rejects word-form operators AND bare `sort`
  ("Expected: by") — comparisons use ==, sorting uses `sort by`.
- Device nodes store lowercase FQDNs; short hostnames still match via the
  `startswith target + "."` fallback (tolower comparison).
- Input/output `cve` entity type is code-defined (custom/cve/cve_type.py);
  CVE ids are canonicalized to uppercase, matching what cve_to_devices
  merged onto the graph.

Query economy (15.12): selected devices are queried in COMBINED chunks —
one hunting query per MAX_TARGETS_PER_QUERY (10) device ids (design pattern
+ live-probed shape constraints: custom/xdr/batch.py; the chunk is small
because every row carries an 800-char KB description — response size, not
the 64-key `partition by` cap, is the limit here). The fuzzy device
matcher works like device_to_users: superset filter, bounded `iif` key,
Python attribution via the projected `dn`. `partition` sorts by ONE column
(live-probed), so the KQL cap is `top + CAP_MARGIN by cvss desc` and the
final deterministic `cvss desc, CveId asc` truncation to `max_cves` happens
in Python. A failed chunk query falls back to the per-device shape for
exactly that chunk.
"""

from typing import Any, Dict, List, Optional

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.device import Device

from ..cve.cve_type import Cve, create_cve_node, title_from_description
from ..cve.to_devices import SEVERITY_RANK
from ..xdr.batch import run_chunked_queries
from ..xdr.client import MsXdrClient, kql_str
from ..xdr.params import xdr_params
from ..xdr.vault import (
    missing_vault_keys,
    missing_vault_keys_message,
    resolve_xdr_creds,
)
from .to_users import DeviceToUsersEnricher  # fuzzy device matcher helpers

# Device ids per COMBINED hunting query: every row carries an 800-char KB
# description, so this is a response-size budget (the 64-key partition cap
# would allow more).
MAX_TARGETS_PER_QUERY = 10
# `partition by key (top N by cvss desc)` cannot tie-break on CveId
# (multi-column sort inside partition 400s, live-probed) — overfetch a
# margin and apply the deterministic `cvss desc, CveId asc` cap in Python.
CAP_MARGIN = 50

# Optional severity filter, applied on the raw (device, software, CVE) rows
# BEFORE per-CVE aggregation — same roll-up semantics as cve_to_devices.
SEVERITY_FILTERS = {
    "medium_plus": '| where VulnerabilitySeverityLevel in ("Medium", "High", "Critical")\n',
    "high_plus": '| where VulnerabilitySeverityLevel in ("High", "Critical")\n',
    "critical": '| where VulnerabilitySeverityLevel == "Critical"\n',
}

# leftouter join keeps CVE rows even when the KB has no entry (cvss/exploit
# then stay null; KQL sort puts nulls last for desc). platform/osv are
# constant per device and back-fill the Device node.
QUERY_TEMPLATE = r"""let target = {target};
let hits = DeviceTvmSoftwareVulnerabilities
| where tolower(DeviceName) == target or tolower(DeviceName) startswith strcat(target, ".")
{severity_filter};
let kb = DeviceTvmSoftwareVulnerabilitiesKB | project CveId, CvssScore, IsExploitAvailable, CvssVector, EpssScore, PublishedDate, vulndesc=substring(VulnerabilityDescription, 0, 800);
hits | join kind=leftouter (kb) on CveId
| summarize sev=make_set(VulnerabilitySeverityLevel, 5), products=make_set(SoftwareName, 10), versions=make_set(SoftwareVersion, 10), kb_ids=make_set(RecommendedSecurityUpdateId, 10), cvss=any(CvssScore), exploit=any(IsExploitAvailable), platform=any(OSPlatform), osv=any(OSVersion), vector=any(CvssVector), epss=any(EpssScore), pub=any(PublishedDate), vulndesc=any(vulndesc) by CveId
| project CveId, sev, products, versions, kb_ids, cvss, exploit, platform, osv, vector, epss, pub, vulndesc
| sort by cvss desc, CveId asc
| take {top}"""

# Combined shape (live-probed 15.12): rows carry `key` (bounded partition
# key) and `dn` (telemetry device name, attributed in Python). Devices with
# no attributed rows are the validated negatives.
BATCH_QUERY_TEMPLATE = r"""let kb = DeviceTvmSoftwareVulnerabilitiesKB | project CveId, CvssScore, IsExploitAvailable, CvssVector, EpssScore, PublishedDate, vulndesc=substring(VulnerabilityDescription, 0, 800);
DeviceTvmSoftwareVulnerabilities
| extend dn = tolower(DeviceName)
| where {match}
| extend key = iif(dn in~ ({targets}), dn, split(dn, ".")[0])
{severity_filter}| join kind=leftouter (kb) on CveId
| summarize sev=make_set(VulnerabilitySeverityLevel, 5), products=make_set(SoftwareName, 10), versions=make_set(SoftwareVersion, 10), kb_ids=make_set(RecommendedSecurityUpdateId, 10), cvss=any(CvssScore), exploit=any(IsExploitAvailable), platform=any(OSPlatform), osv=any(OSVersion), vector=any(CvssVector), epss=any(EpssScore), pub=any(PublishedDate), vulndesc=any(vulndesc) by key, dn, CveId
| partition by key (top {cap} by cvss desc)
| project key, dn, CveId, sev, products, versions, kb_ids, cvss, exploit, platform, osv, vector, epss, pub, vulndesc"""


@flowsint_enricher
class DeviceToCveEnricher(Enricher):
    """[Microsoft Defender XDR] Find which CVEs affect a device."""

    InputType = Device
    OutputType = Cve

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
        return "device_to_cve"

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
        return "malware"  # TYPE_TO_ICON key - no cve key; Bug glyph

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return xdr_params(
            [
                {
                    "name": "max_cves",
                    "type": "number",
                    "required": False,
                    "default": "200",
                    "description": "Max CVEs per device (highest CVSS first). A typical endpoint carries hundreds of open CVEs.",
                },
                {
                    "name": "min_severity",
                    "type": "select",
                    "required": False,
                    "default": "all",
                    "options": [
                        {"label": "All severities", "value": "all"},
                        {"label": "Medium and up", "value": "medium_plus"},
                        {"label": "High and up", "value": "high_plus"},
                        {"label": "Critical only", "value": "critical"},
                    ],
                    "description": "Restrict to the severities that matter — keeps graphs readable on vulnerable hosts.",
                },
            ]
        )

    async def scan(self, data: List[InputType]) -> List[OutputType]:  # noqa: F821
        top = self._bounded_int("max_cves", default=200, low=1, high=1000)
        severity_filter = SEVERITY_FILTERS.get(
            self.params.get("min_severity", "all"), ""
        )

        # Rows per device; postprocess() turns them into nodes/edges.
        # None marks a failed query (distinct from a genuine zero-hit list).
        self._vulns: Dict[str, Optional[List[Dict[str, Any]]]] = {}
        results: List[OutputType] = []  # noqa: F821

        # Pre-flight: vault keys resolve by name, NOT from the launch form;
        # validate before ANY token/HTTP call so a misconfigured vault is
        # reported as FAILED, not zero findings.
        creds = resolve_xdr_creds(
            self.sketch_id, self.vault, self.get_secret, "device_to_cve"
        )
        missing = missing_vault_keys(creds)
        if missing:
            msg = missing_vault_keys_message(missing)
            Logger.error(self.sketch_id, {"message": f"device_to_cve: {msg}"})
            self.log_graph_message(f"device_to_cve FAILED: {msg}")
            for device in data:
                self._vulns[device.device_id] = None
            return results

        client = MsXdrClient(
            creds["XDR_TENANT_ID"], creds["XDR_CLIENT_ID"], creds["XDR_CLIENT_SECRET"]
        )

        # Lowercase device ids are the query targets; _vulns stays keyed by
        # RAW device.device_id (postprocess() looks it up) — ALL raw
        # spellings of one target share its rows, so a case-variant
        # duplicate selection never gets a false FAILED report.
        targets: Dict[str, List[str]] = {}  # lowercase target -> raw ids
        for device in data:
            device_id = str(device.device_id or "").strip().lower()
            if not device_id:
                Logger.error(
                    self.sketch_id,
                    {"message": "device_to_cve: device node has no device_id."},
                )
                continue
            targets.setdefault(device_id, []).append(device.device_id)

        rows_by_target = run_chunked_queries(
            client,
            self.sketch_id,
            "device_to_cve",
            sorted(targets),  # deterministic order, reproducible queries
            MAX_TARGETS_PER_QUERY,
            lambda chunk: BATCH_QUERY_TEMPLATE.format(
                targets=", ".join(kql_str(t) for t in chunk),
                match=DeviceToUsersEnricher._build_match(chunk),
                cap=top + CAP_MARGIN,
                severity_filter=severity_filter,
            ),
            lambda device_id: self._build_query(device_id, top, severity_filter),
            lambda row: DeviceToUsersEnricher._owners(row, targets),
        )

        for device_id, raw_ids in targets.items():
            rows = rows_by_target.get(device_id)
            # _vulns keeps RAW telemetry rows, keyed by ALL raw spellings
            # postprocess() looks up; the deterministic per-device cap
            # (cvss desc, CveId asc) is applied wherever rows are READ.
            for raw_id in raw_ids:
                self._vulns[raw_id] = rows
            for row in self._cap_cves(rows, top) or []:
                cve = self._to_cve(row)
                if cve:
                    results.append(cve)

        return results

    def postprocess(
        self, results: List[OutputType], input_data: Optional[List[InputType]] = None  # noqa: F821
    ) -> List[OutputType]:
        """Create Cve nodes and AFFECTS edges per searched device."""
        vulns: Dict[str, Optional[List[Dict[str, Any]]]] = getattr(self, "_vulns", {})
        top = self._bounded_int("max_cves", default=200, low=1, high=1000)

        for device in input_data or []:
            rows = vulns.get(device.device_id)
            # Re-MERGE the input device node (identity: label + nodeLabel).
            # The TVM os/os_version back-fill + source are only stamped when
            # there is actual XDR evidence — a FAILED or zero-hit scan must
            # not rewrite the user's node as sourced from Defender XDR.
            self.create_node(self._with_tvm_os(device, rows) if rows else device)

            if rows is None:
                self.log_graph_message(
                    f"XDR hunting query FAILED for '{device.device_id}' — "
                    "no statement about CVEs (see worker log for the error)."
                )
                continue
            if not rows:
                self.log_graph_message(
                    f"No CVE findings for '{device.device_id}' in the tenant's TVM data."
                )
                continue

            # deterministic per-device cap (the KQL partition overfetches a
            # margin because it can only sort one column — live-probed)
            for row in self._cap_cves(rows, top):
                cve = self._to_cve(row)
                if not cve:
                    continue
                # Color-coded by severity (nodeColor) — see create_cve_node.
                create_cve_node(self.graph_service, cve)
                self.create_relationship(cve, device, "AFFECTS")
                # extras are only SET when the row carried them (see _to_cve)
                products = getattr(cve, "xdr_affected_products", None)
                kb_ids = getattr(cve, "xdr_kb_ids", None)
                detail = ", ".join(
                    part
                    for part in (
                        products,
                        cve.severity,
                        f"KB {kb_ids}" if kb_ids else None,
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
    def _build_query(device_id: str, top: int, severity_filter: str) -> str:
        # `let` must come first; keep the target literal out of f-string interpolation.
        return QUERY_TEMPLATE.format(
            target=kql_str(device_id.lower()), top=top, severity_filter=severity_filter
        )

    @staticmethod
    def _cap_cves(
        rows: Optional[List[Dict[str, Any]]], top: int
    ) -> Optional[List[Dict[str, Any]]]:
        """Deterministic per-device cap — `cvss desc, CveId asc` (the KQL
        partition subquery can only sort one column, live-probed; this
        reproduces the fallback query's `sort by cvss desc, CveId asc |
        take {top}`; null cvss sorts last, same as KQL)."""
        if rows is None:
            return None

        def sort_key(row: Dict[str, Any]):
            try:
                cvss = float(row.get("cvss"))
            except (TypeError, ValueError):
                cvss = -1.0
            return (-cvss, str(row.get("CveId") or ""))

        return sorted(rows, key=sort_key)[:top]

    @staticmethod
    def _to_cve(row: Dict[str, Any]) -> Optional[Cve]:
        cve_id = str(row.get("CveId") or "").strip()
        if not cve_id:
            return None

        products = [str(p) for p in (row.get("products") or []) if p]
        versions = [str(v) for v in (row.get("versions") or []) if v]
        kb_ids = [str(k) for k in (row.get("kb_ids") or []) if k]
        severities = [str(s) for s in (row.get("sev") or []) if s]
        cvss = row.get("cvss")

        # Only pass values the row actually carries: the serializer writes
        # every SET field (exclude_unset), so explicit Nones from a missed
        # leftouter KB join would null out KB metadata a prior
        # cve_to_devices run stamped on the same CVE node.
        data: Dict[str, Any] = {"cve_id": cve_id, "source": "Defender XDR"}
        if severities:
            data["severity"] = max(severities, key=lambda s: SEVERITY_RANK.get(s, -1))
        if cvss is not None:
            data["cvss_score"] = str(cvss)
        if row.get("exploit") is not None:
            data["exploit_available"] = row.get("exploit")
        for key, values in (
            ("xdr_affected_products", products),
            ("xdr_affected_versions", versions),
            ("xdr_kb_ids", kb_ids),
        ):
            if values:
                data[key] = ", ".join(values)
        # TVM KB enrichment (live-probed columns; a missed leftouter join
        # yields Nones — omit, never clobber values a prior run stamped).
        vulndesc = str(row.get("vulndesc") or "").strip()
        if vulndesc:
            data["description"] = vulndesc
            title = title_from_description(vulndesc)
            if title:
                data["title"] = title
        for field, column in (
            ("cvss_vector", "vector"),
            ("published_date", "pub"),
        ):
            value = str(row.get(column) or "").strip()
            if value:
                data[field] = value
        if row.get("epss") is not None:
            data["epss_score"] = str(row.get("epss"))
        return Cve(**data)

    @staticmethod
    def _with_tvm_os(device: Device, rows: List[Dict[str, Any]]) -> Device:
        """Back-fill os/os_version on the device node from the TVM snapshot
        (evidence exists — the rows came from this device's TVM state)."""
        data = device.model_dump(exclude={"nodeLabel"}, exclude_none=True)
        for key, column in (("os", "platform"), ("os_version", "osv")):
            values = [str(row.get(column)) for row in rows if row.get(column)]
            if values and not data.get(key):
                data[key] = values[0]
        data["source"] = "Defender XDR"
        return Device(**data)

    def _bounded_int(self, name: str, default: int, low: int, high: int) -> int:
        raw = self.params.get(name, default)
        try:
            value = int(str(raw))
        except (TypeError, ValueError):
            value = default
        return max(low, min(value, high))


InputType = DeviceToCveEnricher.InputType
OutputType = DeviceToCveEnricher.OutputType
