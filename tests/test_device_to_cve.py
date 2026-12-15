import re
from unittest.mock import MagicMock

import pytest

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.cve.cve_type import Cve, SEVERITY_COLORS
from flowsint_enrichers.custom.device.to_cve import DeviceToCveEnricher
from flowsint_enrichers.custom.xdr.client import XdrError
from flowsint_types.device import Device

SAMPLE_ROWS = [
    {
        "CveId": "CVE-2021-34527",
        "sev": ["Critical"],
        "products": ["Microsoft Exchange Server"],
        "versions": ["2013"],
        "kb_ids": [],
        "cvss": 10.0,
        "exploit": True,
        "platform": "Windows10",
        "osv": "10.0.19041.1288",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "epss": 0.93999,
        "pub": "2021-08-11T00:00:00Z",
        "vulndesc": "Summary: Microsoft Exchange Server remote code execution vulnerability. Failed to properly sanitize web request strings.",
    },
    {
        "CveId": "CVE-2026-142748",
        "sev": ["High", "Medium"],
        "products": [".net_framework"],
        "versions": ["6.2.0.0"],
        "kb_ids": ["5137285", "5137288"],
        "cvss": 9.8,
        "exploit": False,
        "platform": "Windows10",
        "osv": "10.0.19045.6456",
        # KB join missed for this one — every KB column None (leftouter):
        # the mapper must OMIT the fields, never write Nones over a node a
        # prior cve_to_devices run already stamped.
        "vector": None,
        "epss": None,
        "pub": None,
        "vulndesc": None,
    },
]


class FakeClient:
    """Stands in for MsXdrClient; records queries, replays canned rows."""

    def __init__(self, rows=None, error=None):
        self.rows = rows if rows is not None else SAMPLE_ROWS
        self.error = error
        self.queries = []
        self.constructions = 0
        self.creds = None

    def __call__(self, tenant_id, client_id, client_secret):
        self.constructions += 1
        self.creds = (tenant_id, client_id, client_secret)
        return self

    def hunting_query(self, query):
        self.queries.append(query)
        if self.error:
            raise self.error
        # COMBINED queries attribute rows by the projected `dn` column
        # (fuzzy device matcher) — inject dn from the query's inline in~
        # target list (repeating the last target), emulating the
        # summarize-by shape.
        if "partition by key" in query:
            listed = re.search(r"in~ \(([^)]*)\)", query)
            names = (
                [t.strip().strip('"') for t in listed.group(1).split(",")]
                if listed
                else []
            )
            return [
                row if row.get("dn") is not None
                else {**row, "dn": names[min(i, len(names) - 1)] if names else ""}
                for i, row in enumerate(self.rows)
            ]
        return self.rows


class FakeVault:
    """Production resolves the XDR creds by key NAME from the user's vault —
    they are not launch-form params."""

    def get_secret(self, key):
        return {
            "XDR_TENANT_ID": "tenant",
            "XDR_CLIENT_ID": "client",
            "XDR_CLIENT_SECRET": "secret",
        }.get(key)


@pytest.fixture(autouse=True)
def throttle_sleeps(monkeypatch):
    """Combined-query throttling lives in custom/xdr/batch.py — keep the
    suite fast (the gap itself is pinned by the throttle tests)."""
    import flowsint_enrichers.custom.xdr.batch as batch_module
    monkeypatch.setattr(batch_module, "time", MagicMock())


def make_enricher(graph=None, **params):
    return DeviceToCveEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params=params,
        graph_service=graph or MagicMock(),
    )


def make_device(device_id="pc01.corp.example"):
    return Device(device_id=device_id)


# ---------------------------------------------------------------------------
# Registry + metadata
# ---------------------------------------------------------------------------
def test_enricher_is_registered():
    enricher = ENRICHER_REGISTRY.get_enricher("device_to_cve", "s", "s")
    assert enricher.name() == "device_to_cve"


def test_metadata():
    assert DeviceToCveEnricher.category() == "Device"
    assert DeviceToCveEnricher.key() == "device_id"
    assert DeviceToCveEnricher.input_schema()["type"] == "Device"
    assert DeviceToCveEnricher.output_schema()["type"] == "Cve"
    # both inverse enrichers show up on `device` nodes
    names = [e["name"] for e in ENRICHER_REGISTRY.list_by_input_type("device")]
    assert {"device_to_cve", "device_to_users"} <= set(names)


def test_params_schema_has_no_vault_fields():
    schema = DeviceToCveEnricher.get_params_schema()
    assert {p["name"] for p in schema} == {"max_cves", "min_severity"}
    assert all(p["type"] != "vaultSecret" for p in schema)


# ---------------------------------------------------------------------------
# Query building (all assertions mirror what the live probe verified)
# ---------------------------------------------------------------------------
def test_query_shape_matches_live_probe():
    query = DeviceToCveEnricher._build_query("PC01.Corp.Example", top=5, severity_filter="")
    # lowercase target + tolower comparison (graph nodes store lowercase FQDNs)
    assert 'let target = "pc01.corp.example";' in query
    assert "tolower(DeviceName) == target" in query
    assert 'startswith strcat(target, ".")' in query
    # state table — TimeGenerated does not exist (referencing it 400s)
    assert "TimeGenerated" not in query
    # KB join must be leftouter (inner join drops CVEs missing from the KB)
    assert "join kind=leftouter" in query
    # aggregated PER CVE in the inverse direction (forward aggregates per device)
    assert "by CveId" in query
    # platform/osv must stay projected — _with_tvm_os back-fills the Device node
    assert "platform=any(OSPlatform)" in query
    assert "osv=any(OSVersion)" in query
    # live-probed KB metadata columns ('desc' is reserved — alias is 'vulndesc')
    assert "vulndesc=substring(VulnerabilityDescription, 0, 800)" in query
    assert "vector=any(CvssVector)" in query
    assert "epss=any(EpssScore)" in query
    assert "pub=any(PublishedDate)" in query
    # live-verified: multi-column `sort by` is accepted; highest CVSS survives
    # the take cap
    assert "| sort by cvss desc, CveId asc" in query
    assert "| take 5" in query
    # Graph hunting endpoint rejects word-form operators and bare `sort`
    assert " eq " not in query
    assert "| sort cvss" not in query


def test_severity_filter_variants():
    from flowsint_enrichers.custom.device.to_cve import SEVERITY_FILTERS

    query = DeviceToCveEnricher._build_query(
        "pc01", 5, SEVERITY_FILTERS["high_plus"]
    )
    assert '| where VulnerabilitySeverityLevel in ("High", "Critical")' in query
    query = DeviceToCveEnricher._build_query("pc01", 5, SEVERITY_FILTERS["critical"])
    assert '| where VulnerabilitySeverityLevel == "Critical"' in query


def test_combined_query_shape():
    """Live-probed combined shape (custom/xdr/batch.py): fuzzy device
    matcher as a superset filter, BOUNDED partition key (partition by
    hard-caps at 64 keys, hence the small chunk), single-column partition
    sort with a CVSS margin — the deterministic `cvss desc, CveId asc`
    truncation happens in Python (_cap_cves)."""
    import flowsint_enrichers.custom.device.to_cve as mod

    assert mod.MAX_TARGETS_PER_QUERY == 10  # KB description size budget
    query = mod.BATCH_QUERY_TEMPLATE.format(
        targets='"pc01.corp.example", "srv01"',
        match=mod.DeviceToUsersEnricher._build_match(
            ["pc01.corp.example", "srv01"]
        ),
        cap=200 + mod.CAP_MARGIN,
        severity_filter="",
    )
    assert 'dn in~ ("pc01.corp.example", "srv01")' in query
    # short target gets the first-label clause; dotted target the startswith
    assert 'split(dn, ".")[0] in~ ("srv01")' in query
    assert 'dn startswith "pc01.corp.example."' in query
    assert 'extend key = iif(dn in~ ("pc01.corp.example", "srv01"), dn, split(dn, ".")[0])' in query
    assert "by key, dn, CveId" in query
    # single-column sort only (multi-column sort in a partition 400s) —
    # with the margin that the Python cap then trims deterministically
    assert "partition by key (top 250 by cvss desc)" in query
    assert "join kind=leftouter" in query
    assert "TimeGenerated" not in query


def test_cap_cves_is_deterministic_cvss_then_cveid():
    """The Python cap reproduces the fallback's `sort by cvss desc, CveId
    asc | take top` (null cvss last, like KQL); None stays None."""
    rows = [
        {"CveId": "CVE-2020-0001", "cvss": None},
        {"CveId": "CVE-2021-0002", "cvss": "9.8"},
        {"CveId": "CVE-2021-0001", "cvss": "9.8"},
        {"CveId": "CVE-2019-0001", "cvss": "5.0"},
    ]
    capped = DeviceToCveEnricher._cap_cves(rows, top=3)
    assert [r["CveId"] for r in capped] == [
        "CVE-2021-0001", "CVE-2021-0002", "CVE-2019-0001",
    ]
    assert DeviceToCveEnricher._cap_cves(None, top=3) is None


@pytest.mark.asyncio
async def test_combined_query_batches_devices_and_keeps_negatives(monkeypatch):
    """Two devices = ONE hunting query; rows attributed by their dn; a
    device absent from the rows is a validated negative ([])."""
    fake = FakeClient(rows=[{**SAMPLE_ROWS[0], "dn": "pc01.corp.example"}])
    monkeypatch.setattr("flowsint_enrichers.custom.device.to_cve.MsXdrClient", fake)
    enricher = make_enricher()
    results = await enricher.scan([make_device("PC01.Corp.Example"), make_device("ghost01")])
    assert len(fake.queries) == 1
    assert len(results) == 1  # only pc01's row
    # _vulns keyed by the RAW device_id (postprocess() looks it up)
    assert len(enricher._vulns["PC01.Corp.Example"]) == 1
    assert enricher._vulns["ghost01"] == []


@pytest.mark.asyncio
async def test_case_variant_device_ids_share_rows(monkeypatch):
    """Two nodes whose ids differ only in case are ONE query target — BOTH
    raw ids must get the rows, never a false FAILED for the second."""
    fake = FakeClient(rows=[{**SAMPLE_ROWS[0], "dn": "pc01.corp.example"}])
    monkeypatch.setattr("flowsint_enrichers.custom.device.to_cve.MsXdrClient", fake)
    enricher = make_enricher()
    await enricher.scan([make_device("PC01.Corp.Example"), make_device("pc01.corp.example")])
    assert len(fake.queries) == 1
    assert enricher._vulns["PC01.Corp.Example"] is not None
    assert (
        enricher._vulns["PC01.Corp.Example"]
        == enricher._vulns["pc01.corp.example"]
    )


@pytest.mark.asyncio
async def test_failed_chunk_falls_back_per_device(monkeypatch):
    """Combined query fails -> each device re-queried in the original
    per-device shape; the FAILED-vs-negative gate survives."""
    class BatchFailsOnly(FakeClient):
        def hunting_query(self, query):
            if "partition by key" in query:
                self.queries.append(query)
                raise XdrError("boom")
            return super().hunting_query(query)

    fake = BatchFailsOnly()
    monkeypatch.setattr("flowsint_enrichers.custom.device.to_cve.MsXdrClient", fake)
    enricher = make_enricher()
    results = await enricher.scan([make_device("PC01.Corp.Example"), make_device("srv01")])
    assert len(fake.queries) == 3  # 1 combined + 2 fallback singles
    assert all(q.startswith("let target") for q in fake.queries[1:])
    assert len(results) == 4  # both devices got the canned rows


@pytest.mark.asyncio
async def test_unknown_severity_selection_degrades_to_no_filter(monkeypatch):
    """Unknown select value must degrade to the unfiltered query, not a
    broken one (mapping happens in scan(), not in _build_query)."""
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.device.to_cve.MsXdrClient", fake)
    await make_enricher(min_severity="bogus").execute([make_device()])
    assert "VulnerabilitySeverityLevel in" not in fake.queries[0]


def test_kb_miss_does_not_null_forward_stamped_metadata():
    """A row whose leftouter KB join missed must not write explicit Nones —
    the serializer writes every SET field, which would clear KB metadata a
    prior cve_to_devices run stamped on the same CVE node."""
    row = {
        "CveId": "CVE-2021-34527",
        "sev": [],
        "products": [],
        "versions": [],
        "kb_ids": [],
        "cvss": None,
        "exploit": None,
        "platform": None,
        "osv": None,
    }
    cve = DeviceToCveEnricher._to_cve(row)
    assert cve is not None
    unset = {"severity", "cvss_score", "exploit_available", "xdr_affected_products",
             "xdr_affected_versions", "xdr_kb_ids",
             "title", "description", "epss_score", "cvss_vector", "published_date"}
    assert not (cve.model_fields_set & unset)  # absent from SET, existing props survive


def test_kb_columns_land_on_the_cve_node():
    """Live-probed KB columns (EpssScore, CvssVector, PublishedDate,
    VulnerabilityDescription) ride onto the CVE node; the title is derived
    from the description's leading Summary sentence."""
    cve = DeviceToCveEnricher._to_cve(SAMPLE_ROWS[0])
    assert cve.epss_score == "0.93999"
    assert cve.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    assert cve.published_date == "2021-08-11T00:00:00Z"
    assert cve.description.startswith("Summary: Microsoft Exchange")
    assert cve.title == "Microsoft Exchange Server remote code execution vulnerability."
    # KB-missed row (all KB columns None): fields omitted, not None-stamped
    cve2 = DeviceToCveEnricher._to_cve(SAMPLE_ROWS[1])
    assert not (cve2.model_fields_set & {"title", "description", "epss_score", "cvss_vector", "published_date"})


def test_title_from_description_variants():
    from flowsint_enrichers.custom.cve.cve_type import title_from_description

    assert title_from_description(None) is None
    assert title_from_description("   ") is None
    assert title_from_description("Summary: A flaw in X allows Y. More detail follows.") == (
        "A flaw in X allows Y."
    )
    assert title_from_description("No summary prefix here. Second sentence.") == (
        "No summary prefix here."
    )
    long_title = title_from_description("Summary: " + "word " * 100)
    assert long_title.endswith("…") and len(long_title) == 140


def test_query_escapes_injected_quotes():
    query = DeviceToCveEnricher._build_query('pc01"; | drop', top=5, severity_filter="")
    assert '\\"' in query
    assert query.count('let target = "') == 1


# ---------------------------------------------------------------------------
# scan() behavior
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_scan_resolves_creds_from_vault_only(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.device.to_cve.MsXdrClient", fake)
    enricher = make_enricher()
    results = await enricher.execute([make_device("PC01.Corp.Example")])

    assert fake.constructions == 1
    assert fake.creds == ("tenant", "client", "secret")
    assert len(results) == 2
    assert all(isinstance(c, Cve) for c in results)
    # lowercase-normalized device id reached the (combined) query
    assert 'dn in~ ("pc01.corp.example")' in fake.queries[0]


@pytest.mark.asyncio
async def test_missing_vault_keys_fail_without_http(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.device.to_cve.MsXdrClient", fake)
    graph = MagicMock()

    class BrokenVault:
        def get_secret(self, key):
            raise ValueError("MASTER_VAULT_KEY_V1 is not set")

    enricher = DeviceToCveEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=BrokenVault(),
        params={},
        graph_service=graph,
    )
    results = await enricher.execute([make_device()])

    assert results == []
    assert fake.constructions == 0
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("Missing vault key(s): XDR_TENANT_ID, XDR_CLIENT_ID, XDR_CLIENT_SECRET" in m for m in logged)


@pytest.mark.asyncio
async def test_query_failure_distinct_from_zero_hits(monkeypatch):
    fake = FakeClient(error=XdrError("boom"))
    monkeypatch.setattr("flowsint_enrichers.custom.device.to_cve.MsXdrClient", fake)
    enricher = make_enricher()
    enricher._vulns = {}
    await enricher.scan([make_device()])
    assert enricher._vulns["pc01.corp.example"] is None

    fake_ok = FakeClient(rows=[])
    monkeypatch.setattr("flowsint_enrichers.custom.device.to_cve.MsXdrClient", fake_ok)
    enricher2 = make_enricher()
    enricher2._vulns = {}
    await enricher2.scan([make_device()])
    assert enricher2._vulns["pc01.corp.example"] == []


@pytest.mark.asyncio
async def test_min_severity_param_reaches_query(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.device.to_cve.MsXdrClient", fake)
    enricher = make_enricher(min_severity="high_plus")
    await enricher.execute([make_device()])
    assert '| where VulnerabilitySeverityLevel in ("High", "Critical")' in fake.queries[0]


# ---------------------------------------------------------------------------
# postprocess(): nodes, edges, metadata stamping, failure semantics
# ---------------------------------------------------------------------------
def _postprocess_with(rows, device=None):
    graph = MagicMock()
    enricher = make_enricher(graph=graph)
    device = device or make_device()
    enricher._vulns = {device.device_id: rows}
    enricher.postprocess([], [device])
    return graph, device


def created_models(graph):
    """FlowsintType models behind every create_node call — colored CVE nodes
    go through GraphService.create_node(GraphNode), everything else through
    create_node_from_flowsint_type."""
    models = [
        c.kwargs.get("node_obj") or c.args[0]
        for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    models += [c.args[0].nodeProperties for c in graph.create_node.call_args_list]
    return models


def test_postprocess_creates_nodes_and_affects_edges():
    graph, device = _postprocess_with(SAMPLE_ROWS)

    created = created_models(graph)
    cves = [n for n in created if isinstance(n, Cve)]
    devices = [n for n in created if isinstance(n, Device)]
    assert len(cves) == 2
    assert len(devices) == 1

    # edge direction identical to cve_to_devices: Cve -> Device
    edges = [
        (c.kwargs["from_obj"], c.kwargs["to_obj"], c.kwargs["rel_label"])
        for c in graph.create_relationship.call_args_list
    ]
    assert len(edges) == 2
    assert all(isinstance(src, Cve) for src, _, _ in edges)
    assert all(dst is device for _, dst, _ in edges)
    assert all(label == "AFFECTS" for _, _, label in edges)


def test_postprocess_stamps_kb_metadata_on_cve_nodes():
    graph, _ = _postprocess_with(SAMPLE_ROWS)
    created = created_models(graph)
    proxylogion = next(n for n in created if isinstance(n, Cve) and n.cve_id == "CVE-2021-34527")
    assert proxylogion.severity == "Critical"
    assert proxylogion.cvss_score == "10.0"
    assert proxylogion.exploit_available is True
    assert proxylogion.source == "Defender XDR"

    second = next(n for n in created if isinstance(n, Cve) and n.cve_id == "CVE-2026-142748")
    assert second.severity == "High"  # rolled up over the row's severities
    assert second.xdr_kb_ids == "5137285, 5137288"


def test_postprocess_backfills_os_on_device_node():
    graph, _ = _postprocess_with(SAMPLE_ROWS)
    created = created_models(graph)
    device_node = next(n for n in created if isinstance(n, Device))
    assert device_node.os == "Windows10"
    assert device_node.os_version == "10.0.19041.1288"
    assert device_node.source == "Defender XDR"


def test_postprocess_keeps_existing_device_os_on_backfill():
    graph, _ = _postprocess_with(SAMPLE_ROWS, device=Device(
        device_id="pc01.corp.example", os="Windows11", os_version="10.0.26100.1"
    ))
    created = created_models(graph)
    device_node = next(n for n in created if isinstance(n, Device))
    assert device_node.os == "Windows11"  # existing evidence wins
    assert device_node.os_version == "10.0.26100.1"


def test_postprocess_colors_cve_nodes_by_severity():
    """UI export caps at N nodes — color coding makes the critical ones
    (first in the CVSS-desc query order) visible at a glance."""
    graph, _ = _postprocess_with(SAMPLE_ROWS)
    colored = {
        c.args[0].nodeLabel: c.args[0].nodeColor
        for c in graph.create_node.call_args_list
    }
    assert colored == {
        "CVE-2021-34527": SEVERITY_COLORS["critical"],
        "CVE-2026-142748": SEVERITY_COLORS["high"],
    }
    assert all(c.args[0].nodeType == "cve" for c in graph.create_node.call_args_list)


def test_postprocess_distinguishes_failure_from_zero_hits():
    graph, _ = _postprocess_with(None)
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("FAILED" in m and "pc01.corp.example" in m for m in logged)

    graph2, _ = _postprocess_with([])
    logged2 = [c.args[0] for c in graph2.log_graph_message.call_args_list]
    assert any("No CVE findings" in m and "pc01.corp.example" in m for m in logged2)

    # FAILED / zero-hit scans must NOT stamp source/os on the user's device
    # node and must not create CVE nodes.
    for g in (graph, graph2):
        created = [
            c.kwargs["node_obj"]
            for c in g.create_node_from_flowsint_type.call_args_list
        ]
        assert all(isinstance(n, Device) for n in created)
        assert all(n.source is None for n in created)
        assert g.create_node.call_args_list == []  # no colored CVE nodes


def test_to_cve_skips_rows_without_id():
    assert DeviceToCveEnricher._to_cve({"CveId": ""}) is None
    assert DeviceToCveEnricher._to_cve({}) is None


def test_preprocess_accepts_launch_path_raw_dicts():
    """The launch route serializes nodes to plain dicts (model_dump)."""
    enricher = make_enricher()
    cleaned = enricher.preprocess(
        [{"device_id": "pc01.corp.example", "custom_user_field": "x"}]
    )
    assert len(cleaned) == 1
    assert cleaned[0].device_id == "pc01.corp.example"
    assert cleaned[0].custom_user_field == "x"
