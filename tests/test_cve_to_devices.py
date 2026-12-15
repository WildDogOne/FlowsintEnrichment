import re
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.cve.cve_type import (
    Cve,
    SEVERITY_COLORS,
    create_cve_node,
    severity_to_color,
)
from flowsint_enrichers.custom.cve.to_devices import CveToDevicesEnricher
from flowsint_enrichers.custom.xdr.client import XdrError
from flowsint_types.device import Device

SAMPLE_ROWS = [
    {
        "DeviceName": "PC01.corp.example",
        "OSPlatform": "Windows11",
        "osv": "10.0.26100.10185",
        "sev": ["High", "Critical"],
        "products": ["Microsoft Edge"],
        "versions": ["142.0.3680.0"],
        "kb_ids": ["5041521"],
        "cvss": "9.8",
        "exploit": True,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "epss": 0.93999,
        "pub": "2021-08-11T00:00:00Z",
        "vulndesc": "Summary: Microsoft Exchange Server remote code execution vulnerability. Failed to properly sanitize web request strings.",
    },
    {
        "DeviceName": "srv-backup01",
        "OSPlatform": "WindowsServer2022",
        "osv": "10.0.20348.2972",
        "sev": ["High"],
        "products": ["Microsoft Edge"],
        "versions": ["141.0.3537.0"],
        "kb_ids": ["5040529"],
        "cvss": "9.8",
        "exploit": True,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "epss": 0.93999,
        "pub": "2021-08-11T00:00:00Z",
        "vulndesc": "Summary: Microsoft Exchange Server remote code execution vulnerability. Failed to properly sanitize web request strings.",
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
        # COMBINED queries (`partition by CveId`) get a CveId key injected
        # from the query's inline in~ target list (cycling through the
        # targets), emulating the summarize-by shape.
        if "partition by CveId" in query:
            listed = re.search(r"in~ \(([^)]*)\)", query)
            names = (
                [t.strip().strip('"') for t in listed.group(1).split(",")]
                if listed
                else []
            )
            return [
                row if row.get("CveId") is not None
                else {**row, "CveId": names[i % len(names)] if names else ""}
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


def make_enricher(**params):
    return CveToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params=params,
        graph_service=MagicMock(),
    )


# ---------------------------------------------------------------------------
# Registry + metadata (upstream test pattern)
# ---------------------------------------------------------------------------
def test_enricher_is_registered():
    enricher = ENRICHER_REGISTRY.get_enricher("cve_to_devices", "s", "s")
    assert enricher.name() == "cve_to_devices"


def test_cve_type_is_registered_in_code():
    """Option 1 (code-defined type): TYPE_REGISTRY must resolve 'cve' to our
    class — resolve_type checks the registry before the DB, so node
    deserialization survives deletion of the DB custom-type row."""
    from flowsint_types import TYPE_REGISTRY

    assert TYPE_REGISTRY.get_lowercase("cve") is Cve
    assert TYPE_REGISTRY.get("Cve") is Cve


def test_metadata():
    assert CveToDevicesEnricher.category() == "Cve"
    assert CveToDevicesEnricher.key() == "cve_id"
    assert CveToDevicesEnricher.input_schema()["type"] == "Cve"
    assert CveToDevicesEnricher.output_schema()["type"] == "Device"
    # list_by_input_type matches lowercased — this is what wires the enricher
    # to the custom node type key "cve".
    assert "cve_to_devices" in [
        e["name"]
        for e in ENRICHER_REGISTRY.list_by_input_type("cve")
    ]


def test_params_schema_has_no_vault_fields():
    schema = CveToDevicesEnricher.get_params_schema()
    assert {p["name"] for p in schema} == {"max_devices"}
    assert all(p["type"] != "vaultSecret" for p in schema)


# ---------------------------------------------------------------------------
# Cve type
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,canonical",
    [
        ("CVE-2021-34527", "CVE-2021-34527"),
        ("cve-2021-34527", "CVE-2021-34527"),
        ("  CVE-2021-34527 ", "CVE-2021-34527"),
    ],
)
def test_cve_id_normalization(raw, canonical):
    cve = Cve(cve_id=raw)
    assert cve.cve_id == canonical
    # nodeLabel is the Neo4j MERGE key — must be the canonical uppercase id.
    assert cve.nodeLabel == canonical
    assert cve.is_well_formed


def test_cve_id_malformed_detected():
    assert not Cve(cve_id="not-a-cve").is_well_formed
    assert not Cve(cve_id="CVE-21-1").is_well_formed
    assert Cve(cve_id="CVE-2021-34527").is_well_formed
    assert Cve(cve_id="CVE-1999-0000001").is_well_formed  # 7-digit ids exist


# ---------------------------------------------------------------------------
# Query building (all assertions mirror what the live probe verified)
# ---------------------------------------------------------------------------
def test_query_shape_matches_live_probe():
    query = CveToDevicesEnricher._build_query("CVE-2021-34527", top=200)
    assert 'let target = "CVE-2021-34527";' in query
    assert "DeviceTvmSoftwareVulnerabilities | where CveId =~ target" in query
    # state table — TimeGenerated does not exist (referencing it 400s)
    assert "TimeGenerated" not in query
    # KB join must be leftouter (inner join would drop devices when the KB
    # has no entry) and aggregated per device (raw rows can exceed 20k/CVE)
    assert "join kind=leftouter" in query
    assert "by DeviceName, OSPlatform" in query
    assert "osv=any(OSVersion)" in query
    # live-probed KB metadata columns ('desc' is reserved — alias is 'vulndesc')
    assert "vulndesc=substring(VulnerabilityDescription, 0, 800)" in query
    assert "vector=any(CvssVector)" in query
    assert "epss=any(EpssScore)" in query
    assert "pub=any(PublishedDate)" in query
    # bare `sort` is rejected by the Graph hunting parser ("Expected: by")
    assert "| sort by DeviceName asc" in query
    assert "| take 200" in query
    # Graph hunting endpoint rejects word-form operators
    assert " eq " not in query


def test_query_escapes_injected_quotes():
    query = CveToDevicesEnricher._build_query('CVE-2021-1"; | drop', top=5)
    assert '\\"' in query  # inner quote escaped by kql_str
    assert query.count('let target = "') == 1


def test_combined_query_shape():
    """Live-probed combined shape (custom/xdr/batch.py): `in~` is
    case-insensitive like the fallback's `=~`, rows keyed by the projected
    CveId, per-CVE device cap via `partition by CveId` with the fallback's
    alphabetical sort. Chunk 10: response-size budget (800-char KB
    description per row), not the 64-key partition cap."""
    import flowsint_enrichers.custom.cve.to_devices as mod

    assert mod.MAX_TARGETS_PER_QUERY == 10
    query = mod.BATCH_QUERY_TEMPLATE.format(
        top=200, targets='"cve-2021-34527", "cve-1999-0001"'
    )
    assert 'where CveId in~ ("cve-2021-34527", "cve-1999-0001")' in query
    # KB leg filtered to the SAME ids (unfiltered KB project 400s on size)
    assert query.startswith("let kb = DeviceTvmSoftwareVulnerabilitiesKB | where CveId in~")
    assert "by CveId, DeviceName, OSPlatform" in query
    assert "partition by CveId (top 200 by DeviceName asc)" in query
    assert "join kind=leftouter" in query
    assert "TimeGenerated" not in query
    assert " eq " not in query
    assert "dynamic(" not in query


# ---------------------------------------------------------------------------
# scan() behavior
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_scan_resolves_creds_from_vault_only(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.cve.to_devices.MsXdrClient", fake
    )
    enricher = make_enricher()
    results = await enricher.execute([Cve(cve_id="cve-2021-34527")])

    assert fake.constructions == 1
    assert fake.creds == ("tenant", "client", "secret")
    assert len(results) == 2
    assert all(isinstance(d, Device) for d in results)
    # normalized id reached the (combined) query — lowercased target key,
    # `in~` is case-insensitive like the fallback's `=~`
    assert 'CveId in~ ("cve-2021-34527")' in fake.queries[0]


@pytest.mark.asyncio
async def test_missing_vault_keys_fail_without_http(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.cve.to_devices.MsXdrClient", fake
    )
    graph = MagicMock()

    class EmptyValueVault(FakeVault):
        def get_secret(self, key):
            return "" if key == "XDR_CLIENT_SECRET" else super().get_secret(key)

    enricher = CveToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=EmptyValueVault(),
        params={},
        graph_service=graph,
    )
    results = await enricher.execute([Cve(cve_id="CVE-2021-34527")])

    assert results == []
    assert fake.constructions == 0  # no client, no token, no HTTP
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("Missing vault key(s): XDR_CLIENT_SECRET" in m for m in logged)
    assert any("FAILED" in m for m in logged)


@pytest.mark.asyncio
async def test_malformed_cve_id_skipped_not_queried(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.cve.to_devices.MsXdrClient", fake
    )
    graph = MagicMock()
    enricher = CveToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={},
        graph_service=graph,
    )
    enricher._vulns = {}
    await enricher.scan([Cve(cve_id="printnightmare")])

    assert fake.queries == []
    assert enricher._vulns["PRINTNIGHTMARE"] is None  # FAILED, not zero hits


@pytest.mark.asyncio
async def test_query_failure_distinct_from_zero_hits(monkeypatch):
    fake = FakeClient(error=XdrError("boom"))
    monkeypatch.setattr(
        "flowsint_enrichers.custom.cve.to_devices.MsXdrClient", fake
    )
    enricher = make_enricher()
    enricher._vulns = {}
    await enricher.scan([Cve(cve_id="CVE-2021-34527")])
    assert enricher._vulns["CVE-2021-34527"] is None

    enricher2 = make_enricher()
    enricher2._vulns = {}
    fake_ok = FakeClient(rows=[])
    monkeypatch.setattr(
        "flowsint_enrichers.custom.cve.to_devices.MsXdrClient", fake_ok
    )
    await enricher2.scan([Cve(cve_id="CVE-2021-34527")])
    assert enricher2._vulns["CVE-2021-34527"] == []


# ---------------------------------------------------------------------------
# postprocess(): nodes, edges, CVE metadata, failure semantics
# ---------------------------------------------------------------------------
def _postprocess_with(rows):
    graph = MagicMock()
    enricher = CveToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={},
        graph_service=graph,
    )
    cve = Cve(cve_id="CVE-2021-34527")
    enricher._vulns = {cve.cve_id: rows}
    enricher._kb_meta = {cve.cve_id: CveToDevicesEnricher._roll_up_kb_meta(rows)}
    enricher.postprocess([], [cve])
    return graph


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
    graph = _postprocess_with(SAMPLE_ROWS)

    created = created_models(graph)
    cve_nodes = [n for n in created if isinstance(n, Cve)]
    devices = [n for n in created if isinstance(n, Device)]
    assert len(cve_nodes) == 1
    assert len(devices) == 2
    # lowercase-normalized FQDN matches username_to_devices node identity
    assert {d.device_id for d in devices} == {"pc01.corp.example", "srv-backup01"}
    assert all(d.os_version for d in devices)  # osv=any(OSVersion) from the query

    edges = [
        (c.kwargs["from_obj"], c.kwargs["rel_label"])
        for c in graph.create_relationship.call_args_list
    ]
    assert len(edges) == 2
    assert all(isinstance(src, Cve) for src, _ in edges)
    assert all(label == "AFFECTS" for _, label in edges)


def test_postprocess_stamps_kb_metadata_on_cve_node():
    graph = _postprocess_with(SAMPLE_ROWS)
    created = created_models(graph)
    cve_node = next(n for n in created if isinstance(n, Cve))
    assert cve_node.severity == "Critical"  # rolled up over devices
    assert cve_node.cvss_score == "9.8"
    assert cve_node.exploit_available is True
    assert cve_node.source == "Defender XDR"
    # live-probed KB columns roll up too (first non-empty device row wins —
    # they are identical per CVE)
    assert cve_node.epss_score == "0.93999"
    assert cve_node.cvss_vector.startswith("CVSS:3.1/")
    assert cve_node.published_date == "2021-08-11T00:00:00Z"
    assert cve_node.title == "Microsoft Exchange Server remote code execution vulnerability."
    assert cve_node.description.startswith("Summary:")


def test_postprocess_distinguishes_failure_from_zero_hits():
    graph = MagicMock()
    enricher = CveToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={},
        graph_service=graph,
    )
    failed = Cve(cve_id="CVE-2021-34527")
    dormant = Cve(cve_id="CVE-1999-0001")
    enricher._vulns = {failed.cve_id: None, dormant.cve_id: []}
    enricher._kb_meta = {}

    enricher.postprocess([], [failed, dormant])

    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("FAILED" in m and "CVE-2021-34527" in m for m in logged)
    assert any("No affected devices" in m and "CVE-1999-0001" in m for m in logged)

    # FAILED / zero-hit scans must NOT stamp source="Defender XDR" on the
    # user's CVE node — there is no XDR evidence to attribute.
    created = created_models(graph)
    assert all(n.source is None for n in created if isinstance(n, Cve))
    # no severity -> no color claim, no GraphNode path taken
    assert graph.create_node.call_args_list == []


# ---------------------------------------------------------------------------
# Severity color coding (nodeColor — UI renders CVE nodes in the node's color)
# ---------------------------------------------------------------------------
def test_severity_color_mapping():
    assert severity_to_color("Critical") == SEVERITY_COLORS["critical"]
    assert severity_to_color("low") == SEVERITY_COLORS["low"]
    assert severity_to_color("Informational") == SEVERITY_COLORS["informational"]
    assert severity_to_color(None) is None
    assert severity_to_color("bogus") is None


def test_postprocess_colors_cve_node_by_severity():
    graph = _postprocess_with(SAMPLE_ROWS)  # rolled-up severity: Critical
    (graph_node,) = [c.args[0] for c in graph.create_node.call_args_list]
    assert graph_node.nodeType == "cve"
    assert graph_node.nodeLabel == "CVE-2021-34527"
    assert graph_node.nodeColor == SEVERITY_COLORS["critical"]
    assert isinstance(graph_node.nodeProperties, Cve)


def test_create_cve_node_plain_path_without_severity():
    graph = MagicMock()
    graph.get_sketch_graph.return_value = SimpleNamespace(nodes=[])
    create_cve_node(graph, Cve(cve_id="CVE-2021-34527"))
    assert graph.create_node.call_args_list == []
    assert len(graph.create_node_from_flowsint_type.call_args_list) == 1


def test_create_cve_node_preserves_existing_color_without_severity():
    """The plain path writes nodeColor=null (SET n += props) — a re-MERGE of
    a colored node with no severity in this run must keep the color."""
    graph = MagicMock()
    graph.get_sketch_graph.return_value = SimpleNamespace(
        nodes=[
            SimpleNamespace(
                nodeType="cve", nodeLabel="CVE-2021-34527", nodeColor="#b02525"
            )
        ]
    )
    create_cve_node(graph, Cve(cve_id="CVE-2021-34527"))
    (graph_node,) = [c.args[0] for c in graph.create_node.call_args_list]
    assert graph_node.nodeColor == "#b02525"
    assert graph.create_node_from_flowsint_type.call_args_list == []


def test_create_cve_node_color_read_failure_degrades_to_plain_path():
    graph = MagicMock()
    graph.get_sketch_graph.side_effect = RuntimeError("neo4j hiccup")
    create_cve_node(graph, Cve(cve_id="CVE-2021-34527"))
    assert graph.create_node.call_args_list == []
    assert len(graph.create_node_from_flowsint_type.call_args_list) == 1


def test_kb_meta_empty_when_no_rows():
    assert CveToDevicesEnricher._roll_up_kb_meta(None) == {}
    assert CveToDevicesEnricher._roll_up_kb_meta([]) == {}


def test_kb_meta_omits_absent_kb_columns():
    """leftouter join miss (all KB columns None) — omit, never None-stamp."""
    rows = [{"sev": ["Low"], "cvss": None, "exploit": None,
             "vector": None, "epss": None, "pub": None, "vulndesc": None}]
    meta = CveToDevicesEnricher._roll_up_kb_meta(rows)
    assert not ({"title", "description", "epss_score", "cvss_vector", "published_date"} & meta.keys())


def test_kb_meta_severity_rollup_picks_highest():
    rows = [{"sev": ["Medium", "High"], "cvss": None, "exploit": None}]
    meta = CveToDevicesEnricher._roll_up_kb_meta(rows)
    assert meta["severity"] == "High"
    assert "cvss_score" not in meta and "exploit_available" not in meta


# ---------------------------------------------------------------------------
# Review-sweep coverage
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_vault_lookup_exception_still_fails_cleanly(monkeypatch):
    """A vault whose decryption raises (e.g. MASTER_VAULT_KEY_V1 unset) must
    degrade to per-entity FAILED — not a dead scan, not zero hits."""
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.cve.to_devices.MsXdrClient", fake
    )
    graph = MagicMock()

    class BrokenVault:
        def get_secret(self, key):
            raise ValueError("MASTER_VAULT_KEY_V1 is not set")

    enricher = CveToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=BrokenVault(),
        params={},
        graph_service=graph,
    )
    results = await enricher.execute([Cve(cve_id="CVE-2021-34527")])

    assert results == []
    assert fake.constructions == 0
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("Missing vault key(s): XDR_TENANT_ID, XDR_CLIENT_ID, XDR_CLIENT_SECRET" in m for m in logged)


@pytest.mark.asyncio
async def test_multi_cve_scan_keys_results_per_cve(monkeypatch):
    """Two CVEs share ONE combined hunting query; rows are attributed by
    their CveId key and each CVE keeps its own _vulns/_kb_meta entry."""
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.cve.to_devices.MsXdrClient", fake
    )
    enricher = make_enricher()
    cves = [Cve(cve_id="CVE-2021-34527"), Cve(cve_id="CVE-1999-0001")]
    results = await enricher.scan(cves)

    assert len(fake.queries) == 1  # combined pass, not one query per CVE
    assert 'CveId in~ ("cve-1999-0001", "cve-2021-34527")' in fake.queries[0]
    assert set(enricher._vulns) == {"CVE-2021-34527", "CVE-1999-0001"}
    assert set(enricher._kb_meta) == {"CVE-2021-34527", "CVE-1999-0001"}
    # the fake cycles the CveId key across the 2 canned rows: each CVE gets
    # exactly one row, attributed by its own key
    assert len(enricher._vulns["CVE-2021-34527"]) == 1
    assert len(enricher._vulns["CVE-1999-0001"]) == 1
    assert len(results) == 2


@pytest.mark.asyncio
async def test_chunking_splits_into_multiple_combined_queries(monkeypatch):
    """Above the chunk size the selection splits into ceil(N/chunk)
    combined queries (response-size budget: every row carries an 800-char
    KB description)."""
    import flowsint_enrichers.custom.cve.to_devices as mod

    assert mod.MAX_TARGETS_PER_QUERY == 10
    monkeypatch.setattr(mod, "MAX_TARGETS_PER_QUERY", 1)
    fake = FakeClient(rows=[])
    monkeypatch.setattr(
        "flowsint_enrichers.custom.cve.to_devices.MsXdrClient", fake
    )
    await make_enricher().scan(
        [Cve(cve_id="CVE-2021-34527"), Cve(cve_id="CVE-1999-0001")]
    )
    assert len(fake.queries) == 2
    assert all("partition by CveId" in q for q in fake.queries)


@pytest.mark.asyncio
async def test_failed_chunk_falls_back_per_cve(monkeypatch):
    """Combined query fails -> each CVE re-queried in the original per-CVE
    shape; the FAILED-vs-negative gate survives."""
    class BatchFailsOnly(FakeClient):
        def hunting_query(self, query):
            if "partition by CveId" in query:
                self.queries.append(query)
                raise XdrError("boom")
            return super().hunting_query(query)

    fake = BatchFailsOnly()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.cve.to_devices.MsXdrClient", fake
    )
    enricher = make_enricher()
    results = await enricher.scan(
        [Cve(cve_id="CVE-2021-34527"), Cve(cve_id="CVE-1999-0001")]
    )
    assert len(fake.queries) == 3  # 1 combined + 2 fallback singles
    assert all(q.startswith("let target") for q in fake.queries[1:])
    assert len(results) == 4  # both CVEs got the canned rows


def test_with_kb_meta_round_trip_preserves_user_extras():
    """Launch-path dicts carry user extras (extra="allow"); the KB stamping
    round-trip must not lose them nor the canonical id/label."""
    cve = Cve(cve_id="cve-2021-34527", note="from intel report", tags=["apt"])
    node = CveToDevicesEnricher._with_kb_meta(
        cve, {"severity": "Critical", "cvss_score": "9.8", "exploit_available": True}
    )
    assert node.cve_id == "CVE-2021-34527"
    assert node.nodeLabel == "CVE-2021-34527"
    assert node.note == "from intel report"
    assert node.tags == ["apt"]
    assert node.severity == "Critical"
    assert node.source == "Defender XDR"


def test_preprocess_accepts_launch_path_raw_dicts():
    """The launch route serializes nodes to plain dicts (model_dump); that is
    the real shape preprocess sees."""
    enricher = make_enricher()
    cleaned = enricher.preprocess(
        [{"cve_id": "cve-2021-34527", "custom_user_field": "x"}]
    )
    assert len(cleaned) == 1
    assert cleaned[0].cve_id == "CVE-2021-34527"
    assert cleaned[0].custom_user_field == "x"
