import re
from unittest.mock import MagicMock

import pytest

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.ip.to_devices import IpToDevicesEnricher
from flowsint_types.device import Device
from flowsint_types.ip import Ip

SAMPLE_ROWS = [
    {
        "DeviceName": "PC01.corp.example",
        "contacts": 42,
        "first_seen": "2026-11-12T08:00:00Z",
        "last_seen": "2026-12-09T17:30:00Z",
        "ports": [443, 80],
        "protocols": ["https", "http"],
        "accounts": ["jsmith", "SYSTEM"],
    },
    {
        "DeviceName": "srv-proxy01",
        "contacts": 3,
        "first_seen": "2026-12-01T02:00:00Z",
        "last_seen": "2026-12-02T02:00:00Z",
        "ports": [],
        "protocols": [],
        "accounts": [],
    },
]


class FakeClient:
    """Stands in for MsXdrClient; records queries, replays canned rows.

    COMBINED queries (`partition by RemoteIP`) get a RemoteIP key injected
    from the query's inline quoted target list (repeating the last target),
    emulating the summarize-by shape."""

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
        if "partition by RemoteIP" in query:
            targets = re.findall(r"in~ \(([^)]*)\)", query)
            names = (
                [t.strip().strip('"') for t in targets[0].split(",")] if targets else []
            )
            return [
                row if row.get("RemoteIP") is not None
                else {**row, "RemoteIP": names[min(i, len(names) - 1)] if names else ""}
                for i, row in enumerate(self.rows)
            ]
        return self.rows


class FakeVault:
    """Production resolves the XDR creds by key NAME from the user's vault —
    they are no longer launch-form params."""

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
    return IpToDevicesEnricher(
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
    enricher = ENRICHER_REGISTRY.get_enricher("ip_to_devices", "s", "s")
    assert enricher.name() == "ip_to_devices"


def test_metadata():
    assert IpToDevicesEnricher.category() == "Ip"
    assert IpToDevicesEnricher.key() == "address"
    assert IpToDevicesEnricher.input_schema()["type"] == "Ip"
    assert IpToDevicesEnricher.output_schema()["type"] == "Device"


def test_params_schema_has_no_vault_fields():
    schema = IpToDevicesEnricher.get_params_schema()
    assert {p["name"] for p in schema} == {"days", "max_devices"}
    assert all(p["type"] != "vaultSecret" for p in schema)


# ---------------------------------------------------------------------------
# Query building
# ---------------------------------------------------------------------------
def test_query_aggregates_per_device():
    query = IpToDevicesEnricher._build_query("203.0.113.7", days=14, top=50)
    assert 'let target = "203.0.113.7";' in query
    assert "DeviceNetworkEvents" in query
    assert "ago(14d)" in query
    # Graph hunting parser rejects word-form operators — == only.
    assert "| where RemoteIP == target" in query
    assert " eq " not in query
    # this tenant's schema has no Direction/NetworkDirection column
    assert "Direction" not in query
    assert "summarize contacts=count()" in query
    assert "top 50 by contacts desc" in query
    assert "by DeviceName" in query


def test_combined_query_shape():
    """The live-probed combined shape (custom/xdr/batch.py): inline in~ list
    (a let/dynamic binding 400s), rows keyed by RemoteIP, and the per-IP
    device cap via `partition by` (window functions 400 on this endpoint)."""
    import flowsint_enrichers.custom.ip.to_devices as mod

    assert mod.MAX_TARGETS_PER_QUERY == 50  # below the 64-partition cap
    query = mod.BATCH_QUERY_TEMPLATE.format(
        days=14, top=50, targets='"198.51.100.9", "203.0.113.7"'
    )
    assert query.startswith("DeviceNetworkEvents")
    assert 'where RemoteIP in~ ("198.51.100.9", "203.0.113.7")' in query
    assert "by RemoteIP, DeviceName" in query
    assert "partition by RemoteIP (top 50 by contacts desc)" in query
    assert "dynamic(" not in query
    assert " eq " not in query


def test_query_escapes_injection():
    query = IpToDevicesEnricher._build_query('1.2.3.4"; | where x == "b', 30, 200)
    # The full escaped literal must appear — quotes stay INSIDE the string,
    # nothing closes it early.
    assert 'let target = "1.2.3.4\\"; | where x == \\"b";' in query


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "raw,canonical",
    [
        ("203.0.113.7", "203.0.113.7"),
        ("2001:0DB8::1", "2001:db8::1"),  # KQL == is case-sensitive on strings
        ("  198.51.100.9  ", "198.51.100.9"),
    ],
)
async def test_target_is_canonicalized_before_query(monkeypatch, raw, canonical):
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_devices.MsXdrClient", fake)
    # Ip validator preserves textual IPv6 forms — enricher must canonicalize.
    enricher = make_enricher()
    await enricher.scan([Ip.model_construct(address=raw)])
    assert f'"{canonical}"' in fake.queries[0]


# ---------------------------------------------------------------------------
# scan() — client mocked, no network
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_scan_returns_devices_and_stores_rows(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_devices.MsXdrClient", fake)
    enricher = make_enricher()

    results = await enricher.scan([Ip(address="203.0.113.7")])

    assert len(results) == 2
    assert all(isinstance(d, Device) for d in results)
    # device_id normalized to lowercase (primary key / dedup).
    assert results[0].device_id == "pc01.corp.example"
    assert results[0].source == "Defender XDR"
    assert results[0].first_seen == "2026-11-12T08:00:00Z"
    assert results[0].xdr_contact_count == 42
    assert results[0].xdr_remote_ports == "80, 443"  # numeric order
    assert results[0].xdr_initiating_accounts == "SYSTEM, jsmith"
    # row 2 carries no ports/protocols/accounts -> those fields omitted
    # entirely (explicit Nones would clobber props on re-MERGE)
    assert not (results[1].model_fields_set & {"xdr_remote_ports", "xdr_protocols",
                                               "xdr_initiating_accounts"})
    assert fake.queries and "203.0.113.7" in fake.queries[0]


@pytest.mark.asyncio
async def test_scan_resolves_creds_from_vault_only(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_devices.MsXdrClient", fake)
    await make_enricher().scan([Ip(address="203.0.113.7")])
    assert fake.creds == ("tenant", "client", "secret")


@pytest.mark.asyncio
async def test_missing_vault_keys_report_failed_before_any_http_call(monkeypatch):
    class EmptyVault:
        def get_secret(self, key):
            return None

    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_devices.MsXdrClient", fake)
    enricher = IpToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=EmptyVault(),
        params={},
        graph_service=MagicMock(),
    )
    results = await enricher.scan([Ip(address="203.0.113.7")])
    assert results == []
    assert fake.constructions == 0  # no client even built
    assert enricher._contacts["203.0.113.7"] is None
    logged = [
        c.args[0]
        for c in enricher.graph_service.log_graph_message.call_args_list
    ]
    assert any("FAILED" in m for m in logged)


@pytest.mark.asyncio
async def test_scan_survives_client_error(monkeypatch):
    from flowsint_enrichers.custom.xdr.client import XdrError

    fake = FakeClient(error=XdrError("boom"))
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_devices.MsXdrClient", fake)
    enricher = make_enricher()

    results = await enricher.scan([Ip(address="203.0.113.7")])
    assert results == []
    # None (failed query) must stay distinct from [] (genuine zero hits).
    assert enricher._contacts["203.0.113.7"] is None


@pytest.mark.asyncio
async def test_days_and_max_are_bounded(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_devices.MsXdrClient", fake)
    enricher = make_enricher(days="999", max_devices="junk")
    await enricher.scan([Ip(address="203.0.113.7")])
    assert "ago(30d)" in fake.queries[0]  # retention clamp
    assert "top 200 by contacts desc" in fake.queries[0]  # junk -> default


# ---------------------------------------------------------------------------
# Combined-query behavior (custom/xdr/batch.py contract)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_combined_query_batches_all_selected_ips(monkeypatch):
    """N selected IPs = ONE hunting query below the chunk size; rows are
    attributed by their RemoteIP key and an IP ABSENT from the rows is a
    validated negative ([]), distinct from FAILED (None)."""
    fake = FakeClient(rows=[
        {"RemoteIP": "203.0.113.7", **SAMPLE_ROWS[0]},
        {"RemoteIP": "203.0.113.7", **SAMPLE_ROWS[1]},
    ])
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_devices.MsXdrClient", fake)
    enricher = make_enricher()
    results = await enricher.scan(
        [Ip(address="203.0.113.7"), Ip(address="198.51.100.9")]
    )
    assert len(fake.queries) == 1
    assert 'in~ ("198.51.100.9", "203.0.113.7")' in fake.queries[0]
    assert len(results) == 2  # rows attributed to the hitting IP only
    assert len(enricher._contacts["203.0.113.7"]) == 2
    assert enricher._contacts["198.51.100.9"] == []  # validated negative


@pytest.mark.asyncio
async def test_chunking_splits_into_multiple_combined_queries(monkeypatch):
    """Above the chunk size the selection splits into ceil(N/chunk) queries."""
    import flowsint_enrichers.custom.ip.to_devices as mod

    monkeypatch.setattr(mod, "MAX_TARGETS_PER_QUERY", 2)
    fake = FakeClient(rows=[])
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_devices.MsXdrClient", fake)
    ips = [Ip(address=f"10.0.0.{i}") for i in range(5)]
    await make_enricher().scan(ips)
    assert len(fake.queries) == 3  # 2 + 2 + 1
    assert all("partition by RemoteIP" in q for q in fake.queries)


@pytest.mark.asyncio
async def test_failed_chunk_falls_back_to_per_ip_queries(monkeypatch):
    """One transport failure must not condemn a whole chunk: the combined
    query fails, each IP is re-queried in the original per-IP shape, and the
    per-IP FAILED-vs-negative gate survives."""
    from flowsint_enrichers.custom.xdr.client import XdrError

    class BatchFailsOnly(FakeClient):
        def hunting_query(self, query):
            if "partition by RemoteIP" in query:
                self.queries.append(query)
                raise XdrError("boom")  # only the combined query fails
            return super().hunting_query(query)

    fake = BatchFailsOnly()
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_devices.MsXdrClient", fake)
    enricher = make_enricher()
    results = await enricher.scan([Ip(address="1.1.1.1"), Ip(address="2.2.2.2")])
    assert len(fake.queries) == 3  # 1 combined + 2 fallback singles
    assert all(q.startswith("let target") for q in fake.queries[1:])
    assert len(enricher._contacts["1.1.1.1"]) == 2
    assert len(enricher._contacts["2.2.2.2"]) == 2
    assert len(results) == 4


# ---------------------------------------------------------------------------
# postprocess() — nodes, edges, failure vs. negative reporting
# ---------------------------------------------------------------------------
def test_postprocess_distinguishes_failure_from_zero_hits():
    graph = MagicMock()
    enricher = IpToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={},
        graph_service=graph,
    )
    failed = Ip(address="203.0.113.7")
    dormant = Ip(address="198.51.100.9")
    enricher._contacts = {failed.address: None, dormant.address: []}

    enricher.postprocess([], [failed, dormant])

    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("FAILED" in m and "203.0.113.7" in m for m in logged)
    assert any("No internal device" in m and "198.51.100.9" in m for m in logged)


def test_postprocess_creates_nodes_and_contacted_edges():
    graph = MagicMock()
    enricher = IpToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={},
        graph_service=graph,
    )
    ip = Ip(address="203.0.113.7")
    enricher._contacts = {ip.address: SAMPLE_ROWS}

    enricher.postprocess([], [ip])

    created = [
        c.kwargs["node_obj"]
        for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    devices = [n for n in created if isinstance(n, Device)]
    ips = [n for n in created if isinstance(n, Ip)]
    assert [d.device_id for d in devices] == ["pc01.corp.example", "srv-proxy01"]
    # input IP re-MERGEd exactly once, untouched (no geo stamping here)
    assert len(ips) == 1 and ips[0].address == "203.0.113.7"

    # edge direction: Device -[CONTACTED]-> Ip (device is the actor)
    edges = [
        (c.kwargs["from_obj"], c.kwargs["to_obj"], c.kwargs["rel_label"])
        for c in graph.create_relationship.call_args_list
    ]
    assert len(edges) == 2
    for src, dst, label in edges:
        assert label == "CONTACTED"
        assert isinstance(src, Device) and isinstance(dst, Ip)

    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("ports 80, 443" in m and "as SYSTEM, jsmith" in m for m in logged)


def test_to_device_omits_absent_fields_and_skips_blank_name():
    """Explicit Nones would be SET (exclude_unset) and null out first_seen/
    last_seen that username_to_devices stamped on the same Device node."""
    device = IpToDevicesEnricher._to_device(
        {
            "DeviceName": "SRV-PROXY01",
            "contacts": 3,
            "first_seen": "",
            "last_seen": None,
            "ports": [],
            "protocols": [],
            "accounts": [],
        }
    )
    assert device is not None
    assert device.device_id == "srv-proxy01"  # lowercase MERGE key
    absent = {"first_seen", "last_seen", "xdr_remote_ports", "xdr_protocols",
              "xdr_initiating_accounts"}
    assert not (device.model_fields_set & absent)

    # blank DeviceName rows are skipped, not turned into bogus nodes
    assert IpToDevicesEnricher._to_device({"DeviceName": "  ", "contacts": 1}) is None


def test_ports_sorted_numerically():
    device = IpToDevicesEnricher._to_device(
        {"DeviceName": "pc01", "contacts": 5, "ports": [8080, 80, 443]}
    )
    assert device.xdr_remote_ports == "80, 443, 8080"


# ---------------------------------------------------------------------------
# Full execute() through the production wiring (registry-style construction:
# vault + params, no params_schema argument) — this is what caught the
# params_schema-not-injected bug in the first enricher.
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_execute_resolves_vault_secrets_and_writes_graph(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_devices.MsXdrClient", fake)
    graph = MagicMock()
    # Exactly how tasks/enricher.py constructs it: vault + raw params,
    # NO params_schema.
    enricher = IpToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={"days": "14"},
        graph_service=graph,
    )

    results = await enricher.execute([Ip(address="203.0.113.7")])

    assert len(results) == 2
    assert fake.queries[0].startswith("DeviceNetworkEvents")
    assert '"203.0.113.7"' in fake.queries[0]  # inline in~ target list
    assert "ago(14d)" in fake.queries[0]  # params survive async_init
    assert fake.creds == ("tenant", "client", "secret")
    assert graph.create_relationship.call_count == 2
    assert all(
        e.kwargs["rel_label"] == "CONTACTED"
        for e in graph.create_relationship.call_args_list
    )
    assert graph.flush.called
