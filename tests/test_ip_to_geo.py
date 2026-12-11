from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.ip.to_geo import IpToGeoEnricher
from flowsint_types.ip import Ip

SAMPLE_ROW = {
    "events": 1234,
    "countries": ["CH"],
    "cities": ["Zurich"],
    "isps": ["Some ISP"],
}


class FakeClient:
    """Stands in for MsXdrClient; records queries, replays a canned summary."""

    def __init__(self, rows=None, error=None):
        self.rows = rows if rows is not None else [SAMPLE_ROW]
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
        return self.rows


class FakeVault:
    def get_secret(self, key):
        return {
            "XDR_TENANT_ID": "tenant",
            "XDR_CLIENT_ID": "client",
            "XDR_CLIENT_SECRET": "secret",
        }.get(key)


def make_enricher(graph=None, **params):
    return IpToGeoEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params=params,
        graph_service=graph or MagicMock(),
    )


def _postprocess_with(ip, row):
    """Run postprocess for one IP with a canned summary row; return the
    node object(s) written and the graph messages logged."""
    graph = MagicMock()
    enricher = make_enricher(graph=graph)
    enricher._geo = {ip.address: row}
    enricher.postprocess([], [ip])
    created = [
        c.kwargs["node_obj"]
        for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    return created, logged


# ---------------------------------------------------------------------------
# Registry + metadata
# ---------------------------------------------------------------------------
def test_enricher_is_registered():
    enricher = ENRICHER_REGISTRY.get_enricher("ip_to_geo", "s", "s")
    assert enricher.name() == "ip_to_geo"


def test_metadata():
    assert IpToGeoEnricher.category() == "Ip"
    assert IpToGeoEnricher.key() == "address"
    assert IpToGeoEnricher.input_schema()["type"] == "Ip"
    # back-fill enricher: output type is the input type
    assert IpToGeoEnricher.output_schema()["type"] == "Ip"


def test_params_schema_has_no_vault_fields():
    schema = IpToGeoEnricher.get_params_schema()
    assert {p["name"] for p in schema} == {"days"}
    assert all(p["type"] != "vaultSecret" for p in schema)


# ---------------------------------------------------------------------------
# scan() — client mocked, no network
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_scan_queries_canonicalized_target(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_geo.MsXdrClient", fake)
    enricher = make_enricher(days="14")

    results = await enricher.scan([Ip.model_construct(address="2001:0DB8::1")])

    # exact live-probed template shape; IPv6 canonicalized (case-sensitive ==)
    assert fake.queries[0].startswith('let target = "2001:db8::1";')
    assert "CloudAppEvents" in fake.queries[0]
    assert "ago(14d)" in fake.queries[0]
    assert "| where IPAddress == target" in fake.queries[0]
    # there is no ClientIP column in this tenant's schema
    assert "ClientIP" not in fake.queries[0]
    assert len(results) == 1
    assert results[0].country == "CH"
    assert fake.creds == ("tenant", "client", "secret")


@pytest.mark.asyncio
async def test_zero_hits_store_empty_row_not_none(monkeypatch):
    """{} = validated negative; None would be misread as FAILED downstream."""
    fake = FakeClient(rows=[])
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_geo.MsXdrClient", fake)
    enricher = make_enricher()
    results = await enricher.scan([Ip(address="203.0.113.7")])
    assert results == []
    assert enricher._geo["203.0.113.7"] == {}


@pytest.mark.asyncio
async def test_failed_query_stays_none(monkeypatch):
    from flowsint_enrichers.custom.xdr.client import XdrError

    fake = FakeClient(error=XdrError("boom"))
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_geo.MsXdrClient", fake)
    enricher = make_enricher()
    results = await enricher.scan([Ip(address="203.0.113.7")])
    assert results == []
    assert enricher._geo["203.0.113.7"] is None


@pytest.mark.asyncio
async def test_missing_vault_keys_fail_before_any_http_call(monkeypatch):
    class EmptyVault:
        def get_secret(self, key):
            return None

    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_geo.MsXdrClient", fake)
    enricher = IpToGeoEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=EmptyVault(),
        params={},
        graph_service=MagicMock(),
    )
    results = await enricher.scan([Ip(address="203.0.113.7")])
    assert results == []
    assert fake.constructions == 0
    assert enricher._geo["203.0.113.7"] is None


@pytest.mark.asyncio
async def test_days_is_bounded(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_geo.MsXdrClient", fake)
    enricher = make_enricher(days="999")
    await enricher.scan([Ip(address="203.0.113.7"), Ip(address="198.51.100.9")])
    assert "ago(30d)" in fake.queries[0]  # upper clamp (retention)

    fake2 = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_geo.MsXdrClient", fake2)
    await make_enricher(days="0").scan([Ip(address="203.0.113.7")])
    assert "ago(1d)" in fake2.queries[0]  # lower clamp


@pytest.mark.asyncio
async def test_failed_queries_stay_throttled(monkeypatch):
    """Failed queries still consume tenant hunting quota — the throttle must
    not be skipped on the error path (sibling contract)."""
    import flowsint_enrichers.custom.ip.to_geo as mod
    from flowsint_enrichers.custom.xdr.client import XdrError

    sleeps = []
    monkeypatch.setattr(mod, "time", SimpleNamespace(sleep=sleeps.append))
    fake = FakeClient(error=XdrError("boom"))
    monkeypatch.setattr(mod, "MsXdrClient", fake)
    await make_enricher().scan([Ip(address="1.1.1.1"), Ip(address="2.2.2.2")])
    assert len(fake.queries) == 2
    assert sleeps == [mod.MIN_QUERY_INTERVAL_SECONDS]  # one sleep between the two


# ---------------------------------------------------------------------------
# Stamping rules (the whole point of this enricher)
# ---------------------------------------------------------------------------
def test_unambiguous_geo_is_back_filled():
    created, logged = _postprocess_with(Ip(address="203.0.113.7"), SAMPLE_ROW)
    assert len(created) == 1
    stamped = created[0]
    assert (stamped.country, stamped.city, stamped.isp) == ("CH", "Zurich", "Some ISP")
    assert stamped.nodeLabel == "203.0.113.7"  # identity preserved
    assert any("country=CH" in m for m in logged)


def test_existing_values_are_never_overwritten():
    created, logged = _postprocess_with(Ip(address="203.0.113.7", country="DE"), SAMPLE_ROW)
    assert created[0].country == "DE"
    assert created[0].city == "Zurich"  # empty fields still filled
    assert any("city=Zurich" in m for m in logged)
    # honesty: the contradiction is surfaced, not silently swallowed
    assert any("country: telemetry CH vs node DE (not overwritten)" in m for m in logged)


def test_matching_geo_says_confirms():
    ip = Ip(address="203.0.113.7", country="CH", city="Zurich", isp="Some ISP")
    created, logged = _postprocess_with(ip, SAMPLE_ROW)
    assert (created[0].country, created[0].city, created[0].isp) == ("CH", "Zurich", "Some ISP")
    assert any("telemetry confirms it" in m for m in logged)


def test_events_without_geo_columns_stay_open():
    row = {"events": 42, "countries": [], "cities": [], "isps": []}
    created, logged = _postprocess_with(Ip(address="203.0.113.7"), row)
    assert created[0].country is None
    assert any("no geo data in telemetry" in m for m in logged)
    assert not any("confirms" in m for m in logged)


def test_extra_properties_survive_the_stamp_round_trip():
    """_stamped rebuilds the Ip via model_dump — evidence props other
    enrichers stamped (and manual notes) must not be silently lost."""
    ip = Ip.model_construct(address="203.0.113.7", note="handwritten", xdr_contact_count=7)
    created, _ = _postprocess_with(ip, SAMPLE_ROW)
    assert created[0].country == "CH"
    assert created[0].note == "handwritten"
    assert created[0].xdr_contact_count == 7


def test_mixed_telemetry_stamps_nothing_ambiguous():
    row = {"events": 500, "countries": ["CH", "DE"], "cities": ["Zurich"], "isps": []}
    created, logged = _postprocess_with(Ip(address="203.0.113.7"), row)
    assert created[0].country is None  # a country mix is not a location
    assert created[0].city == "Zurich"  # unambiguous city still stamps
    assert any("mixed countries=CH, DE" in m for m in logged)


def test_zero_hits_and_failure_never_stamp_and_stay_distinct():
    created, logged = _postprocess_with(Ip(address="198.51.100.9"), {})
    assert created[0].country is None
    assert any("No CloudAppEvents traffic" in m for m in logged)

    created, logged = _postprocess_with(Ip(address="203.0.113.7"), None)
    assert created[0].country is None
    assert any("FAILED" in m for m in logged)
    assert not any("No CloudAppEvents traffic" in m for m in logged)


# ---------------------------------------------------------------------------
# Full execute() through the production wiring
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_execute_end_to_end(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_geo.MsXdrClient", fake)
    graph = MagicMock()
    enricher = IpToGeoEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={"days": "14"},
        graph_service=graph,
    )

    results = await enricher.execute([Ip(address="203.0.113.7")])

    assert len(results) == 1
    assert "ago(14d)" in fake.queries[0]
    # back-fill writes the node, creates no edges
    assert graph.create_node_from_flowsint_type.called
    assert graph.create_relationship.call_count == 0
    assert graph.flush.called
