import re
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.ip.country_type import Country
from flowsint_enrichers.custom.ip.to_geo import IpToGeoEnricher
from flowsint_types.ip import Ip
from flowsint_types.registry import TYPE_REGISTRY

SAMPLE_ROW = {
    "events": 1234,
    "countries": ["CH"],
    "cities": ["Zurich"],
    "isps": ["Some ISP"],
}


class FakeClient:
    """Stands in for MsXdrClient; records queries, replays a canned summary.

    COMBINED queries (`by IPAddress`) get one row PER HITTING address: rows
    without an explicit IPAddress key have one injected from the query's
    inline quoted target list (first row -> first target, ...), emulating
    the summarize-by shape."""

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
        if "by IPAddress" in query:
            targets = re.findall(r'"([^"]+)"', query)
            rows = []
            for i, row in enumerate(self.rows):
                if row.get("IPAddress") is not None:
                    rows.append(row)
                elif i < len(targets):
                    rows.append({**row, "IPAddress": targets[i]})
            return rows
        return self.rows


class FakeVault:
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
    return IpToGeoEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params=params,
        graph_service=graph or MagicMock(),
    )


def _postprocess_with(ip, row, **params):
    """Run postprocess for one IP with a canned summary row; return the node
    objects written (GraphNode wrappers unwrapped to their model), the graph
    messages logged, and the relationship calls."""
    graph = MagicMock()
    enricher = make_enricher(graph=graph, **params)
    enricher._geo = {ip.address: row}
    enricher.postprocess([], [ip])
    created = [
        c.kwargs["node_obj"]
        for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    # Country nodes ride the GraphNode wrapper path (icon/color), unwrap them
    created += [
        c.args[0].nodeProperties
        for c in graph.create_node.call_args_list
        if getattr(c.args[0], "nodeType", "") == "country"
    ]
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    rels = [
        (c.kwargs["from_obj"], c.kwargs["to_obj"], c.kwargs["rel_label"])
        for c in graph.create_relationship.call_args_list
    ]
    return created, logged, rels


def _ips(created):
    return [c for c in created if isinstance(c, Ip)]


def _countries(created):
    return [c for c in created if isinstance(c, Country)]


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
    assert {p["name"] for p in schema} == {"days", "create_country_node"}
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

    # combined shape, live-probed template; IPv6 canonicalized (case-sensitive
    # == on the fallback, in~ + lowered row keys on the combined one). The
    # inline in~ list is load-bearing: a let/dynamic binding 400s this API.
    assert fake.queries[0].startswith("CloudAppEvents")
    assert "CloudAppEvents" in fake.queries[0]
    assert "ago(14d)" in fake.queries[0]
    assert '| where IPAddress in~ ("2001:db8::1")' in fake.queries[0]
    assert "by IPAddress" in fake.queries[0]
    assert "dynamic(" not in fake.queries[0]
    # there is no ClientIP column in this tenant's schema
    assert "ClientIP" not in fake.queries[0]
    assert len(results) == 1
    assert results[0].country == "CH"
    assert fake.creds == ("tenant", "client", "secret")


@pytest.mark.asyncio
async def test_combined_query_batches_all_selected_ips(monkeypatch):
    """N selected IPs = ONE hunting query (below the chunk size), canonicalized
    and deduped in the inline in~ list — the whole point of the combined
    shape. Duplicated inputs share one target yet each get stamped."""
    fake = FakeClient(rows=[
        {"IPAddress": "203.0.113.7", **SAMPLE_ROW},
        {"IPAddress": "198.51.100.9", **SAMPLE_ROW},
    ])
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_geo.MsXdrClient", fake)
    enricher = make_enricher()
    results = await enricher.scan(
        [
            Ip(address="203.0.113.7"),
            Ip(address="198.51.100.9"),
            Ip(address="203.0.113.7"),  # duplicate: one target, stamped twice
        ]
    )
    assert len(fake.queries) == 1
    assert 'IPAddress in~ ("198.51.100.9", "203.0.113.7")' in fake.queries[0]
    assert len(enricher._geo) == 2  # deduped by raw key
    assert len(results) == 3  # every input node still stamped


@pytest.mark.asyncio
async def test_case_variant_spellings_share_one_target_and_both_stamp(monkeypatch):
    """The trickiest part of the targets rework: two raw spellings of ONE
    canonical address = one query target, one row, BOTH raw keys stamped."""
    fake = FakeClient(rows=[{"IPAddress": "2001:db8::1", **SAMPLE_ROW}])
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_geo.MsXdrClient", fake)
    enricher = make_enricher()
    results = await enricher.scan([Ip(address="2001:0DB8::1"), Ip(address="2001:db8::1")])
    assert len(fake.queries) == 1
    assert '"2001:db8::1"' in fake.queries[0] and "0DB8" not in fake.queries[0]
    assert enricher._geo["2001:0DB8::1"]["events"] == 1234
    assert enricher._geo["2001:db8::1"]["events"] == 1234
    assert len(results) == 2


@pytest.mark.asyncio
async def test_invalid_and_empty_inputs_never_reach_a_query(monkeypatch):
    """Non-IP inputs are FAILED without any query (nothing queryable), and an
    all-invalid or empty selection issues ZERO hunting calls."""
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_geo.MsXdrClient", fake)
    enricher = make_enricher()
    results = await enricher.scan([Ip.model_construct(address="not-an-ip"),
                                   Ip.model_construct(address="")])
    assert fake.queries == []
    assert enricher._geo["not-an-ip"] is None
    assert enricher._geo[""] is None
    assert results == []
    assert await make_enricher().scan([]) == []
    assert fake.queries == []  # still zero calls


@pytest.mark.asyncio
async def test_chunking_splits_into_multiple_combined_queries(monkeypatch):
    """Above the chunk size the selection splits into ceil(N/chunk) queries."""
    import flowsint_enrichers.custom.ip.to_geo as mod

    assert mod.MAX_IPS_PER_QUERY == 50  # the README's "chunk of 50"
    monkeypatch.setattr(mod, "MAX_IPS_PER_QUERY", 2)
    fake = FakeClient(rows=[])
    monkeypatch.setattr(mod, "MsXdrClient", fake)
    ips = [Ip(address=f"10.0.0.{i}") for i in range(5)]
    await make_enricher().scan(ips)
    assert len(fake.queries) == 3  # 2 + 2 + 1
    assert all("by IPAddress" in q for q in fake.queries)


@pytest.mark.asyncio
async def test_batch_row_without_address_is_validated_negative(monkeypatch):
    """A queried address ABSENT from the summarize rows = validated negative
    ({}), the queried one with a row = stamped."""
    fake = FakeClient(rows=[{"IPAddress": "1.1.1.1", **SAMPLE_ROW}])
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_geo.MsXdrClient", fake)
    enricher = make_enricher()
    results = await enricher.scan([Ip(address="1.1.1.1"), Ip(address="2.2.2.2")])
    assert enricher._geo["1.1.1.1"]["events"] == 1234
    assert enricher._geo["2.2.2.2"] == {}
    assert len(results) == 1


@pytest.mark.asyncio
async def test_failed_chunk_falls_back_to_per_address_queries(monkeypatch):
    """One transport failure must not condemn a whole chunk: the chunk query
    fails, each address is re-queried in the original per-IP shape, and the
    per-IP FAILED-vs-negative gate survives."""
    from flowsint_enrichers.custom.xdr.client import XdrError

    class BatchFailsOnly(FakeClient):
        def hunting_query(self, query):
            if "by IPAddress" in query:
                self.queries.append(query)
                raise XdrError("boom")  # only the combined query fails
            return super().hunting_query(query)

    fake = BatchFailsOnly()
    monkeypatch.setattr("flowsint_enrichers.custom.ip.to_geo.MsXdrClient", fake)
    enricher = make_enricher()
    results = await enricher.scan([Ip(address="1.1.1.1"), Ip(address="2.2.2.2")])
    assert len(fake.queries) == 3  # 1 combined + 2 fallback singles
    assert all(q["events"] == 1234 for q in enricher._geo.values())
    assert len(results) == 2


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
    assert len(fake.queries) == 2  # combined attempt + per-address fallback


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
    not be skipped on the error path (sibling contract). All-error run:
    1 combined + 2 fallback singles = 3 queries, 2 gaps."""
    import flowsint_enrichers.custom.ip.to_geo as mod
    import flowsint_enrichers.custom.xdr.batch as batch_module
    from flowsint_enrichers.custom.xdr.client import XdrError

    sleeps = []
    monkeypatch.setattr(batch_module, "time", SimpleNamespace(sleep=sleeps.append))
    fake = FakeClient(error=XdrError("boom"))
    monkeypatch.setattr(mod, "MsXdrClient", fake)
    await make_enricher().scan([Ip(address="1.1.1.1"), Ip(address="2.2.2.2")])
    assert len(fake.queries) == 3
    assert sleeps == [batch_module.MIN_QUERY_INTERVAL_SECONDS] * 2  # gap before queries 2+3


# ---------------------------------------------------------------------------
# Stamping rules (the whole point of this enricher)
# ---------------------------------------------------------------------------
def test_unambiguous_geo_is_back_filled():
    created, logged, _ = _postprocess_with(Ip(address="203.0.113.7"), SAMPLE_ROW)
    assert len(_ips(created)) == 1
    stamped = _ips(created)[0]
    assert (stamped.country, stamped.city, stamped.isp) == ("CH", "Zurich", "Some ISP")
    assert stamped.nodeLabel == "203.0.113.7"  # identity preserved
    assert any("country=CH" in m for m in logged)


def test_existing_values_are_never_overwritten():
    created, logged, _ = _postprocess_with(
        Ip(address="203.0.113.7", country="DE"), SAMPLE_ROW
    )
    assert _ips(created)[0].country == "DE"
    assert _ips(created)[0].city == "Zurich"  # empty fields still filled
    assert any("city=Zurich" in m for m in logged)
    # honesty: the contradiction is surfaced, not silently swallowed
    assert any("country: telemetry CH vs node DE (not overwritten)" in m for m in logged)


def test_matching_geo_says_confirms():
    ip = Ip(address="203.0.113.7", country="CH", city="Zurich", isp="Some ISP")
    created, logged, _ = _postprocess_with(ip, SAMPLE_ROW, create_country_node="false")
    stamped = _ips(created)[0]
    assert (stamped.country, stamped.city, stamped.isp) == ("CH", "Zurich", "Some ISP")
    assert any("telemetry confirms it" in m for m in logged)


def test_events_without_geo_columns_stay_open():
    row = {"events": 42, "countries": [], "cities": [], "isps": []}
    created, logged, rels = _postprocess_with(Ip(address="203.0.113.7"), row)
    assert _ips(created)[0].country is None
    assert any("no geo data in telemetry" in m for m in logged)
    assert not any("confirms" in m for m in logged)
    assert _countries(created) == [] and rels == []  # no evidence, no nodes


def test_extra_properties_survive_the_stamp_round_trip():
    """_stamped rebuilds the Ip via model_dump — evidence props other
    enrichers stamped (and manual notes) must not be silently lost."""
    ip = Ip.model_construct(address="203.0.113.7", note="handwritten", xdr_contact_count=7)
    created, _, _ = _postprocess_with(ip, SAMPLE_ROW)
    assert _ips(created)[0].country == "CH"
    assert _ips(created)[0].note == "handwritten"
    assert _ips(created)[0].xdr_contact_count == 7


def test_mixed_telemetry_stamps_nothing_ambiguous():
    row = {"events": 500, "countries": ["CH", "DE"], "cities": ["Zurich"], "isps": []}
    created, logged, _ = _postprocess_with(Ip(address="203.0.113.7"), row)
    assert _ips(created)[0].country is None  # a country mix is not a location
    assert _ips(created)[0].city == "Zurich"  # unambiguous city still stamps
    assert any("mixed countries=CH, DE" in m for m in logged)


def test_zero_hits_and_failure_never_stamp_and_stay_distinct():
    created, logged, rels = _postprocess_with(Ip(address="198.51.100.9"), {})
    assert _ips(created)[0].country is None
    assert any("No CloudAppEvents traffic" in m for m in logged)
    assert _countries(created) == [] and rels == []

    created, logged, rels = _postprocess_with(Ip(address="203.0.113.7"), None)
    assert _ips(created)[0].country is None
    assert any("FAILED" in m for m in logged)
    assert not any("No CloudAppEvents traffic" in m for m in logged)
    assert _countries(created) == [] and rels == []


# ---------------------------------------------------------------------------
# Country node mode (launch toggle, default ON)
# ---------------------------------------------------------------------------
def test_country_type_is_registered():
    assert TYPE_REGISTRY.get("Country") is Country
    assert TYPE_REGISTRY.get_lowercase("country") is Country


def test_country_node_and_edge_by_default():
    created, logged, rels = _postprocess_with(Ip(address="203.0.113.7"), SAMPLE_ROW)
    countries = _countries(created)
    assert [c.country_code for c in countries] == ["CH"]
    assert countries[0].name == "Switzerland"  # derived from the canonical table
    # approximate centroid from the same table (country center, not an obs)
    assert (countries[0].latitude, countries[0].longitude) == (46.818188, 8.227512)
    assert countries[0].nodeLabel == "Switzerland (CH)"  # the MERGE key
    assert len(rels) == 1
    from_obj, to_obj, rel_label = rels[0]
    assert isinstance(from_obj, Ip) and from_obj.nodeLabel == "203.0.113.7"
    assert isinstance(to_obj, Country) and to_obj.country_code == "CH"
    assert rel_label == "GEOLOCATED_IN"
    assert any("created country node CH + GEOLOCATED_IN" in m for m in logged)


def test_country_table_matches_generated_source():
    """The table is GENERATED from the DSPL canonical CSV — pin its shape so a
    hand edit or truncated paste is caught (regeneration procedure in the
    country_type.py comment)."""
    from flowsint_enrichers.custom.ip.country_type import COUNTRY_DATA

    assert len(COUNTRY_DATA) == 245
    assert COUNTRY_DATA["CH"] == ("Switzerland", 46.818188, 8.227512)
    assert COUNTRY_DATA["UM"] == ("U.S. Minor Outlying Islands", None, None)


def test_telemetry_alias_resolves_display_but_keeps_the_code():
    """UK is not ISO: display data comes from the GB entry, but the node
    records the code the telemetry actually said and stays distinct from GB."""
    row = {"events": 7, "countries": ["UK"], "cities": [], "isps": []}
    created, logged, rels = _postprocess_with(Ip(address="203.0.113.7"), row)
    country = _countries(created)[0]
    assert country.country_code == "UK"
    assert country.name == "United Kingdom"
    assert (country.latitude, country.longitude) == (55.378051, -3.435973)  # GB centroid
    assert country.nodeLabel == "United Kingdom (UK)"
    assert len(rels) == 1
    assert not any("unrecognized" in m for m in logged)  # alias-resolved, not flagged


def test_country_node_color_survives_remerge():
    """`SET n += props` writes nodeColor — a manually-set color is read back
    and preserved (CVE-twin behavior); a graph-read failure degrades to None,
    never to a failed scan."""
    from types import SimpleNamespace

    graph = MagicMock()
    graph.get_sketch_graph.return_value = SimpleNamespace(
        nodes=[
            SimpleNamespace(
                nodeType="country", nodeLabel="Switzerland (CH)", nodeColor="#ff0000"
            )
        ]
    )
    enricher = make_enricher(graph=graph)
    ip = Ip(address="203.0.113.7")
    enricher._geo = {ip.address: SAMPLE_ROW}
    enricher.postprocess([], [ip])
    assert graph.create_node.call_args_list[0].args[0].nodeColor == "#ff0000"

    graph2 = MagicMock()
    graph2.get_sketch_graph.side_effect = RuntimeError("neo4j down")
    enricher2 = make_enricher(graph=graph2)
    enricher2._geo = {ip.address: SAMPLE_ROW}
    enricher2.postprocess([], [ip])  # must not raise
    assert graph2.create_node.call_args_list[0].args[0].nodeColor is None


def test_multiple_unknown_codes_joined_in_one_message():
    row = {"events": 9, "countries": ["CH", "XYZ", "Q1"], "cities": [], "isps": []}
    created, logged, rels = _postprocess_with(Ip(address="203.0.113.7"), row)
    assert [c.country_code for c in _countries(created)] == ["CH", "Q1", "XYZ"]
    assert len(rels) == 3
    assert any(
        "created country nodes CH, Q1, XYZ + GEOLOCATED_IN; "
        "unrecognized country code(s): Q1, XYZ" in m
        for m in logged
    )


def test_country_node_carries_mappin_icon():
    """Enricher-written nodes need nodeIcon explicitly — the renderer's
    TYPE_TO_ICON fallback never learned 'country' (FileQuestion otherwise)."""
    graph = MagicMock()
    enricher = make_enricher(graph=graph)
    ip = Ip(address="203.0.113.7")
    enricher._geo = {ip.address: SAMPLE_ROW}
    enricher.postprocess([], [ip])
    wrapped = [c.args[0] for c in graph.create_node.call_args_list]
    assert len(wrapped) == 1
    assert wrapped[0].nodeType == "country"
    assert wrapped[0].nodeIcon == "MapPin"
    assert wrapped[0].nodeLabel == "Switzerland (CH)"


def test_country_toggle_off_keeps_stamping():
    created, logged, rels = _postprocess_with(
        Ip(address="203.0.113.7"), SAMPLE_ROW, create_country_node="false"
    )
    assert _countries(created) == []
    assert rels == []
    assert _ips(created)[0].country == "CH"  # field stamping unaffected
    assert not any("country node" in m for m in logged)


def test_mixed_countries_create_one_node_each():
    row = {"events": 500, "countries": ["CH", "DE"], "cities": ["Zurich"], "isps": []}
    created, logged, rels = _postprocess_with(Ip(address="203.0.113.7"), row)
    assert [c.country_code for c in _countries(created)] == ["CH", "DE"]
    assert [r[2] for r in rels] == ["GEOLOCATED_IN", "GEOLOCATED_IN"]
    assert _ips(created)[0].country is None  # field stamping stays strict
    assert any("created country nodes CH, DE + GEOLOCATED_IN" in m for m in logged)


def test_country_codes_canonicalized_and_deduped():
    row = {"events": 10, "countries": ["ch", "CH", " de "], "cities": [], "isps": []}
    created, _, rels = _postprocess_with(Ip(address="203.0.113.7"), row)
    assert [c.country_code for c in _countries(created)] == ["CH", "DE"]
    assert [c.nodeLabel for c in _countries(created)] == [
        "Switzerland (CH)",
        "Germany (DE)",
    ]
    assert len(rels) == 2


def test_unrecognized_country_code_flagged_not_dropped():
    row = {"events": 5, "countries": ["XYZ"], "cities": [], "isps": []}
    created, logged, rels = _postprocess_with(Ip(address="203.0.113.7"), row)
    country = _countries(created)[0]
    assert country.country_code == "XYZ"  # records what telemetry said
    assert country.name is None  # no display data to invent
    assert country.latitude is None and country.longitude is None
    assert country.nodeLabel == "XYZ"  # code-only label fallback
    assert len(rels) == 1
    assert any("unrecognized country code(s): XYZ" in m for m in logged)


def test_confirms_message_survives_country_mode():
    ip = Ip(address="203.0.113.7", country="CH", city="Zurich", isp="Some ISP")
    _, logged, rels = _postprocess_with(ip, SAMPLE_ROW)
    assert any(
        "telemetry confirms it — created country node CH" in m for m in logged
    )
    assert len(rels) == 1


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
    # back-fill writes the IP node; default country mode adds one Country
    # node (GraphNode wrapper path, for the icon) and one GEOLOCATED_IN edge
    assert graph.create_node_from_flowsint_type.call_count == 1
    assert graph.create_node.call_count == 1
    assert graph.create_relationship.call_count == 1
    assert graph.flush.called
