import re
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.device.to_users import DeviceToUsersEnricher
from flowsint_enrichers.custom.xdr.client import XdrError
from flowsint_types.device import Device
from flowsint_types.username import Username

SAMPLE_ROWS = [
    {
        "AccountName": "jsmith",
        "domains": ["CORP"],
        "logons": 120,
        "first_logon": "2026-11-11T10:40:52Z",
        "last_logon": "2026-12-10T18:45:57Z",
        "logon_types": ["Interactive"],
    },
    {
        "AccountName": "svc-backup",
        "domains": ["CORP.EXAMPLE"],
        "logons": 40,
        "first_logon": "2026-11-01T00:00:00Z",
        "last_logon": "2026-12-10T05:00:00Z",
        "logon_types": ["Service", "Interactive"],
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
    return DeviceToUsersEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params=params,
        graph_service=graph or MagicMock(),
    )


def make_device(device_id="PC01.corp.example"):
    return Device(device_id=device_id)


# ---------------------------------------------------------------------------
# Registry + metadata
# ---------------------------------------------------------------------------
def test_enricher_is_registered():
    enricher = ENRICHER_REGISTRY.get_enricher("device_to_users", "s", "s")
    assert enricher.name() == "device_to_users"


def test_metadata():
    assert DeviceToUsersEnricher.category() == "Device"
    assert DeviceToUsersEnricher.key() == "device_id"
    assert DeviceToUsersEnricher.input_schema()["type"] == "Device"
    assert DeviceToUsersEnricher.output_schema()["type"] == "Username"
    # what wires the enricher to `device` nodes in the UI/flow listing
    names = [e["name"] for e in ENRICHER_REGISTRY.list_by_input_type("device")]
    assert "device_to_users" in names


def test_params_schema_has_no_vault_fields():
    schema = DeviceToUsersEnricher.get_params_schema()
    assert {p["name"] for p in schema} == {"days", "max_users", "logon_types"}
    assert all(p["type"] != "vaultSecret" for p in schema)


# ---------------------------------------------------------------------------
# Query building (all assertions mirror what the live probe verified)
# ---------------------------------------------------------------------------
def test_query_shape_matches_live_probe():
    query = DeviceToUsersEnricher._build_query("PC01.Corp.Example", 30, 5, "")
    # lowercase target + tolower comparison (graph nodes store lowercase FQDNs)
    assert 'let target = "pc01.corp.example";' in query
    assert "tolower(DeviceName) == target" in query
    # short-hostname fallback (verified live)
    assert 'startswith strcat(target, ".")' in query
    assert "| where Timestamp > ago(30d)" in query
    assert "by AccountName" in query
    assert "| where isnotempty(AccountName)" in query
    assert "| top 5 by logons desc" in query
    # Graph hunting endpoint rejects word-form operators
    assert " eq " not in query


def test_combined_query_shape():
    """Live-probed combined shape (custom/xdr/batch.py): the fuzzy device
    matcher cannot be a plain `in~` list, so the filter is a superset
    (`dn in~` + first-label for short targets + `dn startswith target.`
    for dotted ones) and the partition key is BOUNDED via iif — partition
    by hard-caps at 64 keys, hence the smaller chunk of 25. TRUE device
    attribution happens in Python (_owners on the projected dn)."""
    import flowsint_enrichers.custom.device.to_users as mod

    assert mod.MAX_TARGETS_PER_QUERY == 25  # below the 64-partition cap
    query = mod.BATCH_QUERY_TEMPLATE.format(
        days=30,
        top=200,
        logon_filter="",
        targets='"pc01.corp.example", "srv01"',
        match=mod.DeviceToUsersEnricher._build_match(
            ["pc01.corp.example", "srv01"]
        ),
    )
    assert query.startswith("DeviceLogonEvents")
    assert 'dn in~ ("pc01.corp.example", "srv01")' in query
    assert 'split(dn, ".")[0] in~ ("srv01")' in query
    assert 'dn startswith "pc01.corp.example."' in query
    assert 'extend key = iif(dn in~ ("pc01.corp.example", "srv01"), dn, split(dn, ".")[0])' in query
    assert "by key, dn, AccountName" in query
    assert "partition by key (top 200 by logons desc)" in query
    assert " eq " not in query


def test_owners_attributes_fuzzy_rows():
    """A telemetry row belongs to EVERY selected device it matches — short
    host and FQDN of the same box both selected -> the row counts for both
    (exactly the fallback predicate `dn == t or dn.startswith(t + '.')`)."""
    targets = {"pc01": None, "pc01.corp.example": None, "other": None}
    row = {"dn": "pc01.corp.example"}
    assert DeviceToUsersEnricher._owners(row, targets) == [
        "pc01", "pc01.corp.example",
    ]
    assert DeviceToUsersEnricher._owners({"dn": "other"}, targets) == ["other"]
    assert DeviceToUsersEnricher._owners({}, targets) == []
    # 'pc01x' must NOT match short target 'pc01' (startswith needs the dot)
    assert DeviceToUsersEnricher._owners({"dn": "pc01x"}, targets) == []


@pytest.mark.asyncio
async def test_combined_query_batches_devices_and_keeps_negatives(monkeypatch):
    """Two devices = ONE hunting query; rows attributed by dn; a device
    absent from the rows is a validated negative ([])."""
    fake = FakeClient(rows=[{**SAMPLE_ROWS[0], "dn": "pc01.corp.example"}])
    monkeypatch.setattr(
        "flowsint_enrichers.custom.device.to_users.MsXdrClient", fake
    )
    enricher = make_enricher()
    results = await enricher.scan(
        [make_device("PC01.Corp.Example"), make_device("ghost01")]
    )
    assert len(fake.queries) == 1
    assert len(results) == 1  # only pc01's row
    # _logons keyed by the RAW device_id (postprocess() looks it up)
    assert len(enricher._logons["PC01.Corp.Example"]) == 1
    assert enricher._logons["ghost01"] == []


@pytest.mark.asyncio
async def test_case_variant_device_ids_share_rows(monkeypatch):
    """Two nodes whose ids differ only in case are ONE query target — BOTH
    raw ids must get the rows, never a false FAILED for the second."""
    fake = FakeClient(rows=[{**SAMPLE_ROWS[0], "dn": "pc01.corp.example"}])
    monkeypatch.setattr(
        "flowsint_enrichers.custom.device.to_users.MsXdrClient", fake
    )
    enricher = make_enricher()
    await enricher.scan(
        [make_device("PC01.Corp.Example"), make_device("pc01.corp.example")]
    )
    assert len(fake.queries) == 1
    assert enricher._logons["PC01.Corp.Example"] is not None
    assert (
        enricher._logons["PC01.Corp.Example"]
        == enricher._logons["pc01.corp.example"]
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
    monkeypatch.setattr(
        "flowsint_enrichers.custom.device.to_users.MsXdrClient", fake
    )
    enricher = make_enricher()
    results = await enricher.scan(
        [make_device("PC01.Corp.Example"), make_device("srv01")]
    )
    assert len(fake.queries) == 3  # 1 combined + 2 fallback singles
    assert all(q.startswith("let target") for q in fake.queries[1:])
    assert len(results) == 4  # both devices got the canned rows


def test_logon_type_filter_shared_with_forward_enricher():
    from flowsint_enrichers.custom.username.to_devices import LOGON_TYPE_FILTERS

    filt = LOGON_TYPE_FILTERS["interactive_remote"]
    query = DeviceToUsersEnricher._build_query("pc01", 7, 10, filt)
    assert '| where LogonType in ("Interactive", "RemoteInteractive")' in query


def test_query_escapes_injected_quotes():
    query = DeviceToUsersEnricher._build_query('pc01"; | drop', 30, 5, "")
    assert '\\"' in query
    assert query.count('let target = "') == 1


# ---------------------------------------------------------------------------
# scan() behavior
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_scan_resolves_creds_from_vault_only(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.device.to_users.MsXdrClient", fake
    )
    enricher = make_enricher()
    results = await enricher.execute([make_device("PC01.Corp.Example")])

    assert fake.constructions == 1
    assert fake.creds == ("tenant", "client", "secret")
    assert len(results) == 2
    assert all(isinstance(u, Username) for u in results)
    # lowercase-normalized device id reached the (combined) query
    assert 'dn in~ ("pc01.corp.example")' in fake.queries[0]


@pytest.mark.asyncio
async def test_missing_vault_keys_fail_without_http(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.device.to_users.MsXdrClient", fake
    )
    graph = MagicMock()

    class EmptyValueVault(FakeVault):
        def get_secret(self, key):
            return "" if key == "XDR_CLIENT_SECRET" else super().get_secret(key)

    enricher = DeviceToUsersEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=EmptyValueVault(),
        params={},
        graph_service=graph,
    )
    results = await enricher.execute([make_device()])

    assert results == []
    assert fake.constructions == 0  # no client, no token, no HTTP
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("Missing vault key(s): XDR_CLIENT_SECRET" in m for m in logged)
    assert any("FAILED" in m for m in logged)


@pytest.mark.asyncio
async def test_query_failure_distinct_from_zero_hits(monkeypatch):
    fake = FakeClient(error=XdrError("boom"))
    monkeypatch.setattr(
        "flowsint_enrichers.custom.device.to_users.MsXdrClient", fake
    )
    enricher = make_enricher()
    enricher._logons = {}
    await enricher.scan([make_device()])
    assert enricher._logons["PC01.corp.example"] is None

    fake_ok = FakeClient(rows=[])
    monkeypatch.setattr(
        "flowsint_enrichers.custom.device.to_users.MsXdrClient", fake_ok
    )
    enricher2 = make_enricher()
    enricher2._logons = {}
    await enricher2.scan([make_device()])
    assert enricher2._logons["PC01.corp.example"] == []


# ---------------------------------------------------------------------------
# postprocess(): nodes, edges, existing-node matching, failure semantics
# ---------------------------------------------------------------------------
def _postprocess_with(rows, existing_nodes=None):
    graph = MagicMock()
    graph.get_sketch_graph.return_value = SimpleNamespace(
        nodes=existing_nodes or []
    )
    enricher = make_enricher(graph=graph)
    device = make_device()
    enricher._logons = {device.device_id: rows}
    enricher.postprocess([], [device])
    return graph, device


def test_postprocess_creates_nodes_and_logged_on_to_edges():
    graph, device = _postprocess_with(SAMPLE_ROWS)

    created = [
        c.kwargs["node_obj"]
        for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    usernames = [n for n in created if isinstance(n, Username)]
    devices = [n for n in created if isinstance(n, Device)]
    assert len(usernames) == 2
    assert devices == [device]  # input device re-MERGEd

    # edge direction identical to username_to_devices: Username -> Device
    edges = [
        (c.kwargs["from_obj"], c.kwargs["to_obj"], c.kwargs["rel_label"])
        for c in graph.create_relationship.call_args_list
    ]
    assert len(edges) == 2
    assert all(isinstance(src, Username) for src, _, _ in edges)
    assert all(dst is device for _, dst, _ in edges)
    assert all(label == "LOGGED_ON_TO" for _, _, label in edges)

    jsmith = next(u for u in usernames if u.value == "jsmith")
    assert jsmith.source == "Defender XDR"
    assert jsmith.logon_count == 120
    assert jsmith.account_domains == "CORP"
    assert jsmith.last_seen == "2026-12-10T18:45:57Z"


def test_postprocess_reuses_existing_username_node_labels():
    """nodeLabel is the MERGE key: an existing 'user@corp.example' node must
    absorb XDR AccountName 'user', not spawn a second 'user' node."""
    existing = [
        SimpleNamespace(nodeType="username", nodeLabel="jsmith@corp.example"),
        SimpleNamespace(nodeType="ip", nodeLabel="10.0.0.1"),
    ]
    graph, _ = _postprocess_with(SAMPLE_ROWS, existing_nodes=existing)
    created = [
        c.kwargs["node_obj"]
        for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    usernames = [n for n in created if isinstance(n, Username)]
    assert {u.value for u in usernames} == {"jsmith@corp.example", "svc-backup"}


def test_postprocess_merges_case_variant_accounts():
    rows = [
        SAMPLE_ROWS[0],
        {**SAMPLE_ROWS[0], "AccountName": "JSmith", "logons": 30},
    ]
    graph, _ = _postprocess_with(rows)
    created = [
        c.kwargs["node_obj"]
        for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    usernames = [n for n in created if isinstance(n, Username)]
    assert len(usernames) == 1
    assert usernames[0].logon_count == 150  # 120 + 30 merged


def test_merge_accounts_merges_timestamps_and_survives_empty_ones():
    """Regression: the empty-stamp guard — two variants with empty
    first/last_logon must not raise (postprocess must not abort the batch)."""
    merged = DeviceToUsersEnricher._merge_accounts(
        [
            {**SAMPLE_ROWS[0], "first_logon": "2026-11-11T10:40:52Z", "last_logon": "2026-12-01T00:00:00Z"},
            {**SAMPLE_ROWS[0], "first_logon": "2026-10-05T08:00:00Z", "last_logon": "2026-12-10T23:00:00Z"},
            {**SAMPLE_ROWS[0], "first_logon": "", "last_logon": ""},
        ]
    )
    assert len(merged) == 1
    assert merged[0]["first_logon"] == "2026-10-05T08:00:00Z"  # min
    assert merged[0]["last_logon"] == "2026-12-10T23:00:00Z"  # max

    only_empty = DeviceToUsersEnricher._merge_accounts(
        [{**SAMPLE_ROWS[0], "first_logon": "", "last_logon": ""},
         {**SAMPLE_ROWS[0], "AccountName": "jsmith", "first_logon": "", "last_logon": ""}]
    )
    assert only_empty[0]["first_logon"] == ""
    assert only_empty[0]["last_logon"] == ""


def test_postprocess_survives_graph_read_failure():
    """Existing-node matching is best-effort — a read error must not fail the scan."""
    graph = MagicMock()
    graph.get_sketch_graph.side_effect = RuntimeError("neo4j hiccup")
    enricher = make_enricher(graph=graph)
    device = make_device()
    enricher._logons = {device.device_id: SAMPLE_ROWS}
    enricher.postprocess([], [device])

    created = [
        c.kwargs["node_obj"]
        for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    assert any(isinstance(n, Username) and n.value == "jsmith" for n in created)


def test_postprocess_distinguishes_failure_from_zero_hits():
    graph, device = _postprocess_with(None)
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("FAILED" in m and "PC01.corp.example" in m for m in logged)

    graph2, device2 = _postprocess_with([])
    logged2 = [c.args[0] for c in graph2.log_graph_message.call_args_list]
    assert any("No XDR logons" in m and "PC01.corp.example" in m for m in logged2)

    # no Username nodes, and the input device is re-MERGEd untouched
    for g in (graph, graph2):
        created = [
            c.kwargs["node_obj"]
            for c in g.create_node_from_flowsint_type.call_args_list
        ]
        assert all(isinstance(n, Device) for n in created)
        assert all(n.source is None for n in created)


def test_preprocess_accepts_launch_path_raw_dicts():
    """The launch route serializes nodes to plain dicts (model_dump)."""
    enricher = make_enricher()
    cleaned = enricher.preprocess(
        [{"device_id": "PC01.corp.example", "custom_user_field": "x"}]
    )
    assert len(cleaned) == 1
    assert cleaned[0].device_id == "PC01.corp.example"
    assert cleaned[0].custom_user_field == "x"
