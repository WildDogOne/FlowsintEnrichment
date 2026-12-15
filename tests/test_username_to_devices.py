import re
from unittest.mock import MagicMock

import pytest

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.username.to_devices import UsernameToDevicesEnricher
from flowsint_types.device import Device
from flowsint_types.username import Username

SAMPLE_ROWS = [
    {
        "DeviceName": "PC01.corp.example",
        "logons": 42,
        "first_logon": "2026-11-12T08:00:00Z",
        "last_logon": "2026-12-09T17:30:00Z",
        "logon_types": ["Interactive", "Network"],
    },
    {
        "DeviceName": "srv-backup01",
        "logons": 7,
        "first_logon": "2026-11-20T02:00:00Z",
        "last_logon": "2026-11-25T02:00:00Z",
        "logon_types": ["Service"],
    },
]


class FakeClient:
    """Stands in for MsXdrClient; records queries, replays canned rows.

    COMBINED queries (`partition by acct`) get an acct key injected from
    the query's inline in~ target list (repeating the last target),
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
        if "partition by acct" in query:
            listed = re.search(r"in~ \(([^)]*)\)", query)
            names = (
                [t.strip().strip('"') for t in listed.group(1).split(",")]
                if listed
                else []
            )
            return [
                row if row.get("acct") is not None
                else {**row, "acct": names[min(i, len(names) - 1)] if names else ""}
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
    return UsernameToDevicesEnricher(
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
    enricher = ENRICHER_REGISTRY.get_enricher("username_to_devices", "s", "s")
    assert enricher.name() == "username_to_devices"


def test_metadata():
    assert UsernameToDevicesEnricher.category() == "Username"
    assert UsernameToDevicesEnricher.key() == "value"
    assert UsernameToDevicesEnricher.input_schema()["type"] == "Username"
    assert UsernameToDevicesEnricher.output_schema()["type"] == "Device"


def test_params_schema_has_no_vault_fields():
    """Vault keys must NOT appear in the launch form (the UI would force a
    manual KeySelector selection on every run); they resolve by name instead."""
    schema = UsernameToDevicesEnricher.get_params_schema()
    assert {p["name"] for p in schema} == {"days", "max_devices", "logon_types"}
    assert all(p["type"] != "vaultSecret" for p in schema)


# ---------------------------------------------------------------------------
# Query building
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,bare",
    [
        ("svc-example", "svc-example"),
        (r"CORP\svc-example", "svc-example"),
        ("svc-example@corp.example", "svc-example"),
        (r"PC01\LocalAdmin", "LocalAdmin"),
    ],
)
def test_bare_username_extraction(raw, bare):
    assert UsernameToDevicesEnricher._bare_username(raw) == bare


def test_query_aggregates_and_matches_case_variants():
    query = UsernameToDevicesEnricher._build_query("Svc-Example", days=30, top=200, logon_filter="")
    assert 'let target = "svc-example";' in query
    assert "DeviceLogonEvents" in query
    assert "ago(30d)" in query
    # domain\\user and machine\\user variants — strcat, not `+` (KQL `+` is arithmetic)
    assert 'endswith strcat("\\\\", target)' in query
    # AccountUpn does not exist in the DeviceLogonEvents schema — must not appear.
    assert "AccountUpn" not in query
    assert "summarize logons=count()" in query
    assert "top 200 by logons desc" in query
    assert "by DeviceName" in query


def test_query_injects_logon_type_filter():
    from flowsint_enrichers.custom.username.to_devices import LOGON_TYPE_FILTERS

    query = UsernameToDevicesEnricher._build_query(
        "user", days=7, top=10, logon_filter=LOGON_TYPE_FILTERS["interactive"]
    )
    assert '| where LogonType == "Interactive"' in query


def test_query_escapes_injection():
    query = UsernameToDevicesEnricher._build_query('a"; | where x == "b', 30, 200, "")
    assert '\\"' in query  # quote escaped inside the literal


def test_combined_query_shape():
    """Live-probed combined shape (custom/xdr/batch.py): bare-account
    extraction via split(AccountName, '\\')[-1] (== the fallback's
    `== target or endswith "\\target"` semantics), inline in~ list, and the
    per-account device cap via `partition by acct`."""
    import flowsint_enrichers.custom.username.to_devices as mod

    assert mod.MAX_TARGETS_PER_QUERY == 50  # below the 64-partition cap
    query = mod.BATCH_QUERY_TEMPLATE.format(
        days=30, top=200, logon_filter="", targets='"asmith", "jsmith"'
    )
    assert query.startswith("DeviceLogonEvents")
    assert r"extend acct = tolower(tostring(split(AccountName, '\\')[-1]))" in query
    assert 'where acct in~ ("asmith", "jsmith")' in query
    assert "by acct, DeviceName" in query
    assert "partition by acct (top 200 by logons desc)" in query
    assert "dynamic(" not in query
    assert "AccountUpn" not in query


def test_combined_query_injects_logon_type_filter():
    from flowsint_enrichers.custom.username.to_devices import (
        BATCH_QUERY_TEMPLATE,
        LOGON_TYPE_FILTERS,
    )

    query = BATCH_QUERY_TEMPLATE.format(
        days=7, top=10, logon_filter=LOGON_TYPE_FILTERS["interactive"],
        targets='"jsmith"',
    )
    assert '| where LogonType == "Interactive"' in query
    # filter sits BEFORE the summarize — it restricts the aggregated rows
    assert query.index("Interactive") < query.index("summarize")


# ---------------------------------------------------------------------------
# scan() — client mocked, no network
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_scan_returns_devices_and_stores_rows(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_devices.MsXdrClient", fake
    )
    enricher = make_enricher()

    results = await enricher.scan([Username(value=r"CORP\svc-example")])

    assert len(results) == 2
    assert all(isinstance(d, Device) for d in results)
    # device_id normalized to lowercase (primary key / dedup).
    assert results[0].device_id == "pc01.corp.example"
    assert results[0].source == "Defender XDR"
    assert results[0].first_seen == "2026-11-12T08:00:00Z"
    assert results[0].logon_count == 42
    assert results[0].logon_types == "Interactive, Network"
    assert fake.queries and "svc-example" in fake.queries[0]


@pytest.mark.asyncio
async def test_scan_survives_client_error(monkeypatch):
    from flowsint_enrichers.custom.xdr.client import XdrError

    fake = FakeClient(error=XdrError("boom"))
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_devices.MsXdrClient", fake
    )
    enricher = make_enricher()

    results = await enricher.scan([Username(value="ghostuser")])
    assert results == []
    # None (failed query) must stay distinct from [] (genuine zero hits).
    assert enricher._logons["ghostuser"] is None


@pytest.mark.asyncio
async def test_combined_query_batches_accounts_and_keeps_negatives(monkeypatch):
    """Two accounts = ONE hunting query; rows attributed by acct key; an
    account absent from the rows is a validated negative ([])."""
    fake = FakeClient(rows=[{**SAMPLE_ROWS[0], "acct": "jsmith"}])
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_devices.MsXdrClient", fake
    )
    enricher = make_enricher()
    results = await enricher.scan(
        [Username(value=r"CORP\jsmith"), Username(value="ghostuser")]
    )
    assert len(fake.queries) == 1
    assert 'in~ ("ghostuser", "jsmith")' in fake.queries[0]
    assert len(results) == 1  # only jsmith's row
    assert len(enricher._logons[r"CORP\jsmith"]) == 1
    assert enricher._logons["ghostuser"] == []


@pytest.mark.asyncio
async def test_failed_chunk_falls_back_per_account(monkeypatch):
    """Combined query fails -> each bare account re-queried in the original
    per-account shape; the FAILED-vs-negative gate survives."""
    from flowsint_enrichers.custom.xdr.client import XdrError

    class BatchFailsOnly(FakeClient):
        def hunting_query(self, query):
            if "partition by acct" in query:
                self.queries.append(query)
                raise XdrError("boom")
            return super().hunting_query(query)

    fake = BatchFailsOnly()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_devices.MsXdrClient", fake
    )
    enricher = make_enricher()
    results = await enricher.scan(
        [Username(value="jsmith"), Username(value="asmith")]
    )
    assert len(fake.queries) == 3  # 1 combined + 2 fallback singles
    assert all(q.startswith("let target") for q in fake.queries[1:])
    assert len(results) == 4  # both accounts got the canned rows


def test_postprocess_distinguishes_failure_from_zero_hits():
    graph = MagicMock()
    enricher = UsernameToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={},
        graph_service=graph,
    )
    failed = Username(value="ghostuser")
    dormant = Username(value="dormant-user")
    enricher._logons = {failed.value: None, dormant.value: []}

    enricher.postprocess([], [failed, dormant])

    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("FAILED" in m and "ghostuser" in m for m in logged)
    assert any("No XDR logons" in m and "dormant-user" in m for m in logged)


# ---------------------------------------------------------------------------
# Full execute() through the production wiring (registry-style construction:
# vault + params, no params_schema argument) — this is what caught the
# params_schema-not-injected bug.
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_execute_resolves_vault_secrets_and_writes_graph(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_devices.MsXdrClient", fake
    )
    graph = MagicMock()
    # Exactly how tasks/enricher.py constructs it: vault + raw params,
    # NO params_schema.
    enricher = UsernameToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={"days": "14"},
        graph_service=graph,
    )

    results = await enricher.execute([Username(value=r"CORP\svc-example")])

    assert len(results) == 2
    assert fake.queries and "svc-example" in fake.queries[0]
    assert "ago(14d)" in fake.queries[0]  # vault-resolved params survive async_init
    # No XDR_* launch params: all three resolved from the vault by name.
    assert fake.creds == ("tenant", "client", "secret")
    assert graph.create_relationship.call_count == 2
    assert graph.flush.called


@pytest.mark.asyncio
async def test_missing_vault_key_fails_cleanly_before_any_http_call(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_devices.MsXdrClient", fake
    )
    graph = MagicMock()

    class PartialVault(FakeVault):
        def get_secret(self, key):
            if key == "XDR_CLIENT_SECRET":
                return None
            return super().get_secret(key)

    enricher = UsernameToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=PartialVault(),
        params={},
        graph_service=graph,
    )

    results = await enricher.execute([Username(value="svc-example")])

    assert results == []
    # No client construction, hence no token request either.
    assert fake.constructions == 0
    assert fake.queries == []
    # FAILED, not zero logons.
    assert enricher._logons["svc-example"] is None
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("Missing vault key(s): XDR_CLIENT_SECRET" in m for m in logged)
    assert any("FAILED" in m for m in logged)
    graph.create_relationship.assert_not_called()


@pytest.mark.asyncio
async def test_empty_string_vault_value_counts_as_missing(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_devices.MsXdrClient", fake
    )
    graph = MagicMock()

    class EmptyValueVault(FakeVault):
        def get_secret(self, key):
            return "" if key == "XDR_TENANT_ID" else super().get_secret(key)

    enricher = UsernameToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=EmptyValueVault(),
        params={},
        graph_service=graph,
    )

    results = await enricher.execute([Username(value="svc-example")])
    assert results == []
    assert fake.constructions == 0
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("Missing vault key(s): XDR_TENANT_ID" in m for m in logged)


@pytest.mark.asyncio
async def test_legacy_template_params_survive_and_vault_still_wins(monkeypatch):
    """Old saved templates may still carry XDR_* launch params; async_init
    must drop them silently (no ValidationError) and resolution must come
    from the vault."""
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_devices.MsXdrClient", fake
    )
    enricher = UsernameToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={"XDR_TENANT_ID": "stale-template-value"},
        graph_service=MagicMock(),
    )

    results = await enricher.execute([Username(value="svc-example")])
    assert len(results) == 2
    assert fake.creds == ("tenant", "client", "secret")  # vault, not the stale param


@pytest.mark.asyncio
async def test_scan_bounds_params(monkeypatch):
    fake = FakeClient(rows=[])
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_devices.MsXdrClient", fake
    )
    enricher = make_enricher(days="9999", max_devices="0")

    await enricher.scan([Username(value="u1")])
    query = fake.queries[0]
    assert "ago(30d)" in query  # capped at Defender retention
    assert "top 1 by logons desc" in query  # floor at 1


# ---------------------------------------------------------------------------
# postprocess() — graph service mocked
# ---------------------------------------------------------------------------
def test_postprocess_creates_nodes_and_logged_on_to_edges():
    graph = MagicMock()
    enricher = UsernameToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={},
        graph_service=graph,
    )
    username = Username(value=r"CORP\svc-example")
    enricher._logons = {username.value: SAMPLE_ROWS}

    enricher.postprocess([], [username])

    created = [call.kwargs["node_obj"] for call in graph.create_node_from_flowsint_type.call_args_list]
    assert any(isinstance(n, Username) for n in created)
    devices = [n for n in created if isinstance(n, Device)]
    assert {d.device_id for d in devices} == {"pc01.corp.example", "srv-backup01"}

    rel_calls = graph.create_relationship.call_args_list
    assert len(rel_calls) == 2
    for call in rel_calls:
        assert call.kwargs["rel_label"] == "LOGGED_ON_TO"
        assert isinstance(call.kwargs["from_obj"], Username)
        assert isinstance(call.kwargs["to_obj"], Device)


def test_postprocess_logs_negative_result():
    graph = MagicMock()
    enricher = UsernameToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={},
        graph_service=graph,
    )
    username = Username(value="dormant-user")  # dormant account, expected zero hits
    enricher._logons = {username.value: []}

    enricher.postprocess([], [username])

    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("No XDR logons" in m for m in logged)
