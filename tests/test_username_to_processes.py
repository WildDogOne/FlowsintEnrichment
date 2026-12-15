import re
from unittest.mock import MagicMock

import pytest

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.username.to_processes import UsernameToProcessesEnricher
from flowsint_types.file import File
from flowsint_types.username import Username

SAMPLE_ROWS = [
    {
        "fname": "notepad.exe",
        "execs": 42,
        "first_seen": "2026-11-12T08:00:00Z",
        "last_seen": "2026-12-09T17:30:00Z",
        "folders": ["C:\\Windows\\System32"],
        "devices": ["PC01.corp.example", "PC02.corp.example"],
        "accounts": ["jsmith"],
        "sha256": ["aaaa"],
        "sha1": ["bbbb"],
        "md5": ["cccc"],
    },
    {
        "fname": "powershell.exe",
        "execs": 7,
        "first_seen": "2026-12-01T02:00:00Z",
        "last_seen": "2026-12-02T02:00:00Z",
        "folders": [],
        "devices": [],
        "accounts": [],
        # same binary name, two different versions on the fleet -> ambiguous
        "sha256": ["dddd", "eeee"],
        "sha1": [],
        "md5": [],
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
    return UsernameToProcessesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params=params,
        graph_service=graph or MagicMock(),
    )


# ---------------------------------------------------------------------------
# Registry + metadata
# ---------------------------------------------------------------------------
def test_enricher_is_registered():
    enricher = ENRICHER_REGISTRY.get_enricher("username_to_processes", "s", "s")
    assert enricher.name() == "username_to_processes"


def test_metadata():
    assert UsernameToProcessesEnricher.category() == "Username"
    assert UsernameToProcessesEnricher.key() == "value"
    assert UsernameToProcessesEnricher.input_schema()["type"] == "Username"
    # no Process type upstream -> processes are File nodes
    assert UsernameToProcessesEnricher.output_schema()["type"] == "File"


def test_params_schema_has_no_vault_fields():
    schema = UsernameToProcessesEnricher.get_params_schema()
    assert {p["name"] for p in schema} == {"days", "max_files"}
    assert all(p["type"] != "vaultSecret" for p in schema)


# ---------------------------------------------------------------------------
# Query building
# ---------------------------------------------------------------------------
def test_query_aggregates_by_lowercased_filename():
    query = UsernameToProcessesEnricher._build_query("Svc-Example", days=14, top=100)
    assert query.startswith('let target = "svc-example";')
    assert "DeviceProcessEvents" in query
    assert "ago(14d)" in query
    # executing account is AccountName — NOT InitiatingProcessAccountName
    # (that is the parent process's account)
    assert "tolower(AccountName) == target" in query
    assert "InitiatingProcessAccountName" not in query
    assert r'endswith strcat("\\\\", target)'.replace("\\\\", "\\") in query
    # computed column needs extend; by tolower(...) names the column badly
    assert "extend fname = tolower(FileName)" in query
    assert "where isnotempty(fname)" in query
    assert "by fname" in query
    assert "top 100 by execs desc" in query
    # ambiguity detection needs the cap at 2
    assert "make_set(SHA256, 2)" in query


def test_combined_query_shape():
    """Live-probed combined shape (custom/xdr/batch.py): bare-account
    extraction, inline in~ list, per-account process cap via
    `partition by acct`."""
    import flowsint_enrichers.custom.username.to_processes as mod

    assert mod.MAX_TARGETS_PER_QUERY == 50  # below the 64-partition cap
    query = mod.BATCH_QUERY_TEMPLATE.format(
        days=14, top=100, devcap=mod.DEVICES_SET_CAP, targets='"asmith", "jsmith"'
    )
    assert query.startswith("DeviceProcessEvents")
    assert r"extend acct = tolower(tostring(split(AccountName, '\\')[-1]))" in query
    assert 'where acct in~ ("asmith", "jsmith")' in query
    assert "by acct, fname" in query
    assert "partition by acct (top 100 by execs desc)" in query
    assert "dynamic(" not in query
    assert "InitiatingProcessAccountName" not in query


# ---------------------------------------------------------------------------
# scan() — client mocked, no network
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_scan_returns_process_file_nodes(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_processes.MsXdrClient", fake
    )
    enricher = make_enricher()

    results = await enricher.scan([Username(value=r"CORP\svc-example")])

    assert len(results) == 2
    assert all(isinstance(f, File) for f in results)
    assert results[0].filename == "notepad.exe"  # lowercase node identity
    assert results[0].first_seen == "2026-11-12T08:00:00Z"
    assert results[0].last_seen == "2026-12-09T17:30:00Z"
    assert results[0].path == "C:\\Windows\\System32"  # single folder -> path
    assert results[0].xdr_exec_folders == "C:\\Windows\\System32"
    assert results[0].xdr_exec_count == 42
    assert results[0].hash_sha256 == "aaaa"
    assert results[0].xdr_exec_devices == "PC01.corp.example, PC02.corp.example"
    assert results[0].xdr_account_variants == "jsmith"
    # ambiguous hashes (two versions, same name) -> nothing stamped
    assert results[1].hash_sha256 is None
    assert "hash_sha256" not in results[1].model_fields_set
    assert '"svc-example"' in fake.queries[0]
    assert fake.creds == ("tenant", "client", "secret")


@pytest.mark.asyncio
async def test_unextractable_username_not_reported_as_failed(monkeypatch):
    """No query was run — must not masquerade as 'query FAILED' either."""
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_processes.MsXdrClient", fake
    )
    graph = MagicMock()
    enricher = make_enricher(graph=graph)
    results = await enricher.scan([Username(value="   ")])
    assert results == []
    assert fake.queries == []
    enricher.postprocess([], [Username(value="   ")])
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("cannot extract an account name" in m for m in logged)
    assert not any("FAILED" in m for m in logged)


@pytest.mark.asyncio
async def test_scan_survives_client_error(monkeypatch):
    from flowsint_enrichers.custom.xdr.client import XdrError

    fake = FakeClient(error=XdrError("boom"))
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_processes.MsXdrClient", fake
    )
    enricher = make_enricher()
    results = await enricher.scan([Username(value="ghostuser")])
    assert results == []
    assert enricher._execs["ghostuser"] is None


@pytest.mark.asyncio
async def test_missing_vault_keys_fail_before_any_http_call(monkeypatch):
    class EmptyVault:
        def get_secret(self, key):
            return None

    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_processes.MsXdrClient", fake
    )
    enricher = UsernameToProcessesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=EmptyVault(),
        params={},
        graph_service=MagicMock(),
    )
    results = await enricher.scan([Username(value="svc-example")])
    assert results == []
    assert fake.constructions == 0
    logged = [
        c.args[0] for c in enricher.graph_service.log_graph_message.call_args_list
    ]
    assert any("FAILED" in m for m in logged)


@pytest.mark.asyncio
async def test_days_and_max_are_bounded(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_processes.MsXdrClient", fake
    )
    await make_enricher(days="999", max_files="0").scan([Username(value="u")])
    assert "ago(30d)" in fake.queries[0]
    assert "top 1 by execs desc" in fake.queries[0]


# ---------------------------------------------------------------------------
# postprocess() — nodes, edges, negatives
# ---------------------------------------------------------------------------
def _postprocess_with(username, rows):
    graph = MagicMock()
    enricher = make_enricher(graph=graph)
    enricher._execs = {username.value: rows}
    enricher.postprocess([], [username])
    created = [
        c.kwargs["node_obj"]
        for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    return graph, created, logged


def test_creates_nodes_and_executed_edges():
    user = Username(value="jsmith")
    graph, created, logged = _postprocess_with(user, SAMPLE_ROWS)
    files = [n for n in created if isinstance(n, File)]
    users = [n for n in created if isinstance(n, Username)]
    assert [f.filename for f in files] == ["notepad.exe", "powershell.exe"]
    assert len(users) == 1  # input re-MERGEd once

    edges = [
        (c.kwargs["from_obj"], c.kwargs["to_obj"], c.kwargs["rel_label"])
        for c in graph.create_relationship.call_args_list
    ]
    assert len(edges) == 2
    for src, dst, label in edges:
        assert label == "EXECUTED"
        assert isinstance(src, Username) and isinstance(dst, File)
    assert any("executed notepad.exe 42 times on 2 device(s)" in m for m in logged)


def test_zero_hits_validated_negative_vs_failure():
    dormant = Username(value="ghostuser")
    _, _, logged = _postprocess_with(dormant, [])
    assert any("No process executions" in m and "validated negative" in m for m in logged)

    failed = Username(value="brokenuser")
    _, _, logged = _postprocess_with(failed, None)
    assert any("FAILED" in m for m in logged)
    assert not any("validated negative" in m for m in logged)


# ---------------------------------------------------------------------------
# Full execute() through the production wiring
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_execute_end_to_end(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_processes.MsXdrClient", fake
    )
    graph = MagicMock()
    enricher = UsernameToProcessesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={"days": "14"},
        graph_service=graph,
    )

    results = await enricher.execute([Username(value="jsmith")])

    assert len(results) == 2
    assert "ago(14d)" in fake.queries[0]
    assert graph.create_relationship.call_count == 2
    assert all(
        e.kwargs["rel_label"] == "EXECUTED"
        for e in graph.create_relationship.call_args_list
    )
    assert graph.flush.called
