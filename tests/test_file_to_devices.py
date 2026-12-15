import re
from unittest.mock import MagicMock

import pytest

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.file.to_devices import FileToDevicesEnricher
from flowsint_types.device import Device
from flowsint_types.file import File

SAMPLE_ROWS = [
    {
        "DeviceName": "PC01.corp.example",
        "hits": 12,
        "first_seen": "2026-11-12T08:00:00Z",
        "last_seen": "2026-12-09T17:30:00Z",
        "names": ["evil.exe"],
        "folders": ["C:\\Temp"],
        "actions": ["FileCreated", "FileWritten"],
        "accounts": ["jsmith"],
        "sha1": ["da39a3ee5e6b4b0d3255bfef95601890afd80709"],
        "md5": ["d41d8cd98f00b204e9800998ecf8427e"],
        "sha256": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
    },
    {
        "DeviceName": "srv-mail01",
        "hits": 1,
        "first_seen": "2026-12-01T02:00:00Z",
        "last_seen": "2026-12-01T02:00:00Z",
        "names": [],
        "folders": [],
        "actions": [],
        "accounts": [],
        "sha1": [],
        "md5": [],
        "sha256": [],
    },
]


class FakeClient:
    """Stands in for MsXdrClient; records queries, replays canned rows.

    COMBINED queries (`partition by <column>`) get that column's key
    injected from the query's inline in~ target list (repeating the last
    target), emulating the summarize-by shape."""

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
        partitioned = re.search(r"partition by (\w+)", query)
        if partitioned:
            column = partitioned.group(1)
            listed = re.search(r"in~ \(([^)]*)\)", query)
            names = (
                [t.strip().strip('"') for t in listed.group(1).split(",")]
                if listed
                else []
            )
            return [
                row if row.get(column) is not None
                else {**row, column: names[min(i, len(names) - 1)] if names else ""}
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
    return FileToDevicesEnricher(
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
    enricher = ENRICHER_REGISTRY.get_enricher("file_to_devices", "s", "s")
    assert enricher.name() == "file_to_devices"


def test_metadata():
    assert FileToDevicesEnricher.category() == "File"
    assert FileToDevicesEnricher.key() == "filename"
    assert FileToDevicesEnricher.input_schema()["type"] == "File"
    assert FileToDevicesEnricher.output_schema()["type"] == "Device"


def test_params_schema_has_no_vault_fields():
    schema = FileToDevicesEnricher.get_params_schema()
    assert {p["name"] for p in schema} == {"days", "max_devices"}
    assert all(p["type"] != "vaultSecret" for p in schema)


# ---------------------------------------------------------------------------
# Match target: best hash wins, filename is the fallback
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "file_kwargs,column,mode,literal",
    [
        (
            {"filename": "evil.exe", "hash_sha256": "E3B0C44298FC1C14"},
            "SHA256",
            "sha256 hash",
            "e3b0c44298fc1c14",
        ),
        ({"filename": "evil.exe", "hash_sha1": "DA39A3EE"}, "SHA1", "sha1 hash", "da39a3ee"),
        ({"filename": "evil.exe", "hash_md5": "D41D8CD9"}, "MD5", "md5 hash", "d41d8cd9"),
        (
            {
                "filename": "evil.exe",
                "hash_md5": "d4",
                "hash_sha256": "e3",
            },
            "SHA256",
            "sha256 hash",
            "e3",
        ),
        ({"filename": "evil.exe"}, "FileName", "filename", "evil.exe"),
    ],
)
def test_match_target_prefers_best_hash(file_kwargs, column, mode, literal):
    col, value, m = FileToDevicesEnricher._match_target(File(**file_kwargs))
    assert (col, m) == (column, mode)
    assert value == literal  # hashes lowercased; =~ makes case moot anyway


def test_query_uses_case_insensitive_equals():
    query = FileToDevicesEnricher._build_query("SHA256", "e3b0", 30, 200)
    assert query.startswith('let target = "e3b0";')
    assert "| where SHA256 =~ target" in query
    assert " eq " not in query
    assert "ago(30d)" in query
    assert "top 200 by hits desc" in query


def test_combined_query_shape():
    """Live-probed combined shape (custom/xdr/batch.py): `in~` is
    case-insensitive like the fallback's `=~`, rows keyed by the match
    column, per-file device cap via `partition by <column>`."""
    import flowsint_enrichers.custom.file.to_devices as mod

    assert mod.MAX_TARGETS_PER_QUERY == 50  # below the 64-partition cap
    query = mod.BATCH_QUERY_TEMPLATE.format(
        column="SHA256", days=30, top=200, targets='"aaa", "bbb"'
    )
    assert '| where SHA256 in~ ("aaa", "bbb")' in query
    assert "by SHA256, DeviceName" in query
    assert "partition by SHA256 (top 200 by hits desc)" in query
    assert " eq " not in query
    assert "dynamic(" not in query


# ---------------------------------------------------------------------------
# scan() — client mocked, no network
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_scan_returns_devices_and_stores_rows(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.file.to_devices.MsXdrClient", fake)
    enricher = make_enricher()
    f = File(filename="evil.exe", hash_sha256="E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")

    results = await enricher.scan([f])

    assert len(results) == 2
    assert results[0].device_id == "pc01.corp.example"  # lowercase MERGE key
    assert results[0].xdr_file_hits == 12
    assert results[0].xdr_file_actions == "FileCreated, FileWritten"
    # row 2 carries no detail -> those fields omitted (no clobber on re-MERGE)
    assert not (results[1].model_fields_set & {"xdr_file_names", "xdr_file_paths",
                                               "xdr_file_actions", "xdr_file_accounts"})
    assert '"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"' in fake.queries[0]
    assert fake.creds == ("tenant", "client", "secret")


@pytest.mark.asyncio
async def test_filename_fallback_recorded_in_mode(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.file.to_devices.MsXdrClient", fake)
    enricher = make_enricher()
    await enricher.scan([File(filename="evil.exe")])
    assert '| where FileName in~ ("evil.exe")' in fake.queries[0]
    assert "partition by FileName" in fake.queries[0]
    assert enricher._mode["evil.exe"] == "filename"


@pytest.mark.asyncio
async def test_scan_survives_client_error(monkeypatch):
    from flowsint_enrichers.custom.xdr.client import XdrError

    fake = FakeClient(error=XdrError("boom"))
    monkeypatch.setattr("flowsint_enrichers.custom.file.to_devices.MsXdrClient", fake)
    enricher = make_enricher()
    results = await enricher.scan([File(filename="evil.exe", hash_md5="d41d8cd9")])
    assert results == []
    assert enricher._hits["evil.exe"] is None


@pytest.mark.asyncio
async def test_missing_vault_keys_fail_before_any_http_call(monkeypatch):
    class EmptyVault:
        def get_secret(self, key):
            return None

    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.file.to_devices.MsXdrClient", fake)
    enricher = FileToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=EmptyVault(),
        params={},
        graph_service=MagicMock(),
    )
    results = await enricher.scan([File(filename="evil.exe", hash_md5="d41d8cd9")])
    assert results == []
    assert fake.constructions == 0
    logged = [c.args[0] for c in enricher.graph_service.log_graph_message.call_args_list]
    assert any("FAILED" in m for m in logged)


# ---------------------------------------------------------------------------
# postprocess() — nodes, edges, negatives, hash back-fill
# ---------------------------------------------------------------------------
def _postprocess_with(f, rows):
    graph = MagicMock()
    enricher = make_enricher(graph=graph)
    enricher._hits = {f.filename: rows}
    enricher._mode = {f.filename: "sha256 hash" if f.hash_sha256 else "filename"}
    enricher.postprocess([], [f])
    created = [
        c.kwargs["node_obj"]
        for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    return graph, created, logged


def test_creates_nodes_and_observed_on_edges():
    f = File(filename="evil.exe", hash_sha256="e3b0c442")
    graph, created, logged = _postprocess_with(f, SAMPLE_ROWS)
    devices = [n for n in created if isinstance(n, Device)]
    files = [n for n in created if isinstance(n, File)]
    assert [d.device_id for d in devices] == ["pc01.corp.example", "srv-mail01"]
    assert len(files) == 1  # input file re-MERGEd once

    edges = [
        (c.kwargs["from_obj"], c.kwargs["to_obj"], c.kwargs["rel_label"])
        for c in graph.create_relationship.call_args_list
    ]
    assert len(edges) == 2
    for src, dst, label in edges:
        assert label == "OBSERVED_ON"
        assert isinstance(src, File) and isinstance(dst, Device)
    assert any("seen on pc01.corp.example 12 times" in m for m in logged)


def test_zero_hits_is_validated_negative_with_mode():
    f = File(filename="ghost.exe", hash_sha256="aaaaaaaa")
    _, _, logged = _postprocess_with(f, [])
    assert any("No XDR file hits" in m and "validated negative" in m and "sha256 hash" in m for m in logged)


def test_failed_query_reported_failed_not_negative():
    f = File(filename="ghost.exe", hash_sha256="aaaaaaaa")
    _, _, logged = _postprocess_with(f, None)
    assert any("FAILED" in m for m in logged)
    assert not any("validated negative" in m for m in logged)


def test_missing_hash_fields_back_filled_from_evidence():
    f = File(filename="evil.exe", hash_sha256="e3b0c442")
    _, created, _ = _postprocess_with(f, SAMPLE_ROWS)
    written = [n for n in created if isinstance(n, File)][0]
    assert written.hash_sha1 == "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    assert written.hash_md5 == "d41d8cd98f00b204e9800998ecf8427e"
    assert written.hash_sha256 == "e3b0c442"  # existing value never overwritten
    assert written.nodeLabel == "evil.exe"  # identity preserved


def test_ambiguous_hash_back_fill_skipped():
    rows = [
        {**SAMPLE_ROWS[0]},
        {**SAMPLE_ROWS[1], "md5": ["ffffffff"]},  # second, different md5
    ]
    f = File(filename="evil.exe", hash_sha256="e3b0c442")
    _, created, _ = _postprocess_with(f, rows)
    written = [n for n in created if isinstance(n, File)][0]
    assert written.hash_md5 is None  # two values -> nothing unambiguous to stamp


def test_filename_mode_never_back_fills_hashes():
    """make_set(col, 1) truncation can make a same-name-different-file hash
    look unambiguous — filename-fallback mode must not stamp hashes."""
    f = File(filename="svchost.exe")
    graph = MagicMock()
    enricher = make_enricher(graph=graph)
    enricher._hits = {f.filename: SAMPLE_ROWS}
    enricher._mode = {f.filename: "filename"}
    enricher.postprocess([], [f])
    written = [
        c.kwargs["node_obj"]
        for c in graph.create_node_from_flowsint_type.call_args_list
        if isinstance(c.kwargs["node_obj"], File)
    ]
    assert len(written) == 1
    assert written[0].hash_sha256 is None
    assert written[0].hash_sha1 is None


@pytest.mark.asyncio
async def test_duplicate_filenames_queried_once(monkeypatch):
    """File primary == nodeLabel: two same-name nodes are one graph node;
    the second must not overwrite the first's rows/mode."""
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.file.to_devices.MsXdrClient", fake)
    enricher = make_enricher()
    results = await enricher.scan(
        [
            File(filename="evil.exe", hash_sha256="e3b0c442"),
            File(filename="evil.exe", hash_md5="d41d8cd9"),  # same node, dropped
        ]
    )
    assert len(fake.queries) == 1
    assert "e3b0c442" in fake.queries[0]  # first occurrence wins
    assert len(results) == 2


@pytest.mark.asyncio
async def test_mixed_match_columns_get_one_pass_each(monkeypatch):
    """One combined query can only filter ONE column: a SHA256 file and a
    filename-only file cost two combined passes, each partitioned by its
    own column — not one query per file."""
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.file.to_devices.MsXdrClient", fake)
    enricher = make_enricher()
    await enricher.scan(
        [
            File(filename="evil.exe", hash_sha256="e3b0c442"),
            File(filename="innocent.exe"),
            File(filename="other.exe", hash_sha256="aaaa1111"),
        ]
    )
    assert len(fake.queries) == 2
    sha_query = next(q for q in fake.queries if "partition by SHA256" in q)
    name_query = next(q for q in fake.queries if "partition by FileName" in q)
    assert '"aaaa1111"' in sha_query and '"e3b0c442"' in sha_query
    assert '"innocent.exe"' in name_query


# ---------------------------------------------------------------------------
# Full execute() through the production wiring
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_execute_end_to_end(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr("flowsint_enrichers.custom.file.to_devices.MsXdrClient", fake)
    graph = MagicMock()
    enricher = FileToDevicesEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={"days": "14"},
        graph_service=graph,
    )

    results = await enricher.execute([File(filename="evil.exe", hash_sha256="e3b0c442")])

    assert len(results) == 2
    assert "ago(14d)" in fake.queries[0]
    assert graph.create_relationship.call_count == 2
    assert all(
        e.kwargs["rel_label"] == "OBSERVED_ON"
        for e in graph.create_relationship.call_args_list
    )
    assert graph.flush.called
