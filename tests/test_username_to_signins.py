import re
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import flowsint_enrichers.custom.xdr.batch as batch_module

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.application.application_type import Application
from flowsint_enrichers.custom.useragent.useragent_type import UserAgent
from flowsint_enrichers.custom.username.to_signins import (
    CLOUDAPP_BATCH_QUERY_TEMPLATE,
    CLOUDAPP_QUERY_TEMPLATE,
    IDENTITY_BATCH_QUERY_TEMPLATE,
    IDENTITY_QUERY_TEMPLATE,
    UsernameToSigninsEnricher,
)
from flowsint_types.ip import Ip
from flowsint_types.username import Username

IDENTITY_ROWS = [
    {
        "IPAddress": "203.0.113.7",
        "Application": "Chrome - Windows",
        "failed": 0,
        "logons": 42,
        "first_seen": "2026-11-12T08:00:00Z",
        "last_seen": "2026-12-09T17:30:00Z",
        "reasons": [],
        "locations": ["Switzerland"],
        "isps": ["Some ISP"],
    },
    {
        "IPAddress": "198.51.100.9",
        "Application": "Chrome - Windows",
        "failed": 1,
        "logons": 5,
        "first_seen": "2026-12-01T02:00:00Z",
        "last_seen": "2026-12-01T02:05:00Z",
        "reasons": ["ErrorPasswordWrong"],
        "locations": [],
        "isps": [],
    },
    {
        # empty IPAddress occurs in real data — must not create a bogus node
        "IPAddress": "",
        "Application": "TeamsWeb",
        "failed": 0,
        "logons": 3,
        "first_seen": "2026-12-02T02:00:00Z",
        "last_seen": "2026-12-02T02:01:00Z",
        "reasons": [],
        # live-observed quirk: make_set over empty telemetry yields [''] —
        # the mapper must filter empty members and OMIT the field entirely
        "locations": [""],
        "isps": [""],
    },
]

AGENT_ROWS = [
    {
        "UserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120",
        "events": 300,
        "first_seen": "2026-11-12T08:00:00Z",
        "last_seen": "2026-12-09T17:30:00Z",
        "countries": ["CH"],
        "isps": ["Some ISP"],
        "ips": ["203.0.113.7"],
    },
]


class FakeClient:
    """Stands in for MsXdrClient: identity queries = identity rows, cloudapp
    queries = UA rows. COMBINED queries (`partition by acct`) get an `acct`
    key injected from the query's inline in~ target list, emulating the
    summarize-by shape."""

    def __init__(self, identity_rows=None, agent_rows=None, error=None):
        self.identity_rows = identity_rows if identity_rows is not None else IDENTITY_ROWS
        self.agent_rows = agent_rows if agent_rows is not None else AGENT_ROWS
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
        rows = self.identity_rows if "IdentityLogonEvents" in query else self.agent_rows
        if "partition by acct" in query:
            listed = re.search(r"in~ \(([^)]*)\)", query)
            names = (
                [t.strip().strip('"') for t in listed.group(1).split(",")]
                if listed
                else []
            )
            rows = [
                row if row.get("acct") is not None
                else {**row, "acct": names[min(i, len(names) - 1)] if names else "jsmith"}
                for i, row in enumerate(rows)
            ]
        return rows


class FakeVault:
    def get_secret(self, key):
        return {
            "XDR_TENANT_ID": "tenant",
            "XDR_CLIENT_ID": "client",
            "XDR_CLIENT_SECRET": "secret",
        }.get(key)


def make_enricher(graph=None, **params):
    return UsernameToSigninsEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params=params,
        graph_service=graph or MagicMock(),
    )


@pytest.fixture(autouse=True)
def throttle_sleeps(monkeypatch):
    """Combined passes are throttled in custom/xdr/batch.py — keep the suite
    fast; tests that care about throttling request this fixture and inspect
    the recorded sleep durations."""
    sleeps: list = []
    monkeypatch.setattr(batch_module, "time", SimpleNamespace(sleep=sleeps.append))
    return sleeps


# ---------------------------------------------------------------------------
# Code-defined types (the UserAgent/Application migration, Cve playbook)
# ---------------------------------------------------------------------------
def test_types_registered_with_expected_labels():
    # Neo4j label derives from the class name — must match the nodeType the
    # existing DB-typed nodes carry ("useragent"/"application").
    from flowsint_types.registry import TYPE_REGISTRY

    assert TYPE_REGISTRY.get("UserAgent") is UserAgent
    assert TYPE_REGISTRY.get("Application") is Application


def test_type_labels_and_verbatim_values():
    ua = UserAgent(user_agent="  Mozilla/5.0 (Windows) Firefox/121  ")
    assert ua.user_agent == "Mozilla/5.0 (Windows) Firefox/121"
    assert ua.nodeLabel == ua.user_agent  # verbatim apart from trim — no case fold

    app = Application(application=" Chrome - Windows ")
    assert app.application == "Chrome - Windows"
    assert app.nodeLabel == "Chrome - Windows"

    # too greedy to paste-detect
    assert UserAgent.detect("anything") is False
    assert Application.detect("Outlook") is False


# ---------------------------------------------------------------------------
# Registry + metadata
# ---------------------------------------------------------------------------
def test_enricher_is_registered():
    enricher = ENRICHER_REGISTRY.get_enricher("username_to_signins", "s", "s")
    assert enricher.name() == "username_to_signins"


def test_metadata():
    assert UsernameToSigninsEnricher.category() == "Username"
    assert UsernameToSigninsEnricher.key() == "value"
    assert UsernameToSigninsEnricher.input_schema()["type"] == "Username"


# ---------------------------------------------------------------------------
# Queries — exact live-probed shapes
# ---------------------------------------------------------------------------
def test_identity_query_shape():
    query = UsernameToSigninsEnricher._build(
        IDENTITY_QUERY_TEMPLATE, "JSmith", 14, 100
    )
    assert query.startswith('let target = "jsmith";')
    assert "IdentityLogonEvents" in query
    assert "tolower(AccountName) == target" in query
    # failures via FailureReason — this schema has no ResultType column
    assert "extend failed = isnotempty(FailureReason)" in query
    assert "ResultType" not in query
    assert "by IPAddress, Application, failed" in query
    assert "top 100 by logons desc" in query


def test_cloudapp_query_shape():
    query = UsernameToSigninsEnricher._build(
        CLOUDAPP_QUERY_TEMPLATE, "jsmith", 14, 50
    )
    assert 'let target = "jsmith";' in query
    # CloudAppEvents has no AccountName — AccountId (UPN) with exact or
    # user@domain matching (never matches user2@domain)
    assert "tolower(AccountId) == target" in query
    assert 'startswith strcat(target, "@")' in query
    assert "by UserAgent" in query
    assert "top 50 by events desc" in query


def test_combined_query_shapes():
    """The live-probed combined shapes: bare-account extraction columns,
    inline in~ list (a let/dynamic binding 400s), and the per-account
    `partition by acct` cap (window functions 400 on this endpoint)."""
    identity = IDENTITY_BATCH_QUERY_TEMPLATE.format(
        days=14, top=100, targets='"jsmith", "asmith"'
    )
    assert r"extend acct = tolower(tostring(split(AccountName, '\\')[-1]))" in identity
    assert 'where acct in~ ("jsmith", "asmith")' in identity
    assert "extend failed = isnotempty(FailureReason)" in identity
    assert "by acct, IPAddress, Application, failed" in identity
    assert "partition by acct (top 100 by logons desc)" in identity
    assert "dynamic(" not in identity

    cloudapp = CLOUDAPP_BATCH_QUERY_TEMPLATE.format(days=14, top=50, targets='"jsmith"')
    assert 'extend acct = tolower(tostring(split(AccountId, "@")[0]))' in cloudapp
    assert "by acct, UserAgent" in cloudapp
    assert "partition by acct (top 50 by events desc)" in cloudapp


# ---------------------------------------------------------------------------
# scan() — client mocked, no network
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_scan_returns_typed_mixed_objects(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_signins.MsXdrClient", fake
    )
    enricher = make_enricher()

    results = await enricher.scan([Username(value=r"CORP\jsmith")])

    assert len(fake.queries) == 2  # identity + cloudapp, per account
    assert fake.creds == ("tenant", "client", "secret")
    kinds = {type(r).__name__ for r in results}
    assert kinds == {"Ip", "Application", "UserAgent"}
    apps = [r for r in results if isinstance(r, Application)]
    assert apps[0].xdr_logon_count == 42
    assert apps[1].xdr_failure_reasons == "ErrorPasswordWrong"
    # fetched-but-previously-discarded columns now persist on the node
    assert apps[0].xdr_signin_locations == "Switzerland"
    assert apps[0].xdr_signin_isps == "Some ISP"
    assert not (apps[1].model_fields_set & {"xdr_signin_locations", "xdr_signin_isps"})
    ips = [r for r in results if isinstance(r, Ip)]
    assert {i.address for i in ips} == {"203.0.113.7", "198.51.100.9"}  # no "" node
    # geo fields stay untouched — ip_to_geo owns them (existing-values-win)
    assert not (ips[0].model_fields_set & {"country", "city", "isp"})
    ua = [r for r in results if isinstance(r, UserAgent)][0]
    assert ua.xdr_ua_events == 300
    assert ua.xdr_ua_countries == "CH"
    assert ua.xdr_ua_isps  # cloudapp isps persisted, not just printed


@pytest.mark.asyncio
async def test_junk_ipaddress_row_skipped_not_whole_batch(monkeypatch):
    """Ip validator raises on non-parseable telemetry values — one junk row
    must cost only its own edge, never the whole scan (execute() would
    swallow the ValidationError into an empty COMPLETED run)."""
    rows = [
        {**IDENTITY_ROWS[0], "IPAddress": "unknown"},
        IDENTITY_ROWS[0],
    ]
    fake = FakeClient(identity_rows=rows)
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_signins.MsXdrClient", fake
    )
    enricher = make_enricher()
    results = await enricher.scan([Username(value="jsmith")])
    assert [i.address for i in results if isinstance(i, Ip)] == ["203.0.113.7"]
    assert any(isinstance(r, Application) for r in results)


@pytest.mark.asyncio
async def test_duplicate_username_queried_once(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_signins.MsXdrClient", fake
    )
    enricher = make_enricher()
    await enricher.scan([Username(value="jsmith"), Username(value="jsmith")])
    assert len(fake.queries) == 2  # one account's two queries, not four


@pytest.mark.asyncio
async def test_multiple_accounts_share_combined_queries(monkeypatch):
    """N accounts cost TWO hunting queries total (one identity + one
    CloudAppEvents combined pass), not 2N — and all bare names appear in
    the inline in~ lists."""
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_signins.MsXdrClient", fake
    )
    enricher = make_enricher()
    await enricher.scan(
        [Username(value=r"CORP\jsmith"), Username(value="asmith@corp.example"),
         Username(value="bsmith")]
    )
    assert len(fake.queries) == 2
    assert 'in~ ("asmith", "bsmith", "jsmith")' in fake.queries[0]
    assert 'in~ ("asmith", "bsmith", "jsmith")' in fake.queries[1]
    # rows are attributed by their acct key: the single UA row carries
    # asmith, so bsmith keeps a validated negative (_dicts stay keyed by the
    # raw input value)
    assert enricher._signins[r"CORP\jsmith"]
    assert enricher._agents["asmith@corp.example"]
    assert enricher._agents["bsmith"] == []


@pytest.mark.asyncio
async def test_query_failure_stored_as_none(monkeypatch):
    from flowsint_enrichers.custom.xdr.client import XdrError

    fake = FakeClient(error=XdrError("boom"))
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_signins.MsXdrClient", fake
    )
    enricher = make_enricher()
    results = await enricher.scan([Username(value="jsmith")])
    assert results == []
    assert enricher._signins["jsmith"] is None
    assert enricher._agents["jsmith"] is None


@pytest.mark.asyncio
async def test_missing_vault_keys_fail_before_any_http_call(monkeypatch):
    class EmptyVault:
        def get_secret(self, key):
            return None

    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_signins.MsXdrClient", fake
    )
    enricher = UsernameToSigninsEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=EmptyVault(),
        params={},
        graph_service=MagicMock(),
    )
    results = await enricher.scan([Username(value="jsmith")])
    assert results == []
    assert fake.constructions == 0


# ---------------------------------------------------------------------------
# postprocess() — nodes + identity-wave edges
# ---------------------------------------------------------------------------
def _postprocess_with(username, identity_rows, agent_rows):
    graph = MagicMock()
    enricher = make_enricher(graph=graph)
    enricher._signins = {username.value: identity_rows}
    enricher._agents = {username.value: agent_rows}
    enricher.postprocess([], [username])
    created = [
        c.kwargs["node_obj"]
        for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    edges = [
        (c.kwargs["from_obj"], c.kwargs["to_obj"], c.kwargs["rel_label"])
        for c in graph.create_relationship.call_args_list
    ]
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    return created, edges, logged


def test_edges_use_the_identity_wave_vocabulary():
    user = Username(value="jsmith")
    _, edges, logged = _postprocess_with(user, IDENTITY_ROWS, AGENT_ROWS)
    by_label = {}
    for src, dst, label in edges:
        by_label.setdefault(label, []).append((src, dst))
    assert all(isinstance(s, Username) for pair in by_label.values() for s, _ in pair)
    assert all(isinstance(d, Ip) for _, d in by_label["ROAMED_FROM"])
    assert [type(d) for _, d in by_label["SIGNED_IN_VIA"]] == [Application, Application]
    assert [type(d) for _, d in by_label["TRIED_LOGON"]] == [Application]
    assert [type(d) for _, d in by_label["USES_UA"]] == [UserAgent]
    # ATTACKED is never asserted by an enricher (attribution = human call)
    assert "ATTACKED" not in by_label
    assert any("failed to log on to Chrome - Windows from 198.51.100.9" in m and "ErrorPasswordWrong" in m for m in logged)


def test_no_bogus_nodes_from_empty_fields():
    user = Username(value="jsmith")
    created, _, _ = _postprocess_with(user, IDENTITY_ROWS, AGENT_ROWS)
    assert all(isinstance(n.address, str) and n.address for n in created if isinstance(n, Ip))
    assert all(isinstance(n.application, str) and n.application for n in created if isinstance(n, Application))


def test_negatives_and_failures_are_distinct_messages():
    user = Username(value="ghost")
    _, _, logged = _postprocess_with(user, [], [])
    assert any("No identity sign-ins" in m and "validated negative" in m for m in logged)
    assert any("No CloudAppEvents traffic" in m for m in logged)
    assert not any("FAILED" in m for m in logged)

    user2 = Username(value="broken")
    _, _, logged = _postprocess_with(user2, None, None)
    assert sum(1 for m in logged if "FAILED" in m) == 2  # identity + cloudapp
    assert not any("validated negative" in m for m in logged)


@pytest.mark.asyncio
async def test_unextractable_username_not_reported_as_failed(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_signins.MsXdrClient", fake
    )
    graph = MagicMock()
    enricher = make_enricher(graph=graph)
    user = Username(value="   ")
    results = await enricher.scan([user])
    assert results == [] and fake.queries == []
    enricher.postprocess([], [user])
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("cannot extract an account name" in m for m in logged)
    assert not any("FAILED" in m for m in logged)


# ---------------------------------------------------------------------------
# Full execute() through the production wiring
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_execute_end_to_end(monkeypatch, throttle_sleeps):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_signins.MsXdrClient", fake
    )
    graph = MagicMock()
    enricher = UsernameToSigninsEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={"days": "14"},
        graph_service=graph,
    )

    results = await enricher.execute([Username(value="jsmith")])

    assert results  # mixed typed objects
    assert len(fake.queries) == 2
    assert all("ago(14d)" in q for q in fake.queries)
    labels = {e.kwargs["rel_label"] for e in graph.create_relationship.call_args_list}
    assert labels == {"ROAMED_FROM", "SIGNED_IN_VIA", "TRIED_LOGON", "USES_UA"}
    assert graph.flush.called
    # throttled BETWEEN the two queries; none after the account's last
    assert len(throttle_sleeps) == 1
