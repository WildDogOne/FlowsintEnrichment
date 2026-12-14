from unittest.mock import MagicMock

import pytest

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.username.to_domain import UsernameToDomainEnricher
from flowsint_types.domain import Domain
from flowsint_types.username import Username


def make_enricher():
    return UsernameToDomainEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        graph_service=MagicMock(),
    )


async def run(*values):
    enricher = make_enricher()
    inputs = [Username(value=v) for v in values]
    results = await enricher.scan(inputs)
    enricher.postprocess(results, inputs)
    return enricher, results


# ---------------------------------------------------------------------------
# Registry + metadata
# ---------------------------------------------------------------------------
def test_enricher_is_registered():
    enricher = ENRICHER_REGISTRY.get_enricher("username_to_domain", "s", "s")
    assert enricher.name() == "username_to_domain"


def test_metadata():
    assert UsernameToDomainEnricher.category() == "Username"
    assert UsernameToDomainEnricher.key() == "value"
    assert UsernameToDomainEnricher.icon() == "domain"
    assert UsernameToDomainEnricher.required_params() is False


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_upn_yields_domain():
    _, results = await run("jsmith@contoso.com")
    assert [d.domain for d in results] == ["contoso.com"]


@pytest.mark.asyncio
async def test_subdomain_is_kept_not_reduced():
    _, results = await run("jsmith@sub.contoso.com")
    assert [d.domain for d in results] == ["sub.contoso.com"]
    assert results[0].root is False


@pytest.mark.asyncio
async def test_last_at_wins_for_weird_local_parts():
    _, results = await run("a.b@c@contoso.com")
    assert [d.domain for d in results] == ["contoso.com"]


@pytest.mark.asyncio
async def test_case_is_normalised_by_domain_type():
    _, results = await run("jsmith@Contoso.COM")
    assert [d.domain for d in results] == ["contoso.com"]


# ---------------------------------------------------------------------------
# Negatives: no domain -> message, not a crash, not a fake node
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_bare_username_produces_no_domain():
    enricher, results = await run("jsmith", "CORP\\jsmith")
    assert results == []
    messages = [c.args[0] for c in enricher.graph_service.log_graph_message.call_args_list]
    assert sum("No e-mail domain" in m for m in messages) == 2


@pytest.mark.asyncio
async def test_invalid_domain_part_produces_no_domain():
    enricher, results = await run("jsmith@localhost")
    assert results == []
    messages = [c.args[0] for c in enricher.graph_service.log_graph_message.call_args_list]
    assert any("No e-mail domain" in m for m in messages)


# ---------------------------------------------------------------------------
# Graph shape
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_graph_nodes_and_edge():
    enricher, _ = await run("jsmith@contoso.com")
    graph = enricher.graph_service
    created = [
        c.kwargs["node_obj"] for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    assert any(isinstance(n, Username) for n in created)
    assert any(isinstance(n, Domain) and n.domain == "contoso.com" for n in created)
    graph.create_relationship.assert_called_once()
    call = graph.create_relationship.call_args
    assert call.kwargs["rel_label"] == "HAS_DOMAIN"
    assert isinstance(call.kwargs["from_obj"], Username)
    assert call.kwargs["from_obj"].value == "jsmith@contoso.com"
    assert isinstance(call.kwargs["to_obj"], Domain)
    assert call.kwargs["to_obj"].domain == "contoso.com"


@pytest.mark.asyncio
async def test_no_edge_without_domain():
    enricher, _ = await run("jsmith")
    enricher.graph_service.create_relationship.assert_not_called()
    # input node is still kept: the scan was run from it
    created = [
        c.kwargs["node_obj"]
        for c in enricher.graph_service.create_node_from_flowsint_type.call_args_list
    ]
    assert any(isinstance(n, Username) for n in created)


# ---------------------------------------------------------------------------
# Full execute() through the production wiring (async_init + preprocess of
# raw strings + graph flush) — wiring mistakes there fail silently otherwise.
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_execute_end_to_end():
    graph = MagicMock()
    enricher = UsernameToDomainEnricher(
        sketch_id="test-sketch", scan_id="test-scan", graph_service=graph
    )
    results = await enricher.execute(["jsmith@sub.contoso.com", "jsmith"])

    assert [d.domain for d in results] == ["sub.contoso.com"]
    created = [
        c.kwargs["node_obj"] for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    assert any(isinstance(n, Username) and n.value == "jsmith@sub.contoso.com" for n in created)
    assert any(isinstance(n, Domain) and n.domain == "sub.contoso.com" for n in created)
    rel = graph.create_relationship.call_args.kwargs
    assert rel["rel_label"] == "HAS_DOMAIN"
    assert rel["to_obj"].domain == "sub.contoso.com"
    # bare username: message, no edge
    messages = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("No e-mail domain" in m for m in messages)
    graph.flush.assert_called_once()
