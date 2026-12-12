"""The *_to_xdr_case enricher family + the code-defined Alert/Case types.

One alerts_v2 window per scan (NOT per node), per-type evidence matchers
in Python, DETECTED_IN / PART_OF_CASE edges with severity color coding.
Fixtures mirror the live-probed evidence shapes (@odata.type
discriminators + value fields).
"""

from unittest.mock import MagicMock

import pytest

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.domain.to_xdr_case import DomainToXdrCaseEnricher
from flowsint_enrichers.custom.file.to_xdr_case import FileToXdrCaseEnricher
from flowsint_enrichers.custom.ip.to_xdr_case import IpToXdrCaseEnricher
from flowsint_enrichers.custom.username.to_xdr_case import UsernameToXdrCaseEnricher
from flowsint_enrichers.custom.website.to_xdr_case import WebsiteToXdrCaseEnricher
from flowsint_enrichers.custom.xdr.case_types import Alert, Case, max_severity
from flowsint_enrichers.custom.xdr.client import XdrError
from flowsint_types.domain import Domain
from flowsint_types.file import File
from flowsint_types.ip import Ip
from flowsint_types.username import Username
from flowsint_types.website import Website

# Live-probed evidence shapes (field names verified against the tenant).
ALERTS = [
    {
        "id": "a1",
        "title": "Suspicious external connection",
        "severity": "high",
        "category": "CommandAndControl",
        "productName": "Defender for Endpoint",
        "detectionSource": "MachineTelemetry",
        "status": "new",
        "incidentId": "9001",
        "createdDateTime": "2026-12-01T10:00:00Z",
        "lastUpdateDateTime": "2026-12-01T10:05:00Z",
        # live-probed payload fields (mitreTechniques: list of id strings,
        # threatFamilyName: string or absent, description: plain text)
        "description": "A process on this machine connected to a known C2 server.",
        "mitreTechniques": ["T1071", "T1071.001"],
        "threatFamilyName": "Cloxer",
        "evidence": [
            {
                "@odata.type": "#microsoft.graph.security.ipEvidence",
                "ipAddress": "203.0.113.7",
            },
            {
                "@odata.type": "#microsoft.graph.security.deviceEvidence",
                "deviceDnsName": "pc1.corp.example",
                "lastExternalIpAddress": "198.51.100.9",
                "loggedOnUsers": ["CORP\\jsmith"],
                "dnsDomain": "phish.example",
            },
        ],
    },
    {
        "id": "a2",
        "title": "Phishing message delivered",
        "severity": "medium",
        "productName": "Defender for Office",
        "incidentId": "9002",
        "createdDateTime": "2026-12-02T10:00:00Z",
        "evidence": [
            {
                "@odata.type": "#microsoft.graph.security.analyzedMessageEvidence",
                "senderIp": "198.51.100.9",
                "p2Sender": "evil@phish.example",
                "recipientEmailAddress": "user@corp.example",
                "urls": ["http://bad.example/payload", "http://cdn.bad.example/x"],
            },
        ],
    },
    {
        "id": "a3",
        "title": "Malware execution blocked",
        "severity": "critical",
        "productName": "Defender for Endpoint",
        "incidentId": "9001",
        "createdDateTime": "2026-11-20T10:00:00Z",
        "evidence": [
            {
                "@odata.type": "#microsoft.graph.security.fileEvidence",
                "fileDetails": {
                    "sha256": "AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12",
                    "sha1": "aa11bb22cc33",
                    "md5": None,
                    "fileName": "Bad.exe",
                },
            },
            {
                "@odata.type": "#microsoft.graph.security.processEvidence",
                "imageFile": {"sha256": "AB12CD34", "fileName": "Bad.exe"},
                "userAccount": "CORP\\jsmith",
            },
        ],
    },
]


class FakeClient:
    def __init__(self, alerts=None, error=None):
        self.alerts = ALERTS if alerts is None else alerts
        self.error = error
        self.calls = []
        self.constructions = 0

    def __call__(self, tenant_id, client_id, client_secret):
        self.constructions += 1
        return self

    def alerts_window(self, since_iso, max_alerts):
        self.calls.append((since_iso, max_alerts))
        if self.error:
            raise self.error
        # (alerts, exhausted) — like the real client: short result = drained
        return self.alerts, len(self.alerts) < max_alerts


class FakeVault:
    def get_secret(self, key):
        return {
            "XDR_TENANT_ID": "tenant",
            "XDR_CLIENT_ID": "client",
            "XDR_CLIENT_SECRET": "secret",
        }.get(key)


def make_enricher(cls, graph=None, **params):
    return cls(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params=params,
        graph_service=graph or MagicMock(),
    )


def use_fake_client(monkeypatch, fake):
    monkeypatch.setattr(
        "flowsint_enrichers.custom.xdr.case_base.MsXdrClient", fake
    )


FAMILY = [
    (IpToXdrCaseEnricher, "ip_to_xdr_case", "Ip", "address"),
    (FileToXdrCaseEnricher, "file_to_xdr_case", "File", "filename"),
    (DomainToXdrCaseEnricher, "domain_to_xdr_case", "Domain", "domain"),
    (WebsiteToXdrCaseEnricher, "website_to_xdr_case", "Website", "url"),
    (UsernameToXdrCaseEnricher, "username_to_xdr_case", "Username", "value"),
]


# ---------------------------------------------------------------------------
# Code-defined Alert/Case types
# ---------------------------------------------------------------------------
def test_types_registered_with_expected_labels():
    from flowsint_types.registry import TYPE_REGISTRY

    assert TYPE_REGISTRY.get("Alert") is Alert
    assert TYPE_REGISTRY.get("Case") is Case


def test_type_labels():
    alert = Alert(alert_id=" a1 ", title=" Bad connection ")
    assert alert.alert_id == "a1"
    # label carries the id: Neo4j identity is nodeLabel and titles repeat
    # across a tenant — title-only labels would merge distinct alerts
    assert alert.nodeLabel == "Bad connection (a1)"
    assert Alert(alert_id="a9").nodeLabel == "a9"  # title-less falls back to id
    same_title = Alert(alert_id="zz9", title="Bad connection")
    assert same_title.nodeLabel != alert.nodeLabel  # distinct alerts stay distinct

    case = Case(incident_id=" 9001 ")
    assert case.incident_id == "9001"
    assert case.nodeLabel == "9001"

    assert Alert.detect("anything") is False
    assert Case.detect("9001") is False  # numeric ids too generic to route


def test_max_severity_rollup():
    assert max_severity(["low", "critical", "high"]) == "critical"
    assert max_severity(["low", "informational"]) == "low"
    assert max_severity([None, "", "weird"]) is None


def test_to_alert_carries_description_mitre_and_threat_family():
    """Live-probed payload fields ride onto the Alert node; empty mitre
    lists and missing fields are OMITTED (serializer writes SET fields)."""
    from flowsint_enrichers.custom.xdr.case_base import XdrCaseEnricherBase

    alert = XdrCaseEnricherBase._to_alert(ALERTS[0])
    assert alert.description.startswith("A process on this machine")
    assert alert.mitre_techniques == "T1071, T1071.001"
    assert alert.threat_family == "Cloxer"

    bare = dict(ALERTS[1])  # no description/mitre/threatFamily keys at all
    alert2 = XdrCaseEnricherBase._to_alert(bare)
    assert not (alert2.model_fields_set & {"description", "mitre_techniques", "threat_family"})

    long_desc = dict(ALERTS[1], description="x" * 900, mitreTechniques=["", None], threatFamilyName="")
    alert3 = XdrCaseEnricherBase._to_alert(long_desc)
    assert len(alert3.description) == 500 and alert3.description.endswith("…")
    assert not (alert3.model_fields_set & {"mitre_techniques", "threat_family"})


# ---------------------------------------------------------------------------
# Registry + metadata
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("cls,name,category,key", FAMILY)
def test_family_registered(cls, name, category, key):
    enricher = ENRICHER_REGISTRY.get_enricher(name, "s", "s")
    assert enricher.name() == name
    assert enricher.category() == category
    assert enricher.key() == key


# ---------------------------------------------------------------------------
# Matchers (pure, no HTTP)
# ---------------------------------------------------------------------------
def match(cls, node, alert):
    enricher = make_enricher(cls)
    return enricher._match_alert(node, alert)


def test_ip_matchers():
    assert match(IpToXdrCaseEnricher, Ip(address="203.0.113.7"), ALERTS[0]) == "ipEvidence"
    assert match(IpToXdrCaseEnricher, Ip(address="198.51.100.9"), ALERTS[0]) == "device last external IP"
    assert match(IpToXdrCaseEnricher, Ip(address="198.51.100.9"), ALERTS[1]) == "phishing sender IP"
    assert match(IpToXdrCaseEnricher, Ip(address="203.0.113.8"), ALERTS[0]) is None


def test_file_matcher_hash_first():
    good = File(filename="whatever", hash_sha256="ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12")
    assert match(FileToXdrCaseEnricher, good, ALERTS[2]) == "sha256 hash"
    # hashless node may fall back to filename (case-insensitive)
    assert match(FileToXdrCaseEnricher, File(filename="bad.exe"), ALERTS[2]) == (
        "filename (node carries no hash)"
    )
    # node WITH a hash must not match on name alone when the hash differs
    wrong = File(filename="Bad.exe", hash_sha256="ffffffff")
    assert match(FileToXdrCaseEnricher, wrong, ALERTS[2]) is None


def test_domain_matcher_subdomain_rules():
    assert match(DomainToXdrCaseEnricher, Domain(domain="phish.example"), ALERTS[1]) == (
        "e-mail domain (p2Sender)"
    )
    # exact host match on a URL in the message
    assert match(DomainToXdrCaseEnricher, Domain(domain="bad.example"), ALERTS[1]) == (
        "URL host bad.example (in message)"
    )
    # subdomain rule: cdn.bad.example is under bad.example
    single = dict(ALERTS[1])
    single["evidence"] = [
        {**ALERTS[1]["evidence"][0], "urls": ["http://cdn.bad.example/x"]}
    ]
    assert match(DomainToXdrCaseEnricher, Domain(domain="bad.example"), single) == (
        "URL host cdn.bad.example (in message)"
    )
    # suffix rule must not match lookalikes
    assert match(DomainToXdrCaseEnricher, Domain(domain="notphish.example"), ALERTS[1]) is None
    assert match(DomainToXdrCaseEnricher, Domain(domain="phish.example"), ALERTS[0]) == (
        "device dnsDomain"
    )


def test_domain_matcher_rfc_display_form():
    # "Foo Bar <evil@phish.example>" must still yield the sender domain
    bracketed = dict(ALERTS[1])
    bracketed["evidence"] = [
        {**ALERTS[1]["evidence"][0], "p2Sender": "Evil Corp <evil@phish.example>"}
    ]
    assert match(DomainToXdrCaseEnricher, Domain(domain="phish.example"), bracketed) == (
        "e-mail domain (p2Sender)"
    )


def test_unmatchable_input_not_reported_as_negative():
    # an empty value was never actually searched for — the honesty branch
    # must fire, not a validated negative quoting ''
    _, _, _, logged = _postprocess(
        UsernameToXdrCaseEnricher, [Username(value="   ")], ALERTS
    )
    assert any("cannot extract a matchable value" in m for m in logged)
    assert not any("validated negative" in m for m in logged)


def test_website_matcher_normalization():
    node = Website(url="http://bad.example/payload")
    assert match(WebsiteToXdrCaseEnricher, node, ALERTS[1]) == "URL in message"
    # trailing-slash form on the evidence side still matches
    slashed = dict(ALERTS[1])
    slashed["evidence"] = [
        {"@odata.type": "#microsoft.graph.security.urlEvidence", "url": "http://bad.example/payload/"}
    ]
    assert match(WebsiteToXdrCaseEnricher, node, slashed) == "urlEvidence"
    # different scheme is a different indicator
    https = Website(url="https://bad.example/payload")
    assert match(WebsiteToXdrCaseEnricher, https, ALERTS[1]) is None


def test_username_matcher_bare_and_guard():
    assert match(UsernameToXdrCaseEnricher, Username(value="jsmith"), ALERTS[2]) == (
        "process account"
    )
    assert match(UsernameToXdrCaseEnricher, Username(value=r"CORP\jsmith"), ALERTS[0]) == (
        "device loggedOnUsers"
    )
    # short bare names need the qualified form — exact match still works
    short_alert = dict(ALERTS[2])
    short_alert["evidence"] = [
        {"@odata.type": "#microsoft.graph.security.userEvidence", "userAccount": r"CORP\it"}
    ]
    assert match(UsernameToXdrCaseEnricher, Username(value="it"), short_alert) is None
    assert match(UsernameToXdrCaseEnricher, Username(value=r"CORP\it"), short_alert) == (
        "userEvidence"
    )


# ---------------------------------------------------------------------------
# scan(): ONE window per batch
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_scan_fetches_window_once_for_whole_batch(monkeypatch):
    fake = FakeClient()
    use_fake_client(monkeypatch, fake)
    enricher = make_enricher(IpToXdrCaseEnricher, days="14", max_alerts="200")

    results = await enricher.scan([Ip(address="203.0.113.7"), Ip(address="198.51.100.9")])

    assert fake.constructions == 1
    assert len(fake.calls) == 1
    assert fake.calls[0][1] == 200
    kinds = {type(r).__name__ for r in results}
    assert kinds == {"Alert", "Case"}  # both IPs match -> alerts + their cases


@pytest.mark.asyncio
async def test_scan_failure_keeps_none(monkeypatch):
    fake = FakeClient(error=XdrError("boom"))
    use_fake_client(monkeypatch, fake)
    enricher = make_enricher(IpToXdrCaseEnricher)
    assert await enricher.scan([Ip(address="203.0.113.7")]) == []
    assert enricher._alerts is None


@pytest.mark.asyncio
async def test_missing_vault_keys_fail_before_any_http_call(monkeypatch):
    fake = FakeClient()
    use_fake_client(monkeypatch, fake)

    class EmptyVault:
        def get_secret(self, key):
            return None

    enricher = IpToXdrCaseEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=EmptyVault(),
        params={},
        graph_service=MagicMock(),
    )
    assert await enricher.scan([Ip(address="203.0.113.7")]) == []
    assert fake.constructions == 0


# ---------------------------------------------------------------------------
# postprocess(): edges, colors, honest messages
# ---------------------------------------------------------------------------
def _postprocess(cls, inputs, alerts, params=None, saturated=None):
    graph = MagicMock()
    enricher = make_enricher(cls, graph=graph, **(params or {}))
    enricher._alerts = alerts
    if saturated is not None:
        enricher._saturated = saturated
    enricher.postprocess([], inputs)
    plain = [
        c.kwargs["node_obj"] for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    wrapped = [c.args[0] for c in graph.create_node.call_args_list]
    edges = [
        (c.kwargs["from_obj"], c.kwargs["to_obj"], c.kwargs["rel_label"])
        for c in graph.create_relationship.call_args_list
    ]
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    return plain, wrapped, edges, logged


def test_edges_and_severity_colors():
    _, wrapped, edges, logged = _postprocess(
        IpToXdrCaseEnricher, [Ip(address="203.0.113.7")], ALERTS
    )
    labels = {label for _, _, label in edges}
    assert labels == {"DETECTED_IN", "PART_OF_CASE"}
    assert all(isinstance(s, Ip) for s, _, l in edges if l == "DETECTED_IN")
    assert all(isinstance(d, Alert) for _, d, l in edges if l == "DETECTED_IN")
    assert all(isinstance(s, Alert) and isinstance(d, Case) for s, d, l in edges if l == "PART_OF_CASE")

    # colored writes go through the GraphNode wrapper: alert high -> orange,
    # case rolls up to the highest matched severity
    colored = {n.nodeType: n.nodeColor for n in wrapped}
    assert colored["alert"] == "#e8590c"  # high
    assert colored["case"] == "#e8590c"  # only alert a1 matched (high)
    assert any("incident 9001" in m for m in logged)


def test_case_color_rolls_up_across_matched_alerts():
    # 198.51.100.9 matches a1 (high) AND a2 (medium) -> case 9001/9002 colors
    _, wrapped, _, _ = _postprocess(
        IpToXdrCaseEnricher, [Ip(address="198.51.100.9")], ALERTS
    )
    by_label = {}
    for n in wrapped:
        by_label.setdefault(n.nodeType, set()).add(n.nodeColor)
    assert by_label["alert"] == {"#e8590c", "#e6a700"}  # high + medium
    assert by_label["case"] == {"#e8590c", "#e6a700"}  # one case per incident


def test_negative_no_match_is_validated_and_counted():
    _, _, edges, logged = _postprocess(
        IpToXdrCaseEnricher, [Ip(address="203.0.113.66")], ALERTS
    )
    assert edges == []
    assert any("validated negative across 3 scanned alerts" in m for m in logged)
    assert not any("FAILED" in m for m in logged)


def test_saturated_window_never_claims_negative():
    _, _, _, logged = _postprocess(
        IpToXdrCaseEnricher,
        [Ip(address="203.0.113.66")],
        ALERTS,
        saturated=True,
    )
    assert any(
        "truncated to the 3 most recent alerts" in m and "NOT a validated negative" in m
        for m in logged
    )


def test_empty_window_and_failure_are_distinct():
    _, _, _, logged = _postprocess(IpToXdrCaseEnricher, [Ip(address="1.2.3.4")], [])
    assert any("No XDR alerts in the last 30 days at all" in m for m in logged)

    _, _, _, logged = _postprocess(IpToXdrCaseEnricher, [Ip(address="1.2.3.4")], None)
    assert any("FAILED" in m for m in logged)
    assert not any("validated negative" in m for m in logged)


def test_duplicate_input_values_message_once():
    _, _, edges, logged = _postprocess(
        IpToXdrCaseEnricher,
        [Ip(address="203.0.113.7"), Ip(address="203.0.113.7")],
        [ALERTS[0]],
    )
    matched_msgs = [m for m in logged if "referenced by alert" in m]
    assert len(matched_msgs) == 1
    # the duplicate value is the SAME graph node (MERGE key), so the single
    # edge set covers both inputs
    assert len([1 for _, _, l in edges if l == "DETECTED_IN"]) == 1


@pytest.mark.asyncio
async def test_execute_end_to_end(monkeypatch):
    fake = FakeClient()
    use_fake_client(monkeypatch, fake)
    graph = MagicMock()
    enricher = UsernameToXdrCaseEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={"days": "14"},
        graph_service=graph,
    )

    results = await enricher.execute([Username(value="jsmith")])

    assert results
    assert len(fake.calls) == 1
    labels = {e.kwargs["rel_label"] for e in graph.create_relationship.call_args_list}
    assert labels == {"DETECTED_IN", "PART_OF_CASE"}
    assert graph.flush.called
