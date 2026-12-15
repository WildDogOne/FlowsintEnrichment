"""username_to_mfa_methods — MFA method nodes + inventory/lifecycle facts.

Graph traffic is mocked (offline suite). Endpoint/filter shapes mirror what
was live-probed app-only 12.12/13. (see custom/username/to_mfa_methods.py
docstring): methods endpoint accepts UPN AND GUID keys; the server-side
activityDisplayName or-filter is honored (negative control verified); this
tenant emitted ZERO lifecycle rows in its visible 31-day history. The
per-method fixtures (windowsHelloForBusiness WITH / softwareOath WITHOUT
createdDateTime, secretKey present) are the shapes re-probed on 13.12.
"""

import copy
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import flowsint_enrichers.custom.username.to_mfa_methods as mfa_module

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.entra.client import EntraError
from flowsint_enrichers.custom.entra.mfa_method_type import (
    REGISTRATION_COLORS,
    UNKNOWN_REGISTRATION,
)
from flowsint_enrichers.custom.username.to_mfa_methods import (
    MAX_AUDIT_ROWS,
    MFA_RELATION,
    UsernameToMfaMethodsEnricher,
)
from flowsint_types.username import Username


def iso(days_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


# fixed per session so fixture and assertion strings compare identically
CREATED_RECENT = iso(2)
CREATED_IN_WINDOW = iso(3)
CREATED_OLDER = iso(20)
CREATED_OLD = iso(400)
REG_1 = iso(12)
REG_2 = iso(3)
UNREG_1 = iso(6)
RECOVERY_1 = iso(4)
CEREMONY_START = iso(3)

OBJECT_ID = "6f0a1b2c-3d4e-5f60-7a8b-9c0d1e2f3a4b"

USER_BODY = {"id": OBJECT_ID, "displayName": "Test User"}

METHODS = [
    {
        "@odata.type": "#microsoft.graph.passwordAuthenticationMethod",
        "id": "p1",
        "password": "secret-never-stored",
        "createdDateTime": CREATED_OLD,
    },
    {
        "@odata.type": "#microsoft.graph.emailAuthenticationMethod",
        "id": "e1",
        "emailAddress": "attacker@drop.example",
    },
    {
        "@odata.type": "#microsoft.graph.phoneAuthenticationMethod",
        "id": "ph1",
        "phoneNumber": "+491705550100",
        "phoneType": "mobile",
        "smsSignInState": "enabled",
    },
    {
        # second phone with a foreign code — the SIM-signal case
        "@odata.type": "#microsoft.graph.phoneAuthenticationMethod",
        "id": "ph2",
        "phoneNumber": "+12015550100",
        "phoneType": "office",
        "smsSignInState": "disabled",
    },
    {
        "@odata.type": "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod",
        "id": "ma1",
        "displayName": "iPhone",
        "deviceTag": "tag-77",
        "createdDateTime": CREATED_RECENT,
    },
    {
        "@odata.type": "#microsoft.graph.fido2AuthenticationMethod",
        "id": "f1",
        "displayName": "YubiKey 5",
        "attestationLevel": "attested",
        "createdDateTime": CREATED_IN_WINDOW,
        "passkeyType": "webauthn",
        "model": "Feitian FIDO",
    },
    {
        # live-probed 13.12 (real tenant shape): WhfB DOES report createdDateTime
        "@odata.type": "#microsoft.graph.windowsHelloForBusinessAuthenticationMethod",
        "id": "w1",
        "displayName": "WHfB Surface",
        "createdDateTime": CREATED_OLDER,
        "keyStrength": "weak",
    },
    {
        # live-probed 13.12: softwareOath reports NO createdDateTime, and its
        # secretKey must never reach the graph
        "@odata.type": "#microsoft.graph.softwareOathAuthenticationMethod",
        "id": "o1",
        "secretKey": "TOTPSECRETNEVERSTORED",
        "lastUsedDateTime": iso(236),
    },
]

LIFECYCLE_ROWS = [
    {
        "activityDisplayName": "Registered method",
        "activityDateTime": REG_1,
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "jsmith@corp.example",
                                 "ipAddress": "198.51.100.9"}},
    },
    {
        "activityDisplayName": "Registered mobile phone successfully",
        "activityDateTime": REG_2,
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "helper@corp.example",
                                 "ipAddress": "203.0.113.66"}},
    },
    {
        "activityDisplayName": "Unregistered method",
        "activityDateTime": UNREG_1,
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "admin@corp.example",
                                 "ipAddress": "198.51.100.7"}},
    },
    {
        "activityDisplayName": "Reset user credentials for recovery",
        "activityDateTime": RECOVERY_1,
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "admin@corp.example",
                                 "ipAddress": "198.51.100.7"}},
    },
    {
        # ceremony START must never count as a registration
        "activityDisplayName": "Registration method start",
        "activityDateTime": CEREMONY_START,
        "result": "failure",
    },
]


class FakeClient:
    """Stands in for MsEntraClient with the live-probed response shapes."""

    def __init__(
        self,
        user_body=USER_BODY,
        methods=None,
        rows=None,
        rows_exhausted=True,
        methods_exhausted=True,
        user_error=None,
        methods_error=None,
        audits_error=None,
    ):
        self.user_body = user_body
        self.methods = METHODS if methods is None else methods
        self.rows = LIFECYCLE_ROWS if rows is None else rows
        self.rows_exhausted = rows_exhausted
        self.methods_exhausted = methods_exhausted
        self.user_error = user_error
        self.methods_error = methods_error
        self.audits_error = audits_error
        self.gets: list = []
        self.collections: list = []
        self.constructions = 0
        self.creds = None

    def __call__(self, tenant_id, client_id, client_secret):
        self.constructions += 1
        self.creds = (tenant_id, client_id, client_secret)
        return self

    def graph_get(self, path, params=None):
        self.gets.append((path, params))
        if path.startswith("/users/"):
            if self.user_error:
                raise self.user_error
            if self.user_body is None:
                return None  # 404
            return copy.deepcopy(self.user_body)
        raise AssertionError(f"unexpected graph_get path: {path}")

    def graph_get_collection(self, path, params=None, max_items=500):
        self.collections.append((path, params, max_items))
        if "authentication/methods" in path:
            if self.methods_error:
                raise self.methods_error
            return copy.deepcopy(self.methods), self.methods_exhausted
        if "directoryAudits" in path:
            if self.audits_error:
                raise self.audits_error
            return copy.deepcopy(self.rows), self.rows_exhausted
        raise AssertionError(f"unexpected collection path: {path}")


class FakeVault:
    def get_secret(self, key):
        return {
            "ENTRA_TENANT_ID": "tenant",
            "ENTRA_CLIENT_ID": "client",
            "ENTRA_CLIENT_SECRET": "secret",
        }.get(key)


def make_enricher(graph=None, **params):
    return UsernameToMfaMethodsEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params=params,
        graph_service=graph or MagicMock(),
    )


@pytest.fixture(autouse=True)
def throttle_sleeps(monkeypatch):
    sleeps: list = []
    monkeypatch.setattr(mfa_module, "time", SimpleNamespace(sleep=sleeps.append))
    return sleeps


async def _run(monkeypatch, fake, users=None, **params):
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_mfa_methods.MsEntraClient", fake
    )
    graph = MagicMock()
    enricher = make_enricher(graph=graph, **params)
    users = users if users is not None else [Username(value="jsmith@corp.example")]
    results = await enricher.scan(users)
    enricher.postprocess(results, users)
    created = [
        c.kwargs["node_obj"]
        for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    return created, logged, graph


def _method_nodes(graph) -> list:
    """GraphNode wrappers written through GraphService.create_node — the
    color-carrying path (create_node_from_flowsint_type hardcodes
    nodeColor=None), so the MfaMethod nodes are found here, not above."""
    return [c.args[0] for c in graph.create_node.call_args_list]


def _props(node) -> dict:
    return dict(node.model_extra or {})


# ---------------------------------------------------------------------------
# Registry + metadata
# ---------------------------------------------------------------------------
def test_enricher_is_registered():
    enricher = ENRICHER_REGISTRY.get_enricher("username_to_mfa_methods", "s", "s")
    assert enricher.name() == "username_to_mfa_methods"


def test_metadata():
    assert UsernameToMfaMethodsEnricher.category() == "Username"
    assert UsernameToMfaMethodsEnricher.key() == "value"
    assert UsernameToMfaMethodsEnricher.input_schema()["type"] == "Username"
    # scan() returns the re-stamped account node; MfaMethod nodes/edges are
    # written in postprocess() (they need the color-carrying GraphNode path)
    assert UsernameToMfaMethodsEnricher.output_schema()["type"] == "Username"
    assert "red_days" in {p["name"] for p in UsernameToMfaMethodsEnricher.get_params_schema()}
    assert "orange_days" in {p["name"] for p in UsernameToMfaMethodsEnricher.get_params_schema()}
    cleartext = {
        p["name"]: p
        for p in UsernameToMfaMethodsEnricher.get_params_schema()
        if p["name"] in ("sms_cleartext", "email_cleartext")
    }
    assert set(cleartext) == {"sms_cleartext", "email_cleartext"}
    # both toggles DEFAULT to obfuscated
    assert all(p["default"] == "false" for p in cleartext.values())


# ---------------------------------------------------------------------------
# Request shapes — exact live-probed forms
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_request_shapes(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_mfa_methods.MsEntraClient", fake
    )
    enricher = make_enricher(days="14")
    await enricher.scan([Username(value="  JSmith@Corp.Example  ")])

    path, params = fake.gets[0]
    assert path == "/users/JSmith@Corp.Example"  # trimmed, case preserved
    assert params["$select"] == "id,displayName"  # resolve-only

    methods_path, _, _ = fake.collections[0]
    assert methods_path == f"/users/{OBJECT_ID}/authentication/methods"

    audits_path, audits_params, max_items = fake.collections[1]
    assert audits_path == "/auditLogs/directoryAudits"
    flt = audits_params["$filter"]
    assert flt.startswith("activityDateTime gt ")
    assert " and activityDateTime lt " in flt
    assert f"targetResources/any(t:t/id eq '{OBJECT_ID}')" in flt
    # lifecycle names pre-filtered SERVER-side (probed: or-filter honored;
    # activityType filter would 400) — keeps sync noise off the paging cap
    assert "activityDisplayName eq 'Registered method'" in flt
    assert "activityDisplayName eq 'Unregistered method'" in flt
    assert "Registration method start" not in flt
    assert "activityType" not in flt
    assert audits_params["$top"] == "100"
    assert max_items == MAX_AUDIT_ROWS


# ---------------------------------------------------------------------------
# Inventory facts (shared builder — same semantics as to_reset_evidence)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_inventory_facts(monkeypatch):
    created, _, graph = await _run(monkeypatch, FakeClient())
    props = _props(created[0])
    assert props["mfa_method_types"] == (
        "email,fido2,microsoftAuthenticator,phone,softwareOath,windowsHelloForBusiness"
    )
    assert props["mfa_method_count"] == 7  # password excluded
    assert props["mfa_newest_registration"] == CREATED_RECENT
    assert props["mfa_oldest_registration"] == CREATED_OLDER
    assert props["mfa_fido2_count"] == 1
    assert props["mfa_fido2_newest_created"] == CREATED_IN_WINDOW
    assert props["mfa_passkey_types"] == "webauthn"
    assert props["mfa_phone_types"] == "mobile,office"
    assert props["mfa_sms_signin_state"] == "disabled,enabled"
    assert props["mfa_authenticator_devices"] == "iPhone (tag-77)"
    # owner rule: country codes visible (foreign-code SIM signal), full numbers not
    assert props["mfa_phone_country_codes"] == "+1,+49"
    assert props["mfa_phone_masked"] == "+1 2*********,+49 1*********"


@pytest.mark.asyncio
async def test_privacy_full_numbers_never_but_country_codes_always(monkeypatch):
    created, _, graph = await _run(monkeypatch, FakeClient())
    props = _props(created[0])
    blob = repr(props)
    for leak in ("+491705550100", "+12015550100", "attacker@drop.example", "secret-never-stored"):
        assert leak not in blob
    # the country codes themselves DO appear (investigative signal)
    values = " ".join(str(v) for v in props.values())
    assert "+49" in values and "+1" in values


@pytest.mark.asyncio
async def test_privacy_method_nodes_carry_no_numbers_addresses_or_secrets(monkeypatch):
    """The node path is a SECOND writer of the same data — it must obey the
    same owner rule, labels included."""
    _, _, graph = await _run(monkeypatch, FakeClient())
    blob = repr([(n.nodeLabel, n.nodeProperties.model_dump()) for n in _method_nodes(graph)])
    for leak in (
        "+491705550100",  # full phone numbers
        "+12015550100",
        "attacker@drop.example",  # email addresses
        "secret-never-stored",  # password method
        "TOTPSECRETNEVERSTORED",  # softwareOath secret
    ):
        assert leak not in blob
    # the masked view + country code DO appear (the SIM signal)
    phones = [n.nodeProperties for n in _method_nodes(graph) if n.nodeProperties.phone_masked]
    assert {p.phone_masked for p in phones} == {"+49 1*********", "+1 2*********"}
    assert {p.phone_country_code for p in phones} == {"+49", "+1"}


# ---------------------------------------------------------------------------
# Cleartext PII toggles (owner amendment 15.12) — default obfuscated
# ---------------------------------------------------------------------------
def _node_blob(graph) -> str:
    return repr([(n.nodeLabel, n.nodeProperties.model_dump()) for n in _method_nodes(graph)])


@pytest.mark.asyncio
async def test_cleartext_toggle_junk_values_stay_obfuscated(monkeypatch):
    """Fail-safe towards privacy: only explicit yes-values flip the toggle;
    junk, empty or missing params keep the masked/hashed views only."""
    _, logged, graph = await _run(
        monkeypatch, FakeClient(), sms_cleartext="maybe", email_cleartext=""
    )
    blob = _node_blob(graph)
    for leak in ("+491705550100", "+12015550100", "attacker@drop.example"):
        assert leak not in blob
    assert not any("Cleartext toggle ON" in m for m in logged)


@pytest.mark.asyncio
async def test_sms_cleartext_toggle_writes_full_numbers_only(monkeypatch):
    _, logged, graph = await _run(monkeypatch, FakeClient(), sms_cleartext="true")
    phones = [
        n.nodeProperties
        for n in _method_nodes(graph)
        if n.nodeProperties.method_type == "phone"
    ]
    assert {p.phone_cleartext for p in phones} == {"+491705550100", "+12015550100"}
    # the number renders IN THE LABEL (what analysts read); the #hash tag
    # drops out there — it only stands in for correlation masking hides
    labels = {n.nodeLabel for n in _method_nodes(graph)}
    assert any("+491705550100" in l for l in labels)
    assert all("#" not in l.split(" (")[0] for l in labels if "phone" in l)
    # email stays obfuscated (its toggle is off)...
    assert all(n.nodeProperties.email_cleartext is None for n in _method_nodes(graph))
    assert "attacker@drop.example" not in _node_blob(graph)
    # ...and BOTH phone labels carry their full number (the toggle is per
    # channel, not per node), tag-free
    assert any("office +12015550100 (ph2)" in l for l in labels)
    # ...while the email label keeps the masked+tag form EXACTLY (the
    # mixed-channel contract)
    email_labels = [
        n.nodeLabel for n in _method_nodes(graph) if n.nodeProperties.method_type == "email"
    ]
    assert len(email_labels) == 1 and email_labels[0].startswith("email · #")
    # PII audit trail in the graph log
    assert any("Cleartext toggle ON" in m and "phone_cleartext" in m for m in logged)


@pytest.mark.asyncio
async def test_email_cleartext_toggle_writes_address_only(monkeypatch):
    _, logged, graph = await _run(monkeypatch, FakeClient(), email_cleartext="yes")
    email = [
        n.nodeProperties
        for n in _method_nodes(graph)
        if n.nodeProperties.method_type == "email"
    ][0]
    assert email.email_cleartext == "attacker@drop.example"
    assert "email · attacker@drop.example (e1)" in {
        n.nodeLabel for n in _method_nodes(graph)
    }  # exact: cleartext detail AND no #hash tag
    blob = _node_blob(graph)
    # phone stays obfuscated; password + TOTP secrets have no toggle, ever
    for leak in ("+491705550100", "+12015550100", "secret-never-stored",
                 "TOTPSECRETNEVERSTORED"):
        assert leak not in blob
    assert any("Cleartext toggle ON" in m and "email_cleartext" in m for m in logged)


@pytest.mark.asyncio
async def test_cleartext_labels_are_toggle_variants(monkeypatch):
    """nodeLabel IS the MERGE key, so on/off produce PARALLEL nodes by
    design (the documented trap) — but each variant is stable across runs,
    which is what makes re-scans idempotent."""
    _, _, graph_off = await _run(monkeypatch, FakeClient())
    _, _, graph_on1 = await _run(
        monkeypatch, FakeClient(), sms_cleartext="true", email_cleartext="true"
    )
    _, _, graph_on2 = await _run(
        monkeypatch, FakeClient(), sms_cleartext="true", email_cleartext="true"
    )
    labels_off = sorted(n.nodeLabel for n in _method_nodes(graph_off))
    labels_on = sorted(n.nodeLabel for n in _method_nodes(graph_on1))
    assert labels_off != labels_on  # parallel variants (documented trap)
    assert labels_on == sorted(n.nodeLabel for n in _method_nodes(graph_on2))


# ---------------------------------------------------------------------------
# MfaMethod nodes — one per non-password method, colored by registration age
# ---------------------------------------------------------------------------
def _by_type(graph) -> dict:
    """Method nodes keyed by method_type (phone has two — see _method_nodes)."""
    return {n.nodeProperties.method_type: n for n in _method_nodes(graph)}


@pytest.mark.asyncio
async def test_one_method_node_per_method_plus_has_mfa_edge(monkeypatch):
    _, logged, graph = await _run(monkeypatch, FakeClient())
    nodes = _method_nodes(graph)
    assert len(nodes) == 7  # the password method is NOT an MFA method
    assert {n.nodeType for n in nodes} == {"mfamethod"}
    assert all(n.nodeLabel and n.nodeColor for n in nodes)

    edges = graph.create_relationship.call_args_list
    assert len(edges) == 7
    assert {c.kwargs["rel_label"] for c in edges} == {"HAS_MFA"}
    assert {c.kwargs["from_obj"].value for c in edges} == {"jsmith@corp.example"}
    # every edge target is one of the nodes just written
    assert {c.kwargs["to_obj"].nodeLabel for c in edges} == {n.nodeLabel for n in nodes}

    summary = [m for m in logged if "MFA method node(s)" in m]
    assert summary == [
        "7 MFA method node(s) on 'jsmith@corp.example': 2 red (registered within 7 d), "
        "1 green (older than 14 d), 4 grey (method type reports no registration date)."
    ]


@pytest.mark.asyncio
async def test_method_node_labels_carry_detail_and_the_entra_method_id(monkeypatch):
    """nodeLabel is the sketch-wide MERGE key — the Entra method id is what
    keeps two accounts' identically-named devices apart (custom/entra/
    mfa_method_type.py); at the DEFAULT obfuscated setting the detail part
    is never PII — phone and email methods carry the #phone_hash/#email_hash
    correlation tags instead (14.12). (With the cleartext toggles on the
    detail IS the full number/address and the tag drops — see the cleartext
    tests.)"""
    from flowsint_enrichers.custom.entra.mfa_facts import email_hash, phone_hash

    _, _, graph = await _run(monkeypatch, FakeClient())
    h1, h2 = phone_hash("+491705550100"), phone_hash("+12015550100")
    eh = email_hash("attacker@drop.example")
    assert sorted(n.nodeLabel for n in _method_nodes(graph)) == [
        f"email · #{eh} (e1)",
        "fido2 · YubiKey 5 (f1)",
        "microsoftAuthenticator · iPhone (ma1)",
        f"phone · mobile +49 1********* #{h1} (ph1)",
        f"phone · office +1 2********* #{h2} (ph2)",
        "softwareOath (o1)",
        "windowsHelloForBusiness · WHfB Surface (w1)",
    ]


@pytest.mark.asyncio
async def test_method_nodes_colored_by_registration_age(monkeypatch):
    _, _, graph = await _run(monkeypatch, FakeClient())
    by_type = _by_type(graph)
    assert by_type["microsoftAuthenticator"].nodeColor == REGISTRATION_COLORS["red"]  # 2 d
    assert by_type["fido2"].nodeColor == REGISTRATION_COLORS["red"]  # 3 d
    assert by_type["windowsHelloForBusiness"].nodeColor == REGISTRATION_COLORS["green"]  # 20 d
    assert by_type["microsoftAuthenticator"].nodeProperties.age_days == 2
    assert by_type["fido2"].nodeProperties.registered_at == CREATED_IN_WINDOW
    assert by_type["windowsHelloForBusiness"].nodeProperties.last_used_at is None

    # phone/email/softwareOath report no createdDateTime (live-probed): grey,
    # and the node SAYS so instead of looking merely old
    no_date = [
        n.nodeProperties
        for n in _method_nodes(graph)
        if n.nodeColor == REGISTRATION_COLORS["grey"]
    ]
    assert len(no_date) == 4
    assert {p.registered_at for p in no_date} == {UNKNOWN_REGISTRATION}
    assert all(p.age_days is None for p in no_date)
    assert by_type["email"].nodeProperties.last_used_at is None
    # both phone methods individually, not just the collapsed dict entry
    phones = [n for n in _method_nodes(graph) if n.nodeProperties.method_type == "phone"]
    assert len(phones) == 2
    assert {n.nodeColor for n in phones} == {REGISTRATION_COLORS["grey"]}
    assert {n.nodeProperties.entra_method_id for n in phones} == {"ph1", "ph2"}


@pytest.mark.asyncio
async def test_recent_registrations_are_called_out_in_the_log(monkeypatch):
    _, logged, _ = await _run(monkeypatch, FakeClient())
    recent = [m for m in logged if m.startswith("Recent MFA registration")]
    assert len(recent) == 2  # the 2 d and 3 d methods
    assert all("registered 2 d ago" in m or "registered 3 d ago" in m for m in recent)


@pytest.mark.asyncio
async def test_color_thresholds_are_launch_params(monkeypatch):
    _, _, graph = await _run(monkeypatch, FakeClient(), red_days="1", orange_days="3")
    by_type = _by_type(graph)
    assert by_type["microsoftAuthenticator"].nodeColor == REGISTRATION_COLORS["orange"]
    assert by_type["fido2"].nodeColor == REGISTRATION_COLORS["green"]

    _, _, graph = await _run(monkeypatch, FakeClient(), orange_days="30")
    assert _by_type(graph)["windowsHelloForBusiness"].nodeColor == REGISTRATION_COLORS["orange"]


@pytest.mark.asyncio
async def test_bucket_cuts_are_exact_not_floored(monkeypatch):
    """A 3-day-old method is NOT 'within 2 days' even though its floored
    age_days property reads 2 — the color must not overstate recency."""
    _, _, graph = await _run(monkeypatch, FakeClient(), red_days="1", orange_days="2")
    by_type = _by_type(graph)
    assert by_type["microsoftAuthenticator"].nodeProperties.age_days == 2
    assert by_type["microsoftAuthenticator"].nodeColor == REGISTRATION_COLORS["green"]


@pytest.mark.asyncio
async def test_red_days_is_never_larger_than_orange_days(monkeypatch):
    """red_days=30 with orange_days=14 must not make everything red — the red
    cut is clamped to the orange one."""
    _, _, graph = await _run(monkeypatch, FakeClient(), red_days="30", orange_days="14")
    assert _by_type(graph)["windowsHelloForBusiness"].nodeColor == REGISTRATION_COLORS["green"]


@pytest.mark.asyncio
async def test_junk_color_params_fall_back_to_the_defaults(monkeypatch):
    _, _, graph = await _run(monkeypatch, FakeClient(), red_days="seven", orange_days="")
    by_type = _by_type(graph)
    assert by_type["microsoftAuthenticator"].nodeColor == REGISTRATION_COLORS["red"]
    assert by_type["windowsHelloForBusiness"].nodeColor == REGISTRATION_COLORS["green"]


@pytest.mark.asyncio
async def test_failed_methods_query_writes_no_method_nodes(monkeypatch):
    _, logged, graph = await _run(monkeypatch, FakeClient(methods_error=EntraError("boom")))
    assert _method_nodes(graph) == []
    assert graph.create_relationship.call_args_list == []
    assert any("authentication/methods query FAILED" in m for m in logged)


@pytest.mark.asyncio
async def test_password_only_account_states_the_negative(monkeypatch):
    password_only = [m for m in METHODS if "passwordAuthenticationMethod" in m["@odata.type"]]
    _, logged, graph = await _run(monkeypatch, FakeClient(methods=password_only))
    assert _method_nodes(graph) == []
    assert graph.create_relationship.call_args_list == []
    assert any("No MFA methods on 'jsmith@corp.example'" in m for m in logged)


@pytest.mark.asyncio
async def test_truncated_methods_response_is_flagged_as_a_lower_bound(monkeypatch):
    """100-entry paging cap hit: the nodes written are still true, but the
    inventory claim must say it is partial — in the log AND on the node."""
    created, logged, graph = await _run(monkeypatch, FakeClient(methods_exhausted=False))
    assert len(_method_nodes(graph)) == 7  # what came back is still written
    assert any("lower bound" in m for m in logged)
    assert "lower bounds" in _props(created[0])["mfa_inventory_truncated"]


@pytest.mark.asyncio
async def test_complete_methods_response_claimed_no_truncation(monkeypatch):
    created, _, _ = await _run(monkeypatch, FakeClient())
    assert "mfa_inventory_truncated" not in _props(created[0])


@pytest.mark.asyncio
async def test_duplicate_input_writes_the_node_and_its_methods_once(monkeypatch):
    """Same value = same graph node: postprocess() must not write it (or its
    method fan-out) twice."""
    user = Username(value="jsmith@corp.example")
    _, logged, graph = await _run(monkeypatch, FakeClient(), users=[user, user])
    assert len(graph.create_node_from_flowsint_type.call_args_list) == 1
    assert len(_method_nodes(graph)) == 7
    assert len(graph.create_relationship.call_args_list) == 7
    assert sum(1 for m in logged if "MFA method node(s)" in m) == 1


# ---------------------------------------------------------------------------
# Lifecycle facts — the attacker-registered-own-MFA signal
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_lifecycle_facts(monkeypatch):
    created, _, graph = await _run(monkeypatch, FakeClient())
    props = _props(created[0])
    assert props["mfa_registrations_in_window"] == 2  # ceremony start not counted
    assert props["mfa_unregistrations_in_window"] == 1
    assert props["mfa_recovery_resets_in_window"] == 1
    assert props["mfa_last_registration"] == REG_2  # latest of the two
    assert props["mfa_last_registration_ip"] == "203.0.113.66"
    assert props["mfa_last_unregistration"] == UNREG_1
    assert props["mfa_last_unregistration_ip"] == "198.51.100.7"
    assert props["mfa_lifecycle_window_days"] == 30


@pytest.mark.asyncio
async def test_app_initiated_row_has_no_ip(monkeypatch):
    # app-initiated lifecycle rows carry no initiatedBy.user -> the event
    # facts stand, the *_ip property stays absent
    rows = [
        {
            "activityDisplayName": "Registered method",
            "activityDateTime": REG_1,
            "result": "success",
            "initiatedBy": {"app": {"displayName": "Some Service"}},
        }
    ]
    created, _, graph = await _run(monkeypatch, FakeClient(rows=rows + LIFECYCLE_ROWS[2:]))
    props = _props(created[0])
    assert props["mfa_last_registration"] == REG_1
    assert "mfa_last_registration_ip" not in props
    assert props["mfa_last_unregistration_ip"] == "198.51.100.7"


@pytest.mark.asyncio
async def test_validated_negatives_are_explicit(monkeypatch):
    created, logged, graph = await _run(monkeypatch, FakeClient(rows=[]))
    props = _props(created[0])
    assert props["mfa_registrations_in_window"] == "none in window 30d"
    assert props["mfa_unregistrations_in_window"] == "none in window 30d"
    assert props["mfa_last_registration"] == "none in window 30d"
    assert props["mfa_last_unregistration"] == "none in window 30d"
    assert props["mfa_recovery_resets_in_window"] == 0
    assert "mfa_last_registration_ip" not in props
    assert any("validated negative" in m for m in logged)
    assert not any("FAILED" in m for m in logged)


@pytest.mark.asyncio
async def test_truncated_window_disables_negatives(monkeypatch):
    fake = FakeClient(rows=[LIFECYCLE_ROWS[0]], rows_exhausted=False)
    created, logged, graph = await _run(monkeypatch, fake)
    props = _props(created[0])
    assert props["mfa_registrations_in_window"] == 1  # lower bound, still written
    assert "mfa_unregistrations_in_window" not in props  # no negative from cut window
    assert "mfa_last_unregistration" not in props
    assert any("truncated" in m and "lower bounds" in m for m in logged)


@pytest.mark.asyncio
async def test_failed_queries_write_no_facts_no_negatives(monkeypatch):
    fake = FakeClient(methods_error=EntraError("boom"), audits_error=EntraError("boom"))
    created, logged, graph = await _run(monkeypatch, fake)
    props = _props(created[0])
    assert created[0].value == "jsmith@corp.example"  # node re-MERGEd regardless
    assert props == {}  # both endpoints failed -> nothing derived, no negatives
    assert sum(1 for m in logged if "FAILED" in m) == 2
    assert not any("validated negative" in m for m in logged)


@pytest.mark.asyncio
async def test_not_found_is_distinct_from_failed(monkeypatch):
    fake = FakeClient(user_body=None)  # 404
    created, logged, graph = await _run(monkeypatch, fake)
    assert _props(created[0]) == {}
    assert any("not found in Entra ID" in m for m in logged)
    assert not any("FAILED" in m for m in logged)


@pytest.mark.asyncio
async def test_unresolvable_username_runs_no_queries(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_mfa_methods.MsEntraClient", fake
    )
    graph = MagicMock()
    enricher = make_enricher(graph=graph)
    user = Username(value=r"CORP\jsmith")
    results = await enricher.scan([user])
    assert results == [] and fake.gets == [] and fake.collections == []
    enricher.postprocess(results, [user])
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("cannot derive a UPN" in m for m in logged)


@pytest.mark.asyncio
async def test_missing_vault_keys_fail_before_any_http_call(monkeypatch):
    class EmptyVault:
        def get_secret(self, key):
            return None

    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_mfa_methods.MsEntraClient", fake
    )
    enricher = UsernameToMfaMethodsEnricher(
        sketch_id="test-sketch", scan_id="test-scan", vault=EmptyVault(),
        params={}, graph_service=MagicMock(),
    )
    results = await enricher.scan([Username(value="jsmith@corp.example")])
    assert results == []
    assert fake.constructions == 0


# ---------------------------------------------------------------------------
# Hard design rules + wiring
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_account_node_never_carries_a_color(monkeypatch):
    """Colors live on the METHOD nodes only; the account node keeps its facts
    as plain properties (owner rule)."""
    created, _, graph = await _run(monkeypatch, FakeClient())
    node = created[0]
    assert "nodeColor" not in node.model_fields_set
    assert getattr(node, "nodeColor", None) is None
    # ...while the method nodes it owns are colored (the color path is
    # GraphService.create_node(GraphNode), never the plain create_node)
    assert all(n.nodeColor for n in _method_nodes(graph))


@pytest.mark.asyncio
async def test_duplicate_username_queried_once(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_mfa_methods.MsEntraClient", fake
    )
    enricher = make_enricher()
    await enricher.scan(
        [Username(value="jsmith@corp.example"), Username(value="jsmith@corp.example")]
    )
    assert len(fake.gets) == 1
    assert len(fake.collections) == 2  # methods + audits, not doubled


@pytest.mark.asyncio
async def test_throttle_between_the_three_calls(monkeypatch, throttle_sleeps):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_mfa_methods.MsEntraClient", fake
    )
    enricher = make_enricher()
    await enricher.scan([Username(value="jsmith@corp.example")])
    assert len(throttle_sleeps) == 2  # three calls, two gaps


@pytest.mark.asyncio
async def test_execute_end_to_end(monkeypatch, throttle_sleeps):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_mfa_methods.MsEntraClient", fake
    )
    graph = MagicMock()
    enricher = UsernameToMfaMethodsEnricher(
        sketch_id="test-sketch", scan_id="test-scan", vault=FakeVault(),
        params={"days": "14"}, graph_service=graph,
    )
    results = await enricher.execute([Username(value="jsmith@corp.example")])

    assert results and isinstance(results[0], Username)
    assert graph.flush.called
    created = [
        c.kwargs["node_obj"]
        for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    assert len(created) == 1  # the SAME Username node
    # ...plus one colored MfaMethod node and one HAS_MFA edge per method
    assert len(_method_nodes(graph)) == 7
    assert {n.nodeType for n in _method_nodes(graph)} == {"mfamethod"}
    assert {
        c.kwargs["rel_label"] for c in graph.create_relationship.call_args_list
    } == {MFA_RELATION}
    assert _props(created[0])["mfa_lifecycle_window_days"] == 14
