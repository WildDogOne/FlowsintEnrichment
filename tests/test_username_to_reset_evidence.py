"""username_to_reset_evidence — Entra ID reset/MFA facts as node properties.

All Graph traffic is mocked (repo rule: the suite stays offline); the exact
endpoint/filter shapes mirrored here were live-probed app-only on 12.12.
(see custom/username/to_reset_evidence.py docstring).
"""

import copy
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import flowsint_enrichers.custom.username.to_reset_evidence as reset_module

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.entra.client import EntraError
from flowsint_enrichers.custom.username.to_reset_evidence import (
    MAX_AUDIT_ROWS,
    UsernameToResetEvidenceEnricher,
)
from flowsint_types.username import Username


def iso(days_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


# Fixed once per test-session so fixtures and assertions compare identical
# strings; window logic still exercises real relative-window semantics
# (30d default vs these in/out-of-window offsets).
CREATED_RECENT = iso(2)
CREATED_IN_WINDOW = iso(3)
CREATED_OLD = iso(400)
ADMIN_RECENT = iso(5)
ADMIN_OLD = iso(20)
SSPR_OK = iso(10)
SSPR_FAIL = iso(9)
REV_1 = iso(8)
REV_2 = iso(7)

OBJECT_ID = "6f0a1b2c-3d4e-5f60-7a8b-9c0d1e2f3a4b"

USER_BODY = {
    "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#users/$entity",
    "id": OBJECT_ID,
    "displayName": "Test User",
    "accountEnabled": True,
    "passwordPolicies": "None",
    "onPremisesLastSyncDateTime": "2026-12-11T03:11:00Z",
    "passwordProfile": {
        "forceChangePasswordNextSignIn": True,
        "forceChangePasswordNextSignInWithMfa": False,
    },
    # NO signInActivity here: live-probed it only resolves against the
    # object Guid (UPN key 400s "Get By Key ... valid Guid") — separate call:
}

SIGNIN_BODY = {
    "id": OBJECT_ID,
    "signInActivity": {
        "lastSignInDateTime": "2026-12-09T17:30:00Z",
        # 1900 sentinel = "never" — must NOT be stored as a timestamp
        "lastSuccessfulSignInDateTime": "1900-01-01T00:00:00Z",
        "lastNonInteractiveSignInDateTime": "2026-12-01T00:00:00Z",
    },
}

METHODS = [
    {
        "@odata.type": "#microsoft.graph.passwordAuthenticationMethod",
        "id": "p1",
        "password": "secret-never-stored",
        "createdDateTime": CREATED_OLD,
        "hasPassword": True,
    },
    {
        # live-verified: email methods carry no createdDateTime — and the
        # address itself must never reach the graph
        "@odata.type": "#microsoft.graph.emailAuthenticationMethod",
        "id": "e1",
        "emailAddress": "attacker@drop.example",
        "lastUsedDateTime": CREATED_OLD,
    },
    {
        # phone methods carry NO createdDateTime (live-verified) — and the
        # number itself must never reach the graph
        "@odata.type": "#microsoft.graph.phoneAuthenticationMethod",
        "id": "ph1",
        "phoneNumber": "+491705550100",
        "phoneType": "mobile",
        "smsSignInState": "disabled",
    },
    {
        "@odata.type": "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod",
        "id": "ma1",
        "displayName": "iPhone",
        "createdDateTime": CREATED_RECENT,  # inside the 30d window — the alarm signal
        "lastUsedDateTime": iso(1),
    },
    {
        "@odata.type": "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod",
        "id": "ma2",
        "displayName": "Pixel",
        "createdDateTime": CREATED_OLD,
    },
    {
        "@odata.type": "#microsoft.graph.fido2AuthenticationMethod",
        "id": "f1",
        "displayName": "YubiKey 5",
        "model": "YubiKey 5",
        "attestationLevel": "attested",
        "createdDateTime": CREATED_IN_WINDOW,  # inside the window
        "passkeyType": "webauthn",
    },
]

AUDITS = [
    {
        "activityDisplayName": "Update user",
        "activityDateTime": iso(1),
        "result": "success",
    },
    {
        "activityDisplayName": "Reset password (by admin)",
        "activityDateTime": ADMIN_OLD,  # older admin reset — not the latest
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "oldadmin@corp.example"}},
    },
    {
        "activityDisplayName": "Reset password (by admin)",
        "activityDateTime": ADMIN_RECENT,
        "result": "success",
        "initiatedBy": {
            "user": {
                "userPrincipalName": "helperadmin@corp.example",
                "ipAddress": "198.51.100.7",
            }
        },
        "additionalDetails": [{"name": "OnPremisesAgent", "value": "AADConnect"}],
    },
    {
        "activityDisplayName": "Reset password (self-service)",
        "activityDateTime": SSPR_OK,
        "result": "success",
    },
    {
        # rejected ceremony attempt — counted, not a reset
        "activityDisplayName": "Reset password (self-service)",
        "activityDateTime": SSPR_FAIL,
        "result": "failure",
        "resultReason": "OnPremisesPolicyViolation",
    },
    {
        "activityDisplayName": "Self-service password reset flow activity progress",
        "activityDateTime": SSPR_FAIL,
        "result": "failure",
    },
    {
        "activityDisplayName": "Update StsRefreshTokenValidFrom Timestamp",
        "activityDateTime": REV_1,
        "result": "success",
    },
    {
        "activityDisplayName": "Update StsRefreshTokenValidFrom Timestamp",
        "activityDateTime": REV_2,
        "result": "success",
    },
]


_UNSET = object()


class FakeClient:
    """Stands in for MsEntraClient with the live-probed response shapes."""

    def __init__(
        self,
        user_body=_UNSET,
        methods=None,
        audits=None,
        audits_exhausted=True,
        user_error=None,
        signin_error=None,
        signin_body=_UNSET,
        methods_error=None,
        audits_error=None,
    ):
        self.user_body = USER_BODY if user_body is _UNSET else user_body
        self.signin_body = SIGNIN_BODY if signin_body is _UNSET else signin_body
        self.methods = methods if methods is not None else METHODS
        self.audits = audits if audits is not None else AUDITS
        self.audits_exhausted = audits_exhausted
        self.user_error = user_error
        self.signin_error = signin_error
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
        if path == f"/users/{OBJECT_ID}":
            # signInActivity call — ONLY ever made with the object Guid key
            assert "signInActivity" in (params or {}).get("$select", "")
            if self.signin_error:
                raise self.signin_error
            return copy.deepcopy(self.signin_body)
        if path.startswith("/users/"):
            if self.user_error:
                raise self.user_error
            assert "signInActivity" not in (params or {}).get("$select", "")
            if self.user_body is None:
                return None  # 404
            return copy.deepcopy(self.user_body)
        raise AssertionError(f"unexpected graph_get path: {path}")

    def graph_get_collection(self, path, params=None, max_items=500):
        self.collections.append((path, params, max_items))
        if "authentication/methods" in path:
            if self.methods_error:
                raise self.methods_error
            return self.methods, True
        if "directoryAudits" in path:
            if self.audits_error:
                raise self.audits_error
            return self.audits, self.audits_exhausted
        raise AssertionError(f"unexpected collection path: {path}")


class FakeVault:
    def get_secret(self, key):
        return {
            "ENTRA_TENANT_ID": "tenant",
            "ENTRA_CLIENT_ID": "client",
            "ENTRA_CLIENT_SECRET": "secret",
        }.get(key)


def make_enricher(graph=None, **params):
    return UsernameToResetEvidenceEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params=params,
        graph_service=graph or MagicMock(),
    )


@pytest.fixture(autouse=True)
def throttle_sleeps(monkeypatch):
    sleeps: list = []
    monkeypatch.setattr(reset_module, "time", SimpleNamespace(sleep=sleeps.append))
    return sleeps


async def _run(monkeypatch, fake, users=None, **params):
    """scan + postprocess; returns (created_nodes, logged_messages)."""
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_reset_evidence.MsEntraClient", fake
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
    return created, logged


def _props(node) -> dict:
    return dict(node.model_extra or {})


# ---------------------------------------------------------------------------
# Registry + metadata
# ---------------------------------------------------------------------------
def test_enricher_is_registered():
    enricher = ENRICHER_REGISTRY.get_enricher("username_to_reset_evidence", "s", "s")
    assert enricher.name() == "username_to_reset_evidence"


def test_metadata():
    assert UsernameToResetEvidenceEnricher.category() == "Username"
    assert UsernameToResetEvidenceEnricher.key() == "value"
    assert UsernameToResetEvidenceEnricher.input_schema()["type"] == "Username"
    # facts land on the SAME node type — no new node types
    assert UsernameToResetEvidenceEnricher.output_schema()["type"] == "Username"


# ---------------------------------------------------------------------------
# UPN normalization (Username.value is unvalidated upstream)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "value,expected",
    [
        ("jsmith@corp.example", "jsmith@corp.example"),
        ("  JSmith@Corp.Example  ", "JSmith@Corp.Example"),  # Graph is case-insensitive
        (r"mail.corp.example\jsmith", "jsmith@mail.corp.example"),
        (r"CORP\jsmith", None),  # NetBIOS domain: no UPN to build
        ("jsmith", None),
        ("   ", None),
        ("mail.corp.example\\", None),
    ],
)
def test_upn_lookup(value, expected):
    assert UsernameToResetEvidenceEnricher._upn_lookup(value) == expected


@pytest.mark.asyncio
async def test_unresolvable_username_runs_no_queries(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_reset_evidence.MsEntraClient", fake
    )
    graph = MagicMock()
    enricher = make_enricher(graph=graph)
    user = Username(value=r"CORP\jsmith")
    results = await enricher.scan([user])
    assert results == []
    assert fake.gets == [] and fake.collections == []
    enricher.postprocess(results, [user])
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("cannot derive a UPN" in m for m in logged)
    assert not any("FAILED" in m for m in logged)


# ---------------------------------------------------------------------------
# Request shapes — exact live-probed forms
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_request_shapes(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_reset_evidence.MsEntraClient", fake
    )
    enricher = make_enricher(days="14")
    await enricher.scan([Username(value="jsmith@corp.example")])

    path, params = fake.gets[0]
    assert path == f"/users/jsmith@corp.example"  # @ verbatim, case preserved
    # signInActivity NEVER in the UPN-key call (400s there — live-probed)
    assert "signInActivity" not in params["$select"]
    assert "passwordProfile" in params["$select"]

    signin_path, signin_params = fake.gets[1]
    assert signin_path == f"/users/{OBJECT_ID}"  # by object Guid only
    assert signin_params["$select"] == "id,signInActivity"

    methods_path, _, _ = fake.collections[0]
    assert methods_path == f"/users/{OBJECT_ID}/authentication/methods"

    audits_path, audits_params, max_items = fake.collections[1]
    assert audits_path == "/auditLogs/directoryAudits"
    flt = audits_params["$filter"]
    # time window MUST be in $filter (query params are ignored by this API)
    assert flt.startswith("activityDateTime gt ")
    assert " and activityDateTime lt " in flt
    # target-guid filter (verified working); activityType filter is BROKEN
    assert f"targetResources/any(t:t/id eq '{OBJECT_ID}')" in flt
    assert "activityType" not in flt
    assert audits_params["$top"] == "100"
    assert max_items == MAX_AUDIT_ROWS


@pytest.mark.asyncio
async def test_window_days_bounded_and_written(monkeypatch):
    fake = FakeClient()
    created, _ = await _run(monkeypatch, fake, days="999")
    props = _props(created[0])
    assert props["reset_evidence_window_days"] == 30  # directoryAudits range cap
    flt = fake.collections[1][1]["$filter"]
    start = datetime.fromisoformat(flt.split(" gt ")[1].split(" and ")[0].replace("Z", "+00:00"))
    age_days = (datetime.now(timezone.utc) - start).total_seconds() / 86400
    assert 29.9 < age_days < 30.1


# ---------------------------------------------------------------------------
# Facts on the node
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_user_facts(monkeypatch):
    created, _ = await _run(monkeypatch, FakeClient())
    props = _props(created[0])
    assert props["entra_object_id"] == OBJECT_ID
    assert props["entra_account_enabled"] is True
    assert props["entra_password_policies"] == "None"
    assert props["entra_onpremises_last_sync"] == "2026-12-11T03:11:00Z"
    # raw facts, no interpretation (the flag is NOT enforced for synced users)
    assert props["entra_force_change_password"] is True
    assert props["entra_force_change_password_with_mfa"] is False
    # neutral name — these timestamps include attacker sign-ins
    assert props["entra_last_sign_in"] == "2026-12-09T17:30:00Z"
    # 1900 sentinel = never, not a timestamp
    assert "entra_last_successful_sign_in" not in props


@pytest.mark.asyncio
async def test_mfa_facts_and_privacy(monkeypatch):
    created, _ = await _run(monkeypatch, FakeClient())
    props = _props(created[0])
    assert props["mfa_method_types"] == "email,fido2,microsoftAuthenticator,phone"
    assert props["mfa_method_count"] == 5  # every non-password method (email counts)
    assert props["mfa_newest_registration"] == CREATED_RECENT
    # attacker-registered-MFA signal: the two in-window registrations
    assert props["mfa_registered_in_window"] == f"{CREATED_IN_WINDOW},{CREATED_RECENT}"
    assert props["mfa_phone_types"] == "mobile"
    assert props["mfa_sms_signin_state"] == "disabled"
    # owner rule: country code visible, full number never
    assert props["mfa_phone_country_codes"] == "+49"
    assert props["mfa_phone_masked"] == "+49 1*********"
    # PRIVACY: no phone numbers, email addresses, or password fields anywhere
    blob = repr(props)
    for leak in ("+491705550100", "attacker@drop.example", "secret-never-stored"):
        assert leak not in blob


@pytest.mark.asyncio
async def test_audit_facts(monkeypatch):
    created, _ = await _run(monkeypatch, FakeClient())
    props = _props(created[0])
    assert props["password_last_admin_reset"] == ADMIN_RECENT  # latest admin row wins
    assert props["password_last_admin_reset_by"] == "helperadmin@corp.example"
    assert props["password_last_sspr_reset"] == SSPR_OK
    assert props["sspr_failures_in_window"] == 2  # failed reset + failed ceremony step
    assert props["session_revocations_in_window"] == 2
    assert props["reset_method"] == "admin"  # admin(5d) newer than sspr(10d)


@pytest.mark.asyncio
async def test_reset_method_sspr_when_newer(monkeypatch):
    audits = [
        {
            "activityDisplayName": "Reset password (by admin)",
            "activityDateTime": iso(20),
            "result": "success",
        },
        {
            "activityDisplayName": "Reset password (self-service)",
            "activityDateTime": iso(2),
            "result": "success",
        },
    ]
    created, _ = await _run(monkeypatch, FakeClient(audits=audits))
    assert _props(created[0])["reset_method"] == "sspr"


# ---------------------------------------------------------------------------
# Validated negatives vs failures vs truncation — strictly distinct
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_validated_negatives_are_explicit(monkeypatch):
    created, logged = await _run(monkeypatch, FakeClient(methods=[], audits=[]))
    props = _props(created[0])
    assert props["password_last_admin_reset"] == "none in window 30d"
    assert props["password_last_sspr_reset"] == "none in window 30d"
    assert props["mfa_registered_in_window"] == "none in window 30d"
    assert props["reset_method"] == "none-in-window"
    assert props["sspr_failures_in_window"] == 0
    assert props["session_revocations_in_window"] == 0
    assert any("validated negative" in m for m in logged)
    assert not any("FAILED" in m for m in logged)


@pytest.mark.asyncio
async def test_mfa_negative_qualified_when_coverage_partial(monkeypatch):
    # phone methods report no createdDateTime — a bare "none in window" would
    # overstate what was actually observable, so the negative says so.
    phone_only = [m for m in METHODS if "phoneAuthenticationMethod" in m["@odata.type"]]
    created, _ = await _run(monkeypatch, FakeClient(methods=phone_only, audits=[]))
    props = _props(created[0])
    assert props["mfa_registered_in_window"] == (
        "none in window 30d (only methods reporting createdDateTime)"
    )


@pytest.mark.asyncio
async def test_truncated_window_disables_negatives(monkeypatch):
    fake = FakeClient(audits=[AUDITS[2]], audits_exhausted=False)
    created, logged = await _run(monkeypatch, fake)
    props = _props(created[0])
    assert props["password_last_admin_reset"] == ADMIN_RECENT  # positives still written
    assert "password_last_sspr_reset" not in props  # no negative from a cut window
    # a cut window could hide a newer reset via the other channel — no ranking
    assert "reset_method" not in props
    assert any("truncated" in m and "lower bounds" in m for m in logged)


@pytest.mark.asyncio
async def test_failed_queries_write_no_facts_no_negatives(monkeypatch):
    fake = FakeClient(
        audits_error=EntraError("boom"), methods_error=EntraError("boom")
    )
    created, logged = await _run(monkeypatch, fake)
    props = _props(created[0])
    assert created[0].value == "jsmith@corp.example"  # node re-MERGEd regardless
    assert created[0].nodeLabel == "jsmith@corp.example"
    assert "password_last_admin_reset" not in props
    assert "mfa_method_types" not in props
    assert "none in window" not in repr(props)
    # user facts (endpoint 1 succeeded) survive the endpoint 2/3 failures
    assert props["entra_object_id"] == OBJECT_ID
    assert sum(1 for m in logged if "FAILED" in m) == 2
    assert not any("validated negative" in m for m in logged)


@pytest.mark.asyncio
async def test_total_lookup_failure_stamps_nothing(monkeypatch):
    fake = FakeClient(user_error=EntraError("403 insufficient privileges"))
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_reset_evidence.MsEntraClient", fake
    )
    graph = MagicMock()
    enricher = make_enricher(graph=graph)
    user = Username(value="jsmith@corp.example")
    results = await enricher.scan([user])
    assert results == []
    enricher.postprocess(results, [user])
    created = [c.kwargs["node_obj"] for c in graph.create_node_from_flowsint_type.call_args_list]
    assert _props(created[0]) == {}  # bare re-MERGE, properties untouched
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("user lookup FAILED" in m for m in logged)


@pytest.mark.asyncio
async def test_not_found_is_distinct_from_failed(monkeypatch):
    fake = FakeClient(user_body=None)  # graph_get returns None on 404
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_reset_evidence.MsEntraClient", fake
    )
    graph = MagicMock()
    enricher = make_enricher(graph=graph)
    user = Username(value="ghost@corp.example")
    results = await enricher.scan([user])
    assert results == []
    enricher.postprocess(results, [user])
    logged = [c.args[0] for c in graph.log_graph_message.call_args_list]
    assert any("not found in Entra ID" in m for m in logged)
    assert not any("FAILED" in m for m in logged)


# ---------------------------------------------------------------------------
# signInActivity by Guid — degradation when that call fails (live-probed:
# UPN key 400s "Get By Key ... valid Guid", Guid key 200s)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_signin_activity_failure_degrades(monkeypatch):
    fake = FakeClient(
        signin_error=EntraError(
            "HTTP 400: Get By Key only supports UserId and the key has to be a valid Guid"
        )
    )
    created, logged = await _run(monkeypatch, fake)
    props = _props(created[0])
    assert len(fake.gets) == 2  # UPN lookup + signInActivity-by-Guid attempt
    assert fake.gets[1][0] == f"/users/{OBJECT_ID}"
    assert "entra_last_sign_in" not in props  # degraded, stays open
    assert props["entra_force_change_password"] is True  # other facts survive
    assert any("AuditLog.Read.All" in m for m in logged)


@pytest.mark.asyncio
async def test_signin_activity_absent_body_stays_silent(monkeypatch):
    # plausible live case: tenant without Entra P1/P2 — the GUID call returns
    # 200 but no signInActivity key. Facts stay absent, no degradation noise.
    fake = FakeClient(signin_body={"id": OBJECT_ID})
    created, logged = await _run(monkeypatch, fake)
    props = _props(created[0])
    assert "entra_last_sign_in" not in props
    assert "entra_last_successful_sign_in" not in props
    assert props["entra_object_id"] == OBJECT_ID  # other facts unaffected
    assert not any("signInActivity" in m for m in logged)


# ---------------------------------------------------------------------------
# Vault pre-flight
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_missing_vault_keys_fail_before_any_http_call(monkeypatch):
    class EmptyVault:
        def get_secret(self, key):
            return None

    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_reset_evidence.MsEntraClient", fake
    )
    enricher = UsernameToResetEvidenceEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=EmptyVault(),
        params={},
        graph_service=MagicMock(),
    )
    results = await enricher.scan([Username(value="jsmith@corp.example")])
    assert results == []
    assert fake.constructions == 0


# ---------------------------------------------------------------------------
# Hard design rules + wiring
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_facts_are_properties_never_color_or_judgement(monkeypatch):
    created, _ = await _run(monkeypatch, FakeClient())
    node = created[0]
    # facts are node PROPERTIES only — the enricher never touches nodeColor
    assert "nodeColor" not in node.model_fields_set
    assert getattr(node, "nodeColor", None) is None
    # no freeform judgement: every derived string is one of the fixed shapes
    props = _props(node)
    for key in ("password_last_admin_reset", "password_last_sspr_reset"):
        value = props[key]
        assert value[:1].isdigit() or value.startswith("none in window ")
    assert props["reset_method"] in ("admin", "sspr", "none-in-window")


@pytest.mark.asyncio
async def test_duplicate_username_queried_once(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_reset_evidence.MsEntraClient", fake
    )
    enricher = make_enricher()
    await enricher.scan(
        [Username(value="jsmith@corp.example"), Username(value="jsmith@corp.example")]
    )
    assert len(fake.gets) == 2  # UPN + signInActivity-by-Guid, not doubled
    assert len(fake.collections) == 2  # methods + audits, not doubled


@pytest.mark.asyncio
async def test_throttle_between_the_four_calls(monkeypatch, throttle_sleeps):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_reset_evidence.MsEntraClient", fake
    )
    enricher = make_enricher()
    await enricher.scan([Username(value="jsmith@corp.example")])
    assert len(throttle_sleeps) == 3  # four calls, three gaps


@pytest.mark.asyncio
async def test_execute_end_to_end(monkeypatch, throttle_sleeps):
    fake = FakeClient()
    monkeypatch.setattr(
        "flowsint_enrichers.custom.username.to_reset_evidence.MsEntraClient", fake
    )
    graph = MagicMock()
    enricher = UsernameToResetEvidenceEnricher(
        sketch_id="test-sketch",
        scan_id="test-scan",
        vault=FakeVault(),
        params={"days": "14"},
        graph_service=graph,
    )
    results = await enricher.execute([Username(value="jsmith@corp.example")])

    assert results and isinstance(results[0], Username)
    assert graph.flush.called
    created = [
        c.kwargs["node_obj"]
        for c in graph.create_node_from_flowsint_type.call_args_list
    ]
    assert len(created) == 1  # the SAME Username node, no new nodes
    assert graph.create_relationship.call_args_list == []  # no edges either
    assert _props(created[0])["reset_evidence_window_days"] == 14
