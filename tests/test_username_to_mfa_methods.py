"""username_to_mfa_methods — MFA inventory + registration-lifecycle facts.

Graph traffic is mocked (offline suite). Endpoint/filter shapes mirror what
was live-probed app-only 12.12/13. (see custom/username/to_mfa_methods.py
docstring): methods endpoint accepts UPN AND GUID keys; the server-side
activityDisplayName or-filter is honored (negative control verified); this
tenant emitted ZERO lifecycle rows in its visible 31-day history.
"""

import copy
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import flowsint_enrichers.custom.username.to_mfa_methods as mfa_module

from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.entra.client import EntraError
from flowsint_enrichers.custom.username.to_mfa_methods import (
    MAX_AUDIT_ROWS,
    UsernameToMfaMethodsEnricher,
)
from flowsint_types.username import Username


def iso(days_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


# fixed per session so fixture and assertion strings compare identically
CREATED_RECENT = iso(2)
CREATED_IN_WINDOW = iso(3)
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
        user_error=None,
        methods_error=None,
        audits_error=None,
    ):
        self.user_body = user_body
        self.methods = METHODS if methods is None else methods
        self.rows = LIFECYCLE_ROWS if rows is None else rows
        self.rows_exhausted = rows_exhausted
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
            return copy.deepcopy(self.methods), True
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
    return created, logged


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
    # facts land on the SAME node type — no new node types, no edges
    assert UsernameToMfaMethodsEnricher.output_schema()["type"] == "Username"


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
    created, _ = await _run(monkeypatch, FakeClient())
    props = _props(created[0])
    assert props["mfa_method_types"] == "email,fido2,microsoftAuthenticator,phone"
    assert props["mfa_method_count"] == 5  # password excluded
    assert props["mfa_newest_registration"] == CREATED_RECENT
    assert props["mfa_oldest_registration"] == CREATED_IN_WINDOW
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
    created, _ = await _run(monkeypatch, FakeClient())
    props = _props(created[0])
    blob = repr(props)
    for leak in ("+491705550100", "+12015550100", "attacker@drop.example", "secret-never-stored"):
        assert leak not in blob
    # the country codes themselves DO appear (investigative signal)
    values = " ".join(str(v) for v in props.values())
    assert "+49" in values and "+1" in values


# ---------------------------------------------------------------------------
# Lifecycle facts — the attacker-registered-own-MFA signal
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_lifecycle_facts(monkeypatch):
    created, _ = await _run(monkeypatch, FakeClient())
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
    created, _ = await _run(monkeypatch, FakeClient(rows=rows + LIFECYCLE_ROWS[2:]))
    props = _props(created[0])
    assert props["mfa_last_registration"] == REG_1
    assert "mfa_last_registration_ip" not in props
    assert props["mfa_last_unregistration_ip"] == "198.51.100.7"


@pytest.mark.asyncio
async def test_validated_negatives_are_explicit(monkeypatch):
    created, logged = await _run(monkeypatch, FakeClient(rows=[]))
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
    created, logged = await _run(monkeypatch, fake)
    props = _props(created[0])
    assert props["mfa_registrations_in_window"] == 1  # lower bound, still written
    assert "mfa_unregistrations_in_window" not in props  # no negative from cut window
    assert "mfa_last_unregistration" not in props
    assert any("truncated" in m and "lower bounds" in m for m in logged)


@pytest.mark.asyncio
async def test_failed_queries_write_no_facts_no_negatives(monkeypatch):
    fake = FakeClient(methods_error=EntraError("boom"), audits_error=EntraError("boom"))
    created, logged = await _run(monkeypatch, fake)
    props = _props(created[0])
    assert created[0].value == "jsmith@corp.example"  # node re-MERGEd regardless
    assert props == {}  # both endpoints failed -> nothing derived, no negatives
    assert sum(1 for m in logged if "FAILED" in m) == 2
    assert not any("validated negative" in m for m in logged)


@pytest.mark.asyncio
async def test_not_found_is_distinct_from_failed(monkeypatch):
    fake = FakeClient(user_body=None)  # 404
    created, logged = await _run(monkeypatch, fake)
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
async def test_facts_are_properties_never_color(monkeypatch):
    created, _ = await _run(monkeypatch, FakeClient())
    node = created[0]
    assert "nodeColor" not in node.model_fields_set
    assert getattr(node, "nodeColor", None) is None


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
    assert graph.create_relationship.call_args_list == []  # no edges
    assert _props(created[0])["mfa_lifecycle_window_days"] == 14
