import pytest

from flowsint_enrichers.custom.xdr.client import MsXdrClient, XdrError


class FakeResponse:
    def __init__(self, status_code=200, payload=None, headers=None, text=""):
        self.status_code = status_code
        self._payload = payload
        self.headers = headers or {}
        self.text = text

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


def make_client(**overrides):
    kwargs = {"tenant_id": "t", "client_id": "c", "client_secret": "s"}
    kwargs.update(overrides)
    return MsXdrClient(**kwargs)


def test_missing_credentials_raise_with_vault_hint():
    with pytest.raises(XdrError, match="XDR_CLIENT_SECRET"):
        MsXdrClient(tenant_id="t", client_id="c", client_secret=None)


def test_kql_str_escapes_backslash_and_quote():
    from flowsint_enrichers.custom.xdr.client import kql_str

    assert kql_str('jo"hn') == '"jo\\"hn"'
    assert kql_str("dom\\user") == '"dom\\\\user"'


def test_hunting_call_pins_endpoint_and_body(monkeypatch):
    """Regression: /security/hunting/query does not exist (HTTP 400); the call
    must go to runHuntingQuery with a capital-Q Query body."""
    seen = {}

    def fake_post(url, data=None, json=None, headers=None, timeout=None):
        if "oauth2" in url:
            return FakeResponse(payload={"access_token": "tok", "expires_in": 3600})
        seen["url"] = url
        seen["json"] = json
        return FakeResponse(payload={"results": []})

    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.requests.post", fake_post)
    make_client().hunting_query("DeviceLogonEvents | take 1")
    assert seen["url"] == "https://graph.microsoft.com/v1.0/security/runHuntingQuery"
    assert seen["json"] == {"Query": "DeviceLogonEvents | take 1"}


def test_token_is_cached_across_queries(monkeypatch):
    calls = []

    def fake_post(url, data=None, json=None, headers=None, timeout=None):
        calls.append(url)
        if "oauth2" in url:
            return FakeResponse(payload={"access_token": "tok", "expires_in": 3600})
        return FakeResponse(payload={"results": [{"DeviceName": "pc1"}]})

    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.requests.post", fake_post)
    client = make_client()

    assert client.hunting_query("q1") == [{"DeviceName": "pc1"}]
    assert client.hunting_query("q2") == [{"DeviceName": "pc1"}]
    # 2 token calls would mean no caching: auth once + two hunting calls.
    assert [u for u in calls if "oauth2" in u] == calls[:1]
    assert len(calls) == 3


def test_auth_failure_raises_xdrerror_with_body(monkeypatch):
    def fake_post(url, data=None, json=None, headers=None, timeout=None):
        return FakeResponse(status_code=400, payload={"error": {"code": "invalid_client"}})

    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.requests.post", fake_post)
    with pytest.raises(XdrError, match="invalid_client"):
        make_client().get_token()


def test_rate_limit_retries_then_succeeds(monkeypatch):
    attempts = {"n": 0}
    slept = []

    def fake_post(url, data=None, json=None, headers=None, timeout=None):
        if "oauth2" in url:
            return FakeResponse(payload={"access_token": "tok", "expires_in": 3600})
        attempts["n"] += 1
        if attempts["n"] == 1:
            return FakeResponse(status_code=429, headers={"Retry-After": "0"}, text="slow down")
        return FakeResponse(payload={"results": [{"DeviceName": "pc1"}]})

    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.requests.post", fake_post)
    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.time.sleep", lambda s: slept.append(s))

    assert make_client().hunting_query("q") == [{"DeviceName": "pc1"}]
    assert attempts["n"] == 2
    assert slept == [0.0]


def test_persistent_rate_limit_gives_up_with_error(monkeypatch):
    def fake_post(url, data=None, json=None, headers=None, timeout=None):
        if "oauth2" in url:
            return FakeResponse(payload={"access_token": "tok", "expires_in": 3600})
        return FakeResponse(status_code=429, headers={"Retry-After": "0"}, text="slow down")

    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.requests.post", fake_post)
    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.time.sleep", lambda s: None)

    with pytest.raises(XdrError, match="after 4 attempts"):
        make_client().hunting_query("q")


def test_401_refreshes_token_once(monkeypatch):
    tokens = {"n": 0}

    def fake_post(url, data=None, json=None, headers=None, timeout=None):
        if "oauth2" in url:
            tokens["n"] += 1
            return FakeResponse(payload={"access_token": f"tok{tokens['n']}", "expires_in": 3600})
        if headers.get("Authorization") == "Bearer tok1":
            return FakeResponse(status_code=401, text="expired")
        return FakeResponse(payload={"results": []})

    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.requests.post", fake_post)
    assert make_client().hunting_query("q") == []
    assert tokens["n"] == 2


def test_persistent_401_raises_after_single_refresh(monkeypatch):
    tokens = {"n": 0}

    def fake_post(url, data=None, json=None, headers=None, timeout=None):
        if "oauth2" in url:
            tokens["n"] += 1
            return FakeResponse(payload={"access_token": f"tok{tokens['n']}", "expires_in": 3600})
        return FakeResponse(status_code=401, text="no permission")

    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.requests.post", fake_post)
    with pytest.raises(XdrError, match="HTTP 401"):
        make_client().hunting_query("q")
    # Exactly one refresh — no hammering Entra with client-credentials calls.
    assert tokens["n"] == 2


def test_transport_errors_are_wrapped_as_xdrerror(monkeypatch):
    import requests as _requests

    def fake_post(url, data=None, json=None, headers=None, timeout=None):
        raise _requests.ConnectionError("egress blocked")

    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.requests.post", fake_post)
    with pytest.raises(XdrError, match="egress blocked"):
        make_client().hunting_query("q")


# ---------------------------------------------------------------------------
# alerts_window (alerts_v2 GET + OData) — live-verified: createdDateTime
# filter, NO nextLink ever (silent truncation) -> $skip paging with
# $orderby=createdDateTime desc so a capped window keeps the RECENT alerts.
# ---------------------------------------------------------------------------
def _fake_alerts_get(pages, seen):
    """pages: list of response payloads, one per request."""

    def fake_get(url, headers=None, params=None, timeout=None):
        seen.setdefault("urls", []).append(url)
        seen.setdefault("params", []).append(params)
        page = pages[min(len(seen["urls"]) - 1, len(pages) - 1)]
        return FakeResponse(payload=page)

    return fake_get


def fake_token_post(url, data=None, json=None, headers=None, timeout=None):
    return FakeResponse(payload={"access_token": "tok", "expires_in": 3600})


def _patch_token(monkeypatch):
    monkeypatch.setattr(
        "flowsint_enrichers.custom.xdr.client.requests.post", fake_token_post
    )


def test_alerts_window_pins_endpoint_and_odata_params(monkeypatch):
    seen = {}
    _patch_token(monkeypatch)
    pages = [{"value": [{"id": "1"}]}]  # short page -> single request
    monkeypatch.setattr(
        "flowsint_enrichers.custom.xdr.client.requests.get", _fake_alerts_get(pages, seen)
    )
    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.time.sleep", lambda s: None)

    alerts, exhausted = make_client().alerts_window("2026-11-12T00:00:00Z")
    assert alerts == [{"id": "1"}]
    assert exhausted is True  # short page -> range fully drained
    assert seen["urls"][0] == "https://graph.microsoft.com/v1.0/security/alerts_v2"
    params = seen["params"][0]
    # createdDateTime, NOT eventDateTime (beta schema) — live-probed 400.
    assert params["$filter"] == "createdDateTime ge 2026-11-12T00:00:00Z"
    # newest-first is MANDATORY: default order is ascending and a capped
    # window would otherwise keep only the oldest alerts (live-probed).
    assert params["$orderby"] == "createdDateTime desc"
    assert params["$skip"] == "0"
    assert params["$top"] == "50"


def test_alerts_window_pages_with_skip_until_short_page(monkeypatch):
    seen = {}
    _patch_token(monkeypatch)
    full = {"value": [{"id": str(i)} for i in range(50)]}
    pages = [full, full, {"value": [{"id": "short"}]}]
    monkeypatch.setattr(
        "flowsint_enrichers.custom.xdr.client.requests.get", _fake_alerts_get(pages, seen)
    )
    slept = []
    monkeypatch.setattr(
        "flowsint_enrichers.custom.xdr.client.time.sleep", slept.append
    )

    alerts, exhausted = make_client().alerts_window("2026-11-12T00:00:00Z", max_alerts=500)
    assert len(alerts) == 101
    assert exhausted is True
    # NO @odata.nextLink exists on this endpoint — paging is $skip-based
    assert [p["$skip"] for p in seen["params"]] == ["0", "50", "100"]
    assert slept == [0.5, 0.5]  # polite gap between pages


def test_alerts_window_stops_at_max_alerts(monkeypatch):
    seen = {}
    _patch_token(monkeypatch)
    full = {"value": [{"id": str(i)} for i in range(50)]}
    monkeypatch.setattr(
        "flowsint_enrichers.custom.xdr.client.requests.get",
        _fake_alerts_get([full], seen),
    )
    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.time.sleep", lambda s: None)

    alerts, exhausted = make_client().alerts_window("2026-11-12T00:00:00Z", max_alerts=120)
    assert len(alerts) == 120
    assert exhausted is False  # cap hit mid-range -> truncated, no negatives allowed
    assert len(seen["urls"]) == 3  # 50+50+50 fetched, truncated to the cap


def test_alerts_window_retries_rate_limit_then_succeeds(monkeypatch):
    attempts = {"n": 0}
    _patch_token(monkeypatch)

    def fake_get(url, headers=None, params=None, timeout=None):
        attempts["n"] += 1
        if attempts["n"] == 1:
            return FakeResponse(status_code=429, headers={"Retry-After": "0"}, text="slow")
        return FakeResponse(payload={"value": [{"id": "1"}]})

    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.requests.get", fake_get)
    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.time.sleep", lambda s: None)

    assert make_client().alerts_window("2026-11-12T00:00:00Z")[0] == [{"id": "1"}]
    assert attempts["n"] == 2


def test_alerts_window_bad_request_raises_immediately(monkeypatch):
    _patch_token(monkeypatch)

    def fake_get(url, headers=None, params=None, timeout=None):
        return FakeResponse(status_code=400, payload={"error": {"code": "BadRequest"}})

    monkeypatch.setattr("flowsint_enrichers.custom.xdr.client.requests.get", fake_get)
    with pytest.raises(XdrError, match="HTTP 400"):
        make_client().alerts_window("2026-11-12T00:00:00Z")
