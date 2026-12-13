"""Shared Microsoft Entra ID (Microsoft Graph) access for the custom enrichers.

Plain `requests` only — same rationale as custom/xdr/client.py: the flowsint-api
image ships `requests` but no MSAL/azure-identity, and there is no way to
pip-install at runtime.

Auth is client-credentials (app-only) against Entra ID against the SAME Graph
host as the XDR enrichers (`graph.microsoft.com/v1.0`), so the token flow is
deliberately identical; only the endpoints and required app permissions differ:

- /users/<id>: User.Read.All. The signInActivity property additionally
  needs AuditLog.Read.All (MS docs) and resolves ONLY against a GUID key —
  a UPN key 400s ("Get By Key only supports UserId and the key has to be a
  valid Guid").
- /users/<id>/authentication/methods: UserAuthenticationMethod.Read.All.
- /auditLogs/directoryAudits: AuditLog.Read.All (live role list; the
  least-privileged grant — no scoped directory-audit permission exists,
  Directory.Read.All is the broader alternative).

The app registration in the Flowsint ENTRA_* vault keys must have these with
admin consent; a missing one surfaces as HTTP 403 and the enricher degrades
per-endpoint (see custom/username/to_reset_evidence.py).
"""

import time
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

import requests

TOKEN_URL = "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
TOKEN_SCOPE = "https://graph.microsoft.com/.default"
GRAPH_BASE = "https://graph.microsoft.com/v1.0"

DEFAULT_TIMEOUT = 30
MAX_RETRIES = 4
BACKOFF_BASE = 2.0
MAX_BACKOFF = 60.0


class EntraError(RuntimeError):
    """Any Entra Graph auth or request failure (carries the API error body)."""


def _error_body(response: requests.Response, limit: int = 300) -> str:
    try:
        body = response.json()
    except ValueError:
        body = response.text
    return str(body)[:limit]


def encode_path(path: str) -> str:
    """Percent-encode each path segment, keeping the slashes.

    Live-probed 12.12, two schema lies caught:
    - a guest account's UPN is `foo_bar_tenant_externalsharepoint.com#EXT#user`
      — the raw `#` truncates the request path at the URL fragment and Graph
      answers 404 for a user that exists, so `#` must be percent-encoded;
    - encoding `@` is equally fatal: Graph then parses the key as a Guid and
      answers 400 ("Get By Key only supports UserId and the key has to be a
      valid Guid"), so `@` must be left verbatim.
    Hence safe="@": encode the URL-breaking rest, keep the UPN recognizable.
    """
    return "/".join(urllib.parse.quote(segment, safe="@") for segment in path.split("/"))


class MsEntraClient:
    """Minimal Microsoft Graph client for Entra directory/audit reads (app-only)."""

    def __init__(
        self,
        tenant_id: Optional[str],
        client_id: Optional[str],
        client_secret: Optional[str],
        timeout: int = DEFAULT_TIMEOUT,
    ):
        missing = [
            name
            for name, value in (
                ("ENTRA_TENANT_ID", tenant_id),
                ("ENTRA_CLIENT_ID", client_id),
                ("ENTRA_CLIENT_SECRET", client_secret),
            )
            if not value
        ]
        if missing:
            raise EntraError(
                f"Missing Entra credentials: {', '.join(missing)}. "
                "Create these keys in the Flowsint Vault."
            )
        self.tenant_id = str(tenant_id)
        self.client_id = str(client_id)
        self.client_secret = str(client_secret)
        self.timeout = timeout
        self._token: Optional[str] = None
        self._token_expires_at: float = 0.0

    def get_token(self) -> str:
        """Client-credentials token, cached until ~60 s before expiry."""
        if self._token and time.time() < self._token_expires_at - 60:
            return self._token

        try:
            response = requests.post(
                TOKEN_URL.format(tenant_id=self.tenant_id),
                data={
                    "grant_type": "client_credentials",
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                    "scope": TOKEN_SCOPE,
                },
                timeout=30,
            )
        except requests.RequestException as e:
            raise EntraError(f"Token request to Entra ID failed: {e}") from e

        if response.status_code != 200:
            raise EntraError(
                f"Entra token request failed (HTTP {response.status_code}): {_error_body(response)}"
            )

        data = response.json()
        self._token = data["access_token"]
        self._token_expires_at = time.time() + int(data.get("expires_in", 3600))
        return self._token

    def graph_get(self, path: str, params: Optional[Dict[str, str]] = None) -> Optional[Dict[str, Any]]:
        """GET one Graph resource. `path` is relative to GRAPH_BASE or absolute
        (for @odata.nextLink URLs).

        Returns the parsed JSON body, or None on HTTP 404 (resource genuinely
        absent — callers must not confuse this with a failure). Transport
        errors, 401-after-refresh, and other non-2xx end up as EntraError.
        Retries on 429 (honouring Retry-After) and 5xx with exponential
        backoff; refreshes the token once on 401.
        """
        url = path if path.startswith("http") else f"{GRAPH_BASE}{encode_path(path)}"
        last_error = "no attempt made"
        token_refreshed = False
        for attempt in range(MAX_RETRIES):
            token = self.get_token()
            try:
                response = requests.get(
                    url,
                    headers={"Authorization": f"Bearer {token}"},
                    params=params,
                    timeout=self.timeout,
                )
            except requests.RequestException as e:
                raise EntraError(f"Graph request transport failure: {e}") from e

            if response.status_code == 200:
                return response.json()

            if response.status_code == 404:
                return None

            if response.status_code == 401:
                last_error = f"HTTP 401: {_error_body(response)}"
                if not token_refreshed:
                    # Token invalid/expired despite caching — one fresh token, then give up.
                    self._token = None
                    token_refreshed = True
                    continue
                raise EntraError(f"Graph request rejected (HTTP 401): {last_error}")

            if response.status_code == 429 or response.status_code >= 500:
                retry_after = response.headers.get("Retry-After")
                try:
                    wait = float(retry_after) if retry_after else BACKOFF_BASE * (2**attempt)
                except ValueError:
                    wait = BACKOFF_BASE * (2**attempt)
                time.sleep(min(wait, MAX_BACKOFF))
                last_error = f"HTTP {response.status_code}: {_error_body(response)}"
                continue

            raise EntraError(
                f"Graph request failed (HTTP {response.status_code}): {_error_body(response)}"
            )

        raise EntraError(f"Graph request failed after {MAX_RETRIES} attempts. Last error: {last_error}")

    def graph_get_collection(
        self,
        path: str,
        params: Optional[Dict[str, str]] = None,
        max_items: int = 500,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Page through a Graph collection endpoint following @odata.nextLink.

        Returns (items, exhausted): `exhausted` is True only when the range was
        fully drained (no nextLink within the cap) — False means the result was
        TRUNCATED at max_items and the caller must not claim a validated
        negative from it. Same retry/401/404 semantics as graph_get (404 ->
        empty and exhausted, the collection resource itself is absent).
        """
        items: List[Dict[str, Any]] = []
        body = self.graph_get(path, params)
        while body is not None:
            items.extend(body.get("value", []))
            next_link = body.get("@odata.nextLink")
            if not next_link or len(items) >= max_items:
                break
            body = self.graph_get(next_link)
        exhausted = body is None or not body.get("@odata.nextLink")
        return items[:max_items], exhausted
