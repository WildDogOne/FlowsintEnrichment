"""Shared Microsoft Defender XDR (Microsoft Graph) access for the custom enrichers.

Plain `requests` only: the flowsint-api image ships `requests`/`httpx`/`aiohttp`
but no MSAL/azure-identity, and there is no way to pip-install at runtime.

Auth is client-credentials against Entra ID; queries go to the Graph
advanced-hunting endpoint (`POST /security/runHuntingQuery`, app permission
`ThreatHunting.Read.All` with admin consent — NOT the legacy
`AdvancedHunting.Read.All` of api.security.microsoft.com).
"""

import time
from typing import Any, Dict, List, Optional

import requests

TOKEN_URL = "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
TOKEN_SCOPE = "https://graph.microsoft.com/.default"
HUNTING_URL = "https://graph.microsoft.com/v1.0/security/runHuntingQuery"

# MS allows up to 10 min query runtime; stay just below that.
DEFAULT_TIMEOUT = 120
MAX_RETRIES = 4
BACKOFF_BASE = 2.0
MAX_BACKOFF = 60.0


class XdrError(RuntimeError):
    """Any Microsoft Graph auth or hunting-query failure (carries the API error body)."""


def kql_str(value: str) -> str:
    """Render a Python string as a safe KQL string literal (double-quoted)."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _error_body(response: requests.Response, limit: int = 300) -> str:
    try:
        body = response.json()
    except ValueError:
        body = response.text
    return str(body)[:limit]


class MsXdrClient:
    """Minimal Microsoft Graph advanced-hunting client (tenant-level app only)."""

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
                ("XDR_TENANT_ID", tenant_id),
                ("XDR_CLIENT_ID", client_id),
                ("XDR_CLIENT_SECRET", client_secret),
            )
            if not value
        ]
        if missing:
            raise XdrError(
                f"Missing XDR credentials: {', '.join(missing)}. "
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
            raise XdrError(f"Token request to Entra ID failed: {e}") from e

        if response.status_code != 200:
            raise XdrError(f"XDR token request failed (HTTP {response.status_code}): {_error_body(response)}")

        data = response.json()
        self._token = data["access_token"]
        self._token_expires_at = time.time() + int(data.get("expires_in", 3600))
        return self._token

    def hunting_query(self, query: str) -> List[Dict[str, Any]]:
        """Run one KQL advanced-hunting query and return the result rows.

        Transport errors and non-2xx responses end up as XdrError (never a raw
        requests exception — callers rely on catching only XdrError).
        Retries on 429 (honouring Retry-After) and 5xx with exponential backoff;
        refreshes the token once on 401.
        """
        last_error = "no attempt made"
        token_refreshed = False
        for attempt in range(MAX_RETRIES):
            token = self.get_token()
            try:
                response = requests.post(
                    HUNTING_URL,
                    headers={"Authorization": f"Bearer {token}"},
                    # Graph runHuntingQuery expects {"Query": ...} (capital Q).
                    json={"Query": query},
                    timeout=self.timeout,
                )
            except requests.RequestException as e:
                raise XdrError(f"Hunting request transport failure: {e}") from e

            if response.status_code == 200:
                return response.json().get("results", [])

            if response.status_code == 401:
                last_error = f"HTTP 401: {_error_body(response)}"
                if not token_refreshed:
                    # Token invalid/expired despite caching — one fresh token, then give up.
                    self._token = None
                    token_refreshed = True
                    continue
                raise XdrError(f"Hunting query rejected (HTTP 401): {last_error}")

            if response.status_code == 429 or response.status_code >= 500:
                retry_after = response.headers.get("Retry-After")
                try:
                    wait = float(retry_after) if retry_after else BACKOFF_BASE * (2**attempt)
                except ValueError:
                    wait = BACKOFF_BASE * (2**attempt)
                time.sleep(min(wait, MAX_BACKOFF))
                last_error = f"HTTP {response.status_code}: {_error_body(response)}"
                continue

            raise XdrError(
                f"Hunting query failed (HTTP {response.status_code}): {_error_body(response)}"
            )

        raise XdrError(f"Hunting query failed after {MAX_RETRIES} attempts. Last error: {last_error}")
