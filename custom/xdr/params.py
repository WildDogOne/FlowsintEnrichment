"""Param-schema building blocks shared by all Microsoft XDR enrichers.

Vault keys are per Flowsint user (the vault of whoever starts the scan).
All three are declared optional in the UI form: Flowsint 1.2.14's
resolve_params() falls back to the vault entry named exactly like the param,
so leaving the launch-form fields empty works as long as the user created
XDR_TENANT_ID / XDR_CLIENT_ID / XDR_CLIENT_SECRET in their Vault. The
enricher itself validates the resolved values before any HTTP call.
"""

from typing import Any, Dict, List

XDR_VAULT_PARAMS: List[Dict[str, Any]] = [
    {
        "name": "XDR_TENANT_ID",
        "type": "vaultSecret",
        "required": False,
        "description": "Entra ID tenant (directory) ID. Optional: if empty, the vault key named XDR_TENANT_ID is used.",
    },
    {
        "name": "XDR_CLIENT_ID",
        "type": "vaultSecret",
        "required": False,
        "description": "App registration client ID (Graph app permission ThreatHunting.Read.All, admin consent). Optional: if empty, the vault key named XDR_CLIENT_ID is used.",
    },
    {
        "name": "XDR_CLIENT_SECRET",
        "type": "vaultSecret",
        "required": False,
        "description": "Client secret of that app registration. Optional: if empty, the vault key named XDR_CLIENT_SECRET is used.",
    },
]


def xdr_params(extra: List[Dict[str, Any]] | None = None) -> List[Dict[str, Any]]:
    """XDR vault params plus enricher-specific params."""
    return XDR_VAULT_PARAMS + list(extra or [])
