"""Param-schema building blocks shared by all Microsoft XDR enrichers.

Vault keys are per Flowsint user (the vault of whoever starts the scan), so
every user running an XDR enricher must create these three keys themselves.
"""

from typing import Any, Dict, List

XDR_VAULT_PARAMS: List[Dict[str, Any]] = [
    {
        "name": "XDR_TENANT_ID",
        "type": "vaultSecret",
        "required": True,
        "description": "Entra ID tenant (directory) ID of the Microsoft Defender XDR tenant. Vault key: XDR_TENANT_ID",
    },
    {
        "name": "XDR_CLIENT_ID",
        "type": "vaultSecret",
        "required": True,
        "description": "App registration client ID (needs AdvancedHunting.Read.All). Vault key: XDR_CLIENT_ID",
    },
    {
        "name": "XDR_CLIENT_SECRET",
        "type": "vaultSecret",
        "required": True,
        "description": "Client secret of that app registration. Vault key: XDR_CLIENT_SECRET",
    },
]


def xdr_params(extra: List[Dict[str, Any]] | None = None) -> List[Dict[str, Any]]:
    """XDR vault params plus enricher-specific params."""
    return XDR_VAULT_PARAMS + list(extra or [])
