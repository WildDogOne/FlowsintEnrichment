"""Vault-key naming convention shared by all Microsoft XDR enrichers.

These keys are deliberately NOT part of the launch-form param schema: the
Flowsint UI (enricher-params-sheet.tsx) renders a vault KeySelector for every
vaultSecret param, which forces a manual selection on every launch even
though the vault entries are named exactly like the params. Instead, the
enrichers resolve them by name straight from the starting user's vault
(Vault.get_secret supports lookup by key name since 1.2.14).

Every user who runs an XDR enricher must create these three keys in their
Vault with exactly these names.
"""

from typing import Any, Dict, List

XDR_VAULT_KEY_NAMES: List[str] = ["XDR_TENANT_ID", "XDR_CLIENT_ID", "XDR_CLIENT_SECRET"]


def xdr_params(extra: List[Dict[str, Any]] | None = None) -> List[Dict[str, Any]]:
    """Launch-form params for XDR enrichers — vault keys are resolved by name,
    so only the extra (non-secret) params appear in the form."""
    return list(extra or [])
