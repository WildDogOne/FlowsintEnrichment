"""Vault-key naming convention shared by all Microsoft Entra ID enrichers.

Same pattern as custom/xdr/params.py: the vault keys are deliberately NOT
launch-form params (the UI would force a manual KeySelector pick on every
launch although the entries are named exactly like the params). Enrichers
resolve them by name against the starting user's vault and validate BEFORE
any token/HTTP call.

Every user who runs an Entra enricher must create these three keys in their
Vault with exactly these names. They point at an app registration carrying
the app permissions listed in custom/entra/client.py (admin consent).
"""

from typing import Any, Dict, List

ENTRA_VAULT_KEY_NAMES: List[str] = ["ENTRA_TENANT_ID", "ENTRA_CLIENT_ID", "ENTRA_CLIENT_SECRET"]


def entra_params(extra: List[Dict[str, Any]] | None = None) -> List[Dict[str, Any]]:
    """Launch-form params for Entra enrichers — vault keys are resolved by name,
    so only the extra (non-secret) params appear in the form."""
    return list(extra or [])
