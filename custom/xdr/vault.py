"""Shared XDR vault-credential resolution for all XDR enrichers.

The vault keys are deliberately NOT launch-form params (see params.py for
why). Enrichers resolve them by key name against the starting user's vault,
and validate BEFORE any token/HTTP call so a misconfigured vault is reported
as FAILED per input entity, never as a genuine zero-hit result.
"""

from typing import Any, Callable, Dict, List, Optional

from flowsint_core.core.logger import Logger

from .params import XDR_VAULT_KEY_NAMES


def resolve_xdr_creds(
    sketch_id: str,
    vault: Any,
    get_secret: Callable[[str], Any],
    owner: str,
) -> Dict[str, Optional[str]]:
    """Resolve the XDR vault keys by name; missing/unreadable keys map to None.

    get_secret is the enricher's own param lookup — kept as a fallback for
    callers that pass the values explicitly (test path only: async_init keeps
    schema fields only, so production params never carry the secrets).
    """
    creds: Dict[str, Optional[str]] = {}
    for name in XDR_VAULT_KEY_NAMES:
        value = get_secret(name)
        if not value and vault is not None:
            try:
                value = vault.get_secret(name)
            except Exception as e:
                # e.g. MASTER_VAULT_KEY_V1 unset -> treat as missing key,
                # still report FAILED per input entity instead of a dead scan.
                Logger.error(
                    sketch_id,
                    {"message": f"{owner}: vault lookup for '{name}' failed: {e}"},
                )
                value = None
        creds[name] = value
    return creds


def missing_vault_keys(creds: Dict[str, Optional[str]]) -> List[str]:
    """Empty strings count as missing (a half-created vault entry is as
    unusable as an absent one)."""
    return [name for name, value in creds.items() if not value]


def missing_vault_keys_message(missing: List[str]) -> str:
    return (
        f"Missing vault key(s): {', '.join(missing)}. "
        "Create them under Vault with exactly these names."
    )
