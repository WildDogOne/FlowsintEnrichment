"""Shared Entra vault-credential resolution (mirrors custom/xdr/vault.py).

Keys resolve by name, NOT from the launch form; validation happens before any
token/HTTP call so a misconfigured vault is reported as FAILED per input
entity, never as a genuine zero-hit result.
"""

from typing import Any, Callable, Dict, List, Optional

from flowsint_core.core.logger import Logger

from .params import ENTRA_VAULT_KEY_NAMES


def resolve_entra_creds(
    sketch_id: str,
    vault: Any,
    get_secret: Callable[[str], Any],
    owner: str,
) -> Dict[str, Optional[str]]:
    """Resolve the Entra vault keys by name; missing/unreadable keys map to None.

    get_secret is the enricher's own param lookup — kept as a fallback for
    callers that pass the values explicitly (test path only: async_init keeps
    schema fields only, so production params never carry the secrets).
    """
    creds: Dict[str, Optional[str]] = {}
    for name in ENTRA_VAULT_KEY_NAMES:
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
