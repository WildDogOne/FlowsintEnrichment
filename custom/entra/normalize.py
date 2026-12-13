"""Shared input normalization for the Username -> Entra enrichers.

Username.value is unvalidated upstream (it arrives from XDR hunting as
`DOMAIN\\user`, `user@domain`, mixed case, ...). Every Entra enricher must
resolve it to a Graph user key the SAME way so both write onto the same
node with the same lookup semantics.
"""

from typing import Optional


def upn_lookup(value: str) -> Optional[str]:
    """Normalize an unvalidated Username.value to a Graph user key.

    user@domain passes through (Graph lookup is case-insensitive);
    fqdn.example\\user becomes user@fqdn.example; bare DOMAIN\\user
    (NetBIOS domain) or a bare name cannot be mapped — returns None.
    """
    text = str(value or "").strip()
    if not text:
        return None
    if "\\" in text:
        domain, _, user = text.rpartition("\\")
        domain, user = domain.strip(), user.strip()
        if not user:
            return None
        if "." in domain:  # FQDN-style domain — plausible UPN suffix
            return f"{user}@{domain}"
        return None
    if "@" in text:
        return text
    return None
