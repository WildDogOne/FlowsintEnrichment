"""Enricher icon() contract: the value must be a Flowsint TYPE key.

The UI resolves an enricher's icon through useIcon(iconType) with NO nodeIcon
(flowsint-app components/flows/enricher-list-item.tsx + enricher-node.tsx),
so the lookup lands in the TYPE_TO_ICON map of
stores/node-display-settings.ts — NOT in lucide-react. A lucide name or slug
("shield", "log-in", "shield-check", ...) is not a key there and silently
renders the FileQuestion fallback. (Node icons are the opposite contract —
lucide EXPORT names — see tests/test_mfa_method_type.py.)

The key set below is copied from the pinned upstream 1.2.14 store; if an
upstream bump changes it, this test is the tripwire.
"""

import importlib
from pathlib import Path

from flowsint_enrichers import ENRICHER_REGISTRY

TYPE_TO_ICON_KEYS = {
    "domain", "email", "ip", "phone", "username", "organization",
    "individual", "socialaccount", "asn", "cidr", "cryptowallet",
    "cryptowallettransaction", "cryptonft", "website", "port", "phrase",
    "breach", "credential", "device", "document", "file", "malware",
    "sslcertificate", "location", "affiliation", "alias", "bankaccount",
    "creditcard", "dnsrecord", "gravatar", "leak", "message",
    "reputationscore", "riskprofile", "script", "session", "webtracker",
    "weapon", "whois", "default", "custom",
}


def test_every_custom_enricher_icon_is_a_type_to_icon_key():
    # Import every module under custom/ explicitly: the @flowsint_enricher
    # decorators register the enrichers at import time, and neither
    # load_all_enrichers() (walks only the upstream package dir) nor
    # pkgutil (custom/ has no __init__.py — namespace package) discovers them
    # in the test layout. Without this the registry only holds whatever other
    # test files happened to import, and the check silently shrinks.
    custom_root = Path(__file__).resolve().parents[1] / "custom"
    for path in sorted(custom_root.rglob("*.py")):
        if path.name.startswith("_") or "__pycache__" in path.parts:
            continue
        module = "flowsint_enrichers.custom." + ".".join(
            path.relative_to(custom_root).with_suffix("").parts
        )
        importlib.import_module(module)

    checked = 0
    for meta in ENRICHER_REGISTRY.list():
        if not str(meta.get("module", "")).startswith("flowsint_enrichers.custom"):
            continue
        icon = meta["icon"]
        assert icon is None or icon in TYPE_TO_ICON_KEYS, (
            f"{meta['name']}: icon {icon!r} is not a TYPE_TO_ICON key — "
            "the sidebar would show the FileQuestion fallback"
        )
        checked += 1
    assert checked >= 16  # all 16 custom enrichers must be visible to the check
