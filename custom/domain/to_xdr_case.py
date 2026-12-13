"""[Microsoft Defender XDR] Alerts/cases whose evidence references a domain.

Matches urlEvidence.url hosts, analyzedMessageEvidence sender/recipient
domains, and deviceEvidence.dnsDomain — a domain node matches when an
evidence host EQUALS it or is a subdomain of it (evil.example.com matches
example.com; notexample.com does not).
"""

from typing import Any, Dict, Optional

from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain

from ..xdr.case_base import (
    XdrCaseEnricherBase,
    evidence_entries,
    host_of,
    odata_type,
)


@flowsint_enricher
class DomainToXdrCaseEnricher(XdrCaseEnricherBase):
    """[Microsoft Defender XDR] Find alerts/cases referencing this domain."""

    InputType = Domain

    @classmethod
    def name(cls) -> str:
        return "domain_to_xdr_case"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    @classmethod
    def icon(cls) -> Optional[str]:
        return "breach"  # TYPE_TO_ICON key - Case has no own key; ShieldAlert

    def _identity(self, item: Domain) -> str:
        return str(item.domain or "")

    def _match_alert(self, item: Domain, alert: Dict[str, Any]) -> Optional[str]:
        target = str(item.domain or "").strip().lower().rstrip(".")
        if not target:
            return None

        def host_matches(host: str) -> bool:
            return host == target or host.endswith("." + target)

        for entry in evidence_entries(alert):
            kind = odata_type(entry)
            if kind.endswith("urlEvidence"):
                host = host_of(entry.get("url"))
                if host and host_matches(host):
                    return f"URL host {host}"
            elif kind.endswith("analyzedMessageEvidence"):
                for column in ("p1Sender", "p2Sender", "recipientEmailAddress"):
                    value = str(entry.get(column) or "")
                    # RFC display form "Foo Bar <evil@domain>" -> angle part
                    if "<" in value and ">" in value:
                        value = value[value.rindex("<") + 1 : value.rindex(">")]
                    at = value.rfind("@")
                    sender_domain = value[at + 1:].strip().lower() if at >= 0 else ""
                    if sender_domain and host_matches(sender_domain):
                        return f"e-mail domain ({column})"
                for url in entry.get("urls") or []:
                    host = host_of(url)
                    if host and host_matches(host):
                        return f"URL host {host} (in message)"
            elif kind.endswith("deviceEvidence"):
                host = str(entry.get("dnsDomain") or "").strip().lower()
                if host and host_matches(host):
                    return "device dnsDomain"
        return None


InputType = DomainToXdrCaseEnricher.InputType
OutputType = DomainToXdrCaseEnricher.OutputType
