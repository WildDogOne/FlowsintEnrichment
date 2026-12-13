"""[Microsoft Defender XDR] Alerts/cases whose evidence references a URL.

Matches urlEvidence.url and analyzedMessageEvidence.urls against the
Website node's url — normalized (lowercase, trailing slash dropped) on
both sides. Scheme differences (http vs https) do NOT match: they are
different indicators; the host-level question is domain_to_xdr_case's job.
"""

from typing import Any, Dict, Optional

from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.website import Website

from ..xdr.case_base import XdrCaseEnricherBase, evidence_entries, norm_url, odata_type


@flowsint_enricher
class WebsiteToXdrCaseEnricher(XdrCaseEnricherBase):
    """[Microsoft Defender XDR] Find alerts/cases referencing this URL."""

    InputType = Website

    @classmethod
    def name(cls) -> str:
        return "website_to_xdr_case"

    @classmethod
    def category(cls) -> str:
        return "Website"

    @classmethod
    def key(cls) -> str:
        return "url"

    @classmethod
    def icon(cls) -> Optional[str]:
        return "breach"  # TYPE_TO_ICON key - Case has no own key; ShieldAlert

    def _identity(self, item: Website) -> str:
        return str(item.url or "")

    def _match_alert(self, item: Website, alert: Dict[str, Any]) -> Optional[str]:
        target = norm_url(item.url)
        if not target:
            return None
        for entry in evidence_entries(alert):
            kind = odata_type(entry)
            if kind.endswith("urlEvidence"):
                candidate = norm_url(entry.get("url"))
                if candidate and candidate == target:
                    return "urlEvidence"
            elif kind.endswith("analyzedMessageEvidence"):
                for url in entry.get("urls") or []:
                    candidate = norm_url(url)
                    if candidate and candidate == target:
                        return "URL in message"
        return None


InputType = WebsiteToXdrCaseEnricher.InputType
OutputType = WebsiteToXdrCaseEnricher.OutputType
