"""[Microsoft Defender XDR] Alerts/cases whose evidence references an IP.

Matches alerts_v2 evidence entities: ipEvidence.ipAddress,
analyzedMessageEvidence.senderIp (phishing sender), and
deviceEvidence.lastExternalIpAddress (the external IP a flagged device
last talked to). Both sides canonicalized via `ipaddress` — evidence IPs
vary in case/IPv6 form just like hunting telemetry did.

Graph: Ip -[DETECTED_IN]-> Alert -[PART_OF_CASE]-> Case (see
custom/xdr/case_base.py for the shared mechanics and honesty rules).
"""

from typing import Any, Dict, List, Optional

from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.ip import Ip

from ..xdr.case_base import XdrCaseEnricherBase, canon_ip, evidence_entries, odata_type


@flowsint_enricher
class IpToXdrCaseEnricher(XdrCaseEnricherBase):
    """[Microsoft Defender XDR] Find alerts/cases referencing this IP."""

    InputType = Ip
    # OutputType stays Case (base): the declared primary output; actual
    # writes are the Alert+Case mix (same mixed-write pattern as
    # username_to_signins).

    @classmethod
    def name(cls) -> str:
        return "ip_to_xdr_case"

    @classmethod
    def category(cls) -> str:
        return "Ip"

    @classmethod
    def key(cls) -> str:
        return "address"

    @classmethod
    def icon(cls) -> Optional[str]:
        return "breach"  # TYPE_TO_ICON key - Case has no own key; ShieldAlert

    def _identity(self, item: Ip) -> str:
        return str(item.address or "")

    def _match_alert(self, item: Ip, alert: Dict[str, Any]) -> Optional[str]:
        target = canon_ip(item.address)
        if not target:
            return None
        for entry in evidence_entries(alert):
            kind = odata_type(entry)
            if kind.endswith("ipEvidence"):
                candidate = canon_ip(entry.get("ipAddress"))
                if candidate and candidate == target:
                    return "ipEvidence"
            elif kind.endswith("analyzedMessageEvidence"):
                candidate = canon_ip(entry.get("senderIp"))
                if candidate and candidate == target:
                    return "phishing sender IP"
            elif kind.endswith("deviceEvidence"):
                candidate = canon_ip(entry.get("lastExternalIpAddress"))
                if candidate and candidate == target:
                    return "device last external IP"
        return None


InputType = IpToXdrCaseEnricher.InputType
OutputType = IpToXdrCaseEnricher.OutputType

