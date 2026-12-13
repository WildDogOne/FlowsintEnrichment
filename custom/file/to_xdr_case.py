"""[Microsoft Defender XDR] Alerts/cases whose evidence references a file.

Matches fileEvidence.fileDetails and processEvidence.imageFile (same
fileDetails shape, live-verified). Same hash-first rule as
custom/file/to_devices.py: compare on the BEST hash the node carries
(SHA256 > SHA1 > MD5, case-insensitive); filename fallback only for
hashless nodes — a matching name without a matching hash is too weak to
claim an alert link.
"""

from typing import Any, Dict, Optional

from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.file import File

from ..xdr.case_base import XdrCaseEnricherBase, evidence_entries, file_details, odata_type

HASH_FIELDS = (
    ("hash_sha256", "sha256"),
    ("hash_sha1", "sha1"),
    ("hash_md5", "md5"),
)


@flowsint_enricher
class FileToXdrCaseEnricher(XdrCaseEnricherBase):
    """[Microsoft Defender XDR] Find alerts/cases referencing this file."""

    InputType = File

    @classmethod
    def name(cls) -> str:
        return "file_to_xdr_case"

    @classmethod
    def category(cls) -> str:
        return "File"

    @classmethod
    def key(cls) -> str:
        return "filename"

    @classmethod
    def icon(cls) -> Optional[str]:
        return "breach"  # TYPE_TO_ICON key - Case has no own key; ShieldAlert

    def _identity(self, item: File) -> str:
        return str(item.filename or "")

    def _match_alert(self, item: File, alert: Dict[str, Any]) -> Optional[str]:
        node_hashes = {
            field: str(getattr(item, field, "") or "").strip().lower()
            for field, _ in HASH_FIELDS
        }
        present = [h for h in node_hashes.values() if h]
        node_name = str(item.filename or "").strip().lower()

        for entry in evidence_entries(alert):
            kind = odata_type(entry)
            if not (kind.endswith("fileEvidence") or kind.endswith("processEvidence")):
                continue
            details = file_details(entry)
            if not details:
                continue
            if present:
                # best-hash comparison, node priority order
                for field, column in HASH_FIELDS:
                    node_value = node_hashes[field]
                    evidence_value = str(details.get(column) or "").strip().lower()
                    if node_value and evidence_value and node_value == evidence_value:
                        return f"{column} hash"
            elif node_name:
                evidence_name = str(details.get("fileName") or "").strip().lower()
                if evidence_name and evidence_name == node_name:
                    return "filename (node carries no hash)"
        return None


InputType = FileToXdrCaseEnricher.InputType
OutputType = FileToXdrCaseEnricher.OutputType
