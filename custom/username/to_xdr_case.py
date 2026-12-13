"""[Microsoft Defender XDR] Alerts/cases whose evidence references an account.

Matches userEvidence.userAccount, mailboxEvidence.{userAccount,upn},
processEvidence.userAccount, cloudLogonSessionEvidence.account and
deviceEvidence.loggedOnUsers. Comparison mirrors the account matching of
username_to_devices: exact lowercase, or bare-name equality (DOMAIN\\user
and user@corp.ch both reduce to `user`).

Guard: bare-name matching needs >= 3 characters. Short/common names
(`it`, `a`, `admin`) would link every alert that mentions them — such
inputs must be given as DOMAIN\\user or user@domain to match exactly.
"""

from typing import Any, Dict, Optional

from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.username import Username

from ..username.to_devices import UsernameToDevicesEnricher
from ..xdr.case_base import XdrCaseEnricherBase, evidence_entries, odata_type

MIN_BARE_LENGTH = 3

ACCOUNT_FIELDS = (
    ("userEvidence", "userAccount", "userEvidence"),
    ("mailboxEvidence", "userAccount", "mailbox"),
    ("mailboxEvidence", "upn", "mailbox UPN"),
    ("processEvidence", "userAccount", "process account"),
    ("cloudLogonSessionEvidence", "account", "cloud logon account"),
)


@flowsint_enricher
class UsernameToXdrCaseEnricher(XdrCaseEnricherBase):
    """[Microsoft Defender XDR] Find alerts/cases referencing this account."""

    InputType = Username

    @classmethod
    def name(cls) -> str:
        return "username_to_xdr_case"

    @classmethod
    def category(cls) -> str:
        return "Username"

    @classmethod
    def key(cls) -> str:
        return "value"

    @classmethod
    def icon(cls) -> Optional[str]:
        return "breach"  # TYPE_TO_ICON key - Case has no own key; ShieldAlert

    def _identity(self, item: Username) -> str:
        return str(item.value or "")

    def _match_alert(self, item: Username, alert: Dict[str, Any]) -> Optional[str]:
        raw = str(item.value or "").strip().lower()
        if not raw:
            return None
        bare = UsernameToDevicesEnricher._bare_username(raw).lower()
        allow_bare = len(bare) >= MIN_BARE_LENGTH

        def matches(candidate: str) -> bool:
            candidate = candidate.strip().lower()
            if not candidate:
                return False
            if candidate == raw:
                return True
            if allow_bare:
                candidate_bare = UsernameToDevicesEnricher._bare_username(candidate).lower()
                return bool(candidate_bare) and candidate_bare == bare
            return False

        for entry in evidence_entries(alert):
            kind = odata_type(entry)
            for suffix, column, label in ACCOUNT_FIELDS:
                if kind.endswith(suffix):
                    if matches(str(entry.get(column) or "")):
                        return label
            if kind.endswith("deviceEvidence"):
                users = entry.get("loggedOnUsers")
                if isinstance(users, list):
                    for user in users:
                        if matches(str(user or "")):
                            return "device loggedOnUsers"
        return None


InputType = UsernameToXdrCaseEnricher.InputType
OutputType = UsernameToXdrCaseEnricher.OutputType
