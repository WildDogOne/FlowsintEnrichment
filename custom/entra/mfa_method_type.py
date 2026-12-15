"""MfaMethod entity class — the `mfamethod` entity type defined IN CODE.

One node per registered Entra authentication method (everything except the
password), hung off the account by `Username -[HAS_MFA]-> MfaMethod`. The node
carries the method's OWN facts — above all WHEN it was registered — which the
flat `mfa_*` properties on the Username node can only express in aggregate
(newest/oldest of the whole set).

Class name is the contract: the write path derives the Neo4j label from
`__class__.__name__.lower()` == "mfamethod" and TYPE_REGISTRY keys on the same
name, so renaming the class orphans every mfamethod node in existing sketches
(1.2.14 has no referential check — affected sketches 500). Code-defined type,
same playbook as `Cve`/`UserAgent` (see custom/cve/cve_type.py for the rollout
order): deploy the image carrying this registration BEFORE such nodes exist
anywhere, and custom/patches/type_picker.py surfaces it in the add-node picker.

MERGE identity is (nodeType, nodeLabel, sketch_id) — SKETCH-wide, not per
account. That is why the Entra method id is part of nodeLabel (same reasoning
as `"title (alert_id)"` in custom/xdr/case_types.py): two accounts that each
have an authenticator device called "iPhone" must NOT collapse into one shared
node, and a re-registered method must not silently overwrite the record of the
old registration. The id is stable for the lifetime of one registration
(live-probed 13.12: every method object carries one).

nodeColor IS used here (owner decision 13.12) — on the METHOD node, by the age
of its registration: red = added within `red_days` (a freshly added method is
the attacker-registered-own-MFA signal an analyst must not miss), orange =
within `orange_days`, green = older. Types whose Graph object reports no
createdDateTime (phone, email, softwareOath — live-probed) are GREY and say so
in `registered_at`: grey means "no age statement", never "old". The Username
node itself stays uncolored — facts there remain plain properties.

Privacy (same owner rule as custom/entra/mfa_facts.py, applies to labels too):
full phone numbers, email addresses, TOTP secret keys and password fields are
never written — a phone method's label detail is the masked number plus the
country code (the foreign-code-on-a-CH-account signal stays visible). Since
14.12 phone AND email methods also carry a `#xxxxxxxx` correlation tag
(phone_hash/email_hash, first 8 hex of SHA-256): masking made every CH mobile
look like "+41 7********", and an email method had NO detail at all — shared
numbers/addresses across accounts were invisible. Owner accepted the known
caveat (unsalted hashes are brute-forceable — pseudonymised, not encrypted,
PII). Since 15.12 the enricher offers two launch-form PII opt-ins
(sms_cleartext/email_cleartext, both default OFF): when on, the FULL number/
address is written to the node as phone_cleartext/email_cleartext AND
rendered IN THE LABEL (owner follow-up 15.12: the label is what analysts
actually look at; properties are details) — and the #hash tag drops from
the label, since its whole purpose was restoring correlation that masking
hid. Consequence: nodeLabel is NOT toggle-independent — the same Entra
method scanned with the toggle on and with it off produces TWO nodes
(masked and cleartext); the enricher never deletes the other variant
(README trap — pick one convention per sketch, clean up manually).
Password fields and TOTP secrets have no cleartext toggle, ever.

MERGE semantics to know before reading a graph: `nodeProperties` are written
with exclude_unset onto `SET n += props`, so method facts are ADDITIVE across
runs. The COLOR re-ages (it is recomputed from `registered_at` on every run),
but an attribute Entra stops returning for the same method id (a cleared
displayName, a dropped keyStrength) keeps the value from the last run that saw
it — read the non-date attributes as "last observed", not "currently confirmed".
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Self

from pydantic import Field, model_validator

from flowsint_core.core.graph.types import GraphNode, NodeMetadata
from flowsint_types.flowsint_base import FlowsintType
from flowsint_types.registry import flowsint_type

from .mfa_facts import (
    clean_iso,
    email_hash,
    full_email_address,
    full_phone_number,
    mask_phone_number,
    mfa_methods,
    method_short_name,
    parse_iso,
    phone_hash,
)

# Owner defaults: red for a method added in the last week, orange for the last
# two weeks, green for anything established. Launch-form params may move them.
DEFAULT_RED_DAYS = 7
DEFAULT_ORANGE_DAYS = 14

# Explicit string instead of an absent property: "no date" must be a statement
# on the node, not a hole an analyst reads as "old".
UNKNOWN_REGISTRATION = "not reported by Graph"

# Same hex values as the CVE severity map (custom/cve/cve_type.py) so one
# colour means the same thing everywhere in the graph.
REGISTRATION_COLORS = {
    "red": "#b02525",      # within red_days
    "orange": "#e8590c",
    "green": "#2f9e44",
    "grey": "#868e96",     # Graph reports no createdDateTime
}

# Node icon. The UI resolves nodeIcon against lucide-react's EXPORT names
# (flowsint-app: `nodeIcon in LucideIcons` in hooks/use-icon.tsx, and
# lucideIcons[iconName] in graph/utils/image-cache.tsx), so it must be
# PascalCase — a kebab-case lucide slug like "scan-face" is not a key there and
# silently degrades to the fallback circle / FileQuestion. "ScanFace" is
# exported by the lucide-react 0.511.0 that flowsint-app pins.
MFA_NODE_ICON = "ScanFace"

# Graph field -> MfaMethod field for the non-identifying method attributes.
# Anything not listed here is deliberately not stored (PII: phoneNumber,
# emailAddress, secretKey, password — see the module docstring; phoneNumber
# and emailAddress only ever enter via the explicit cleartext toggles in
# build_method_records, never via this table).
PLAIN_FIELDS = (
    ("displayName", "display_name"),
    ("deviceTag", "device_tag"),
    ("phoneType", "phone_type"),
    ("smsSignInState", "sms_signin_state"),
    ("passkeyType", "passkey_type"),
    ("attestationLevel", "attestation_level"),
    ("model", "authenticator_model"),
    ("keyStrength", "key_strength"),
)


def elapsed_days(registered_at: Any, now: Optional[datetime] = None) -> Optional[float]:
    """Exact age in days (fractional), never negative — clock skew and future
    stamps clamp to 0. This is what the COLOR is decided on; None when there is
    no usable date."""
    parsed = parse_iso(registered_at)
    if parsed is None:
        return None
    now = now or datetime.now(timezone.utc)
    return max(0.0, (now - parsed).total_seconds() / 86400.0)


def registration_age_days(registered_at: Any, now: Optional[datetime] = None) -> Optional[int]:
    """Completed whole days — the age STORED on the node. Deliberately floored
    and deliberately NOT what the color uses: bucketing on a floored number
    would stretch "registered within 7 days" to almost 8."""
    elapsed = elapsed_days(registered_at, now)
    return None if elapsed is None else int(elapsed)


def registration_bucket(
    elapsed: Optional[float],
    red_days: int = DEFAULT_RED_DAYS,
    orange_days: int = DEFAULT_ORANGE_DAYS,
) -> str:
    """Colour bucket for an EXACT age in days — the bucket IS the colour name,
    so the log summary, the palette and the graph agree by construction. A
    `None` age is "grey": a statement about the data source, not about the
    method."""
    if elapsed is None:
        return "grey"
    if elapsed <= red_days:
        return "red"
    if elapsed <= orange_days:
        return "orange"
    return "green"


def registration_color(
    elapsed: Optional[float],
    red_days: int = DEFAULT_RED_DAYS,
    orange_days: int = DEFAULT_ORANGE_DAYS,
) -> str:
    return REGISTRATION_COLORS[registration_bucket(elapsed, red_days, orange_days)]


def build_method_records(
    methods: List[Dict[str, Any]],
    now: Optional[datetime] = None,
    sms_cleartext: bool = False,
    email_cleartext: bool = False,
) -> List["MfaMethod"]:
    """One MfaMethod per non-password method, privacy-filtered at the source.

    `now` is injectable so the age property stays testable; it is the scan
    instant, and the age is therefore explicitly an at-scan value.
    `sms_cleartext`/`email_cleartext` are the launch-form PII opt-ins
    (owner amendment 15.12, default False): when on, the full registered
    number/address is written as phone_cleartext/email_cleartext AND drives
    the nodeLabel (owner follow-up: labels are what analysts read). The
    label is therefore NOT toggle-independent — the same method scanned
    with and without the toggles yields two nodes; nothing is ever deleted
    (README trap)."""
    records: List[MfaMethod] = []
    for method in mfa_methods(methods):
        data: Dict[str, Any] = {"method_type": method_short_name(method), "source": "Entra ID"}
        if (method_id := str(method.get("id") or "").strip()):
            data["entra_method_id"] = method_id

        created = clean_iso(method.get("createdDateTime"))
        if created:
            data["registered_at"] = created
            age = registration_age_days(created, now)
            if age is not None:
                data["age_days"] = age
        else:
            data["registered_at"] = UNKNOWN_REGISTRATION

        if (last_used := clean_iso(method.get("lastUsedDateTime"))):
            data["last_used_at"] = last_used

        for graph_key, field in PLAIN_FIELDS:
            if (value := str(method.get(graph_key) or "").strip()):
                data[field] = value

        code, masked = mask_phone_number(method.get("phoneNumber"))
        if code:
            data["phone_country_code"] = code
        if masked:
            data["phone_masked"] = masked
        if (tag := phone_hash(method.get("phoneNumber"))):
            data["phone_hash"] = tag
        if (etag := email_hash(method.get("emailAddress"))):
            data["email_hash"] = etag
        # Opt-in PII (launch toggles, default off): the masked/hashed views
        # above are ALWAYS written; cleartext only rides on top when the
        # analyst asked for it — and then it drives the label too (see the
        # model validator).
        if sms_cleartext and (full := full_phone_number(method.get("phoneNumber"))):
            data["phone_cleartext"] = full
        if email_cleartext and (addr := full_email_address(method.get("emailAddress"))):
            data["email_cleartext"] = addr

        records.append(MfaMethod(**data))
    return records


def create_mfa_method_node(
    graph_service,
    method: "MfaMethod",
    red_days: int = DEFAULT_RED_DAYS,
    orange_days: int = DEFAULT_ORANGE_DAYS,
) -> Optional[str]:
    """MERGE a method node, colored by the age of its registration.

    Enricher.create_node (create_node_from_flowsint_type) hardcodes
    nodeColor=None and the repository's `SET n += props` would erase an
    existing color — so the color rides on a GraphNode wrapper passed to
    GraphService.create_node (same pattern as create_cve_node). A color is
    ALWAYS chosen (grey for the no-date case), so re-running re-ages the node:
    a method that was red last month is green now. The bucket is computed from
    `registered_at` (exact), not from the floored `age_days` property."""
    color = registration_color(
        elapsed_days(method.registered_at), red_days, orange_days
    )
    return graph_service.create_node(
        GraphNode(
            id="",
            nodeLabel=method.nodeLabel,
            # derived, never typed: the class name IS the nodeType contract
            nodeType=MfaMethod.__name__.lower(),
            nodeColor=color,
            nodeIcon=MFA_NODE_ICON,
            nodeShape="circle",
            nodeMetadata=NodeMetadata(),
            nodeProperties=method,
        )
    )


@flowsint_type
class MfaMethod(FlowsintType):
    """An authentication method registered on an Entra ID account."""

    method_type: str = Field(
        ...,
        description="Method type, e.g. fido2, microsoftAuthenticator, phone, email, softwareOath",
        title="Method Type",
        json_schema_extra={"primary": True},
    )
    entra_method_id: Optional[str] = Field(
        None,
        description="Entra authentication-method id (stable per registration) — part of the node label",
        title="Entra Method ID",
    )
    registered_at: Optional[str] = Field(
        None,
        description=f"createdDateTime of the method, or '{UNKNOWN_REGISTRATION}' when the "
        "method type reports no date (phone, email, softwareOath)",
        title="Registered At",
    )
    age_days: Optional[int] = Field(
        None,
        description="Age of the registration in whole days AT SCAN TIME (drives the node color)",
        title="Age (days, at scan)",
    )
    last_used_at: Optional[str] = Field(
        None,
        description="lastUsedDateTime — a method registered long ago and never used is its own signal",
        title="Last Used",
    )
    display_name: Optional[str] = Field(
        None, description="Graph displayName (device/key label, no user PII)", title="Display Name"
    )
    device_tag: Optional[str] = Field(None, description="Graph deviceTag", title="Device Tag")
    phone_type: Optional[str] = Field(
        None, description="mobile / office — phone methods only", title="Phone Type"
    )
    phone_country_code: Optional[str] = Field(
        None,
        description="E.164 country code as registered (foreign code on a domestic account = SIM signal)",
        title="Phone Country Code",
    )
    phone_masked: Optional[str] = Field(
        None, description="Country code + first national digit only, e.g. '+49 1*********'",
        title="Phone (masked)",
    )
    phone_hash: Optional[str] = Field(
        None,
        description="First 8 hex of SHA-256 over the E.164 number — correlation tag: "
        "same number on different accounts, same tag (pseudonymised, not secret — "
        "see custom/entra/mfa_facts.phone_hash)",
        title="Phone (hash)",
    )
    email_hash: Optional[str] = Field(
        None,
        description="First 8 hex of SHA-256 over the normalized address — correlation "
        "tag: same address on different accounts, same tag (the address itself is "
        "never stored; see custom/entra/mfa_facts.email_hash)",
        title="Email (hash)",
    )
    phone_cleartext: Optional[str] = Field(
        None,
        description="FULL registered number (E.164) — ONLY written when the "
        "sms_cleartext launch toggle is on (PII opt-in, owner rule 15.12); "
        "it then REPLACES the masked view in the node label. MERGE-additive, "
        "so it persists on the node through later obfuscated runs",
        title="Phone (cleartext)",
    )
    email_cleartext: Optional[str] = Field(
        None,
        description="FULL registered address — ONLY written when the "
        "email_cleartext launch toggle is on (PII opt-in, 15.12); it then "
        "becomes the node label detail. MERGE-additive, so it persists on "
        "the node through later obfuscated runs",
        title="Email (cleartext)",
    )
    sms_signin_state: Optional[str] = Field(
        None, description="smsSignInState — phone methods only", title="SMS Sign-in State"
    )
    passkey_type: Optional[str] = Field(
        None, description="passkeyType — fido2 methods only", title="Passkey Type"
    )
    attestation_level: Optional[str] = Field(
        None, description="attestationLevel — fido2 methods only", title="Attestation Level"
    )
    authenticator_model: Optional[str] = Field(
        None, description="Graph model (authenticator hardware model)", title="Model"
    )
    key_strength: Optional[str] = Field(
        None, description="keyStrength — Windows Hello for Business methods only",
        title="Key Strength",
    )
    source: Optional[str] = Field(
        None, description="Source of the method information", title="Source"
    )

    @model_validator(mode="after")
    def normalize_and_label(self) -> Self:
        # "type · detail #correlation-tag (entra method id)" — the id is what
        # keeps two accounts' identically-named devices from merging into one
        # sketch-wide node. The detail is the most specific view the record
        # carries: with the cleartext toggles on it IS the full number/
        # address (owner follow-up 15.12 — labels are what analysts read),
        # and the #hash tag then drops out: it exists to restore correlation
        # that masking hid, and cleartext restores it directly. With the
        # toggles off the label is exactly the masked view as before.
        self.method_type = self.method_type.strip()
        detail = self.detail
        tag = ""
        if self.phone_hash and not self.phone_cleartext:
            tag = self.phone_hash.strip()
        elif self.email_hash and not self.email_cleartext:
            tag = self.email_hash.strip()
        if tag:
            detail = f"{detail} #{tag}" if detail else f"#{tag}"
        head = f"{self.method_type} · {detail}" if detail else self.method_type
        method_id = (self.entra_method_id or "").strip()
        self.nodeLabel = f"{head} ({method_id})" if method_id else head
        return self

    @property
    def detail(self) -> str:
        """Most specific descriptor the method record carries — the masked
        phone view by default, the FULL number/address when the cleartext
        fields are set (the enricher only sets them behind the opt-in
        toggles). A displayName (device methods; Entra phone/email methods
        report none — live-probed) wins over both, so a hand-created node
        mixing displayName with cleartext fields shows the name, not the
        number."""
        if self.display_name:
            return self.display_name.strip()
        phone_number = self.phone_cleartext or self.phone_masked
        phone = " ".join(part for part in (self.phone_type, phone_number) if part)
        if phone:
            return phone
        if self.email_cleartext:
            return self.email_cleartext.strip()
        return (self.authenticator_model or "").strip()

    # Upstream type contract: detect() stays False so pasted text is never
    # routed here (method ids look like plain GUIDs — nothing to key on). The
    # add-node picker entry (custom/patches/type_picker.py) is the manual path.
    @classmethod
    def detect(cls, line: str) -> bool:
        return False

    @classmethod
    def from_string(cls, line: str) -> "MfaMethod":
        return cls(method_type=line.strip())
