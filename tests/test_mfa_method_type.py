"""MfaMethod type — label identity, age buckets, privacy-filtered records.

The label contract is the load-bearing part: Neo4j MERGE identity is
(nodeType, nodeLabel, sketch_id), SKETCH-wide, so the Entra method id has to be
in the label or two accounts' identically-named devices become one node.
"""

from datetime import datetime, timedelta, timezone

from flowsint_enrichers.custom.entra.mfa_facts import mask_phone_number
from flowsint_enrichers.custom.entra.mfa_method_type import (
    DEFAULT_ORANGE_DAYS,
    DEFAULT_RED_DAYS,
    MFA_NODE_ICON,
    MfaMethod,
    REGISTRATION_COLORS,
    UNKNOWN_REGISTRATION,
    build_method_records,
    create_mfa_method_node,
    elapsed_days,
    registration_age_days,
    registration_bucket,
    registration_color,
)
from flowsint_types.registry import TYPE_REGISTRY


def ago(days: float) -> str:
    """Relative ISO stamp. The write path colors against the real clock, so any
    fixture that asserts a COLOR has to be relative too — fixed stamps would
    re-age themselves as the suite keeps running."""
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Type registration (the Neo4j label contract)
# ---------------------------------------------------------------------------
def test_type_is_registered_under_mfamethod():
    assert TYPE_REGISTRY.get("MfaMethod") is MfaMethod
    assert TYPE_REGISTRY.get_lowercase("mfamethod") is MfaMethod
    # the write path derives nodeType from the class name — renaming breaks it
    assert MfaMethod.__name__.lower() == "mfamethod"


# ---------------------------------------------------------------------------
# nodeLabel = "type · detail (entra method id)"
# ---------------------------------------------------------------------------
def test_same_named_devices_on_two_accounts_get_different_nodes():
    a = MfaMethod(method_type="microsoftAuthenticator", display_name="iPhone", entra_method_id="ma1")
    b = MfaMethod(method_type="microsoftAuthenticator", display_name="iPhone", entra_method_id="ma2")
    assert a.nodeLabel != b.nodeLabel
    assert a.nodeLabel == "microsoftAuthenticator · iPhone (ma1)"


def test_label_without_an_id_stays_readable():
    assert MfaMethod(method_type="softwareOath").nodeLabel == "softwareOath"


def test_detail_falls_back_to_masked_phone_then_model():
    phone = MfaMethod(
        method_type="phone",
        phone_type="mobile",
        phone_masked="+49 1*********",
        entra_method_id="ph1",
    )
    assert phone.nodeLabel == "phone · mobile +49 1********* (ph1)"
    key = MfaMethod(method_type="fido2", authenticator_model="Feitian FIDO", entra_method_id="f9")
    assert key.nodeLabel == "fido2 · Feitian FIDO (f9)"


def test_display_name_wins_over_other_details():
    m = MfaMethod(
        method_type="fido2",
        display_name="YubiKey 5",
        authenticator_model="Feitian FIDO",
        entra_method_id="f1",
    )
    assert m.nodeLabel == "fido2 · YubiKey 5 (f1)"


# ---------------------------------------------------------------------------
# Age buckets -> color (buckets take the EXACT age, not the floored property)
# ---------------------------------------------------------------------------
def test_bucket_edges_are_the_7_and_14_day_cuts():
    assert registration_bucket(None) == "grey"
    assert registration_bucket(0.0) == "red"
    assert registration_bucket(float(DEFAULT_RED_DAYS)) == "red"          # 7 d -> red
    assert registration_bucket(float(DEFAULT_RED_DAYS) + 0.01) == "orange"
    assert registration_bucket(float(DEFAULT_ORANGE_DAYS)) == "orange"    # 14 d -> orange
    assert registration_bucket(float(DEFAULT_ORANGE_DAYS) + 0.01) == "green"


def test_color_uses_the_exact_age_not_the_floored_age_property():
    """A method registered 7.9 days ago has age_days=7 but is NOT 'within 7
    days' — bucketing on the floored property would overstate the cut."""
    now = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    stamp = "2026-12-05T14:24:00Z"  # 7.9 days before `now`
    assert registration_age_days(stamp, now) == 7
    assert elapsed_days(stamp, now) > 7.8
    assert registration_color(elapsed_days(stamp, now)) == REGISTRATION_COLORS["orange"]


def test_colors_are_distinct_and_grey_is_the_no_date_case():
    assert len(set(REGISTRATION_COLORS.values())) == 4
    assert registration_color(None) == REGISTRATION_COLORS["grey"]
    assert registration_color(1.0) == REGISTRATION_COLORS["red"]
    assert registration_color(999.0) == REGISTRATION_COLORS["green"]


def test_elapsed_and_age_days_clamp_and_reject_junk():
    now = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    assert elapsed_days("2026-12-06T12:00:00Z", now) == 7.0
    assert elapsed_days("2026-12-14T12:00:00Z", now) == 0.0  # clock skew, never negative
    assert registration_age_days("2026-12-14T12:00:00Z", now) == 0
    assert elapsed_days(UNKNOWN_REGISTRATION, now) is None
    assert elapsed_days("", now) is None
    assert elapsed_days("1900-01-01T00:00:00Z", now) is None  # "never" sentinel


# ---------------------------------------------------------------------------
# mask_phone_number — the single masked view both writers share
# ---------------------------------------------------------------------------
def test_mask_phone_number_views():
    assert mask_phone_number("+491705550100") == ("+49", "+49 1*********")
    assert mask_phone_number(" +41791234567 ") == ("+41", "+41 7********")
    # unparseable or absent -> NO country-code claim at all, never a guess
    assert mask_phone_number("not-a-number") == ("", "")
    assert mask_phone_number("") == ("", "")
    assert mask_phone_number(None) == ("", "")


def test_inventory_and_node_paths_mask_identically():
    """The aggregate props and the method node must never disagree about what
    of a phone number is shown."""
    from flowsint_enrichers.custom.entra.mfa_facts import build_inventory_facts

    methods = [
        {
            "@odata.type": "#microsoft.graph.phoneAuthenticationMethod",
            "id": "ph1",
            "phoneNumber": "+491705550100",
        }
    ]
    record = build_method_records(methods)[0]
    facts = build_inventory_facts(methods)
    assert record.phone_masked == facts["mfa_phone_masked"]
    assert record.phone_country_code == facts["mfa_phone_country_codes"]


# ---------------------------------------------------------------------------
# phone_hash/email_hash correlation tags (owner decision 14.12: masking made
# every CH mobile render as "+41 7********", and email methods had NO detail
# at all — shared numbers/addresses were invisible)
# ---------------------------------------------------------------------------
def test_phone_hash_is_stable_and_format_insensitive():
    from flowsint_enrichers.custom.entra.mfa_facts import phone_hash

    a = phone_hash("+41791234567")
    assert a == phone_hash("+41 79 123 45 67")  # canonical E.164: formatting drift never breaks correlation
    assert len(a) == 8 and all(c in "0123456789abcdef" for c in a)
    assert phone_hash("+41791234568") != a  # different number -> different tag
    assert phone_hash(None) == "" and phone_hash("") == ""


def test_phone_hash_unparseable_falls_back_to_digits():
    from flowsint_enrichers.custom.entra.mfa_facts import phone_hash

    assert phone_hash("not-a-phone 555 0100") == phone_hash("5550100")
    assert phone_hash("--- +++ ---") == ""  # nothing to hash -> no tag


def test_shared_phone_number_shares_tag_but_stays_distinct_nodes():
    """Same number on two accounts: same tag (the correlation), different
    Entra method ids (the MERGE identity) — correlated, never collapsed."""
    methods_a = [
        {
            "@odata.type": "#microsoft.graph.phoneAuthenticationMethod",
            "id": "ph1",
            "phoneNumber": "+41791234567",
            "phoneType": "mobile",
        }
    ]
    methods_b = [
        {
            "@odata.type": "#microsoft.graph.phoneAuthenticationMethod",
            "id": "ph2",
            "phoneNumber": "+41 79 123 45 67",
            "phoneType": "mobile",
        }
    ]
    ra = build_method_records(methods_a)[0]
    rb = build_method_records(methods_b)[0]
    assert ra.phone_hash == rb.phone_hash
    tag = ra.phone_hash
    assert ra.nodeLabel == f"phone · mobile +41 7******** #{tag} (ph1)"
    assert rb.nodeLabel == f"phone · mobile +41 7******** #{tag} (ph2)"
    assert ra.nodeLabel != rb.nodeLabel


def test_non_phone_methods_get_no_tag():
    records = build_method_records(METHODS)
    plain = [r for r in records if r.method_type not in ("phone", "email")]
    assert all(r.phone_hash is None and r.email_hash is None for r in plain)
    phone = [r for r in records if r.method_type == "phone"][0]
    email = [r for r in records if r.method_type == "email"][0]
    assert phone.phone_hash and f"#{phone.phone_hash}" in phone.nodeLabel
    assert email.email_hash and f"#{email.email_hash}" in email.nodeLabel
    assert phone.email_hash is None and email.phone_hash is None


def test_email_hash_is_normalized_and_discriminating():
    from flowsint_enrichers.custom.entra.mfa_facts import email_hash

    a = email_hash("  Attacker@Drop.Example ")
    assert a == email_hash("attacker@drop.example")  # Entra is case-insensitive
    assert len(a) == 8 and all(c in "0123456789abcdef" for c in a)
    assert email_hash("attacker@other.example") != a
    assert email_hash(None) == "" and email_hash("no-at-sign") == ""


def test_shared_email_shares_tag_but_stays_distinct_nodes():
    """Same address on two accounts: same tag (the correlation), different
    Entra method ids (the MERGE identity) — and the address itself nowhere."""
    methods_a = [
        {
            "@odata.type": "#microsoft.graph.emailAuthenticationMethod",
            "id": "e1",
            "emailAddress": "Attacker@Drop.Example",
        }
    ]
    methods_b = [
        {
            "@odata.type": "#microsoft.graph.emailAuthenticationMethod",
            "id": "e2",
            "emailAddress": "attacker@drop.example",
        }
    ]
    ra = build_method_records(methods_a)[0]
    rb = build_method_records(methods_b)[0]
    assert ra.email_hash == rb.email_hash
    tag = ra.email_hash
    assert ra.nodeLabel == f"email · #{tag} (e1)"
    assert rb.nodeLabel == f"email · #{tag} (e2)"
    assert "attacker@drop.example" not in ra.nodeLabel + repr(ra.model_dump())


def test_node_icon_is_a_lucide_export_name_not_a_kebab_slug():
    """UI contract: nodeIcon is resolved with `nodeIcon in LucideIcons`
    (hooks/use-icon.tsx) and `lucideIcons[iconName]` (graph image-cache), i.e.
    against lucide-react's EXPORT names. The slug "scan-face" is not one, and
    an unknown name silently degrades to the FileQuestion fallback instead of
    erroring — so the casing is load-bearing, not cosmetic."""
    assert MFA_NODE_ICON == "ScanFace"  # exported by the app's pinned lucide-react
    assert MFA_NODE_ICON.isidentifier() and "-" not in MFA_NODE_ICON


# ---------------------------------------------------------------------------
# Graph method object -> MfaMethod (privacy filtered)
# ---------------------------------------------------------------------------
METHODS = [
    {
        "@odata.type": "#microsoft.graph.passwordAuthenticationMethod",
        "id": "p1",
        "password": "pw-secret-never-stored",
        "createdDateTime": "2025-01-01T00:00:00Z",
    },
    {
        "@odata.type": "#microsoft.graph.softwareOathAuthenticationMethod",
        "id": "o1",
        "secretKey": "TOTP-SECRET-NEVER-STORED",
        "lastUsedDateTime": "2026-04-10T08:00:00Z",
    },
    {
        "@odata.type": "#microsoft.graph.fido2AuthenticationMethod",
        "id": "f1",
        "displayName": "YubiKey",
        "createdDateTime": "2026-12-06T12:00:00Z",
        "aaGuid": "AA-GUID-VALUE",
        "attestationCertificates": ["CERT-BLOB"],
        "attestationLevel": "attested",
    },
    {
        "@odata.type": "#microsoft.graph.emailAuthenticationMethod",
        "id": "e1",
        "emailAddress": "attacker@drop.example",
    },
    {
        "@odata.type": "#microsoft.graph.phoneAuthenticationMethod",
        "id": "ph1",
        "phoneNumber": "+491705550100",
        "phoneType": "mobile",
        "smsSignInState": "enabled",
    },
]


def test_password_method_never_becomes_a_node():
    records = build_method_records(METHODS, datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc))
    assert [r.method_type for r in records] == [
        "softwareOath",
        "fido2",
        "email",
        "phone",
    ]


def test_records_are_privacy_filtered_at_the_source():
    records = build_method_records(METHODS, datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc))
    blob = repr([(r.nodeLabel, r.model_dump()) for r in records])
    for leak in (
        "pw-secret-never-stored",
        "TOTP-SECRET-NEVER-STORED",
        "AA-GUID-VALUE",
        "CERT-BLOB",
        "attacker@drop.example",
        "+491705550100",
    ):
        assert leak not in blob
    # the allowed views ARE there
    phone = [r for r in records if r.method_type == "phone"][0]
    assert (phone.phone_country_code, phone.phone_masked) == ("+49", "+49 1*********")


def test_registration_dates_and_ages_are_per_method():
    records = build_method_records(METHODS, datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc))
    by_id = {r.entra_method_id: r for r in records}
    assert by_id["f1"].registered_at == "2026-12-06T12:00:00Z"
    assert by_id["f1"].age_days == 7
    assert by_id["f1"].nodeLabel == "fido2 · YubiKey (f1)"
    # softwareOath reports no createdDateTime -> explicit, grey
    assert by_id["o1"].registered_at == UNKNOWN_REGISTRATION
    assert by_id["o1"].age_days is None
    assert by_id["o1"].last_used_at == "2026-04-10T08:00:00Z"
    assert by_id["e1"].registered_at == UNKNOWN_REGISTRATION


def test_source_is_stamped_for_provenance():
    records = build_method_records(METHODS)
    assert {r.source for r in records} == {"Entra ID"}


# ---------------------------------------------------------------------------
# Cleartext PII toggles (owner amendment 15.12: sms_cleartext/email_cleartext
# launch params, both default OFF — opt in when the number/address itself
# must be seen, e.g. to call it back)
# ---------------------------------------------------------------------------
def test_cleartext_off_by_default_and_opt_in_per_channel():
    from flowsint_enrichers.custom.entra.mfa_method_type import build_method_records as bmr

    default = bmr(METHODS)
    assert all(r.phone_cleartext is None and r.email_cleartext is None for r in default)

    only_sms = bmr(METHODS, sms_cleartext=True)
    phone = [r for r in only_sms if r.method_type == "phone"][0]
    email = [r for r in only_sms if r.method_type == "email"][0]
    assert phone.phone_cleartext == "+491705550100"
    assert phone.email_cleartext is None and email.email_cleartext is None

    only_email = bmr(METHODS, email_cleartext=True)
    email = [r for r in only_email if r.method_type == "email"][0]
    phone = [r for r in only_email if r.method_type == "phone"][0]
    assert email.email_cleartext == "attacker@drop.example"
    assert phone.phone_cleartext is None

    # the toggles cover phone/email ONLY — password + TOTP secrets stay
    # unreachable no matter what is switched on
    both = bmr(METHODS, sms_cleartext=True, email_cleartext=True)
    blob = repr([(r.nodeLabel, r.model_dump()) for r in both])
    for leak in ("pw-secret-never-stored", "TOTP-SECRET-NEVER-STORED",
                 "AA-GUID-VALUE", "CERT-BLOB"):
        assert leak not in blob


def test_cleartext_drives_the_label_masked_view_otherwise():
    """Owner follow-up 15.12: labels are what analysts read — with the toggle
    on the FULL value renders in the label and the #hash tag (the masked-era
    correlation stand-in) drops out. With the toggles off the label is the
    masked view exactly as before, and the masked/hash PROPERTIES are written
    either way."""
    off = build_method_records(METHODS)
    on = build_method_records(METHODS, sms_cleartext=True, email_cleartext=True)
    by_id_off = {r.entra_method_id: r for r in off}
    by_id_on = {r.entra_method_id: r for r in on}

    phone_off, phone_on = by_id_off["ph1"], by_id_on["ph1"]
    email_off, email_on = by_id_off["e1"], by_id_on["e1"]

    assert phone_off.nodeLabel == f"phone · mobile +49 1********* #{phone_off.phone_hash} (ph1)"
    assert email_off.nodeLabel == f"email · #{email_off.email_hash} (e1)"
    assert phone_on.nodeLabel == "phone · mobile +491705550100 (ph1)"  # no tag
    assert email_on.nodeLabel == "email · attacker@drop.example (e1)"  # no tag

    # the label is the MERGE key: on/off are DIFFERENT nodes by design
    # (parallel variants, nothing deleted — README trap)
    assert phone_on.nodeLabel != phone_off.nodeLabel

    # masked/hash properties stay written even on cleartext runs
    assert (phone_on.phone_country_code, phone_on.phone_masked) == ("+49", "+49 1*********")
    assert phone_on.phone_hash == phone_off.phone_hash
    assert email_on.email_hash == email_off.email_hash


def test_full_phone_number_and_email_views():
    from flowsint_enrichers.custom.entra.mfa_facts import full_email_address, full_phone_number

    # canonical E.164 when parseable...
    assert full_phone_number("+49 170 555 01 00") == "+491705550100"
    assert full_phone_number(" +41791234567 ") == "+41791234567"
    # ...raw text (not a digit-mangled guess) when unparseable
    assert full_phone_number("not-a-phone 555 0100") == "not-a-phone 555 0100"
    assert full_phone_number(None) == "" and full_phone_number("") == ""
    # email: trimmed as registered, NOT lowercased to the hash's form
    assert full_email_address("  Attacker@Drop.Example ") == "Attacker@Drop.Example"
    assert full_email_address(None) == ""


# ---------------------------------------------------------------------------
# The write path: nodeColor rides on the GraphNode wrapper
# ---------------------------------------------------------------------------
class RecordingGraph:
    def __init__(self):
        self.nodes = []

    def create_node(self, node_obj):
        self.nodes.append(node_obj)
        return "element-id"


def test_create_node_colors_by_the_registration_date():
    """Colors are recomputed from `registered_at` on every write, so a re-run
    re-ages a node; the floored `age_days` property never drives the color.
    Stamps are relative to the real clock — the write path has no injectable
    `now`, so the fixtures must be too."""
    graph = RecordingGraph()

    fresh = MfaMethod(
        method_type="fido2", display_name="YubiKey", entra_method_id="f1",
        registered_at=ago(days=3),
    )
    create_mfa_method_node(graph, fresh)
    assert graph.nodes[0].nodeColor == REGISTRATION_COLORS["red"]

    aged = MfaMethod(
        method_type="fido2", display_name="YubiKey", entra_method_id="f1",
        registered_at=ago(days=200),
    )
    create_mfa_method_node(graph, aged)
    assert graph.nodes[1].nodeColor == REGISTRATION_COLORS["green"]

    undated = MfaMethod(method_type="phone", entra_method_id="ph1")
    create_mfa_method_node(graph, undated)
    assert graph.nodes[2].nodeColor == REGISTRATION_COLORS["grey"]

    # the exact-cut rule again, this time through the write path: 7.9 d is NOT
    # "within 7 days" even though its floored age property reads 7
    edge = MfaMethod(method_type="fido2", entra_method_id="f2", registered_at=ago(days=7.9))
    create_mfa_method_node(graph, edge)
    assert elapsed_days(edge.registered_at) > 7.8
    assert graph.nodes[3].nodeColor == REGISTRATION_COLORS["orange"]


def test_create_node_uses_the_mfamethod_label_and_model():
    graph = RecordingGraph()
    method = MfaMethod(
        method_type="fido2",
        display_name="YubiKey",
        entra_method_id="f1",
        registered_at=ago(days=3),
        age_days=3,
    )
    create_mfa_method_node(graph, method, red_days=1, orange_days=2)
    (node,) = graph.nodes
    assert node.nodeType == "mfamethod"
    assert node.nodeLabel == "fido2 · YubiKey (f1)"
    assert node.nodeProperties is method
    assert node.nodeColor == REGISTRATION_COLORS["green"]  # 3 d older than orange_days=2


def test_node_survives_the_neo4j_serialize_deserialize_round_trip():
    """A node type the API cannot deserialize breaks the WHOLE sketch (1.2.14
    has no referential check — get_graph 500s), so the round trip through the
    real serializer is a contract, not a nicety."""
    from flowsint_core.core.graph.serializer import GraphSerializer

    graph = RecordingGraph()
    method = MfaMethod(
        method_type="fido2",
        display_name="YubiKey",
        entra_method_id="f1",
        registered_at=ago(days=3),
        age_days=3,
        passkey_type="webauthn",
        source="Entra ID",
    )
    create_mfa_method_node(graph, method)

    stored = GraphSerializer.graph_node_to_neo4j_dict(graph.nodes[0])
    assert stored["nodeType"] == "mfamethod"
    restored = GraphSerializer.neo4j_dict_to_graph_node({"id": "4:sketch:1", "data": stored})
    assert restored.nodeType == "mfamethod"
    assert restored.nodeLabel == "fido2 · YubiKey (f1)"
    assert restored.nodeColor == REGISTRATION_COLORS["red"]
    assert restored.nodeIcon == MFA_NODE_ICON
    assert restored.nodeProperties.entra_method_id == "f1"
    assert restored.nodeProperties.age_days == 3
    assert restored.nodeProperties.passkey_type == "webauthn"
