"""Shared Entra authentication-methods parsing for the Username enrichers.

Single source of truth so username_to_reset_evidence and
username_to_mfa_methods can never drift: overlapping property names
(mfa_method_types, mfa_method_count, mfa_newest_registration,
mfa_phone_types, mfa_sms_signin_state, ...) carry IDENTICAL semantics, so
re-running either enricher MERGE-upserts consistent values onto the node.

Privacy rule (owner decision 12.12, refined same day, amended 15.12 for
the cleartext toggles): full phone numbers and email addresses are only
ever returned here through the explicit cleartext helpers
(full_phone_number/full_email_address), which the node path calls ONLY
when the matching launch-form toggle is on (sms_cleartext /
email_cleartext — both default OFF, obfuscated). Password-method fields
and softwareOath secretKeys are NEVER returned, no toggle exists for
them. The aggregate mfa_* inventory props on the Username node stay
obfuscated regardless of the toggles — cleartext only ever lands on the
per-method MfaMethod nodes. The COUNTRY/REGION CODE however must stay viewable
— a foreign country code registered on a CH account is the investigative
signal (attacker SIM): mfa_phone_country_codes lists the E.164 codes as
registered (e.g. "+41,+49"), mfa_phone_masked shows code + first national
digit only ("+49 1**********"). phoneType and smsSignInState stay as before.
mask_phone_number() is the SINGLE implementation of that masked view — the
per-method nodes (custom/entra/mfa_method_type.py) go through it too, so a
full number cannot leak through one path and not the other. phone_hash()
and email_hash() (added 14.12) derive short SHA-256 correlation tags from
the number/address so identical values on different accounts are
recognizable — see their docstrings for the accepted brute-force caveat.

Endpoint facts (live-probed 12.12/13 app-only): /users/<key>/authentication/
methods accepts BOTH UPN and object-Guid keys (no signInActivity-style key
quirk), guest `#EXT#` UPNs work through custom/entra/client.encode_path.
Every method carries a stable `id` (the Entra registration id — used as the
identity of the MfaMethod node, see custom/entra/mfa_method_type.py).
Methods of type phone/email/softwareOath carry NO createdDateTime (re-probed
13.12: createdDateTime exists for password, microsoftAuthenticator, fido2 and
windowsHelloForBusiness only) — registration-window facts and the age-based
node coloring only cover methods that report one.

This module is the LOW layer of the MFA stack: it never imports the type
module (custom/entra/mfa_method_type.py imports these helpers, not the other
way round), so there is no import cycle between the parsing and the node model.
"""

import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import phonenumbers

# signInActivity "never signed in" sentinel (also the pwdLastSet=0 analogue).
NEVER_YEAR_LIMIT = 1901


def parse_iso(value: Any) -> Optional[datetime]:
    """Parse a Graph ISO-8601 timestamp ('Z' tolerated); None when absent,
    unparseable, or the 1900 'never' sentinel."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.year < NEVER_YEAR_LIMIT:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def clean_iso(value: Any) -> Optional[str]:
    return str(value) if parse_iso(value) else None


def method_short_name(method: Dict[str, Any]) -> str:
    """#microsoft.graph.fido2AuthenticationMethod -> fido2 (camelCase kept)."""
    raw = str(method.get("@odata.type", "")).rsplit(".", 1)[-1]
    if raw.endswith("AuthenticationMethod"):
        raw = raw[: -len("AuthenticationMethod")]
    return raw[:1].lower() + raw[1:]


def is_password_method(method: Dict[str, Any]) -> bool:
    return str(method.get("@odata.type", "")).endswith("passwordAuthenticationMethod")


def mfa_methods(methods: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Everything except the password method — the password is not MFA."""
    return [m for m in methods if not is_password_method(m)]


def mask_phone_number(raw: Any) -> tuple:
    """(E.164 country code, masked number) for a registered phone method —
    the DEFAULT phone view this repo writes (owner rule). Returns
    ("", "") when the value is absent or unparseable, so callers never make
    a country-code claim they cannot back up. The full number is never
    returned through this function — the cleartext view exists only behind
    the sms_cleartext launch toggle (full_phone_number, 15.12)."""
    text = str(raw or "").strip()
    if not text:
        return "", ""
    try:
        parsed = phonenumbers.parse(text, None)  # E.164 as registered
    except phonenumbers.NumberParseException:
        return "", ""  # not parseable -> no country-code claim
    code = f"+{parsed.country_code}"
    national = str(parsed.national_number)
    masked = f"{code} {national[0]}{'*' * (len(national) - 1)}" if national else ""
    return code, masked


def phone_hash(raw: Any) -> str:
    """Correlation tag for a registered phone number: first 8 hex of the
    SHA-256 over the canonical E.164 form (owner decision 14.12). Two accounts
    that registered the SAME number get the SAME tag — that is the whole point
    (the masked view '+41 7********' looks identical for every CH mobile).
    The full number is never returned, only the tag.

    CAVEAT the owner accepted 14.12: an UNSALTED hash of a phone number is
    brute-forceable (the CH mobile space is ~10^9 — seconds to reverse), so
    treat the tag as pseudonymised, not encrypted, PII. Reversible only with
    a keyed variant (HMAC + deployment secret), deliberately not used here.

    Unparseable numbers fall back to the digit-only raw text (still stable);
    "" when there is nothing to hash."""
    text = str(raw or "").strip()
    if not text:
        return ""
    try:
        parsed = phonenumbers.parse(text, None)
        canonical = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    except phonenumbers.NumberParseException:
        canonical = "".join(ch for ch in text if ch.isdigit())
    if not canonical:
        return ""
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:8]


def email_hash(raw: Any) -> str:
    """Correlation tag for a registered email address: first 8 hex of the
    SHA-256 over the normalized address (trimmed, lowercased — Entra treats
    addresses case-insensitively). Same tag on different accounts = same
    address; the address itself is NEVER returned (owner privacy rule).
    Same accepted brute-force/enumeration caveat as phone_hash (14.12) —
    pseudonymised, not encrypted, PII. "" when there is nothing to hash."""
    text = str(raw or "").strip().lower()
    if "@" not in text:
        return ""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:8]


def full_phone_number(raw: Any) -> str:
    """CLEARMEXT phone view — the full registered number, canonical E.164
    when parseable, the raw text as registered otherwise ("" when absent).

    Opt-in PII only (owner amendment 15.12): the enricher calls this ONLY
    when the sms_cleartext launch toggle is on. Consequences of the write
    design: MERGE-additive properties mean once a cleartext number is on a
    node, later obfuscated runs do NOT remove it; and because the value
    also drives the nodeLabel (the MERGE key), on/off runs produce parallel
    masked+cleartext nodes. The toggle controls WRITING, not erasing."""
    text = str(raw or "").strip()
    if not text:
        return ""
    try:
        parsed = phonenumbers.parse(text, None)
        return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    except phonenumbers.NumberParseException:
        return text  # unparseable: still the analyst's best cleartext view


def full_email_address(raw: Any) -> str:
    """CLEARMEXT email view — the registered address, trimmed ("" when
    absent). Same opt-in rule as full_phone_number (email_cleartext
    toggle, 15.12). Deliberately NOT lowercased to the hash's normalized
    form: the node records the address as Entra returned it."""
    return str(raw or "").strip()


def created_datetimes(methods: List[Dict[str, Any]]) -> List[str]:
    """Sorted ISO createdDateTime values of the non-password methods that
    report one (phone/email methods do not — live-verified)."""
    return sorted(iso for m in mfa_methods(methods) if (iso := clean_iso(m.get("createdDateTime"))))


def build_inventory_facts(methods: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Per-inventory MFA facts shared by both enrichers (same names, same
    semantics — see module docstring)."""
    props: Dict[str, Any] = {}
    mfa = mfa_methods(methods)

    types = sorted({method_short_name(m) for m in mfa})
    if types:
        props["mfa_method_types"] = ",".join(types)
    props["mfa_method_count"] = len(mfa)

    created = created_datetimes(methods)
    if created:
        props["mfa_newest_registration"] = created[-1]
        props["mfa_oldest_registration"] = created[0]

    fido = [m for m in mfa if method_short_name(m) == "fido2"]
    if fido:
        props["mfa_fido2_count"] = len(fido)
        fido_created = [
            (parsed, iso)
            for m in fido
            if (iso := clean_iso(m.get("createdDateTime"))) and (parsed := parse_iso(iso))
        ]
        if fido_created:
            props["mfa_fido2_newest_created"] = max(fido_created)[1]
        passkeys = sorted({str(m["passkeyType"]) for m in fido if m.get("passkeyType")})
        if passkeys:
            props["mfa_passkey_types"] = ",".join(passkeys)

    # PRIVACY: never phoneNumber / emailAddress / password fields —
    # only the non-identifying attributes plus the owner-mandated
    # country-code view (foreign code on a domestic account = SIM signal).
    phone_types = sorted({str(m["phoneType"]) for m in methods if m.get("phoneType")})
    if phone_types:
        props["mfa_phone_types"] = ",".join(phone_types)
    sms_states = sorted({str(m["smsSignInState"]) for m in methods if m.get("smsSignInState")})
    if sms_states:
        props["mfa_sms_signin_state"] = ",".join(sms_states)
    codes, masked = set(), set()
    for m in methods:
        code, mask = mask_phone_number(m.get("phoneNumber"))
        if code:
            codes.add(code)
        if mask:
            masked.add(mask)
    if codes:
        props["mfa_phone_country_codes"] = ",".join(sorted(codes))
    if masked:
        props["mfa_phone_masked"] = ",".join(sorted(masked))

    # Authenticator devices: displayName + deviceTag ONLY (owner-approved,
    # no PII beyond the device label).
    devices = []
    for m in mfa:
        if method_short_name(m) != "microsoftAuthenticator":
            continue
        name = str(m.get("displayName") or "").strip()
        tag = str(m.get("deviceTag") or "").strip()
        if name and tag:
            devices.append(f"{name} ({tag})")
        elif name or tag:
            devices.append(name or tag)
    if devices:
        props["mfa_authenticator_devices"] = ",".join(sorted(devices))
    return props


def registered_in_window_value(
    created: List[str], mfa_count: int, window_start: Optional[datetime], days: int
) -> str:
    """mfa_registered_in_window: comma ISO list of in-window method
    registrations (the createdDateTime view), or an explicit validated
    negative — qualified when coverage is partial (some MFA methods lack
    createdDateTime, e.g. phone/email-only accounts)."""
    in_window = [
        iso
        for iso in created
        if window_start is not None
        and (parsed := parse_iso(iso)) is not None
        and parsed >= window_start
    ]
    if in_window:
        return ",".join(in_window)
    negative = f"none in window {days}d"
    if len(created) < mfa_count:
        negative += " (only methods reporting createdDateTime)"
    return negative
