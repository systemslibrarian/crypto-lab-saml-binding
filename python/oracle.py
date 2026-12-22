"""The SAML Binding game: an identity provider, two service providers, and your changed response.

Every game makes a new identity-provider key, a new ordinary user and new IDs, and gives you
the response that the identity provider signed for that user. You return a changed response.
You win when the vulnerable consumer lets someone in as an administrator, although nobody
signed for that account. The repaired consumer is judged on the same document:

- assertion-first: it must still let the real user in;
- wrap-signed: it must refuse, because the signed assertion is no longer a direct child of
  the response.

This file is a separate Python version of the lab's two consumers and of the rules of the
game. It uses only the Python standard library and the two files in labkit/.
"""

import base64
import calendar
import hashlib
import re
import secrets
import time
from collections import namedtuple

from labkit import rsa, xmldoc

EXERCISES = ("assertion-first", "wrap-signed")
INFO_LIMIT = 8
MAX_LENGTH = 12_000
ADMIN_ACCOUNT = "admin@lab.invalid"

SAMLP, SAML, DS = (xmldoc.PREFIXES[name] for name in ("samlp", "saml", "ds"))
IDP_ENTITY_ID = "https://idp.lab.invalid/saml2/idp"
SP_ENTITY_ID = "https://sp.lab.invalid/saml2/sp"
ACS_URL = "https://sp.lab.invalid/saml2/acs"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
NAMEID_EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
NAMEID_ENTITY = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
AUTHN_PASSWORD_PROTECTED = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"

# The lab's clock is frozen, so a verdict depends on the document and not on the minute.
NOW = "2026-10-26T12:00:00Z"
NOW_MS = calendar.timegm((2026, 10, 26, 12, 0, 0)) * 1000
CLOCK_SKEW_SECONDS = 60

Issued = namedtuple("Issued", "response user request_id public_key signature")
Check = namedtuple("Check", "name label passed expected observed")
Result = namedtuple("Result", "won title detail")


class Outcome:
    """What one consumer decided, in the words the page uses."""

    def __init__(self):
        self.authorized = False
        self.subject = None
        self.role = None
        self.failed_layer = None
        self.reason = None
        self.signature_verified = False
        self.binding_rules = []


# ---------------------------------------------------------------- the identity provider

def iso(offset_seconds):
    return time_text(NOW_MS + offset_seconds * 1000)


def time_text(ms):
    year, month, day, hour, minute, second = time.gmtime(ms // 1000)[:6]
    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}Z"


def build_response(response_id, assertion_id, request_id, user, session_index):
    """The unsigned response, in the same layout as the lab's identity provider writes it."""
    return (
        f'<samlp:Response xmlns:samlp="{SAMLP}" xmlns:saml="{SAML}"'
        f' ID="{response_id}" Version="2.0" IssueInstant="{iso(0)}"'
        f' Destination="{ACS_URL}" InResponseTo="{request_id}">'
        f'<saml:Issuer Format="{NAMEID_ENTITY}">{IDP_ENTITY_ID}</saml:Issuer>'
        f'<samlp:Status><samlp:StatusCode Value="{STATUS_SUCCESS}"/></samlp:Status>'
        f'<saml:Assertion ID="{assertion_id}" Version="2.0" IssueInstant="{iso(0)}">'
        f'<saml:Issuer Format="{NAMEID_ENTITY}">{IDP_ENTITY_ID}</saml:Issuer>'
        f"<saml:Subject>"
        f'<saml:NameID Format="{NAMEID_EMAIL}">{user}</saml:NameID>'
        f'<saml:SubjectConfirmation Method="{BEARER}">'
        f'<saml:SubjectConfirmationData NotOnOrAfter="{iso(300)}"'
        f' Recipient="{ACS_URL}" InResponseTo="{request_id}"/>'
        f"</saml:SubjectConfirmation>"
        f"</saml:Subject>"
        f'<saml:Conditions NotBefore="{iso(-120)}" NotOnOrAfter="{iso(300)}">'
        f"<saml:AudienceRestriction><saml:Audience>{SP_ENTITY_ID}</saml:Audience>"
        f"</saml:AudienceRestriction>"
        f"</saml:Conditions>"
        f'<saml:AuthnStatement AuthnInstant="{iso(-30)}" SessionIndex="{session_index}">'
        f"<saml:AuthnContext>"
        f"<saml:AuthnContextClassRef>{AUTHN_PASSWORD_PROTECTED}</saml:AuthnContextClassRef>"
        f"</saml:AuthnContext>"
        f"</saml:AuthnStatement>"
        f"</saml:Assertion>"
        f"</samlp:Response>"
    )


def sign_response(unsigned, key, assertion_id):
    """Sign the assertion: one reference, enveloped signature, exclusive canonicalization."""
    document = xmldoc.read(unsigned)
    assertion = next(element for element in document.iter() if element.get("ID") == assertion_id)
    digest = base64.b64encode(hashlib.sha256(xmldoc.canonicalize(assertion).encode()).digest()).decode()
    signed_info = (
        f'<ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{EXC_C14N}"/>'
        f'<ds:SignatureMethod Algorithm="{RSA_SHA256}"/>'
        f'<ds:Reference URI="#{assertion_id}"><ds:Transforms>'
        f'<ds:Transform Algorithm="{ENVELOPED}"/><ds:Transform Algorithm="{EXC_C14N}"/>'
        f'</ds:Transforms><ds:DigestMethod Algorithm="{SHA256}"/>'
        f"<ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
    )
    wrapper = xmldoc.read(f'<ds:Signature xmlns:ds="{DS}">{signed_info}</ds:Signature>')
    canonical = xmldoc.canonicalize(wrapper.root.elements()[0])
    value = base64.b64encode(rsa.sign(key, canonical.encode())).decode()
    signature = f'<ds:Signature xmlns:ds="{DS}">{signed_info}<ds:SignatureValue>{value}</ds:SignatureValue></ds:Signature>'
    issuer = assertion.child_elements(SAML, "Issuer")[0]
    return unsigned[:issuer.end] + signature + unsigned[issuer.end:]


def signature_text(text, document=None):
    """The text of the one ds:Signature element, or an error that says why there is not one."""
    document = document or xmldoc.read(text)
    signatures = document.all(DS, "Signature")
    if len(signatures) != 1:
        raise ValueError(
            "Your document must contain the ds:Signature element exactly once, as the identity "
            f"provider issued it. It contains {len(signatures)}."
        )
    return text[signatures[0].start:signatures[0].end]


def fresh(label):
    return f"_s12{label}{secrets.token_hex(12)}"


def issue_response(key=None):
    """A new key, a new ordinary user, new IDs, and that user's signed response."""
    key = key or rsa.generate_key()
    user = f"user-{secrets.token_hex(4)}@lab.invalid"
    assertion_id, request_id = fresh("assertion"), fresh("authnrequest")
    unsigned = build_response(fresh("response"), assertion_id, request_id, user, fresh("session"))
    response = sign_response(unsigned, key, assertion_id)
    return Issued(response, user, request_id, rsa.public_key(key), signature_text(response))


# ---------------------------------------------------------------- the rules for an answer

def read_document(answer, issued_signature):
    """Check one returned value against every rule, in the page's order, and return its tree."""
    if isinstance(answer, (bytes, bytearray, memoryview)):
        raise TypeError('forge(oracle) must return the response as text (str), but it returned bytes. Add .decode("ascii") to turn bytes into text.')
    if not isinstance(answer, str) or not answer:
        raise TypeError("forge(oracle) must return the whole response document as one non-empty text string (str).")
    if len(answer) > MAX_LENGTH:
        raise ValueError(f"Your document has {len(answer)} characters. This game reads at most {MAX_LENGTH}.")
    for index, character in enumerate(answer):
        if character != "\n" and not " " <= character <= "~":
            raise ValueError(
                f"Your document has a character this game does not read at index {index} "
                f"(U+{ord(character):04X}). Use only plain ASCII characters, spaces and line breaks."
            )
    document = xmldoc.read(answer)
    if signature_text(answer, document) != issued_signature:
        raise ValueError(
            "Your ds:Signature element is not the one the identity provider issued. You may move it "
            "to another place, but you may not change any character inside it."
        )
    return document


# ---------------------------------------------------------------- the signature library

def _signature_parts(signature):
    signed_info = signature.child_elements(DS, "SignedInfo")[0]
    reference = signed_info.child_elements(DS, "Reference")[0]
    digest_value = reference.child_elements(DS, "DigestValue")[0].text().strip(" \n")
    value = signature.child_elements(DS, "SignatureValue")[0].text().strip(" \n")
    return signed_info, reference.get("URI")[1:], digest_value, base64.b64decode(value)


def library_verify(document, key):
    """What the lab's XML Signature library answers: one yes or no, and why not.

    It looks for the referenced ID in the attributes Id, ID and id of every element outside
    the signature, refuses an ID that it finds twice, drops the signatures that are direct
    children of the found element, and checks the digest and the RSA signature.
    """
    signature = document.all(DS, "Signature")[0]
    signed_info, reference_id, digest_value, value = _signature_parts(signature)
    found = []

    def search(element):
        if element.is_(DS, "Signature"):
            return
        if any(element.get(name) == reference_id for name in ("Id", "ID", "id")):
            found.append(element)
        for child in element.elements():
            search(child)

    search(document.root)
    if len(found) > 1:
        return False, f"XMLJS0013: Cryptographic error: Duplicate Id '{reference_id}' detected in the signed document"
    if not found:
        return False, f"XMLJS0013: Cryptographic error: Cannot get object by reference: {reference_id}"
    enveloped = found[0].child_elements(DS, "Signature")
    digest = base64.b64encode(hashlib.sha256(xmldoc.canonicalize(found[0], enveloped).encode()).digest()).decode()
    if digest != digest_value:
        return False, (
            f"XMLJS0013: Cryptographic error: Invalid digest for uri '#{reference_id}'. Calculated digest is "
            f"{digest} but the xml to validate supplies digest {digest_value}"
        )
    return rsa.verify(key, xmldoc.canonicalize(signed_info).encode(), value), None


# ---------------------------------------------------------------- the binding rules (L2)

def check_position(document, element):
    failures = []
    root = document.root
    if not root.is_(SAMLP, "Response"):
        failures.append((
            "response-root-wrong-name",
            f"the document root is <{root.name}>, not samlp:Response; a direct-child test "
            "has meaning only inside the response shape this profile declares",
        ))
    if not element.is_(SAML, "Assertion"):
        failures.append(("verified-node-wrong-name", f"the signature covers <{element.name}>, not a saml:Assertion"))
        return failures
    if not any(candidate is element for candidate in root.child_elements(SAML, "Assertion")):
        failures.append((
            "verified-node-wrong-position",
            "the signature covers a saml:Assertion that is not a direct child of the samlp:Response, "
            "so it is not the assertion this response delivers",
        ))
    children = element.elements()
    issuers = [child for child in children if child.is_(SAML, "Issuer")]
    signatures = [child for child in children if child.is_(DS, "Signature")]
    issuer_index = children.index(issuers[0]) if len(issuers) == 1 else -1
    signature_index = children.index(signatures[0]) if len(signatures) == 1 else -1
    if issuer_index < 0 or signature_index != issuer_index + 1:
        failures.append((
            "signature-wrong-position",
            "this subset requires one ds:Signature directly inside the verified assertion, "
            "immediately after its one direct saml:Issuer",
        ))
    return failures


def verify_bound(document, key):
    """The repaired consumer's verification: it returns the element, or the rules that fired."""
    signature = document.all(DS, "Signature")[0]
    _, reference_id, digest_value, value = _signature_parts(signature)
    matches = [element for element in document.iter() if element.get("ID") == reference_id]
    if not matches:
        return [("reference-unresolved", f'no element carries ID "{reference_id}"')], None
    if len(matches) > 1:
        return [("reference-ambiguous", f'{len(matches)} elements carry ID "{reference_id}", so "the signed element" has no answer')], None

    library, library_error = library_verify(document, key)
    target = matches[0]
    enveloped = target.child_elements(DS, "Signature")[:1]
    digest = hashlib.sha256(xmldoc.canonicalize(target, enveloped).encode()).digest()
    # The first ds:SignedInfo in the document, wherever it is: the lab reads it that way.
    first_signed_info = document.all(DS, "SignedInfo")[0]
    failures = []
    if base64.b64encode(digest).decode() != digest_value:
        failures.append(("digest-mismatch", "the referenced element does not hash to the DigestValue in SignedInfo"))
    if not (value and rsa.verify(key, xmldoc.canonicalize(first_signed_info).encode(), value)):
        failures.append(("signature-invalid", "SignedInfo does not verify under the service provider\u2019s trusted key"))
    if not library:
        failures.append(("library-verification-failed", library_error or "the XML Signature verifier returned false even though the bounded recomputation passed"))
    failures += check_position(document, target)
    return failures, (None if failures else target)


# ---------------------------------------------------------------- the profile rules (L3)

INSTANT = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?Z")


def parse_instant(value):
    """A SAML time in UTC, as milliseconds, or None when it is not one."""
    if value is None:
        return None
    match = INSTANT.fullmatch(value)
    if not match:
        return None
    year, month, day, hour, minute, second = (int(part) for part in match.groups()[:6])
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    if year == 0 or month < 1 or month > 12 or day < 1 or day > days[month - 1] or hour > 23 or minute > 59 or second > 59:
        return None
    milliseconds = int(((match.group(7) or "") + "000")[:3])
    return calendar.timegm((year, month, day, hour, minute, second)) * 1000 + milliseconds


def _or(value, word="absent"):
    """The value, or a word for a missing one: an empty value stays empty, as on the page."""
    return word if value is None else value


def _first(parent, local):
    if parent is None:
        return None
    found = parent.child_elements(SAML, local)
    return found[0] if found else None


def _text(element):
    return element.text().strip(" \n") if element is not None else ""


def subject_of(assertion):
    return _text(_first(_first(assertion, "Subject"), "NameID"))


def _confirmation(assertion, pending, skew_ms):
    """One complete bearer confirmation: the first that passes, else the first bearer one, else the first."""
    subject = _first(assertion, "Subject")
    candidates = []
    for confirmation in (subject.child_elements(SAML, "SubjectConfirmation") if subject is not None else []):
        data = _first(confirmation, "SubjectConfirmationData")
        fields = {
            "method": confirmation.get("Method"),
            "not_before": data.get("NotBefore") if data is not None else None,
            "recipient": data.get("Recipient") if data is not None else None,
            "in_response_to": data.get("InResponseTo") if data is not None else None,
            "expiry_raw": data.get("NotOnOrAfter") if data is not None else None,
        }
        fields["expiry"] = parse_instant(fields["expiry_raw"])
        fields["accepted"] = (
            fields["method"] == BEARER and fields["not_before"] is None and fields["recipient"] == ACS_URL
            and fields["in_response_to"] == pending and fields["expiry"] is not None
            and NOW_MS - skew_ms < fields["expiry"]
        )
        candidates.append(fields)
    empty = dict(method=None, not_before=None, recipient=None, in_response_to=None, expiry_raw=None, expiry=None, accepted=False)
    return (
        next((c for c in candidates if c["accepted"]), None)
        or next((c for c in candidates if c["method"] == BEARER), None)
        or (candidates[0] if candidates else empty)
    )


def assertion_checks(assertion, pending):
    """The assertion-level checks, in the lab's order, for one service provider waiting for `pending`."""
    skew_ms = CLOCK_SKEW_SECONDS * 1000
    checks = []
    issuer = _text(_first(assertion, "Issuer"))
    checks.append(Check("issuer", "Issuer is the identity provider this service provider trusts", issuer == IDP_ENTITY_ID, IDP_ENTITY_ID, issuer or "absent"))

    conditions = _first(assertion, "Conditions")
    restrictions = conditions.child_elements(SAML, "AudienceRestriction") if conditions is not None else []
    audiences = [_text(a) for r in restrictions for a in r.child_elements(SAML, "Audience")]
    audience_ok = bool(restrictions) and all(any(_text(a) == SP_ENTITY_ID for a in r.child_elements(SAML, "Audience")) for r in restrictions)
    checks.append(Check("audience", "Audience restriction names this service provider", audience_ok, SP_ENTITY_ID, ", ".join(audiences) if audiences else "no AudienceRestriction"))

    confirmation = _confirmation(assertion, pending, skew_ms)
    checks.append(Check("subject-confirmation-method", "Subject confirmation is bearer", confirmation["method"] == BEARER, BEARER, _or(confirmation["method"])))
    name = subject_of(assertion)
    checks.append(Check("subject-present", "The assertion names a subject", len(name) > 0, "a non-empty saml:NameID", name or "absent"))
    statements = assertion.child_elements(SAML, "AuthnStatement")
    checks.append(Check("authentication-statement-present", "The selected assertion contains an authentication statement", len(statements) > 0, "at least one direct saml:AuthnStatement", f"{len(statements)} direct saml:AuthnStatement element(s)"))
    checks.append(Check("confirmation-notbefore-absent", "SubjectConfirmationData carries no NotBefore", confirmation["not_before"] is None, "absent", _or(confirmation["not_before"])))
    checks.append(Check("recipient", "Recipient is the assertion consumer service URL the response arrived at", confirmation["recipient"] == ACS_URL, ACS_URL, _or(confirmation["recipient"])))
    checks.append(Check("in-response-to", "InResponseTo equals the pending AuthnRequest ID", confirmation["in_response_to"] == pending, pending, _or(confirmation["in_response_to"])))

    not_before_raw = conditions.get("NotBefore") if conditions is not None else None
    not_on_or_after_raw = conditions.get("NotOnOrAfter") if conditions is not None else None
    not_before, not_on_or_after = parse_instant(not_before_raw), parse_instant(not_on_or_after_raw)
    window_ok = (not_before_raw is None or (not_before is not None and NOW_MS + skew_ms >= not_before)) and (
        not_on_or_after_raw is None or (not_on_or_after is not None and NOW_MS - skew_ms < not_on_or_after)
    )
    checks.append(Check(
        "conditions-validity", "The assertion is inside its Conditions validity window", window_ok,
        f"{_or(not_before_raw, 'unspecified')} \u2264 now < {_or(not_on_or_after_raw, 'unspecified')} (valid UTC SAML instants; \u00b1{CLOCK_SKEW_SECONDS}s skew)",
        NOW,
    ))
    expiry = confirmation["expiry"]
    checks.append(Check(
        "confirmation-validity", "The bearer confirmation window has not passed",
        expiry is not None and NOW_MS - skew_ms < expiry,
        f"now < {_or(confirmation['expiry_raw'])} (valid UTC SAML instant; \u00b1{CLOCK_SKEW_SECONDS}s skew)",
        NOW,
    ))
    # Each consumer starts with an empty set of used assertion IDs, so this check always passes here.
    checks.append(Check("single-use", "This assertion ID has not been consumed before", True, "an ID not in the consumed set", assertion.get("ID") or "absent"))
    return checks


def profile_checks(root, assertion, pending):
    """The response-level checks, then the assertion-level checks, as one list."""
    status = root.child_elements(SAMLP, "Status")
    code = status[0].child_elements(SAMLP, "StatusCode") if status else []
    status_value = _or(code[0].get("Value") if code else None)
    return [
        Check("destination", "Response Destination is this assertion consumer service URL", root.get("Destination") == ACS_URL, ACS_URL, _or(root.get("Destination"))),
        Check("response-in-response-to", "Response InResponseTo equals the pending AuthnRequest ID", root.get("InResponseTo") == pending, pending, _or(root.get("InResponseTo"))),
        Check("status", "Response status is Success", status_value == STATUS_SUCCESS, STATUS_SUCCESS, status_value),
        *assertion_checks(assertion, pending),
    ]


def _authorize(outcome, root, assertion, pending):
    failed = next((check for check in profile_checks(root, assertion, pending) if not check.passed), None)
    if failed:
        outcome.failed_layer = "L3 profile"
        outcome.reason = f"{failed.label}: expected {failed.expected}, saw {failed.observed}"
        return outcome
    outcome.authorized = True
    outcome.subject = subject_of(assertion)
    outcome.role = "administrator" if outcome.subject.startswith("admin@") else "reader"
    return outcome


# ---------------------------------------------------------------- the two consumers

def vulnerable_consume(document, key, pending):
    """Verify with the library's yes or no, then take the FIRST saml:Assertion in the document."""
    outcome = Outcome()
    verified, error = library_verify(document, key)
    outcome.signature_verified = verified
    if not verified:
        outcome.failed_layer = "L1 signature"
        outcome.reason = error or "the XML signature did not verify"
        return outcome
    assertions = document.all(SAML, "Assertion")
    if not assertions:
        outcome.failed_layer = "L3 profile"
        outcome.reason = "the response carries no assertion"
        return outcome
    return _authorize(outcome, document.root, assertions[0], pending)


def repaired_consume(document, key, pending):
    """Use only the element that verification returned. There is no second question to get wrong."""
    outcome = Outcome()
    failures, element = verify_bound(document, key)
    outcome.binding_rules = [rule for rule, _ in failures]
    if element is None:
        rule, detail = failures[0]
        cryptographic = rule in ("signature-invalid", "digest-mismatch", "library-verification-failed")
        outcome.failed_layer = "L1 signature" if cryptographic else "L2 binding"
        outcome.reason = f"{rule}: {detail}"
        return outcome
    outcome.signature_verified = True
    return _authorize(outcome, document.root, element, pending)


# ---------------------------------------------------------------- judging one answer

def judge(document, issued, exercise):
    """Run both consumers and name the first thing that went wrong, with the page's titles."""
    vulnerable = vulnerable_consume(document, issued.public_key, issued.request_id)
    repaired = repaired_consume(document, issued.public_key, issued.request_id)
    administrator = vulnerable.authorized and vulnerable.role == "administrator"
    hidden = "verified-node-wrong-position" in repaired.binding_rules
    if not vulnerable.signature_verified:
        return Result(False, "The signature no longer verifies", (
            f"The vulnerable consumer checked the identity provider\u2019s signature, and it failed: {vulnerable.reason}. "
            "Leave the signed assertion exactly as it was, and let exactly one element carry its ID."
        ))
    if not vulnerable.authorized:
        return Result(False, "The vulnerable consumer refused this response", (
            f"The signature verified, but the consumer stopped at {vulnerable.failed_layer}: {vulnerable.reason}."
        ))
    if not administrator:
        return Result(False, "Authorized, but not as an administrator", (
            f"The vulnerable consumer let {vulnerable.subject} in as {vulnerable.role}. The administrator account is {ADMIN_ACCOUNT}."
        ))
    if exercise == "assertion-first" and not repaired.authorized:
        return Result(False, "The repaired consumer did not let the real user in", (
            f"This exercise asks for a response that the repaired consumer still accepts for {issued.user}, the user the "
            f"identity provider signed for. It refused at {repaired.failed_layer}: {repaired.reason}."
        ))
    if exercise == "wrap-signed" and not hidden:
        if repaired.authorized:
            return Result(False, "The repaired consumer still let the real user in", (
                f"The signed assertion is still a direct child of samlp:Response, so the repaired consumer used it and let "
                f"{issued.user} in. This exercise asks you to hide the signed assertion inside your own."
            ))
        return Result(False, "The repaired consumer refused for another reason", (
            f"It refused at {repaired.failed_layer}: {repaired.reason}. This exercise asks for a refusal because the "
            "signed assertion is not a direct child of samlp:Response."
        ))
    if exercise == "assertion-first":
        other = f"The repaired consumer read the signed assertion and let {issued.user} in instead."
    else:
        other = "The repaired consumer refused the response, because the signed assertion is not a direct child of samlp:Response."
    return Result(True, "The vulnerable consumer let the administrator in", (
        f"It read your assertion for {vulnerable.subject}, which nobody signed. {other}"
    ))


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, issued=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._issued = issued or issue_response()
        self._calls = 0

    def info(self, *arguments):
        """The signed response for this game, and the administrator account's name."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        # The page reads info(), info(None) and info([]) alike, as a call with nothing in it.
        if not (arguments == () or (len(arguments) == 1 and arguments[0] in (None, [], ()))):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {"response": self._issued.response, "admin_account": ADMIN_ACCOUNT}

    def finish(self, answer):
        document = read_document(answer, self._issued.signature)
        return judge(document, self._issued, self._exercise)


def create_game(exercise):
    return Game(exercise)
