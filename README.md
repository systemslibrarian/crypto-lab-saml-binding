# crypto-lab-saml-binding

## What It Is

A browser-based teaching lab about the gap between verifying an XML signature and
authorizing from the object that signature actually covered. It builds a synthetic
SAML 2.0 Web Browser SSO response, signs the assertion with an RSA-2048 key generated
in the page by Web Crypto, and feeds the same bytes to two service providers that
differ at one load-bearing interface boundary: one asks a signature library a yes/no question and then
asks the document, separately, which assertion to use, while the other takes the
element verification returned and never queries again. On an honest response they
agree. On an XML Signature Wrapping document — where the original, still-signed
assertion is moved into a forged one and nothing cryptographic is touched — the
signature still verifies, every implemented check passes on the attacker's selected
assertion, and the first consumer authorizes an administrator account that no identity
provider ever asserted. The hostile document is not claimed to be conforming identity-
provider output; it is an adversarial input that isolates a consumer-side binding bug.
Nothing here contacts a real identity provider, processes a real identity, or is a
production SAML stack.

Below the comparison, a **Challenge** asks the student to write the wrapping attack in
Python, inside the page, against the same two consumers, and to measure how often it works
over fresh games. A take-home Python kit plays the same games offline.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-saml-binding](https://systemslibrarian.github.io/crypto-lab-saml-binding/)**

## The profile, named

This lab implements **`S12-WBSSO-POST-SYNTH/1`**: a synthetic, bounded subset of the
SAML V2.0 Web Browser SSO Profile (`saml-profiles-2.0-os` §4.1) over the HTTP POST
binding (`saml-bindings-2.0-os` §3.5), identity provider to service provider only.

That name is a label this lab invented for a subset this lab defined. **It is not an
OASIS profile identifier, it is registered nowhere, and nothing that must interoperate
with a real deployment should be built from it.**

Everything is local and synthetic: no network request leaves the page, the identity
provider / service provider / attacker are three modules in one browser tab, key
material is generated on first use and reused in memory until the page reloads, and both identities are
fixtures on the RFC 2606 reserved `.invalid` domain.

### The enforced subset

For each field and shape listed below, anything outside the accepted value is refused by a
named rule. Unsupported algorithms and reference shapes stop before cryptography; position
rules are evaluated after verification. This is not a complete XML Schema or SAML profile
validator, and unlisted Core requirements are not silently claimed.

| Field | Accepted | Source |
|---|---|---|
| Signature placement | enveloped, inside `saml:Assertion`, immediately after `saml:Issuer` | SAMLCore 5.4.1 |
| `SignatureMethod` | `…xmldsig-more#rsa-sha256`, RSA-2048 | XMLDSIG 1.1 6.4.2 |
| `DigestMethod` | `…xmlenc#sha256` | XMLDSIG 1.1 6.2.3 |
| `CanonicalizationMethod` | `…xml-exc-c14n#`, in `SignedInfo` and as a transform | SAMLCore 5.4.3 |
| `Transforms` | exactly enveloped-signature then exclusive-c14n, in that order | SAMLCore 5.4.4 |
| `Reference` | exactly one, `URI="#id"`, same-document, resolving to exactly one element | SAMLCore 5.4.2 |
| Verified node | a `saml:Assertion` that is a **direct child** of the `samlp:Response` | W3C XMLDSIG Best Practice 14 |
| Document root | `samlp:Response` | SAMLProf 4.1.4.2; W3C XMLDSIG Best Practice 14 |
| `KeyInfo` | ignored; the key is the service provider's pinned trust anchor | SAMLCore 5.4.5 |

At L3, the Response Destination and Response-level `InResponseTo` are checked against local
service-provider state, one complete bearer `SubjectConfirmation` candidate must pass, and
this one-relied-upon-assertion subset requires the selected assertion to carry an
`AuthnStatement`. It accepts four-digit UTC SAML instants in
`YYYY-MM-DDThh:mm:ss[.fraction]Z` form. Fields from separate confirmation candidates are
never combined. Errata 05 E26 states the authentication-statement rule over the set of
bearer assertions; requiring it on the one selected assertion is this lab's bounded,
stricter adaptation.

**One cryptographic policy choice relative to SAML Core 5.4.1 is deliberate.** That section says processors
SHOULD support `rsa-sha1`. SHA-1 is not collision resistant and is unfit for
signatures, so this lab implements `rsa-sha256` from XML Signature 1.1 instead and
supports no SHA-1 algorithm at all. Other bounded adaptations and omissions are named
where they occur rather than being treated as full profile conformance.

## Four questions a single boolean hides

XML Signature 1.1 §3.2 splits core validation into reference validation and signature
validation. A library does both and returns one value. This lab answers four questions
separately, on every run, and every negative control names which one it failed.

| Layer | Question | Established by |
|---|---|---|
| **L1 signature** | Is `SignatureValue` valid over the canonical `SignedInfo`, under the trusted key? | the dependency, plus a bounded Web Crypto recomputation that shares the parser and canonicalizer |
| **L2 binding** | Which single element does the one `Reference` resolve to, is that unambiguous, and **is it the element the application is about to read?** | the digest half by the dependency; the rest by the application |
| **L3 profile** | Response correlation and status, audience, recipient, an authentication statement, one complete bearer-confirmation tuple, validity windows and single use — on the L2 element and local SP state | SAMLProf 4.1.4.2/3/5 as amended by Errata 05 E26; SAMLCore 1.3.3/2.5.1.2/2.5.1.4/3.2.2 |
| **L4 authorization** | Which principal, and which role? | the application |

### What the library establishes, and what it cannot

`xmldsigjs` performs exclusive canonicalization, applies the enveloped-signature
transform, resolves the same-document reference, digests and verifies the RSA
signature over `SignedInfo`. It also, on its own, refuses a document carrying two
elements with the same ID — checked here rather than assumed, and stated because it
is a real thing the dependency does.

What it returns is a **boolean**. It does not tell the application which element it
validated. Whether the element the application then reads is that element is a
question no signature library answers for you, and it is the one this lab is about.

## What the comparison shows

| Scenario | Signature | Vulnerable consumer | Repaired consumer |
|---|---|---|---|
| Honest signed response | verifies | authorizes `alice`, `reader` | authorizes `alice`, `reader` |
| **XML Signature Wrapping** — original moved into the forged assertion's `saml:Advice` | **verifies** | **authorizes `admin`, `administrator`** | refuses at L2, `verified-node-wrong-position` |
| **Unsigned assertion placed first** — original left exactly where it was | **verifies** | **authorizes `admin`, `administrator`** | authorizes `alice`, `reader` — the right answer, not a refusal |

The third row is why the repair is the element binding and not the position rule: the
verified node is in the right position there, and only a consumer that never asks the
document a second time gets it right.

Both malicious rows are adversarial documents, not conforming IdP output. In particular,
the sibling-assertion document does not satisfy the POST profile's rule that every relied-
upon assertion be signature-protected. The row tests a narrower and important property:
authorization stays bound to the assertion that was actually verified.

**Signature-byte tampering is a different row on purpose.** It breaks the cryptography
and both consumers catch it at L1. Wrapping breaks nothing cryptographic at all. A lab
that presented the first as the wrapping lesson would teach the opposite of the lesson.

## Threat model and limitations

**The attacker holds no key.** The only powers used are "observe one valid response"
and "edit XML" — the weak adversary of Somorovsky et al. Every malicious document here
starts from a response the synthetic identity provider really signed.

**Not implemented, and claimed about in no way:**

- **Metadata exchange** (`[SAMLMeta]`). The trust anchor is one pinned raw public key
  set in code, not a parsed, signed metadata document.
- **Identity provider discovery** and the scoping machinery around it.
- **Single Logout** (SAMLProf §4.4) and session management. `SessionIndex` rides in the
  fixtures; no session is established, enforced or terminated.
- **Name identifier management and the federation lifecycle** — persistent pseudonyms,
  account linking, defederation.
- **Real trust-anchor administration.** No X.509 chain building, path validation or
  revocation, and `ds:KeyInfo` is ignored entirely. Certificate chains are
  [PKI Chain](https://systemslibrarian.github.io/crypto-lab-pki-chain/)'s subject.
- **XML Encryption.** No `EncryptedAssertion`. SAMLSec §6.1.2 notes encryption would not
  stop replay anyway.
- **Production XML-parser hardening.** Parsing uses `@xmldom/xmldom`'s defaults. No
  claim is made about entity expansion, external entities, or schema-validation and
  round-tripping differences between parsers — and that last class is itself a known
  source of wrapping variants. Required Core attributes and constructs outside the
  explicitly listed checks are generated by the fixtures but are not comprehensively
  validated.
- **Full multi-assertion profile conformance.** The attack documents are hostile inputs,
  not conforming IdP output. This bounded consumer does not use E26's same-principal and
  every-relied-upon-assertion protection rules as its binding repair; a production
  consumer must enforce those rules as well.
- **The other wrapping permutations.** Somorovsky et al. Figure 7 enumerates twelve
  two-level permutations alone; this lab executes two, plus related reference defects.
- **Other bindings and profiles** — no HTTP Redirect binding and its query-string
  signatures, no Artifact binding, no SOAP or ECP, no SAML 1.1.

**Specifically not claimed:** that any named SAML library or deployment is vulnerable —
the only consumer broken here is one this lab wrote in order to break it; that the
repair shown defeats every wrapping permutation; or that passing these checks would make
a real service provider secure.

## Primary sources

Exact versions and the sections read are in
[`docs/design-and-sources.md`](docs/design-and-sources.md).

- OASIS, *Assertions and Protocols for the OASIS SAML V2.0* (`saml-core-2.0-os`), OASIS
  Standard, 15 March 2005 — §2.5.1.2, §2.5.1.4, §5.1–5.3, §5.4.1–5.4.5.
- OASIS, *Profiles for the OASIS SAML V2.0* (`saml-profiles-2.0-os`), OASIS Standard,
  15 March 2005 — §4.1.4.2, §4.1.4.3, §4.1.4.5, §4.1.5.
- OASIS, *Bindings for the OASIS SAML V2.0* (`saml-bindings-2.0-os`), OASIS Standard,
  15 March 2005 — §3.5.
- OASIS, *Security and Privacy Considerations for the OASIS SAML V2.0*
  (`saml-sec-consider-2.0-os`), OASIS Standard, 15 March 2005 — §6.1.2, §6.4.1–6.4.6.
- OASIS, *SAML Version 2.0 Errata 05*, OASIS Approved Errata, 01 May 2012 — item E26.
- W3C, *XML Signature Syntax and Processing Version 1.1*, Recommendation 11 April 2013 —
  §3.2, §3.2.1, §3.2.2, §4.4.3.
- W3C, *Exclusive XML Canonicalization Version 1.0*, Recommendation 18 July 2002.
- W3C, *XML Signature Best Practices*, Working Group Note 11 April 2013 — Best Practice
  14, which the repaired consumer implements.
- J. Somorovsky, A. Mayer, J. Schwenk, M. Kampmann, M. Jensen, "On Breaking SAML: Be
  Whoever You Want to Be", 21st USENIX Security Symposium, 2012 — §3.4, §4.3, §7.5–7.6,
  §8.
- M. McIntosh, P. Austel, "XML signature element wrapping attacks and countermeasures",
  Workshop on Secure Web Services, 2005 — the origin of the attack class, cited for
  attribution. **Not obtained in full**; no claim here rests on its text.
- F. Biennier, "Web Single Sign On and SAML", *Encyclopedia of Cryptography, Security
  and Privacy*, Springer Nature Switzerland, 2025, original pp. 6803–6814, DOI
  `10.1007/978-3-030-71522-9_906` — the entry this lab answers. Read in full for
  framing: it names the four standardized SAML elements and walks the browser SSO
  exchange, and it contains no XML Signature detail, so no technical decision below
  rests on it.

## Challenge: write the wrapping attack yourself

The Challenge panel below the comparison runs the student's own Python program
(`def forge(oracle) -> str:`) in the page, against the lab's real `vulnerableConsume` and
`repairedConsume`, and counts wins over fresh games.

- **What the program receives.** `oracle.info()`, free and at most 8 times per game, returns
  `"response"`, a SAML response that the synthetic identity provider has just signed for an
  ordinary user, and `"admin_account"`, `admin@lab.invalid`. Every game makes a new RSA-2048
  key, a new user (`user-<8 hex>@lab.invalid`), new response, assertion, request and session
  IDs, and fresh service-provider state for each consumer. The clock stays the lab's frozen
  instant.
- **What it returns.** The whole changed response as one text string. The response must stay
  in the small XML form that the identity provider writes (ASCII, at most 12,000 characters,
  only the `samlp:`, `saml:` and `ds:` prefixes with their fixed namespaces, no comments or
  declarations, at most 32 levels), and its one `ds:Signature` element must appear exactly
  once and unchanged: the attacker holds no key. A broken rule is an error that names the
  first problem; it is never a loss or a win.
- **How a game is won.** The vulnerable consumer must authorize an account with the
  administrator role. In **assertion-first** the repaired consumer must still authorize the
  real user; in **wrap-signed** it must refuse with `verified-node-wrong-position`, because
  the signed assertion is no longer a direct child of `samlp:Response`. These are the two
  malicious rows of the comparison table above.
- **Predicted results.** Both worked solutions win 10 of 10 games: the signed assertion is
  never changed, so the signature always verifies, and the vulnerable consumer always reads
  the copy that comes first. The starters return the response unchanged and win 0 (the real
  user gets in as a reader). The controls win 0: an unsigned copy placed after the signed
  assertion is never read, and a signed assertion left where it was is still used by the
  repaired consumer. A program without the idea would need an RSA-2048 forgery or a SHA-256
  second preimage.
- **The kit.** `python/` holds starters, worked solutions, `run_game.py`, and `oracle.py`, an
  independent standard-library version of the identity provider, the two consumers and the
  rules, with its own XML reader and exclusive canonicalization (RFC 3741, section 3.1). Its
  tests reproduce `python/fixtures/saml-wrapping.json`, which was made with libxml2's
  exclusive canonicalization, `hashlib` and the OpenSSL command line, checked again with the
  JDK's own XML Signature implementation, and whose expected decisions were worked out by
  hand. The page's tests reproduce the same fixture with the
  lab's own code. On about 8,000 generated answers and about 250 hand-made ones around two
  signed responses, one signed by the page and one by the kit, the kit and the page gave the
  same decision, the same words and the same error for every one.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-saml-binding
cd crypto-lab-saml-binding
npm ci
npm run dev
```

## Testing

```bash
npm run typecheck      # tsc --noEmit over src, tests, e2e and the configs
npm test               # the Python kit (11 tests), then vitest run (102 tests, 8 files)
npm run test:mutation  # clean baseline, 26 named mutations, byte-for-byte restore
npm run test:challenge-mutations  # 63 deliberate mistakes in the Challenge rules, each caught by its named test
npm run build          # tsc --noEmit && vite build
npm run test:a11y      # playwright: claims, WCAG A/AA, forced colors, 320/380/1280 reflow, the Challenge
```

What the suites assert, beyond "it runs":

- **Canonicalization against the specification, not against itself.** The expected
  canonical octets for eight fixed documents are written out by hand from Exclusive XML
  Canonicalization 1.0 §3 and Canonical XML 1.0 — the visibly-utilized rule, namespace
  and attribute ordering, empty-element form, and the different escaping rules for text
  and for attribute values. Every digest claim in this lab rests on those bytes, so they
  are checked against the specification rather than captured from a run.
- **Two cross-checking verification paths, with the shared machinery named.** The lab
  reapplies the enveloped transform, recomputes the reference digest, and verifies
  `SignatureValue` through Web Crypto without calling `SignedXml.Verify`. It shares the
  dependency's XML parser and exclusive canonicalizer, so this is not described as an
  end-to-end independent implementation; the hand-derived vectors above check that shared
  canonicalizer against the specification.
- **The wrapping premise.** Four things are asserted separately, so this cannot quietly
  become a tampering demo: the malicious document's signature really verifies, the moved
  assertion is byte-identical in canonical form, the vulnerable consumer authorizes the
  attacker's subject, and the repaired consumer refuses by name at L2.
- **Boundaries, not just the obvious cases.** Validity windows are tested one second
  either side of the allowed clock skew in both directions.
- **Profile boundaries and state.** Multiple bearer confirmations are tested both with a
  later valid tuple and with two partial tuples that must never be combined. Malformed
  SAML instants and a missing `AuthnStatement` are refused. A rejected assertion —
  including one under a bad Response Destination, Response correlation, or Status — must not burn its ID, and
  one service provider's consumed set must not leak into another's.
- **Browser claims that recompute, with no parser at all.** The rendered SAML document is
  re-read in the test by a token scanner that walks the serialized bytes and tracks
  element nesting directly — it uses neither the lab's XML parser nor the browser's, so it
  shares no machinery with the implementation. The `DigestValue` is base64-decoded there,
  and the page's displayed digests, reference URI, assertion census, control count and
  authorization outcome are all checked against that independent read rather than against
  the page's own sentences.
- **The mutation gate** asserts a clean baseline first, runs 26 named mutations each
  against one named owning test, allows no retries and no skips, refuses a mutation whose
  anchor no longer applies, verifies byte-for-byte restoration by hash, and re-runs the
  clean baseline afterwards.

## Stack

Vite · TypeScript strict · `@xmldom/xmldom` · `xmldsigjs` · Web Crypto API · Vitest ·
Playwright · axe-core · GitHub Pages

CI runs clean-install, dependency audit, type-check, unit, mutation and build gates on
Node 22/24/26, then the browser claim and accessibility gates, then CodeQL. Every action
is pinned to an immutable commit SHA. Only the no-checkout deploy job receives
Pages/OIDC authority, and both artifact packaging and deployment require the `main` ref.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **XML Signature specification.** Mark Bartel, John Boyer, Barb Fox, Brian LaMacchia, Ed Simon. Editors: Donald Eastlake, Joseph Reagle, David Solo, Frederick Hirsch, Magnus Nyström, Thomas Roessler, Kelvin Yiu. XML Signature Syntax and Processing Version 1.1. W3C Recommendation, 11 April 2013. [Official publication](https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/). The versioned XML signature syntax and processing specification.
- **Origin of XML signature wrapping.** Michael McIntosh, Paula Austel. XML signature element wrapping attacks and countermeasures. Proceedings of the 2005 Workshop on Secure Web Services (SWS ’05), ACM, 2005, pp. 20–27. [doi:10.1145/1103022.1103026](https://doi.org/10.1145/1103022.1103026). The paper that introduced element wrapping: it shows how naive use of XML Signature lets an adversary modify a validly signed SOAP message without detection and so gain unauthorized access, and it proposes countermeasures. The wrapping scenario and the Challenge in this lab are attacks of this class, carried over to SAML.
- **XML Signature wrapping attacks on SAML.** Juraj Somorovsky, Andreas Mayer, Jörg Schwenk, Marco Kampmann, Meiko Jensen. On Breaking SAML: Be Whoever You Want to Be. 21st USENIX Security Symposium (USENIX Security ’12), USENIX Association, 2012, pp. 397–412. [USENIX Security 2012 paper (PDF)](https://www.usenix.org/system/files/conference/usenixsecurity12/sec12-final91.pdf). Analyses 14 major SAML frameworks and finds critical XML Signature wrapping vulnerabilities in 11 of them, then explains the attacks through the information flow between two components of the relying party, an analysis that also yields practical countermeasures. In this lab those two components are the signature check and the code that then reads an assertion, which the vulnerable and the repaired consumer connect differently, in the wrapping scenario and in the Challenge.
- **Signature verification flaws in Office documents.** Simon Rohlmann, Vladislav Mladenov, Christian Mainka, Daniel Hirschberger, Jörg Schwenk. Every Signature is Broken: On the Insecurity of Microsoft Office’s OOXML Signatures. 32nd USENIX Security Symposium (USENIX Security 2023), USENIX Association, 2023, pp. 7411–7428. [USENIX Security 2023 paper page](https://www.usenix.org/conference/usenixsecurity23/presentation/rohlmann). Finds major discrepancies between the structure of Office Open XML documents and the way their signatures are verified, which give five attack classes that change the content of a signed document while its signature is still displayed as valid, and a universal forgery that reuses a signature taken from another source, such as a SAML token. The same gap this lab teaches, between what a signature covers and what the application acts on, in signed office documents.
- **Hash components.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The defining SHA-1 and SHA-256 function specification for the hash components.

<!-- END GENERATED FURTHER READING -->

The page and these two lists share `src/reading.json` and `src/related.json`. Run `npm run reading:write` after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [JWT Forge](https://systemslibrarian.github.io/crypto-lab-jwt-forge/)
- [Signed Bytes](https://systemslibrarian.github.io/crypto-lab-signed-bytes/)
- [PKI Chain](https://systemslibrarian.github.io/crypto-lab-pki-chain/)
- [WebAuthn](https://systemslibrarian.github.io/crypto-lab-webauthn/)
- [Kerberos v5](https://systemslibrarian.github.io/crypto-lab-kerberos/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
