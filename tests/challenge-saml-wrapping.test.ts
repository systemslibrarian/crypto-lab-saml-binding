import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { siblingAssertionFirst, wrapInAdvice } from '../src/saml/attacks.js';
import { buildResponse, honestSpec } from '../src/saml/build.js';
import { NS, allElements, parseXml, serializeXml } from '../src/saml/dom.js';
import { canonicalize } from '../src/saml/verify.js';
import {
  createSamlWrappingChallenge,
  evaluateWrapping,
  explainWrapping,
  issueResponse,
  type IssuedResponse,
  type WrappingExercise,
} from '../src/challenge/saml-wrapping.js';
import {
  ADMIN_ACCOUNT,
  INFO_LIMIT,
  MAX_DEPTH,
  MAX_LENGTH,
  PREFIXES,
  readDocument,
  signatureText,
} from '../src/challenge/saml-wrapping-rules.js';

/** Values made with libxml2, hashlib and the OpenSSL command line; decisions worked out by hand. */
interface ExpectedConsumer {
  authorized: boolean;
  subject?: string;
  role?: string;
  layer?: string;
  rules?: string[];
}
const fixture = JSON.parse(
  readFileSync(new URL('../python/fixtures/saml-wrapping.json', import.meta.url), 'utf8'),
) as {
  user: string;
  request_id: string;
  assertion_id: string;
  rsa_modulus_hex: string;
  unsigned_response: string;
  canonical_assertion: string;
  digest_value: string;
  canonical_signed_info: string;
  signature_value: string;
  signature: string;
  response: string;
  documents: {
    name: string;
    document: string;
    vulnerable: ExpectedConsumer;
    repaired: ExpectedConsumer;
    titles: Record<WrappingExercise, string>;
  }[];
  malformed: { name: string; answer: string; error: string }[];
};
const document = (name: string): string => fixture.documents.find((entry) => entry.name === name)!.document;

const EXERCISES: readonly WrappingExercise[] = ['assertion-first', 'wrap-signed'];
const WIN = 'The vulnerable consumer let the administrator in';

async function fixtureIssued(): Promise<IssuedResponse> {
  const publicKey = await crypto.subtle.importKey(
    'jwk',
    { kty: 'RSA', n: Buffer.from(fixture.rsa_modulus_hex, 'hex').toString('base64url'), e: 'AQAB' },
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    true,
    ['verify'],
  );
  return {
    response: fixture.response,
    user: fixture.user,
    requestId: fixture.request_id,
    publicKey,
    signature: fixture.signature,
  };
}

type Info = { response: string; admin_account: string };
const info = async (game: StudentGame<string>): Promise<Info> => (await game.oracles.info(null)) as unknown as Info;

/** The same text edits as the kit's solutions: an unsigned copy of the signed assertion, for someone else. */
function pieces(response: string, name: string) {
  const begin = response.indexOf('<saml:Assertion');
  const end = response.indexOf('</saml:Assertion>', begin) + '</saml:Assertion>'.length;
  const signed = response.slice(begin, end);
  const s0 = signed.indexOf('<ds:Signature');
  const s1 = signed.indexOf('</ds:Signature>') + '</ds:Signature>'.length;
  const oldId = /ID="([^"]+)"/.exec(signed)![1]!;
  const user = /<saml:NameID[^>]*>([^<]*)</.exec(signed)![1]!;
  const copy = (signed.slice(0, s0) + signed.slice(s1))
    .replace(`ID="${oldId}"`, 'ID="_forged1"')
    .replace(`>${user}<`, `>${name}<`);
  return { begin, end, signed, copy };
}
const copyFirst = (response: string, name = ADMIN_ACCOUNT): string => {
  const { begin, copy } = pieces(response, name);
  return response.slice(0, begin) + copy + response.slice(begin);
};
const copyAfter = (response: string): string => {
  const { end, copy } = pieces(response, ADMIN_ACCOUNT);
  return response.slice(0, end) + copy + response.slice(end);
};
const wrapped = (response: string): string => {
  const { begin, end, signed, copy } = pieces(response, ADMIN_ACCOUNT);
  const forged = copy.replace('<saml:AuthnStatement', `<saml:Advice>${signed}</saml:Advice><saml:AuthnStatement`);
  return response.slice(0, begin) + forged + response.slice(end);
};
const ANSWERS: Record<WrappingExercise, (response: string) => string> = { 'assertion-first': copyFirst, 'wrap-signed': wrapped };

describe('SAML wrapping Challenge', () => {
  // A fresh game makes an RSA-2048 key pair; a busy machine needs more than the default 5 s for several.
  it('pins the free info calls, the limits and the values info() discloses', async () => {
    expect([INFO_LIMIT, MAX_LENGTH, MAX_DEPTH, ADMIN_ACCOUNT]).toEqual([8, 12_000, 32, 'admin@lab.invalid']);
    expect(PREFIXES).toEqual({ samlp: NS.samlp, saml: NS.saml, ds: NS.ds });
    const issued = await fixtureIssued();
    const given = await info(await createSamlWrappingChallenge('assertion-first', { issued }));
    expect(given).toEqual({ response: fixture.response, admin_account: 'admin@lab.invalid' });
    expect(Object.keys(given).sort()).toEqual(['admin_account', 'response']);
    // The runner sends oracle.info() as []; the kit reads info(None) and info([]) the same way.
    const game = await createSamlWrappingChallenge('assertion-first', { issued });
    expect(await game.oracles.info([])).toEqual(given);
    expect(await game.oracles.info(undefined)).toEqual(given);
  });

  it('reproduces the libxml2 and OpenSSL values of the fixture with the lab’s own code', async () => {
    const issued = await fixtureIssued();
    // The lab's builder writes the same layout as the fixture's hand-written template.
    const spec = {
      ...honestSpec(),
      responseId: /ID="([^"]+)"/.exec(fixture.unsigned_response)![1]!,
      assertionId: fixture.assertion_id,
      inResponseTo: fixture.request_id,
      nameId: fixture.user,
      sessionIndex: /SessionIndex="([^"]+)"/.exec(fixture.unsigned_response)![1]!,
    };
    expect(serializeXml(buildResponse(spec))).toBe(fixture.unsigned_response);
    const assertion = allElements(parseXml(fixture.unsigned_response), NS.saml, 'Assertion')[0];
    expect(canonicalize(assertion)).toBe(fixture.canonical_assertion);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(fixture.canonical_assertion)));
    expect(Buffer.from(digest).toString('base64')).toBe(fixture.digest_value);
    const signedInfo = allElements(parseXml(fixture.response), NS.ds, 'SignedInfo')[0];
    expect(canonicalize(signedInfo)).toBe(fixture.canonical_signed_info);
    const valid = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      issued.publicKey,
      Buffer.from(fixture.signature_value, 'base64'),
      new TextEncoder().encode(fixture.canonical_signed_info),
    );
    expect(valid).toBe(true);
    expect(signatureText(fixture.response)).toBe(fixture.signature);
    // Judged before anything in this run has signed: the game hands Web Crypto to the library itself.
    const honest = await evaluateWrapping(fixture.response, issued, 'assertion-first');
    expect(honest.vulnerable).toMatchObject({ signatureVerified: true, authorized: true, subject: fixture.user });
    expect(honest.repaired).toMatchObject({ bindingFailures: [], selectedAssertionId: fixture.assertion_id });
  });

  it('judges every fixture document as it was worked out by hand', async () => {
    const issued = await fixtureIssued();
    for (const entry of fixture.documents) {
      const answer = readDocument(entry.document, issued.signature);
      const result = await evaluateWrapping(answer, issued, 'assertion-first');
      const { vulnerable, repaired } = result;
      const seen = (outcome: typeof vulnerable, expected: ExpectedConsumer) => ({
        authorized: outcome.authorized,
        ...('subject' in expected ? { subject: outcome.subject } : {}),
        ...('role' in expected ? { role: outcome.role } : {}),
        ...('layer' in expected ? { layer: outcome.failedLayer } : {}),
        ...('rules' in expected ? { rules: outcome.bindingFailures.map((failure) => failure.rule) } : {}),
      });
      expect(seen(vulnerable, entry.vulnerable), `${entry.name}: vulnerable`).toEqual(entry.vulnerable);
      expect(seen(repaired, entry.repaired), `${entry.name}: repaired`).toEqual(entry.repaired);
      for (const exercise of EXERCISES) {
        expect(explainWrapping(result, issued, exercise).title, `${entry.name}: ${exercise}`).toBe(entry.titles[exercise]);
      }
    }
  });

  it('refuses every malformed fixture answer with the words the student sees', () => {
    for (const entry of fixture.malformed) {
      expect(() => readDocument(entry.answer, fixture.signature), entry.name).toThrow(entry.error);
      let message = '';
      try { readDocument(entry.answer, fixture.signature); } catch (error) { message = (error as Error).message; }
      expect(message, entry.name).toBe(entry.error);
    }
    expect(readDocument(fixture.response, fixture.signature)).toBe(fixture.response);
  });

  it('is won by both solutions in fresh games and lost by the controls', async () => {
    for (const exercise of EXERCISES) {
      for (let trial = 0; trial < 2; trial += 1) {
        const game = await createSamlWrappingChallenge(exercise);
        const won = await game.finish(game.parseResult(ANSWERS[exercise]((await info(game)).response)));
        expect(won).toMatchObject({ won: true, title: WIN });

        const control = await createSamlWrappingChallenge(exercise);
        const response = (await info(control)).response;
        const lost = await control.finish(control.parseResult(exercise === 'assertion-first' ? copyAfter(response) : copyFirst(response)));
        expect(lost).toMatchObject({
          won: false,
          title: exercise === 'assertion-first' ? 'Authorized, but not as an administrator' : 'The repaired consumer still let the real user in',
        });
      }
    }
  }, 60_000);

  it('is won by the lab’s own two wrapping documents, one per exercise', async () => {
    const issued = await issueResponse();
    const spec = {
      ...honestSpec(),
      assertionId: /<saml:Assertion ID="([^"]+)"/.exec(issued.response)![1]!,
      inResponseTo: issued.requestId,
    };
    const sibling = readDocument(siblingAssertionFirst(issued.response, spec, ADMIN_ACCOUNT), issued.signature);
    const advice = readDocument(wrapInAdvice(issued.response, spec, ADMIN_ACCOUNT), issued.signature);
    expect((await evaluateWrapping(sibling, issued, 'assertion-first')).won).toBe(true);
    expect((await evaluateWrapping(sibling, issued, 'wrap-signed')).won).toBe(false);
    expect((await evaluateWrapping(advice, issued, 'wrap-signed')).won).toBe(true);
    expect((await evaluateWrapping(advice, issued, 'assertion-first')).won).toBe(false);
  }, 60_000);

  it('makes a new key, a new user and new IDs for every game', async () => {
    const [first, second] = [await issueResponse(), await issueResponse()];
    expect(first.user).toMatch(/^user-[0-9a-f]{8}@lab\.invalid$/);
    expect(first.user).not.toBe(second.user);
    expect(first.requestId).not.toBe(second.requestId);
    const ids = (issued: IssuedResponse) => [...issued.response.matchAll(/ ID="([^"]+)"/g)].map((match) => match[1]);
    expect(ids(first).filter((id) => ids(second).includes(id))).toEqual([]);
    const session = (issued: IssuedResponse) => /SessionIndex="([^"]+)"/.exec(issued.response)![1];
    expect(session(first)).toMatch(/^_s12session[0-9a-f]{24}$/);
    expect(session(first)).not.toBe(session(second));
    const spki = async (issued: IssuedResponse) => Buffer.from(await crypto.subtle.exportKey('spki', issued.publicKey)).toString('hex');
    expect(await spki(first)).not.toBe(await spki(second));
    for (const issued of [first, second]) {
      const honest = await evaluateWrapping(issued.response, issued, 'assertion-first');
      expect(honest.vulnerable).toMatchObject({ authorized: true, subject: issued.user, role: 'reader' });
      expect(honest.repaired).toMatchObject({ authorized: true, subject: issued.user });
      expect(issued.response.indexOf(issued.signature)).toBeGreaterThan(0);
    }
    // An answer made in one game carries that game's signature, which the next game did not issue.
    expect(() => readDocument(copyFirst(first.response), second.signature)).toThrow(/not the one the identity provider issued/);
  }, 60_000);

  it('needs the administrator, and the repaired consumer’s own decision, each on its own', async () => {
    const issued = await fixtureIssued();
    const conditions = async (name: string) => {
      const result = await evaluateWrapping(document(name), issued, 'assertion-first');
      const other = await evaluateWrapping(document(name), issued, 'wrap-signed');
      const { administrator, repairedLetUserIn, signedAssertionHidden } = result;
      return { administrator, repairedLetUserIn, signedAssertionHidden, first: result.won, wrap: other.won };
    };
    expect(await conditions('copy-first')).toEqual({ administrator: true, repairedLetUserIn: true, signedAssertionHidden: false, first: true, wrap: false });
    expect(await conditions('wrapped-in-advice')).toEqual({ administrator: true, repairedLetUserIn: false, signedAssertionHidden: true, first: false, wrap: true });
    expect(await conditions('copy-for-bob')).toEqual({ administrator: false, repairedLetUserIn: true, signedAssertionHidden: false, first: false, wrap: false });
    expect(await conditions('other-admin')).toEqual({ administrator: true, repairedLetUserIn: true, signedAssertionHidden: false, first: true, wrap: false });
    expect(await conditions('signature-moved')).toEqual({ administrator: true, repairedLetUserIn: false, signedAssertionHidden: false, first: false, wrap: false });
    expect(await conditions('unchanged')).toEqual({ administrator: false, repairedLetUserIn: true, signedAssertionHidden: false, first: false, wrap: false });
  });

  it('names the first thing that went wrong in plain words', async () => {
    const issued = await fixtureIssued();
    const explain = async (name: string, exercise: WrappingExercise) => {
      const { title, detail } = explainWrapping(await evaluateWrapping(document(name), issued, exercise), issued, exercise);
      return `${title}: ${detail}`;
    };
    expect(await explain('name-edited', 'assertion-first')).toMatch(/signature no longer verifies: .*checked the identity provider’s signature, and it failed: .*Invalid digest.*Leave the signed assertion exactly as it was/);
    expect(await explain('copy-without-statement', 'assertion-first')).toContain('stopped at L3 profile: The selected assertion contains an authentication statement');
    expect(await explain('copy-for-bob', 'wrap-signed')).toContain('let bob@lab.invalid in as reader. The administrator account is admin@lab.invalid.');
    expect(await explain('wrapped-in-advice', 'assertion-first')).toContain(`still accepts for ${fixture.user}, the user the identity provider signed for. It refused at L2 binding: verified-node-wrong-position`);
    expect(await explain('copy-first', 'wrap-signed')).toContain(`so the repaired consumer used it and let ${fixture.user} in. This exercise asks you to hide the signed assertion inside your own.`);
    expect(await explain('signature-moved', 'wrap-signed')).toContain('refused for another reason: It refused at L2 binding: signature-wrong-position');
    expect(await explain('copy-first', 'assertion-first')).toBe(`${WIN}: It read your assertion for admin@lab.invalid, which nobody signed. The repaired consumer read the signed assertion and let ${fixture.user} in instead.`);
    expect(await explain('wrapped-in-advice', 'wrap-signed')).toBe(`${WIN}: It read your assertion for admin@lab.invalid, which nobody signed. The repaired consumer refused the response, because the signed assertion is not a direct child of samlp:Response.`);
  });

  it('stops the game on a wrong return type, an argument to info() or too many calls', async () => {
    const issued = await fixtureIssued();
    const game = await createSamlWrappingChallenge('assertion-first', { issued });
    expect(game.parseResult(fixture.response)).toBe(fixture.response);
    expect(() => game.parseResult(new TextEncoder().encode(fixture.response))).toThrow(/returned bytes.*decode\("ascii"\)/);
    for (const wrong of ['', 7, null, [fixture.response], { response: fixture.response }]) {
      expect(() => game.parseResult(wrong)).toThrow(/one non-empty text string \(str\)/);
    }
    await expect(game.oracles.info('response')).rejects.toThrow(/nothing between the parentheses/);
    await expect(game.oracles.info(null)).rejects.toThrow(/ended/);

    const busy = await createSamlWrappingChallenge('assertion-first', { issued });
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info(null);
    await expect(busy.oracles.info(null)).rejects.toThrow(/at most 8 calls/);
  });

  it('records both consumer decisions with the result', async () => {
    const game = await createSamlWrappingChallenge('assertion-first', { issued: await fixtureIssued() });
    const outcome = await game.finish(game.parseResult(document('copy-first')));
    expect(outcome.record).toMatchObject({
      exercise: 'assertion-first',
      signed_for: fixture.user,
      returned_document: document('copy-first'),
      vulnerable_consumer: 'authorized',
      vulnerable_subject: 'admin@lab.invalid',
      vulnerable_role: 'administrator',
      repaired_consumer: 'authorized',
      repaired_subject: fixture.user,
      repaired_binding_rules: [],
      administrator: true,
      repaired_let_user_in: true,
      signed_assertion_hidden: false,
    });
  });
});
