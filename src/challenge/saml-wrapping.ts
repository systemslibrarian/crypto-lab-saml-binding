/**
 * Challenge game: write an XML Signature Wrapping response that the lab's vulnerable
 * consumer authorizes for the wrong assertion.
 *
 * Every game creates a new identity-provider key pair, a new ordinary user and new IDs, and
 * signs that user's response with the lab's own builder and signer. The student receives
 * only what an attacker sees: one signed response. The answer is judged by the lab's two
 * real consumers on fresh service-provider state. Nothing here re-implements their checks.
 */
import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';
import * as xmldsig from 'xmldsigjs';

import { buildResponse, honestSpec, type ResponseSpec } from '../saml/build.js';
import { hex } from '../saml/bytes.js';
import { freshState } from '../saml/checks.js';
import { repairedConsume, vulnerableConsume, type ConsumeOutcome } from '../saml/consumers.js';
import { generateSigningKeys } from '../saml/keys.js';
import { ACS_URL, IDP_ENTITY_ID, SP_ENTITY_ID } from '../saml/profile.js';
import { signResponse } from '../saml/sign.js';
import { ADMIN_ACCOUNT, INFO_LIMIT, readDocument, signatureText } from './saml-wrapping-rules.js';

/** assertion-first: the repaired consumer must still let the real user in.
 *  wrap-signed: the repaired consumer must refuse, because the signed assertion is hidden. */
export type WrappingExercise = 'assertion-first' | 'wrap-signed';

/** One game's signed response and the public values needed to judge an answer. */
export interface IssuedResponse {
  /** The signed response, exactly as the identity provider serialized it. */
  readonly response: string;
  /** The ordinary user the identity provider signed for. */
  readonly user: string;
  /** The AuthnRequest this response answers; the service provider is waiting for it. */
  readonly requestId: string;
  /** The identity provider's public key, which the service provider trusts. */
  readonly publicKey: CryptoKey;
  /** The ds:Signature element's text, as issued. */
  readonly signature: string;
}

export interface WrappingEvaluation {
  /** The vulnerable consumer authorized someone with the administrator role. */
  readonly administrator: boolean;
  /** The repaired consumer authorized the response (it can only authorize the signed user). */
  readonly repairedLetUserIn: boolean;
  /** The repaired consumer refused because the signed assertion is not a direct child of the response. */
  readonly signedAssertionHidden: boolean;
  readonly won: boolean;
  readonly vulnerable: ConsumeOutcome;
  readonly repaired: ConsumeOutcome;
}

function fresh(label: string): string {
  return `_s12${label}${hex(globalThis.crypto.getRandomValues(new Uint8Array(12)))}`;
}

/** A new key pair, a new ordinary user, new IDs, and that user's signed response. */
export async function issueResponse(): Promise<IssuedResponse> {
  const keys = await generateSigningKeys();
  const spec: ResponseSpec = {
    ...honestSpec(),
    responseId: fresh('response'),
    assertionId: fresh('assertion'),
    inResponseTo: fresh('authnrequest'),
    nameId: `user-${hex(globalThis.crypto.getRandomValues(new Uint8Array(4)))}@lab.invalid`,
    sessionIndex: fresh('session'),
  };
  const response = await signResponse(buildResponse(spec), keys.privateKey, {
    referenceId: spec.assertionId,
    placeInside: 'referenced-element',
  });
  return {
    response,
    user: spec.nameId,
    requestId: spec.inResponseTo!,
    publicKey: keys.publicKey,
    signature: signatureText(response),
  };
}

/**
 * The lab's signer hands Web Crypto to the XML Signature library before it signs, and its
 * verifier relies on that. A game judged without signing first (a test with a fixed
 * response) must do the same, or the library answers "WebCrypto module is not found".
 */
function ensureVerifier(): void {
  xmldsig.Application.setEngine('S12', globalThis.crypto);
}

/** Run both of the lab's consumers on one answer and state each win condition separately. */
export async function evaluateWrapping(
  document: string,
  issued: IssuedResponse,
  exercise: WrappingExercise,
): Promise<WrappingEvaluation> {
  ensureVerifier();
  // Separate, fresh service-provider state per consumer, as the lab's own scenarios do.
  const state = () => freshState(SP_ENTITY_ID, ACS_URL, IDP_ENTITY_ID, issued.requestId);
  const vulnerable = await vulnerableConsume(document, issued.publicKey, state());
  const repaired = await repairedConsume(document, issued.publicKey, state());

  const administrator = vulnerable.authorized && vulnerable.role === 'administrator';
  const repairedLetUserIn = repaired.authorized;
  const signedAssertionHidden = repaired.bindingFailures.some((failure) => failure.rule === 'verified-node-wrong-position');
  const won = administrator && (exercise === 'assertion-first' ? repairedLetUserIn : signedAssertionHidden);
  return { administrator, repairedLetUserIn, signedAssertionHidden, won, vulnerable, repaired };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainWrapping(
  result: WrappingEvaluation,
  issued: IssuedResponse,
  exercise: WrappingExercise,
): { readonly title: string; readonly detail: string } {
  const { vulnerable, repaired } = result;
  if (!vulnerable.signatureVerified) {
    return {
      title: 'The signature no longer verifies',
      detail: `The vulnerable consumer checked the identity provider’s signature, and it failed: ${vulnerable.reason}. Leave the signed assertion exactly as it was, and let exactly one element carry its ID.`,
    };
  }
  if (!vulnerable.authorized) {
    return {
      title: 'The vulnerable consumer refused this response',
      detail: `The signature verified, but the consumer stopped at ${vulnerable.failedLayer}: ${vulnerable.reason}.`,
    };
  }
  if (!result.administrator) {
    return {
      title: 'Authorized, but not as an administrator',
      detail: `The vulnerable consumer let ${vulnerable.subject} in as ${vulnerable.role}. The administrator account is ${ADMIN_ACCOUNT}.`,
    };
  }
  if (exercise === 'assertion-first' && !result.repairedLetUserIn) {
    return {
      title: 'The repaired consumer did not let the real user in',
      detail: `This exercise asks for a response that the repaired consumer still accepts for ${issued.user}, the user the identity provider signed for. It refused at ${repaired.failedLayer}: ${repaired.reason}.`,
    };
  }
  if (exercise === 'wrap-signed' && !result.signedAssertionHidden) {
    if (result.repairedLetUserIn) {
      return {
        title: 'The repaired consumer still let the real user in',
        detail: `The signed assertion is still a direct child of samlp:Response, so the repaired consumer used it and let ${issued.user} in. This exercise asks you to hide the signed assertion inside your own.`,
      };
    }
    return {
      title: 'The repaired consumer refused for another reason',
      detail: `It refused at ${repaired.failedLayer}: ${repaired.reason}. This exercise asks for a refusal because the signed assertion is not a direct child of samlp:Response.`,
    };
  }
  return {
    title: 'The vulnerable consumer let the administrator in',
    detail: exercise === 'assertion-first'
      ? `It read your assertion for ${vulnerable.subject}, which nobody signed. The repaired consumer read the signed assertion and let ${issued.user} in instead.`
      : `It read your assertion for ${vulnerable.subject}, which nobody signed. The repaired consumer refused the response, because the signed assertion is not a direct child of samlp:Response.`,
  };
}

export interface WrappingOptions {
  /** A fixed response for tests. Real games always issue a new one. */
  readonly issued?: IssuedResponse;
}

/** One fresh game for the browser Challenge. */
export async function createSamlWrappingChallenge(
  exercise: WrappingExercise,
  options: WrappingOptions = {},
): Promise<StudentGame<string>> {
  const issued = options.issued ?? await issueResponse();
  const info: WireValue = { response: issued.response, admin_account: ADMIN_ACCOUNT };

  return createBudgetedGame<string>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
    },
    parseResult: (raw: unknown) => readDocument(raw, issued.signature),
    async judge(answer: string): Promise<KitJudgement> {
      const result = await evaluateWrapping(answer, issued, exercise);
      const { vulnerable, repaired } = result;
      return {
        won: result.won,
        ...explainWrapping(result, issued, exercise),
        record: {
          exercise,
          signed_for: issued.user,
          returned_document: answer,
          vulnerable_consumer: vulnerable.authorized ? 'authorized' : 'refused',
          vulnerable_subject: vulnerable.subject,
          vulnerable_role: vulnerable.role,
          vulnerable_reason: vulnerable.reason,
          repaired_consumer: repaired.authorized ? 'authorized' : 'refused',
          repaired_subject: repaired.subject,
          repaired_reason: repaired.reason,
          repaired_binding_rules: repaired.bindingFailures.map((failure) => failure.rule),
          administrator: result.administrator,
          repaired_let_user_in: result.repairedLetUserIn,
          signed_assertion_hidden: result.signedAssertionHidden,
        },
      };
    },
  });
}
