import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import assertionFirstSolution from '../python/solutions/assertion_first.py?raw';
import wrapSignedSolution from '../python/solutions/wrap_signed.py?raw';
import assertionFirstStarter from '../python/starters/assertion_first.py?raw';
import wrapSignedStarter from '../python/starters/wrap_signed.py?raw';
import { ADMIN_ACCOUNT, INFO_LIMIT, MAX_LENGTH } from './challenge/saml-wrapping-rules.js';

/**
 * The game runs the lab's XML Signature machinery, which this page loads on first use
 * (see main.ts). The game module is loaded the same way, when the first game starts.
 */
const game = () => import('./challenge/saml-wrapping.js');

/**
 * The catalog's link from the hero to the Challenge, with the exact text that every Crypto
 * Lab uses and that the catalog checks. It contains an emoji and an arrow, which this lab's
 * page-contract test bans from main.ts, index.html, style.css and README.md. The two rules
 * disagree; this keeps the catalog's text and leaves the lab's test as it was.
 */
export const CHALLENGE_CALLOUT =
  '<aside class="challenge-callout" aria-label="Student challenge"><a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a></aside>';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return ""; }';

const SUCCESS =
  'Success is the share of fresh games you won. A game counts as won only when the identity provider’s signature still verifies, the vulnerable consumer lets someone in as an administrator, and the repaired consumer makes the decision that the exercise names. The result is about this lab’s two demo consumers and its own small profile. It says nothing about any real SAML library or service.';

const READING = [
  {
    href: 'https://doi.org/10.17487/RFC3275',
    label: 'RFC 3275 (XML Signature), sections 8.1.1 and 8.1.3: only what is signed is secure, and act on what was signed',
  },
  {
    href: 'https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/',
    label: 'XML Signature Syntax and Processing 1.1, the specification this lab’s signatures follow',
  },
];

const API_HINT =
  'def forge(oracle) -> str. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "response", the signed response as one text string, and "admin_account", the administrator account.';

const INPUT_HINT =
  'Return the whole changed response as one text string. Keep the ds:Signature element exactly once and unchanged, and let exactly one element carry the signed assertion’s ID.';

const CONSTRUCTION =
  'The identity provider signs one saml:Assertion with an RSA-2048 key and places the ds:Signature inside it. The signature covers the element whose ID its reference names. The vulnerable consumer asks a signature library one yes-or-no question, and then reads the first saml:Assertion in the document. The repaired consumer reads only the element that the signature check returned, and requires it to be a direct child of samlp:Response.';

const NOTES = [
  `Every account that starts with admin@ gets the administrator role. The administrator account is ${ADMIN_ACCOUNT}.`,
  `Your response must be plain ASCII text of at most ${MAX_LENGTH.toLocaleString('en-US')} characters, with nothing before or after the root element (not even a line break), only the prefixes samlp:, saml: and ds:, and no comments. The README of the Python kit (download it at the end of this panel) lists every rule. An answer that breaks a rule gets an error that names the first problem.`,
];

const BUDGET = `Reading the response is free, and you may do it up to ${INFO_LIMIT} times. You get one answer per game.`;

export const assertionFirst: StudentExercise<string> = {
  id: 'saml-assertion-first',
  label: 'Put an unsigned assertion first',
  description:
    'The vulnerable consumer checks the signature, and then looks for an assertion in the document a second time. The repaired consumer uses only the element that the signature check returned.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'forgery', explanation: SUCCESS },
  card: {
    construction: CONSTRUCTION,
    game:
      'You receive a response that the identity provider signed for an ordinary user. Return a changed response that the vulnerable consumer accepts for an administrator account, while the repaired consumer still lets the real user in.',
    budget: BUDGET,
    predict: 'Before you run anything, decide: to win, must you change any character that the signature covers?',
    notes: NOTES,
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: assertionFirstStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: assertionFirstSolution,
    title: 'Copy the assertion, change the name, put the copy first',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'The program copies the signed assertion, takes the signature out of the copy, gives the copy a new ID and writes the administrator account into it. Then it puts the copy in front of the signed assertion. The signature still verifies, because the signed assertion did not change. The vulnerable consumer reads the first assertion in the document, which is the copy. The repaired consumer reads only the element that the signature check returned, so it lets the real user in. Nothing cryptographic was broken.',
  },
  createGame: async () => (await game()).createSamlWrappingChallenge('assertion-first'),
};

export const wrapSigned: StudentExercise<string> = {
  id: 'saml-wrap-signed',
  label: 'Hide the signed assertion inside your own (signature wrapping)',
  description:
    'In XML Signature Wrapping, your own assertion takes the place of the signed one, and the signed assertion moves inside it. The signature still covers the signed assertion, wherever it is.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'forgery', explanation: SUCCESS },
  card: {
    construction: CONSTRUCTION,
    game:
      'You receive a response that the identity provider signed for an ordinary user. Return a changed response that the vulnerable consumer accepts for an administrator account, and that the repaired consumer refuses because the signed assertion is no longer a direct child of samlp:Response.',
    budget: BUDGET,
    predict:
      'Before you run anything, decide: after your change, how many saml:Assertion elements are direct children of samlp:Response, and which assertion does each consumer read?',
    notes: NOTES,
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: wrapSignedStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: wrapSignedSolution,
    title: 'Move the signed assertion into the copy’s Advice',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'The program builds the same copy for the administrator and puts the whole signed assertion inside it, in a saml:Advice element. The copy then takes the signed assertion’s place. The signature still verifies, because the signed assertion did not change: it only moved deeper into the document. The vulnerable consumer reads the first assertion, which is the copy. The repaired consumer finds that the element the signature covers is not a direct child of samlp:Response, and refuses the response at the binding layer, L2.',
  },
  createGame: async () => (await game()).createSamlWrappingChallenge('wrap-signed'),
};

/** The shared quick reference speaks of bytes and of (message, tag) pairs. Here forge() returns text. */
const QUICK_REFERENCE: readonly [string, string][] = [
  ['serialized bytes', 'Follow the starter’s entry point: <code>def forge(oracle) -&gt; str</code> returns the whole changed response as one text string.'],
  ['byte format on the card', 'Return shape: <code>return response</code>, where <code>response</code> is a <code>str</code>. Bytes are refused; turn them into text with <code>.decode("ascii")</code>.'],
  ['sixteen zero bytes', 'Text: <code>response.index("&lt;saml:Assertion")</code> finds a position, <code>response[a:b]</code> cuts a piece, <code>a + b</code> joins two pieces, and <code>s.replace(old, new, 1)</code> changes the first match only.'],
];

export function mountSamlBindingChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [assertionFirst, wrapSigned],
    kind: 'Forge',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Change a signed SAML response so that the vulnerable consumer lets the administrator in.',
    intro:
      'The button “2 · Signature wrapping attack” above runs one wrapping attack for you. Now you write it yourself in Python and measure how often it works. Your program receives a response that the identity provider signed for an ordinary user, and returns a changed response. You hold no key, so the signature itself has to stay exactly as it is.',
    rules:
      'Every game makes a new identity-provider key, a new ordinary user and new IDs. Both consumers read your response with the same trusted key. You win a game when the vulnerable consumer lets someone in as an administrator, and the repaired consumer makes the decision that the exercise names: it still lets the real user in, or it refuses because the signed assertion is not a direct child of the response. An exception, a wrong return type, a broken document rule or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new key, a new user and new IDs. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received from the oracle in the last game. The identity provider’s private key is never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Run the starter without changing it. The vulnerable consumer lets the real user in, but you do not win. Explain why.',
        'Change the user’s name inside the signed assertion to the administrator account and run it. Which check fails, and why does it fail in both consumers?',
        'Write the first exercise and compare your measured success with your prediction.',
        'Change your program for the second exercise. Draw both responses as trees and mark which assertion each consumer reads.',
        'Name the one difference between the two consumers that decides every game.',
      ],
      handIn: 'Hand in your two programs, the exported results, your two tree drawings and one sentence that answers the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'saml-binding-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'saml-binding-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const replacement = QUICK_REFERENCE.find(([marker]) => (item.textContent ?? '').includes(marker));
        if (replacement) item.innerHTML = replacement[1];
      }
    },
  });
}
