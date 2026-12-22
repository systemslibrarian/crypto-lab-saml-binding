/**
 * The Challenge's rules for the document a student's program returns.
 *
 * This module has no XML parser and no cryptography, so the panel can show its numbers
 * without loading the XML Signature machinery. The game in saml-wrapping.ts loads that
 * machinery on the first run.
 *
 * The rules accept a small, unambiguous form of XML: the form the identity provider itself
 * writes. Inside it, the lab's parser and the Python kit's own reader build the same tree,
 * so the page and the kit judge every accepted document alike. The one `ds:Signature`
 * element must stay exactly as it was issued. It may be moved, but not changed: the
 * attacker in this lab holds no key and edits only the XML around the signature.
 */
import { MALLORY } from '../saml/profile.js';

/** `oracle.info()` is free; a program may call it this many times in one game. */
export const INFO_LIMIT = 8;
/** The longest document a game reads. An honest response has about 3,000 characters. */
export const MAX_LENGTH = 12_000;
/** The deepest nesting a game reads. An honest response is 6 levels deep. */
export const MAX_DEPTH = 32;
/** The account that the vulnerable consumer gives the administrator role. */
export const ADMIN_ACCOUNT = MALLORY.nameId;

/** The only prefixes a document may use, each bound to its one namespace. */
export const PREFIXES: Readonly<Record<string, string>> = {
  samlp: 'urn:oasis:names:tc:SAML:2.0:protocol',
  saml: 'urn:oasis:names:tc:SAML:2.0:assertion',
  ds: 'http://www.w3.org/2000/09/xmldsig#',
};

/** One element found by the scanner, with the span of its text. */
export interface ScannedElement {
  readonly name: string;
  readonly start: number;
  /** The index just after its end tag, or after `/>`. */
  end: number;
}

function fail(index: number, why: string): never {
  throw new Error(`Your document is not in the XML form this game reads (at index ${index}): ${why}.`);
}

const NAME = /[A-Za-z_][A-Za-z0-9_.-]*(?::[A-Za-z_][A-Za-z0-9_.-]*)?/y;

function readName(text: string, at: number): string {
  NAME.lastIndex = at;
  return NAME.exec(text)?.[0] ?? '';
}

/** Only the three names above: never a name that every JavaScript object inherits. */
function known(prefix: string | null): prefix is string {
  return prefix !== null && Object.hasOwn(PREFIXES, prefix);
}

function prefixOf(name: string): string | null {
  const colon = name.indexOf(':');
  return colon < 0 ? null : name.slice(0, colon);
}

/**
 * Read the document from left to right and stop at the first thing outside the form.
 * Returns every element in document order. The Python kit's reader makes the same checks
 * in the same order, with the same words.
 */
export function scanDocument(text: string): ScannedElement[] {
  const elements: ScannedElement[] = [];
  const open: { element: ScannedElement; scope: ReadonlySet<string> }[] = [];
  let roots = 0;
  let i = 0;
  while (i < text.length) {
    if (text[i] !== '<') {
      let next = text.indexOf('<', i);
      if (next < 0) next = text.length;
      if (open.length === 0) fail(i, 'text outside the root element is not allowed, not even a space or a line break');
      for (let k = i; k < next; k += 1) {
        if (text[k] === '&') fail(k, 'the character & is not allowed in text');
        if (text[k] === '>') fail(k, 'the character > is not allowed in text');
      }
      i = next;
      continue;
    }
    if (text.startsWith('<!', i) || text.startsWith('<?', i)) {
      fail(i, 'comments, CDATA sections, declarations and processing instructions are not allowed');
    }
    if (text.startsWith('</', i)) {
      const name = readName(text, i + 2);
      if (!name) fail(i + 2, 'an end tag needs a name after </');
      let k = i + 2 + name.length;
      while (text[k] === ' ') k += 1;
      if (text[k] !== '>') fail(k, `the end tag </${name}> must end with >`);
      const top = open.pop();
      if (!top) fail(i, `the end tag </${name}> has no open element to close`);
      if (top.element.name !== name) fail(i, `the end tag </${name}> does not match the open element <${top.element.name}>`);
      top.element.end = k + 1;
      i = k + 1;
      continue;
    }

    const name = readName(text, i + 1);
    if (!name) fail(i + 1, 'a tag needs a name after <');
    const prefix = prefixOf(name);
    if (prefix !== null && !known(prefix)) {
      fail(i + 1, `the prefix ${prefix}: is not allowed; element names use samlp:, saml:, ds: or no prefix`);
    }
    if (open.length === 0 && roots === 1) fail(i, 'a document has exactly one root element');

    const declared = new Set<string>();
    const seen = new Set<string>();
    let k = i + 1 + name.length;
    for (;;) {
      if (text[k] === '>' || text.startsWith('/>', k)) break;
      if (text[k] !== ' ') {
        if (k >= text.length) fail(k, `the tag <${name}> is not closed`);
        if (text[k] === '\n') fail(k, 'a line break is not allowed inside a tag');
        fail(k, `expected a space, > or /> in the tag <${name}>`);
      }
      while (text[k] === ' ') k += 1;
      if (text[k] === '>' || text.startsWith('/>', k)) break;
      const attribute = readName(text, k);
      if (!attribute) fail(k, `expected an attribute name in the tag <${name}>`);
      const at = k;
      if (attribute === 'xmlns') {
        fail(at, 'a default namespace (xmlns="...") is not allowed; use the prefixes samlp:, saml: and ds:');
      }
      const attributePrefix = prefixOf(attribute);
      const declares = attributePrefix === 'xmlns' ? attribute.slice(6) : null;
      if (attributePrefix === 'xmlns' && !known(declares)) {
        fail(at, `${attribute} is not allowed; only xmlns:samlp, xmlns:saml and xmlns:ds may be declared`);
      }
      if (attributePrefix !== null && attributePrefix !== 'xmlns') {
        fail(at, `attribute names may not have a prefix (${attribute})`);
      }
      k += attribute.length;
      if (text[k] !== '=' || text[k + 1] !== '"') fail(k, `write the attribute as ${attribute}="value", with no spaces around =`);
      const close = text.indexOf('"', k + 2);
      if (close < 0) fail(k + 1, `the value of ${attribute} is not closed with "`);
      for (let v = k + 2; v < close; v += 1) {
        if (text[v] === '<' || text[v] === '&') fail(v, 'the characters < and & are not allowed in an attribute value');
        if (text[v] === '\n') fail(v, 'a line break is not allowed inside a tag');
      }
      if (seen.has(attribute)) fail(at, `the attribute ${attribute} appears twice in the tag <${name}>`);
      seen.add(attribute);
      if (declares !== null) {
        if (text.slice(k + 2, close) !== PREFIXES[declares]) fail(k + 2, `${attribute} must be "${PREFIXES[declares]}"`);
        declared.add(declares);
      }
      k = close + 1;
    }

    const scope = new Set([...(open[open.length - 1]?.scope ?? []), ...declared]);
    if (prefix !== null && !scope.has(prefix)) {
      fail(i + 1, `the prefix ${prefix}: is used but not declared; add xmlns:${prefix}="${PREFIXES[prefix]}" to this tag or to a tag around it`);
    }
    if (open.length + 1 > MAX_DEPTH) fail(i, `elements are nested more than ${MAX_DEPTH} levels deep`);
    if (open.length === 0) roots += 1;
    const element: ScannedElement = { name, start: i, end: -1 };
    elements.push(element);
    if (text[k] === '>') {
      open.push({ element, scope });
      i = k + 1;
    } else {
      element.end = k + 2;
      i = k + 2;
    }
  }
  const unclosed = open[open.length - 1];
  if (unclosed) fail(text.length, `the element <${unclosed.element.name}> is not closed`);
  return elements;
}

/** The text of the one `ds:Signature` element, or an error that says why there is not one. */
export function signatureText(text: string, elements: readonly ScannedElement[] = scanDocument(text)): string {
  const signatures = elements.filter((element) => element.name === 'ds:Signature');
  if (signatures.length !== 1) {
    throw new Error(
      `Your document must contain the ds:Signature element exactly once, as the identity provider issued it. It contains ${signatures.length}.`,
    );
  }
  const [signature] = signatures;
  return text.slice(signature!.start, signature!.end);
}

/**
 * Check one returned value against every rule, in a fixed order, and return the document.
 * The first broken rule ends the game as an error, never as a loss or a win.
 */
export function readDocument(raw: unknown, issuedSignature: string): string {
  if (raw instanceof Uint8Array) {
    throw new Error('forge(oracle) must return the response as text (str), but it returned bytes. Add .decode("ascii") to turn bytes into text.');
  }
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new Error('forge(oracle) must return the whole response document as one non-empty text string (str).');
  }
  // Count characters as Python's len() does: one for each code point, also outside the BMP.
  const characters = [...raw].length;
  if (characters > MAX_LENGTH) {
    throw new Error(`Your document has ${characters} characters. This game reads at most ${MAX_LENGTH}.`);
  }
  for (let index = 0; index < raw.length; index += 1) {
    const code = raw.charCodeAt(index);
    if (code !== 0x0a && (code < 0x20 || code > 0x7e)) {
      const point = raw.codePointAt(index)!.toString(16).toUpperCase().padStart(4, '0');
      throw new Error(`Your document has a character this game does not read at index ${index} (U+${point}). Use only plain ASCII characters, spaces and line breaks.`);
    }
  }
  if (signatureText(raw) !== issuedSignature) {
    throw new Error('Your ds:Signature element is not the one the identity provider issued. You may move it to another place, but you may not change any character inside it.');
  }
  return raw;
}
