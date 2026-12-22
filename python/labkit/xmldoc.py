"""Read the small form of XML that this game accepts, and write its exclusive canonical form.

You do not need to read this file to do the exercises. The page reads documents with a full
XML library; this kit reads them with the short reader below. Both accept only the form that
the identity provider itself writes, and inside that form they build the same tree:

- one root element, with nothing before or after it, and no comments, CDATA sections,
  declarations or processing instructions;
- element names with no prefix or with samlp:, saml: or ds:;
- attributes written name="value", separated by spaces, with no prefix, except the three
  declarations xmlns:samlp, xmlns:saml and xmlns:ds with their one fixed value each;
- text and values without &, text without >, values without <, and no line break inside a tag;
- at most 32 levels of nesting.

`canonicalize` writes Exclusive XML Canonicalization 1.0 (RFC 3741, section 3.1) for this
form: attributes sorted by name, every element written with a start and an end tag, and a
namespace declaration only where an element uses its prefix and no output ancestor wrote it.
It is for this classroom game only.
"""

import re

MAX_DEPTH = 32
PREFIXES = {
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
}
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*(?::[A-Za-z_][A-Za-z0-9_.-]*)?")


class Element:
    """One element: its name, its attributes in document order, its children and its text span."""

    __slots__ = ("name", "prefix", "local", "namespace", "attributes", "children", "parent", "start", "end")

    def __init__(self, name, attributes, parent, start):
        self.name = name
        prefix, colon, local = name.partition(":")
        self.prefix, self.local = (prefix, local) if colon else (None, name)
        self.namespace = PREFIXES.get(self.prefix) if self.prefix else None
        self.attributes = attributes
        self.children = []
        self.parent = parent
        self.start = start
        self.end = -1

    def get(self, name):
        """The attribute's value, or None when the element has no such attribute."""
        return self.attributes.get(name)

    def elements(self):
        return [child for child in self.children if isinstance(child, Element)]

    def child_elements(self, namespace, local):
        """Direct children with this namespace and local name, in document order."""
        return [child for child in self.elements() if child.namespace == namespace and child.local == local]

    def is_(self, namespace, local):
        return self.namespace == namespace and self.local == local

    def text(self):
        """All text inside the element, as the DOM's textContent gives it."""
        return "".join(child if isinstance(child, str) else child.text() for child in self.children)

    def iter(self):
        """This element and every element inside it, in document order."""
        yield self
        for child in self.elements():
            yield from child.iter()


class Document:
    def __init__(self, text, root):
        self.text = text
        self.root = root

    def iter(self):
        return self.root.iter()

    def all(self, namespace, local):
        """Every element with this namespace and local name, in document order."""
        return [element for element in self.iter() if element.is_(namespace, local)]


def _fail(index, why):
    raise ValueError(f"Your document is not in the XML form this game reads (at index {index}): {why}.")


def _name(text, at):
    found = NAME.match(text, at)
    return found.group(0) if found else ""


def _prefix(name):
    return name.partition(":")[0] if ":" in name else None


def read(text):
    """Read the document from left to right and stop at the first thing outside the form.

    The page makes the same checks in the same order, with the same words.
    """

    def char(index):
        return text[index] if index < len(text) else ""

    root = None
    roots = 0
    stack = []  # (element, prefixes in scope)
    i = 0
    while i < len(text):
        if text[i] != "<":
            following = text.find("<", i)
            if following < 0:
                following = len(text)
            if not stack:
                _fail(i, "text outside the root element is not allowed, not even a space or a line break")
            for k in range(i, following):
                if text[k] == "&":
                    _fail(k, "the character & is not allowed in text")
                if text[k] == ">":
                    _fail(k, "the character > is not allowed in text")
            stack[-1][0].children.append(text[i:following])
            i = following
            continue
        if text.startswith("<!", i) or text.startswith("<?", i):
            _fail(i, "comments, CDATA sections, declarations and processing instructions are not allowed")
        if text.startswith("</", i):
            name = _name(text, i + 2)
            if not name:
                _fail(i + 2, "an end tag needs a name after </")
            k = i + 2 + len(name)
            while char(k) == " ":
                k += 1
            if char(k) != ">":
                _fail(k, f"the end tag </{name}> must end with >")
            if not stack:
                _fail(i, f"the end tag </{name}> has no open element to close")
            top = stack.pop()[0]
            if top.name != name:
                _fail(i, f"the end tag </{name}> does not match the open element <{top.name}>")
            top.end = k + 1
            i = k + 1
            continue

        name = _name(text, i + 1)
        if not name:
            _fail(i + 1, "a tag needs a name after <")
        prefix = _prefix(name)
        if prefix is not None and prefix not in PREFIXES:
            _fail(i + 1, f"the prefix {prefix}: is not allowed; element names use samlp:, saml:, ds: or no prefix")
        if not stack and roots == 1:
            _fail(i, "a document has exactly one root element")

        declared = set()
        attributes = {}
        k = i + 1 + len(name)
        while True:
            if char(k) == ">" or text.startswith("/>", k):
                break
            if char(k) != " ":
                if k >= len(text):
                    _fail(k, f"the tag <{name}> is not closed")
                if char(k) == "\n":
                    _fail(k, "a line break is not allowed inside a tag")
                _fail(k, f"expected a space, > or /> in the tag <{name}>")
            while char(k) == " ":
                k += 1
            if char(k) == ">" or text.startswith("/>", k):
                break
            attribute = _name(text, k)
            if not attribute:
                _fail(k, f"expected an attribute name in the tag <{name}>")
            at = k
            if attribute == "xmlns":
                _fail(at, 'a default namespace (xmlns="...") is not allowed; use the prefixes samlp:, saml: and ds:')
            attribute_prefix = _prefix(attribute)
            declares = attribute[6:] if attribute_prefix == "xmlns" else None
            if attribute_prefix == "xmlns" and declares not in PREFIXES:
                _fail(at, f"{attribute} is not allowed; only xmlns:samlp, xmlns:saml and xmlns:ds may be declared")
            if attribute_prefix is not None and attribute_prefix != "xmlns":
                _fail(at, f"attribute names may not have a prefix ({attribute})")
            k += len(attribute)
            if char(k) != "=" or char(k + 1) != '"':
                _fail(k, f'write the attribute as {attribute}="value", with no spaces around =')
            close = text.find('"', k + 2)
            if close < 0:
                _fail(k + 1, f'the value of {attribute} is not closed with "')
            for v in range(k + 2, close):
                if text[v] in "<&":
                    _fail(v, "the characters < and & are not allowed in an attribute value")
                if text[v] == "\n":
                    _fail(v, "a line break is not allowed inside a tag")
            if attribute in attributes:
                _fail(at, f"the attribute {attribute} appears twice in the tag <{name}>")
            value = text[k + 2:close]
            attributes[attribute] = value
            if declares is not None:
                if value != PREFIXES[declares]:
                    _fail(k + 2, f'{attribute} must be "{PREFIXES[declares]}"')
                declared.add(declares)
            k = close + 1

        scope = (stack[-1][1] if stack else frozenset()) | declared
        if prefix is not None and prefix not in scope:
            _fail(i + 1, f'the prefix {prefix}: is used but not declared; add xmlns:{prefix}="{PREFIXES[prefix]}" to this tag or to a tag around it')
        if len(stack) + 1 > MAX_DEPTH:
            _fail(i, f"elements are nested more than {MAX_DEPTH} levels deep")
        if not stack:
            roots += 1
        element = Element(name, attributes, stack[-1][0] if stack else None, i)
        if stack:
            stack[-1][0].children.append(element)
        else:
            root = element
        if char(k) == ">":
            stack.append((element, scope))
            i = k + 1
        else:
            element.end = k + 2
            i = k + 2
    if stack:
        _fail(len(text), f"the element <{stack[-1][0].name}> is not closed")
    return Document(text, root)


def _escape_text(value):
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#xD;")


def _escape_attribute(value):
    return (
        value.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")
        .replace("\t", "&#x9;").replace("\n", "&#xA;").replace("\r", "&#xD;")
    )


def canonicalize(element, leave_out=()):
    """Exclusive canonical form of one element and everything inside it, as text.

    `leave_out` lists elements to drop, as the enveloped-signature transform drops the
    signature from the element it signs.
    """
    out = []

    def write(node, rendered):
        if isinstance(node, str):
            out.append(_escape_text(node))
            return
        if any(node is dropped for dropped in leave_out):
            return
        out.append("<" + node.name)
        if node.prefix and rendered.get(node.prefix) != node.namespace:
            out.append(f' xmlns:{node.prefix}="{node.namespace}"')
            rendered = {**rendered, node.prefix: node.namespace}
        for name in sorted(name for name in node.attributes if not name.startswith("xmlns:")):
            out.append(f' {name}="{_escape_attribute(node.attributes[name])}"')
        out.append(">")
        for child in node.children:
            write(child, rendered)
        out.append(f"</{node.name}>")

    write(element, {})
    return "".join(out)
