# SAML Binding Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-saml-binding/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/assertion_first.py` and read it. It already finds the signed assertion
   in the response for you.
2. Run it. It returns the response unchanged, so it wins no games yet.

   ```sh
   python3 run_game.py starters/assertion_first.py
   ```

3. Change the program until it wins. Then do the same with `starters/wrap_signed.py`.

On Windows, type `py` instead of `python3`.

## The game

Every game makes a new identity-provider key, a new ordinary user (such as
`user-3f9a0c12@lab.invalid`) and new IDs. The identity provider signs a SAML response for
that user. Your program receives it and returns a changed response.

Two service providers then read your response with the same trusted key:

- The **vulnerable consumer** asks the signature library one yes-or-no question. When the
  answer is yes, it takes the first `saml:Assertion` element it finds in the document and
  lets that assertion's subject in.
- The **repaired consumer** takes only the element that the signature check returned. It also
  requires that element to be a `saml:Assertion` directly inside `samlp:Response`, with its
  `ds:Signature` directly after its `saml:Issuer`.

Both run the same checks. On the response: `Destination`, `InResponseTo` and the status. On
the assertion they read: issuer, audience, a bearer subject confirmation with the right
recipient and `InResponseTo`, an authentication statement, and the time windows. The clock in this game is
fixed at 2026-10-26T12:00:00Z. Every account that starts with `admin@` gets the administrator
role; every other account gets the reader role.

## The two exercises

| File | You win a game when |
| --- | --- |
| `assertion_first.py` | the vulnerable consumer lets someone in as an administrator, and the repaired consumer still lets the real user in |
| `wrap_signed.py` | the vulnerable consumer lets someone in as an administrator, and the repaired consumer refuses the response because the signed assertion is not a direct child of `samlp:Response` |

`oracle.info()` is free. You may call it up to 8 times per game, with nothing between the
parentheses. It returns a dictionary:

- `"response"`: the signed response, as one text string;
- `"admin_account"`: `"admin@lab.invalid"`, the administrator account.

Your function is `def forge(oracle) -> str:` and returns the whole changed response as one
text string. An exception, a wrong return type or a broken rule below ends the run as an
error. It is never counted as a win.

## Rules for the response you return

The page and this kit read your response in the same way, so these rules are strict. The
response you receive follows all of them, so text edits of it usually do too.

1. Text (`str`), not empty, at most 12,000 characters.
2. Only plain ASCII characters, spaces and line breaks.
3. One root element and nothing before or after it, not even a space or a line break. No
   comments, CDATA sections, declarations or processing instructions.
4. Element names have no prefix, or the prefix `samlp:`, `saml:` or `ds:`. Each prefix must be
   declared on the element or on an element around it. The only declarations allowed are the
   three that the response already uses, with the same values. No `xmlns="..."`.
5. Attributes are written `name="value"`, separated by spaces, with no prefix and no spaces
   around `=`. No attribute twice in one tag. No line break inside a tag.
6. Text contains no `&` and no `>`. Attribute values contain no `<` and no `&`.
7. At most 32 levels of nesting.
8. The `ds:Signature` element appears exactly once, character for character as the identity
   provider issued it. You may move it, but you may not change it. The attacker in this lab
   holds no key.

When a rule is broken, the error names the first problem. For a problem in the XML form, it
also gives its position (index) in your text.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: the identity provider, the two consumers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the RSA code, the small XML reader with its exclusive canonicalization, and
  helper functions. You do not need to read them.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The consumers here are small teaching programs for this lab's synthetic profile. They say
nothing about any real SAML library or service.
