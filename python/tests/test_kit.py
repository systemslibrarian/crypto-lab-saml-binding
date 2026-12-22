"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import base64
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import rsa, xmldoc  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "saml-wrapping.json").read_text(encoding="utf-8"))
KEY = rsa.PublicKey(int(FIXTURE["rsa_modulus_hex"], 16), FIXTURE["rsa_exponent"])
FILES = {"assertion-first": "assertion_first.py", "wrap-signed": "wrap_signed.py"}
WIN = "The vulnerable consumer let the administrator in"


def fixture_issued():
    return oracle.Issued(FIXTURE["response"], FIXTURE["user"], FIXTURE["request_id"], KEY, FIXTURE["signature"])


def document(name):
    return next(entry["document"] for entry in FIXTURE["documents"] if entry["name"] == name)


def control(exercise):
    """The solution with its key idea taken out, exactly as the browser test makes it."""
    source = (ROOT / "solutions" / FILES[exercise]).read_text(encoding="utf-8")
    if exercise == "assertion-first":
        changed = source.replace("return response[:begin] + copy + response[begin:]", "return response[:end] + copy + response[end:]")
    else:
        changed = source.replace('advice = "<saml:Advice>" + signed + "</saml:Advice>"', 'advice = ""').replace(
            "return response[:begin] + copy + response[end:]", "return response[:begin] + copy + response[begin:]")
    assert changed != source
    return changed


class FixtureTests(unittest.TestCase):
    def test_libxml2_and_openssl_values_are_reproduced(self):
        unsigned = xmldoc.read(FIXTURE["unsigned_response"])
        assertion = unsigned.all(oracle.SAML, "Assertion")[0]
        canonical = xmldoc.canonicalize(assertion)
        self.assertEqual(canonical, FIXTURE["canonical_assertion"])
        self.assertEqual(base64.b64encode(hashlib.sha256(canonical.encode()).digest()).decode(), FIXTURE["digest_value"])
        signed_info = xmldoc.read(FIXTURE["response"]).all(oracle.DS, "SignedInfo")[0]
        self.assertEqual(xmldoc.canonicalize(signed_info), FIXTURE["canonical_signed_info"])
        signature = base64.b64decode(FIXTURE["signature_value"])
        self.assertTrue(rsa.verify(KEY, FIXTURE["canonical_signed_info"].encode(), signature))
        self.assertFalse(rsa.verify(KEY, FIXTURE["canonical_signed_info"].encode() + b" ", signature))
        self.assertEqual(oracle.signature_text(FIXTURE["response"]), FIXTURE["signature"])

    def test_the_identity_provider_writes_the_fixture_layout(self):
        text = FIXTURE["unsigned_response"]
        response_id = text.split('ID="', 1)[1].split('"', 1)[0]
        session = text.split('SessionIndex="', 1)[1].split('"', 1)[0]
        built = oracle.build_response(response_id, FIXTURE["assertion_id"], FIXTURE["request_id"], FIXTURE["user"], session)
        self.assertEqual(built, text)

    def test_a_fresh_key_signs_what_its_public_half_accepts(self):
        key = rsa.generate_key()
        self.assertEqual((key.n.bit_length(), key.e), (2048, 65537))
        self.assertTrue(rsa.verify(rsa.public_key(key), b"hello", rsa.sign(key, b"hello")))


class DocumentTests(unittest.TestCase):
    def test_every_fixture_document_gets_the_decisions_worked_out_by_hand(self):
        issued = fixture_issued()
        for entry in FIXTURE["documents"]:
            parsed = oracle.read_document(entry["document"], issued.signature)
            for consumer, outcome in (
                ("vulnerable", oracle.vulnerable_consume(parsed, KEY, issued.request_id)),
                ("repaired", oracle.repaired_consume(parsed, KEY, issued.request_id)),
            ):
                expected = entry[consumer]
                seen = {"authorized": outcome.authorized, "subject": outcome.subject, "role": outcome.role,
                        "layer": outcome.failed_layer, "rules": outcome.binding_rules}
                self.assertEqual({key: seen[key] for key in expected}, expected, f"{entry['name']}: {consumer}")
            for exercise in oracle.EXERCISES:
                self.assertEqual(oracle.judge(parsed, issued, exercise).title, entry["titles"][exercise], f"{entry['name']}: {exercise}")

    def test_every_malformed_answer_is_refused_with_the_page_words(self):
        for entry in FIXTURE["malformed"]:
            with self.assertRaises((TypeError, ValueError), msg=entry["name"]) as caught:
                oracle.read_document(entry["answer"], FIXTURE["signature"])
            self.assertEqual(str(caught.exception), entry["error"], entry["name"])

    def test_wrong_types_stop_the_game(self):
        for wrong in (None, "", 7, [FIXTURE["response"]], {"response": FIXTURE["response"]}):
            with self.assertRaisesRegex(TypeError, "one non-empty text string"):
                oracle.Game("assertion-first", fixture_issued()).finish(wrong)
        with self.assertRaisesRegex(TypeError, r'decode\("ascii"\)'):
            oracle.Game("assertion-first", fixture_issued()).finish(FIXTURE["response"].encode())

    def test_each_win_condition_matters_on_its_own(self):
        issued = fixture_issued()

        def titles(name):
            parsed = oracle.read_document(document(name), issued.signature)
            return tuple(oracle.judge(parsed, issued, exercise).title for exercise in oracle.EXERCISES)

        # The administrator: an ordinary account in the first assertion does not count.
        self.assertEqual(titles("copy-for-bob"), ("Authorized, but not as an administrator",) * 2)
        self.assertEqual(titles("other-admin")[0], WIN)
        # The repaired consumer's own decision decides between the two exercises.
        self.assertEqual(titles("copy-first"), (WIN, "The repaired consumer still let the real user in"))
        self.assertEqual(titles("wrapped-in-advice"), ("The repaired consumer did not let the real user in", WIN))
        self.assertEqual(titles("signature-moved"), ("The repaired consumer did not let the real user in", "The repaired consumer refused for another reason"))


class GameTests(unittest.TestCase):
    def test_info_gives_the_response_and_the_account_only_and_every_game_is_new(self):
        first, second = oracle.issue_response(), oracle.issue_response()
        facts = oracle.Game("assertion-first", first).info()
        self.assertEqual(facts, {"response": first.response, "admin_account": "admin@lab.invalid"})
        self.assertNotEqual(first.user, second.user)
        self.assertNotEqual(first.public_key, second.public_key)
        ids = [text.split(' ID="')[1:] for text in (first.response, second.response)]
        self.assertFalse({part.split('"')[0] for part in ids[0]} & {part.split('"')[0] for part in ids[1]})
        # A document made in one game is not accepted in the next: its signature was not issued there.
        with self.assertRaisesRegex(ValueError, "not the one the identity provider issued"):
            oracle.Game("assertion-first", second).finish(first.response)
        honest = oracle.Game("assertion-first", first).finish(first.response)
        self.assertEqual(honest.title, "Authorized, but not as an administrator")

    def test_more_than_eight_info_calls_stop_the_game(self):
        game = oracle.Game("assertion-first", fixture_issued())
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()
        for argument in ("please", 0, [None], {}):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                oracle.Game("assertion-first", fixture_issued()).info(argument)
        with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
            oracle.Game("assertion-first", fixture_issued()).info(None, None)
        # The page reads info(None) and info([]) as info(), so the kit does too.
        for argument in (None, [], ()):
            self.assertEqual(oracle.Game("assertion-first", fixture_issued()).info(argument)["admin_account"], "admin@lab.invalid")


class ProgramTests(unittest.TestCase):
    def test_solutions_win_fresh_games_and_controls_do_not(self):
        for exercise, name in FILES.items():
            self.assertTrue(run_game.play(run_game.load_program(ROOT / "solutions" / name)(), exercise).won, exercise)
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / name
                path.write_text(control(exercise), encoding="utf-8")
                result = run_game.play(run_game.load_program(path)(), exercise)
            self.assertFalse(result.won, exercise)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, line in (
            ("solutions", "wrap_signed.py", "wrap-signed: 1/1 wins"),
            ("starters", "assertion_first.py", "assertion-first: 0/1 wins"),
            ("starters", "wrap_signed.py", "wrap-signed: 0/1 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
