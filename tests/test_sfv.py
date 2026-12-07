import random
import unittest
from decimal import Decimal

from http_digest_check.sfv import Date, DisplayString, Token, decode_base64, parse_dictionary

B1 = "RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg="

VALID = [
    ("", []),
    ("   ", []),
    ("sha-256=:" + B1 + ":", [("sha-256", decode_base64(B1), [])]),
    ("a=1, b=2;x=?0, c", [("a", 1, []), ("b", 2, [("x", False)]), ("c", True, [])]),
    ("a=1 ,  b=2", [("a", 1, []), ("b", 2, [])]),
    ("a=1\t,\tb", [("a", 1, []), ("b", True, [])]),
    ("a=-999999999999999", [("a", -999999999999999, [])]),
    ("a=123456789012.123", [("a", Decimal("123456789012.123"), [])]),
    ('a="x\\"y"', [("a", 'x"y', [])]),
    ("a=*tok/en:1", [("a", Token("*tok/en:1"), [])]),
    ("a=@1659578233", [("a", Date(1659578233), [])]),
    ('a=%"caf%c3%a9"', [("a", DisplayString("caf" + chr(0xE9)), [])]),
    ("a=(1  2 );q", [("a", [(1, []), (2, [])], [("q", True)])]),
    ("a=:AAA:", [("a", b"\x00\x00", [])]),
    ("a=1, a=2", [("a", 1, []), ("a", 2, [])]),
]

ERRORS = [
    ("SHA-256=:AA==:", 0),
    ("a=:" + B1 + "=:", 2),
    ("a=1,", 4),
    ("a=1, ", 5),
    ("a=1.2345", 7),
    ("a=1234567890123456", 17),
    ("a=1234567890123.5", 15),
    ("a=1.", 4),
    ("a=-", 3),
    ("a=-x", 3),
    ("a=@1.5", 3),
    ('a=%"%ff"', 2),
    ('a=%"%C3%A9"', 4),
    ("a=?2", 3),
    ("a=:A:", 2),
    ("a=:AA", 5),
    ("a=:AA$:", 5),
    ('a="abc', 6),
    ('a="\\x"', 4),
    ("a=(1)x", 5),
    ("a=(1,2)", 4),
    ("a=(1", 4),
    ("a=1;", 4),
    ("a=1 b=2", 4),
    ("\ta=1", 0),
    ("a=caf" + chr(0xE9), 5),
    ("a=", 2),
]

PADDING = [
    ("", b""),
    ("AA", b"\x00"),
    ("AA==", b"\x00"),
    ("AAA", b"\x00\x00"),
    ("AAA=", b"\x00\x00"),
    ("AAB=", b"\x00\x00"),
    ("A", None),
    ("AA=", None),
    ("AAA==", None),
    ("A===", None),
    ("AA=A", None),
    ("=", None),
]


class SfvTests(unittest.TestCase):
    def test_parse_valid_table(self) -> None:
        for text, want in VALID:
            with self.subTest(text=text):
                self.assertEqual(parse_dictionary(text), (want, None))

    def test_parse_error_offsets_table(self) -> None:
        for text, offset in ERRORS:
            with self.subTest(text=text):
                self.assertEqual(parse_dictionary(text), (None, offset))

    def test_base64_padding_rules(self) -> None:
        for text, want in PADDING:
            with self.subTest(text=text):
                self.assertEqual(decode_base64(text), want)

    def test_fuzz_never_raises(self) -> None:
        rng = random.Random(9530)
        alphabet = 'ab-*=:;,() \t"\\%?@.019AZ+/' + chr(0xE9)
        for _ in range(3000):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))
            members, offset = parse_dictionary(text)
            self.assertTrue((members is None) != (offset is None))
            if offset is not None:
                self.assertTrue(0 <= offset <= len(text))


if __name__ == "__main__":
    unittest.main()
