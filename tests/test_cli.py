import io
import json
import os
import subprocess
import sys
import unittest

from http_digest_check.cli import main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TRANSCRIPTS = [
    (['samples/full-response.http'], 0, 'info: MATCH: Content-Digest sha-256: matches the body\ninfo: MATCH: Repr-Digest sha-256: matches the body\n"samples/full-response.http": PASS (0 errors, 0 warnings, 2 info)\n'),
    (['samples/range-response.http'], 0, 'info: MATCH: Content-Digest sha-256: matches the body\ninfo: REPR_NOT_CHECKED: Repr-Digest: Repr-Digest covers the full representation; this message does not carry it (status 206)\n"samples/range-response.http": PASS (0 errors, 0 warnings, 2 info)\n'),
    (['samples/head-response.http', '--head'], 0, 'info: MATCH: Content-Digest sha-256: matches the body\ninfo: REPR_NOT_CHECKED: Repr-Digest: Repr-Digest covers the full representation; this message does not carry it (--head)\n"samples/head-response.http": PASS (0 errors, 0 warnings, 2 info)\n'),
    (['samples/head-response.http'], 1, 'info: MATCH: Content-Digest sha-256: matches the body\nerror: MISMATCH: Repr-Digest sha-256: does not match the body; computed :47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:\n"samples/head-response.http": FAIL (1 errors, 0 warnings, 1 info)\n'),
    (['samples/put-request.http'], 0, 'info: MATCH: Repr-Digest sha-256: matches the body\n"samples/put-request.http": PASS (0 errors, 0 warnings, 1 info)\n'),
    (['samples/rfc-two-digest-example.http'], 1, 'error: MISMATCH: Content-Digest sha-256: does not match the body; computed :RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:\ninfo: MATCH: Content-Digest sha-512: matches the body\n"samples/rfc-two-digest-example.http": FAIL (1 errors, 0 warnings, 1 info)\n'),
    (['samples/legacy-and-deprecated.http'], 0, 'warning: LEGACY_DIGEST: Digest: RFC 9530 obsoletes RFC 3230 Digest (Section 1.3); this field is not checked\nwarning: DEPRECATED_ALGORITHM: Content-Digest md5: md5 is Deprecated and MUST NOT be used in an adversarial setting (RFC 9530 Section 5)\ninfo: MATCH: Content-Digest md5: matches the body\nwarning: DEPRECATED_ALGORITHM: Content-Digest adler: adler is Deprecated and MUST NOT be used in an adversarial setting (RFC 9530 Section 5)\ninfo: MATCH: Content-Digest adler: matches the body\n"samples/legacy-and-deprecated.http": PASS (0 errors, 3 warnings, 2 info)\n'),
    (['samples/legacy-and-deprecated.http', '--strict'], 1, 'warning: LEGACY_DIGEST: Digest: RFC 9530 obsoletes RFC 3230 Digest (Section 1.3); this field is not checked\nerror: DEPRECATED_ALGORITHM: Content-Digest md5: md5 is Deprecated and MUST NOT be used in an adversarial setting (RFC 9530 Section 5)\ninfo: MATCH: Content-Digest md5: matches the body\nerror: DEPRECATED_ALGORITHM: Content-Digest adler: adler is Deprecated and MUST NOT be used in an adversarial setting (RFC 9530 Section 5)\ninfo: MATCH: Content-Digest adler: matches the body\n"samples/legacy-and-deprecated.http": FAIL (2 errors, 1 warnings, 2 info)\n'),
    (['samples/bad-fields.http'], 1, 'warning: DUPLICATE_KEY: Content-Digest sha-256: key appears 2 times; only the last value counts (RFC 9651 Section 3.2)\ninfo: MATCH: Content-Digest sha-256: matches the body\nerror: DIGEST_NOT_BYTES: Content-Digest sha-512: the value is not a Byte Sequence\ninfo: UNKNOWN_ALGORITHM: Content-Digest blake3: not in the IANA registry; not checked\nerror: SF_PARSE: Repr-Digest: not a valid Structured Fields Dictionary at offset 0\nerror: WANT_BAD_VALUE: Want-Content-Digest sha-256: the preference must be an Integer from 0 to 10 (RFC 9530 Section 4)\n"samples/bad-fields.http": FAIL (3 errors, 1 warnings, 2 info)\n'),
]

JSON_REPORT = '{\n  "body_bytes": 19,\n  "counts": {\n    "error": 1,\n    "info": 1,\n    "warning": 0\n  },\n  "file": "samples/rfc-two-digest-example.http",\n  "findings": [\n    {\n      "code": "MISMATCH",\n      "field": "Content-Digest",\n      "key": "sha-256",\n      "message": "does not match the body; computed :RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:",\n      "severity": "error"\n    },\n    {\n      "code": "MATCH",\n      "field": "Content-Digest",\n      "key": "sha-512",\n      "message": "matches the body",\n      "severity": "info"\n    }\n  ],\n  "kind": "response",\n  "verdict": "fail"\n}\n'


def run(argv, opener=open):
    out, err = io.StringIO(), io.StringIO()
    old = os.getcwd()
    os.chdir(ROOT)
    try:
        rc = main(argv, out, err, opener=opener)
    finally:
        os.chdir(old)
    return rc, out.getvalue(), err.getvalue()


def fake_opener(data):
    def opener(path, mode):
        if data is None:
            raise FileNotFoundError(path)
        return io.BytesIO(data)
    return opener


class CliTests(unittest.TestCase):
    def test_sample_transcripts(self) -> None:
        for argv, code, text in TRANSCRIPTS:
            with self.subTest(argv=argv):
                self.assertEqual(run(argv), (code, text, ""))

    def test_json_report(self) -> None:
        self.assertEqual(run(["samples/rfc-two-digest-example.http", "--json"]), (1, JSON_REPORT, ""))

    def test_exit_codes(self) -> None:
        rc, out, err = run(["missing.http"], opener=fake_opener(None))
        self.assertEqual((rc, out, err), (2, "", 'http-digest-check: error: "missing.http": cannot read file\n'))
        rc, out, err = run(["m.http", "--json"], opener=fake_opener(b"HTTP/1.1 200 OK\n"))
        self.assertEqual((rc, out, err), (2, "", 'http-digest-check: error: "m.http": no blank line ends the header section\n'))
        for argv in ([], ["a", "b"], ["a", "--bogus"]):
            with self.subTest(argv=argv):
                self.assertEqual(run(argv, opener=fake_opener(b""))[:2], (2, ""))

    def test_size_cap_uses_opener(self) -> None:
        big = b"HTTP/1.1 200 OK\n\n" + b"x" * (16 * 1024 * 1024)
        rc, out, err = run(["big.http"], opener=fake_opener(big))
        self.assertEqual((rc, out, err), (2, "", 'http-digest-check: error: "big.http": file is larger than 16777216 bytes\n'))
        ok = b"HTTP/1.1 200 OK\nContent-Digest: sha-256=:AA==:\n\n" + b"x" * 1000
        self.assertEqual(run(["ok.http"], opener=fake_opener(ok))[0], 1)

    def test_no_value_leak(self) -> None:
        marker = "LEAKMARKER7f3a"
        data = ("HTTP/1.1 200 OK\nX-Token: %s\nContent-Digest: sha-256=\"%s\", %s=:AA==:\n"
                "Repr-Digest: %s\nWant-Repr-Digest: sha-256=\"%s\"\n\n%s" % ((marker,) * 6)).encode()
        name = "\n" + chr(0x2028) + ".http"
        rc, out, err = run([name], opener=fake_opener(data))
        self.assertEqual(rc, 1)
        self.assertNotIn(marker, out + err)
        self.assertNotIn(chr(0x2028), out)
        lines = out.split("\n")
        self.assertEqual(lines[-1], "")
        for line in lines[:-1]:
            self.assertTrue(line.startswith(("error: ", "warning: ", "info: ", json.dumps(name) + ": ")), line)
        rc, out, err = run([name, "--json"], opener=fake_opener(data))
        self.assertNotIn(marker, out + err)
        self.assertNotIn(chr(0x2028), out)
        self.assertEqual(json.loads(out)["file"], name)

    def test_subprocess_module_entry(self) -> None:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for module in ("http_digest_check", "http_digest_check.cli"):
            proc = subprocess.run([sys.executable, "-B", "-m", module, "samples/full-response.http"],
                                  cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            self.assertEqual((proc.returncode, proc.stdout.decode(), proc.stderr.decode()), (0, TRANSCRIPTS[0][2], ""))


if __name__ == "__main__":
    unittest.main()
