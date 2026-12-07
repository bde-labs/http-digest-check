import unittest

from http_digest_check.digest import check_message, compute, sf_bytes
from http_digest_check.message import parse_message

J19 = b'{"hello": "world"}\n'
B1 = ":RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:"
PRINTED = bytes.fromhex("8B08807B2268656C6C6F223A2022776F726C64227D0A03")
CORRECTED = bytes.fromhex("0B09807B2268656C6C6F223A2022776F726C64227D0A03")
D435 = ":d435Qo+nKZ+gLcUHn7GQtQ72hiBVAgqoLsZnZPiTGPk=:"
DB7F = ":db7fdBbgZMgX1Wb2MjA8zZj+rSNgfmDCEEXM8qLWfpfoNY0sCpHAzZbj09X1/7HAb7Od5Qfto4QpuBsFbUO3dQ==:"
YMAA = ":YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4yP+pgk4vf2aCsyRZOtw8MjkM7iw7yZ/WkppmM44T3qg==:"


def msg(start: str, headers: str, body: bytes = J19):
    text = start + "\n" + "".join(h + "\n" for h in headers.split("|") if h) + "\n"
    return parse_message(text.encode("latin-1") + body)


def codes(m, **kw):
    return [(f.severity, f.code, f.field, f.key) for f in check_message(m, **kw)]


class DigestTests(unittest.TestCase):
    def test_rfc_vectors(self) -> None:
        hello = b'{"hello": "world"}'
        table = [
            ("sha-256", J19, B1),
            ("sha-512", J19, YMAA),
            ("sha-256", b"", ":47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"),
            ("sha-256", J19[10:19], ":jjcgBDWNAtbYUXI37CVG3gRuGOAjaaDRGpIUFsdyepQ=:"),
            ("sha-512", hello, ":WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:"),
            ("sha-256", hello, ":X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"),
            ("md5", hello, ":Sd/dVLAcvNLSq16eXua5uQ==:"),
            ("sha", hello, ":07CavjDP4u3/TungoUHJO/Wzr4c=:"),
            ("adler", hello, ":OZkGFw==:"),
            ("sha-256", b'{"title": "New Title"}\n', ":mEkdbO7Srd9LIOegftO0aBX+VPTVz7/CSHes2Z27gc4=:"),
            ("sha-256", b'{\n  "id": "123",\n  "title": "New Title"\n}\n', ":uVSlinTTdQUwm2On4k8TJUikGN1bf/Ds8WPX4oe0h9I=:"),
            ("sha-256", b'{\n  "status": "created",\n  "id": "123",\n  "ts": 1569327729,\n  "instance": "/books/123"\n}\n',
             ":yXIGDTN5VrfoyisKlXgRKUHHMs35SNtyC3szSz1dbO8=:"),
            ("sha-256", b'{\n  "title": "Not Found",\n  "detail": "Cannot PATCH a non-existent resource",\n  "status": 404\n}\n',
             ":EXB0S2VF2H7ijkAVJkH1Sm0pBho0iDZcvVUHHXTTZSA=:"),
        ]
        for alg, data, want in table:
            with self.subTest(alg=alg, want=want):
                self.assertEqual(sf_bytes(compute(alg, data)), want)

    def test_erratum_8890(self) -> None:
        self.assertEqual(sf_bytes(compute("sha-256", PRINTED)), ":MklYnI/SsUF/5X7enJ2TU+DFjodRObdKLFaPPLe/Kcw=:")
        self.assertEqual(sf_bytes(compute("sha-256", CORRECTED)), D435)
        self.assertEqual(sf_bytes(compute("sha-512", CORRECTED)), DB7F)
        head = "Content-Encoding: br|Content-Length: 23|Repr-Digest: sha-256=%s, sha-512=%s" % (D435, DB7F)
        good = msg("HTTP/1.1 200 OK", head, CORRECTED)
        self.assertEqual(codes(good), [("info", "MATCH", "Repr-Digest", "sha-256"), ("info", "MATCH", "Repr-Digest", "sha-512")])
        bad = msg("HTTP/1.1 200 OK", head, PRINTED)
        self.assertEqual(codes(bad), [("error", "MISMATCH", "Repr-Digest", "sha-256"), ("error", "MISMATCH", "Repr-Digest", "sha-512")])
        cd = msg("HTTP/1.1 200 OK", "Content-Digest: sha-256=" + D435, CORRECTED)
        self.assertEqual(codes(cd), [("info", "MATCH", "Content-Digest", "sha-256")])

    def test_repr_skip_rules(self) -> None:
        table = [
            ("HTTP/1.1 206 Partial Content", "", False, "status 206"),
            ("HTTP/1.1 200 OK", "Content-Range: bytes 0-18/19", False, "Content-Range"),
            ("HTTP/1.1 204 No Content", "", False, "status 204"),
            ("HTTP/1.1 304 Not Modified", "", False, "status 304"),
            ("HTTP/1.1 200 OK", "", True, "--head"),
            ("HTTP/1.1 206 Partial Content", "", True, "--head"),
        ]
        for start, extra, head, reason in table:
            with self.subTest(start=start, head=head):
                m = msg(start, extra + "|Repr-Digest: sha-256=:AAAA:, sha-512=" + YMAA, b"")
                found = check_message(m, head=head)
                self.assertEqual([(f.code, f.key) for f in found],
                                 [("REPR_NOT_CHECKED", None), ("DIGEST_LENGTH", "sha-256")])
                self.assertTrue(found[0].message.endswith("(%s)" % reason))
        m = msg("PUT / HTTP/1.1", "Content-Range: bytes 0-0/19|Repr-Digest: sha-256=" + B1, b"{")
        self.assertEqual([(f.code, f.message[-15:]) for f in check_message(m)], [("REPR_NOT_CHECKED", "(Content-Range)")])
        for start, extra in (("HTTP/1.1 200 OK", "Content-Encoding: gzip"), ("HTTP/1.1 404 Not Found", ""), ("PUT / HTTP/1.1", "")):
            with self.subTest(start=start):
                m = msg(start, extra + "|Repr-Digest: sha-256=" + B1)
                self.assertEqual(codes(m), [("info", "MATCH", "Repr-Digest", "sha-256")])

    def test_digest_findings_table(self) -> None:
        table = [
            ("sha-256=" + B1, [("info", "MATCH", "sha-256")]),
            ("sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg==:", [("error", "SF_PARSE", None)]),
            ("sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:", [("error", "MISMATCH", "sha-256")]),
            ("sha-256=:AAAA:", [("error", "DIGEST_LENGTH", "sha-256")]),
            ("sha-256=?1", [("error", "DIGEST_NOT_BYTES", "sha-256")]),
            ("sha-256", [("error", "DIGEST_NOT_BYTES", "sha-256")]),
            ("sha-256=(" + B1 + ")", [("error", "DIGEST_NOT_BYTES", "sha-256")]),
            ('sha-256="RK"', [("error", "DIGEST_NOT_BYTES", "sha-256")]),
            ("sha-256=" + B1 + ";p=1", [("info", "MATCH", "sha-256")]),
            ("md5=:AAAA:", [("warning", "DEPRECATED_ALGORITHM", "md5"), ("error", "DIGEST_LENGTH", "md5")]),
            ("sha=:AAAA:", [("warning", "DEPRECATED_ALGORITHM", "sha"), ("error", "DIGEST_LENGTH", "sha")]),
            ("adler=:AAAAAA==:", [("warning", "DEPRECATED_ALGORITHM", "adler"), ("error", "MISMATCH", "adler")]),
            ("unixsum=:GQU=:", [("warning", "DEPRECATED_ALGORITHM", "unixsum"), ("info", "NOT_VERIFIED", "unixsum")]),
            ("unixcksum=:7zsHAA==:", [("warning", "DEPRECATED_ALGORITHM", "unixcksum"), ("info", "NOT_VERIFIED", "unixcksum")]),
            ("crc32c=?1", [("error", "DIGEST_NOT_BYTES", "crc32c")]),
            ("blake3=?1, *x=:AA==:", [("info", "UNKNOWN_ALGORITHM", "blake3"), ("info", "UNKNOWN_ALGORITHM", "*x")]),
            ("sha-256=:AAAA:, sha-256=" + B1, [("warning", "DUPLICATE_KEY", "sha-256"), ("info", "MATCH", "sha-256")]),
            ("sha-256=" + B1 + ", sha-256=:AAAA:", [("warning", "DUPLICATE_KEY", "sha-256"), ("error", "DIGEST_LENGTH", "sha-256")]),
            ("", [("warning", "EMPTY_FIELD", None)]),
            ("k" * 100 + "=?1, " + "k" * 100 + "=?0", [("warning", "DUPLICATE_KEY", "k" * 61 + "..."), ("info", "UNKNOWN_ALGORITHM", "k" * 61 + "...")]),
            ("k" * 64 + "=?1", [("info", "UNKNOWN_ALGORITHM", "k" * 64)]),
            ("Sha-256=" + B1, [("error", "SF_PARSE", None)]),
        ]
        for value, want in table:
            with self.subTest(value=value):
                m = msg("HTTP/1.1 200 OK", "Content-Digest: " + value)
                self.assertEqual([(s, c, k) for s, c, _f, k in codes(m)], want)
        parse = check_message(msg("HTTP/1.1 200 OK", "Content-Digest: sha-256=" + B1, J19))
        self.assertEqual(parse[0].message, "matches the body")
        bad = check_message(msg("HTTP/1.1 200 OK", "Content-Digest: sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg==:"))
        self.assertEqual(bad[0].message, "not a valid Structured Fields Dictionary at offset 8")

    def test_want_fields(self) -> None:
        good = "sha-512=3, sha-256=10;q=1, unixsum=0, md5=1"
        m = msg("GET / HTTP/1.1", "Content-Digest: sha-256=" + B1 + "|Want-Content-Digest: " + good + "|Want-Repr-Digest: x-new=5", b"")
        self.assertEqual(codes(m), [("error", "MISMATCH", "Content-Digest", "sha-256"), ("info", "UNKNOWN_ALGORITHM", "Want-Repr-Digest", "x-new")])
        for value in ("sha-256=11", "sha-256=-1", "sha-256=1.0", "sha-256=?1", "sha-256", "sha-256=a", "sha-256=@5", "x-new=11"):
            with self.subTest(value=value):
                m = msg("GET / HTTP/1.1", "Repr-Digest: sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:|Want-Repr-Digest: " + value, b"")
                self.assertEqual(codes(m)[1:], [("error", "WANT_BAD_VALUE", "Want-Repr-Digest", value.split("=")[0])])

    def test_strict_turns_deprecated_into_errors(self) -> None:
        m = msg("HTTP/1.1 200 OK", "Content-Digest: md5=:UFIauregE76D7gDe0/n0JA==:, crc32c=:AAAAAA==:")
        self.assertEqual(codes(m, strict=True), [
            ("error", "DEPRECATED_ALGORITHM", "Content-Digest", "md5"), ("info", "MATCH", "Content-Digest", "md5"),
            ("error", "DEPRECATED_ALGORITHM", "Content-Digest", "crc32c"), ("info", "NOT_VERIFIED", "Content-Digest", "crc32c")])
        self.assertEqual(codes(m)[0][0], "warning")

    def test_message_level_findings(self) -> None:
        cd = "Content-Digest: sha-256=" + B1
        m = msg("HTTP/1.1 200 OK", "Digest: sha-256=x|Want-Digest: sha-256|Transfer-Encoding: chunked|Content-Length: 20|" + cd)
        self.assertEqual(codes(m), [
            ("warning", "LEGACY_DIGEST", "Digest", None), ("warning", "LEGACY_DIGEST", "Want-Digest", None),
            ("warning", "TRANSFER_CODING", "Transfer-Encoding", None), ("warning", "CONTENT_LENGTH", "Content-Length", None),
            ("info", "MATCH", "Content-Digest", "sha-256")])
        self.assertEqual(check_message(m)[3].message, "Content-Length is 20 but the body has 19 bytes")
        for value in ("19, 20", "x", "-19", "1234567890123456"):
            with self.subTest(value=value):
                f = check_message(msg("HTTP/1.1 200 OK", "Content-Length: " + value + "|" + cd))
                self.assertEqual((f[0].code, f[0].message), ("CONTENT_LENGTH", "Content-Length is not one decimal number"))
        for start, head in (("HTTP/1.1 200 OK", True), ("HTTP/1.1 204 No Content", False), ("HTTP/1.1 304 Not Modified", False)):
            with self.subTest(start=start):
                m = msg(start, "Content-Length: 99|Content-Digest: sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:", b"")
                self.assertEqual(codes(m, head=head), [("info", "MATCH", "Content-Digest", "sha-256")])
        self.assertEqual(codes(msg("HTTP/1.1 200 OK", "Content-Length: 19, 19|" + cd))[0][1], "MATCH")
        self.assertEqual(codes(msg("HTTP/1.1 200 OK", "Want-Repr-Digest: sha-256=1")), [("warning", "NO_DIGEST", None, None)])


if __name__ == "__main__":
    unittest.main()
