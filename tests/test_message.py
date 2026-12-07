import unittest

from http_digest_check.message import MessageError, parse_message

LF = b'HTTP/1.1 200 OK\nContent-Digest: a=1\ncontent-digest:  b=2 \nX-Note: caf\xe9\n\nbody\r\nend\n'


class MessageTests(unittest.TestCase):
    def test_reads_lf_and_crlf_messages(self) -> None:
        crlf = LF.replace(b"\n", b"\r\n", 4)
        for data in (LF, crlf):
            msg = parse_message(data)
            self.assertEqual((msg.kind, msg.method, msg.status), ("response", None, 200))
            self.assertEqual(msg.body, b"body\r\nend\n")
        req = parse_message(b"PUT /x?q=1 HTTP/1.1\nHost: a\n\n")
        self.assertEqual((req.kind, req.method, req.status, req.body), ("request", "PUT", None, b""))
        for line in (b"HTTP/2 200", b"HTTP/1.0 404 Not Found", b"HTTP/1.1 599 ", b"HTTP/3 200 x\ty"):
            with self.subTest(line=line):
                self.assertEqual(parse_message(line + b"\n\n").kind, "response")

    def test_combines_repeated_field_lines(self) -> None:
        msg = parse_message(LF)
        self.assertEqual(msg.field("CONTENT-DIGEST"), "a=1, b=2")
        self.assertEqual(msg.field("Repr-Digest"), None)

    def test_rejects_bad_framing_table(self) -> None:
        bad = [
            b"",
            b"HTTP/1.1 200 OK\nA: b\n",
            b"\nHTTP/1.1 200 OK\n\n",
            b"HTTP/1.1 100 Continue\n\n",
            b"HTTP/1.1 600 X\n\n",
            b"HTTP/1.1 20 X\n\n",
            b"HTTP/1.1 200OK\n\n",
            b"HTTP/2.0 200\n\n",
            b"HTTP/1.1 \xb200 X\n\n",
            b"GET / HTTP/1.1 extra\n\n",
            b"GET  / HTTP/1.1\n\n",
            b"G(T / HTTP/1.1\n\n",
            b"GET / HTTP/1.2\n\n",
            b"HTTP/1.1 200 OK\nA: b\n folded\n\n",
            b"HTTP/1.1 200 OK\nA : b\n\n",
            b"HTTP/1.1 200 OK\nnocolon\n\n",
            b"HTTP/1.1 200 OK\n: b\n\n",
            b"HTTP/1.1 200 OK\nA: b\x00c\n\n",
            b"HTTP/1.1 200 OK\nA: b\rc\n\n",
            b"HTTP/1.1 200 OK\n" + b"A: b\n" * 201 + b"\n",
            b"HTTP/1.1 200 OK\nA: " + b"x" * 65536 + b"\n\n",
            b"HTTP/1.1 200 OK\n" + b"N" * 65 + b": b\n\n",
        ]
        for data in bad:
            with self.subTest(data=data[:40]):
                with self.assertRaises(MessageError):
                    parse_message(data)
        self.assertEqual(len(parse_message(b"HTTP/1.1 200 OK\n" + b"A: b\n" * 200 + b"\n").fields["a"]), 200)


if __name__ == "__main__":
    unittest.main()
