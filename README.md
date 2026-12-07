# http-digest-check

Check that the `Content-Digest` and `Repr-Digest` fields in a saved HTTP message really match its body.

[![Checks](https://github.com/bde-labs/http-digest-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/http-digest-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/http-digest-check http-digest-check samples/rfc-two-digest-example.http
pipx install git+https://github.com/bde-labs/http-digest-check
python3 -B -m http_digest_check samples/rfc-two-digest-example.http
```

```text
error: MISMATCH: Content-Digest sha-256: does not match the body; computed :RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:
info: MATCH: Content-Digest sha-512: matches the body
"samples/rfc-two-digest-example.http": FAIL (1 errors, 0 warnings, 1 info)
```

The `sha-256` value in the sample comes from the RFC 9530 two-digest example (Sections 2 and 3). It does not match the 19-byte body. RFC 9530 Erratum 8890 (status "Reported") shows it is the digest of the corrected Brotli bytes from Appendix B.4. Appendix B.5, B.6, B.11 and C.1 print `sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg==:` with one `=` too many, so the tool reports `SF_PARSE`.

## What it checks

The tool parses Structured Fields dictionaries and reports error offsets. It verifies SHA-256, SHA-512, MD5, SHA-1 and Adler-32; it recognizes other registered algorithms without computing them. It checks duplicate keys, digest types and lengths, and `Want-*` preferences. It skips comparisons for `Repr-Digest` on HEAD responses passed with `--head`, statuses 206, 204 and 304, and messages with `Content-Range`. It warns about legacy digest fields, transfer coding and inconsistent content length. `--strict` makes deprecated algorithms errors; `--json` emits a JSON report. Exit codes are 0 for success, 1 for findings with errors, and 2 for input or command errors. Output never prints header values.

## Input format

Provide a request or final response start line using HTTP/1.0, HTTP/1.1, HTTP/2 or HTTP/3, followed by header lines, a blank line (LF or CRLF), and the raw body. For example, save a response with `curl -si URL > msg.http`. Do not use `curl --compressed`.

## Scope and non-goals

The tool does not fetch messages, decode transfer or content codings, process trailers, verify HTTP message signatures, or apply an algorithm policy.

## Contributing

Report bugs at https://github.com/bde-labs/http-digest-check/issues. Ask questions and share ideas at https://github.com/bde-labs/http-digest-check/discussions.

Issues, sample messages and pull requests are welcome. Run `bash check` before submitting changes.
