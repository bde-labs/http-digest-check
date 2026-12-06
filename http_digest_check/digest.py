import base64
import hashlib
import zlib
from typing import NamedTuple, Optional
from .sfv import parse_dictionary

class Finding(NamedTuple):
    severity: str
    code: str
    field: Optional[str]
    key: Optional[str]
    message: str

def compute(algorithm, data):
    if algorithm == 'adler': return (zlib.adler32(data) & 0xffffffff).to_bytes(4, 'big')
    return hashlib.new({'sha-256': 'sha256', 'sha-512': 'sha512', 'sha': 'sha1', 'md5': 'md5'}[algorithm], data).digest()

def sf_bytes(data):
    return ':' + base64.b64encode(data).decode('ascii') + ':'

def check_message(msg, strict=False, head=False):
    findings = []
    def add(severity, code, field, key, message):
        if key is not None and len(key) > 64: key = key[:61] + '...'
        findings.append(Finding(severity, code, field, key, message))
    for field in ('Digest', 'Want-Digest'):
        if msg.field(field) is not None:
            add('warning', 'LEGACY_DIGEST', field, None, 'RFC 9530 obsoletes RFC 3230 %s (Section 1.3); this field is not checked' % field)
    if msg.field('Transfer-Encoding') is not None:
        add('warning', 'TRANSFER_CODING', 'Transfer-Encoding', None, 'the body must already be transfer-decoded; this tool does not decode it')
    length = msg.field('Content-Length')
    if length is not None and not head and msg.status not in (204, 304):
        parts = [s.strip(' \t') for s in length.split(',')]
        if any(not p or len(p) > 15 or any(c not in '0123456789' for c in p) for p in parts) or any(p != parts[0] for p in parts):
            add('warning', 'CONTENT_LENGTH', 'Content-Length', None, 'Content-Length is not one decimal number')
        elif int(parts[0]) != len(msg.body):
            add('warning', 'CONTENT_LENGTH', 'Content-Length', None, 'Content-Length is %d but the body has %d bytes' % (int(parts[0]), len(msg.body)))
    if msg.field('Content-Digest') is None and msg.field('Repr-Digest') is None:
        add('warning', 'NO_DIGEST', None, None, 'no Content-Digest or Repr-Digest field')
    lengths = {'sha-256': 32, 'sha-512': 64, 'md5': 16, 'sha': 20, 'adler': 4}
    known = set(lengths) | {'unixsum', 'unixcksum', 'crc32c'}
    for field in ('Content-Digest', 'Repr-Digest', 'Want-Content-Digest', 'Want-Repr-Digest'):
        text = msg.field(field)
        if text is None: continue
        members, offset = parse_dictionary(text)
        if members is None:
            add('error', 'SF_PARSE', field, None, 'not a valid Structured Fields Dictionary at offset %d' % offset)
            continue
        if not members:
            add('warning', 'EMPTY_FIELD', field, None, 'the field has no members')
            continue
        values, counts = {}, {}
        for key, value, params in members:
            values[key] = value
            counts[key] = counts.get(key, 0) + 1
        for key, count in counts.items():
            if count > 1: add('warning', 'DUPLICATE_KEY', field, key, 'key appears %d times; only the last value counts (RFC 9651 Section 3.2)' % count)
        reason = None
        if field == 'Repr-Digest':
            if head: reason = '--head'
            elif msg.status in (206, 204, 304): reason = 'status %d' % msg.status
            elif msg.field('Content-Range') is not None: reason = 'Content-Range'
            if reason: add('info', 'REPR_NOT_CHECKED', field, None, 'Repr-Digest covers the full representation; this message does not carry it (%s)' % reason)
        for key, value in values.items():
            if field.startswith('Want-'):
                if type(value) is not int or not 0 <= value <= 10:
                    add('error', 'WANT_BAD_VALUE', field, key, 'the preference must be an Integer from 0 to 10 (RFC 9530 Section 4)')
                elif key not in known: add('info', 'UNKNOWN_ALGORITHM', field, key, 'not in the IANA registry; not checked')
                continue
            if key not in known:
                add('info', 'UNKNOWN_ALGORITHM', field, key, 'not in the IANA registry; not checked')
                continue
            if not isinstance(value, bytes):
                add('error', 'DIGEST_NOT_BYTES', field, key, 'the value is not a Byte Sequence')
                continue
            if key not in ('sha-256', 'sha-512'):
                add('error' if strict else 'warning', 'DEPRECATED_ALGORITHM', field, key, '%s is Deprecated and MUST NOT be used in an adversarial setting (RFC 9530 Section 5)' % key)
            if key not in lengths:
                add('info', 'NOT_VERIFIED', field, key, 'this tool does not compute %s' % key)
            elif len(value) != lengths[key]:
                add('error', 'DIGEST_LENGTH', field, key, 'decoded %d bytes; %s needs %d' % (len(value), key, lengths[key]))
            elif not reason:
                actual = compute(key, msg.body)
                if value == actual: add('info', 'MATCH', field, key, 'matches the body')
                else: add('error', 'MISMATCH', field, key, 'does not match the body; computed %s' % sf_bytes(actual))
    return findings
