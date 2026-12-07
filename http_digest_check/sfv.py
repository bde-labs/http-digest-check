import base64
from decimal import Decimal
import string

class Token(str):
    pass
class Date(int):
    pass
class DisplayString(str):
    pass
class InnerList(list):
    pass


def decode_base64(text):
    data = text.rstrip('=')
    padding = len(text) - len(data)
    if any(c not in string.ascii_letters + string.digits + '+/' for c in data):
        return None
    if padding > 2 or (padding and len(text) % 4) or len(data) % 4 == 1:
        return None
    try:
        return base64.b64decode(data + '=' * (-len(data) % 4), validate=True)
    except (ValueError, base64.binascii.Error):
        return None

class ParseError(Exception):
    def __init__(self, offset):
        self.offset = offset

class Parser:
    def __init__(self, text):
        self.text = text
        self.i = 0
    def peek(self):
        return self.text[self.i:self.i + 1]
    def fail(self, offset=None):
        raise ParseError(self.i if offset is None else offset)
    def key(self):
        start = self.i
        if self.peek() not in string.ascii_lowercase + '*' or not self.peek():
            self.fail()
        self.i += 1
        while self.peek() and self.peek() in string.ascii_lowercase + string.digits + '_-.*':
            self.i += 1
        return self.text[start:self.i]
    def params(self):
        result = []
        while self.peek() == ';':
            self.i += 1
            while self.peek() == ' ': self.i += 1
            key = self.key()
            value = True
            if self.peek() == '=':
                self.i += 1
                value = self.bare()
            result.append((key, value))
        return result
    def bare(self):
        c = self.peek()
        if not c: self.fail()
        if c == '@':
            self.i += 1
            start = self.i
            value = self.number()
            if isinstance(value, Decimal): self.fail(start)
            return Date(value)
        if c == '-' or c in string.digits:
            return self.number()
        if c == '"':
            self.i += 1
            out = ''
            while True:
                c = self.peek()
                if not c: self.fail()
                if c == '"':
                    self.i += 1
                    return out
                if c == '\\':
                    self.i += 1
                    c = self.peek()
                    if c not in ('"', '\\'): self.fail()
                elif not 0x20 <= ord(c) <= 0x7e: self.fail()
                out += c
                self.i += 1
        if c == ':':
            start = self.i
            self.i += 1
            pos = self.i
            while self.peek() and self.peek() in string.ascii_letters + string.digits + '+/=': self.i += 1
            if self.peek() != ':': self.fail()
            value = decode_base64(self.text[pos:self.i])
            if value is None: self.fail(start)
            self.i += 1
            return value
        if c == '?':
            self.i += 1
            if self.peek() not in ('0', '1'): self.fail()
            value = self.peek() == '1'
            self.i += 1
            return value
        if c == '%':
            start = self.i
            self.i += 1
            if self.peek() != '"': self.fail()
            self.i += 1
            out = bytearray()
            while True:
                c = self.peek()
                if not c: self.fail()
                if c == '"':
                    self.i += 1
                    try: return DisplayString(out.decode('utf-8'))
                    except UnicodeDecodeError: self.fail(start)
                if c == '%':
                    escape = self.text[self.i+1:self.i+3]
                    if len(escape) != 2 or any(x not in string.digits + 'abcdef' for x in escape): self.fail()
                    out.append(int(escape, 16))
                    self.i += 3
                elif 0x20 <= ord(c) <= 0x7e:
                    out.append(ord(c))
                    self.i += 1
                else: self.fail()
        if c in string.ascii_letters + '*':
            start = self.i
            self.i += 1
            while self.peek() and self.peek() in string.ascii_letters + string.digits + "!#$%&'*+-.^_`|~:/": self.i += 1
            return Token(self.text[start:self.i])
        self.fail()
    def number(self):
        start = self.i
        if self.peek() == '-': self.i += 1
        digitstart = self.i
        while self.peek() and self.peek() in string.digits:
            if self.i - digitstart == 15: self.fail()
            self.i += 1
        if self.i == digitstart: self.fail()
        if self.peek() == '.':
            if self.i - digitstart > 12: self.fail()
            self.i += 1
            frac = self.i
            while self.peek() and self.peek() in string.digits:
                if self.i - frac == 3: self.fail()
                self.i += 1
            if self.i == frac: self.fail()
            return Decimal(self.text[start:self.i])
        return int(self.text[start:self.i])
    def value(self):
        if self.peek() != '(':
            value = self.bare()
            return value, self.params()
        self.i += 1
        values = InnerList()
        while True:
            while self.peek() == ' ': self.i += 1
            if self.peek() == ')':
                self.i += 1
                return values, self.params()
            if not self.peek(): self.fail()
            item = self.bare()
            values.append((item, self.params()))
            if self.peek() not in (' ', ')'): self.fail()
    def parse(self):
        members = []
        while self.peek() == ' ': self.i += 1
        if not self.peek(): return members
        while True:
            key = self.key()
            if self.peek() == '=':
                self.i += 1
                value, params = self.value()
            else:
                value, params = True, self.params()
            members.append((key, value, params))
            while self.peek() in (' ', '\t'): self.i += 1
            if not self.peek(): return members
            if self.peek() != ',': self.fail()
            self.i += 1
            while self.peek() in (' ', '\t'): self.i += 1
            if not self.peek(): self.fail()

def parse_dictionary(text):
    try:
        return Parser(text).parse(), None
    except ParseError as exc:
        return None, exc.offset
