import string

class MessageError(Exception):
    pass

class Message:
    def __init__(self, kind, method, status, fields, body):
        self.kind, self.method, self.status = kind, method, status
        self.fields, self.body = fields, body
    def field(self, name):
        values = self.fields.get(name.lower())
        return ', '.join(values) if values is not None else None

TCHAR = set(string.ascii_letters + string.digits + "!#$%&'*+-.^_`|~")
VERSIONS = {'HTTP/1.0', 'HTTP/1.1', 'HTTP/2', 'HTTP/3'}

def valid_value(value):
    return all(c == 9 or 32 <= c <= 126 or 128 <= c <= 255 for c in value)

def parse_message(data):
    if len(data) > 16777216: raise MessageError('file is larger than 16777216 bytes')
    lines = []
    pos = 0
    while True:
        end = data.find(b'\n', pos)
        if end < 0: raise MessageError('no blank line ends the header section')
        if end + 1 > 65536: raise MessageError('header section is larger than 65536 bytes')
        line = data[pos:end]
        if line.endswith(b'\r'): line = line[:-1]
        pos = end + 1
        if not line: break
        lines.append(line)
    if not lines: raise MessageError('line 1: missing start line')
    start = lines[0].decode('latin-1')
    method = status = None
    if start.startswith('HTTP/'):
        parts = start.split(' ', 2)
        if len(parts) < 2 or parts[0] not in VERSIONS or len(parts[1]) != 3 or any(c not in string.digits for c in parts[1]) or not 200 <= int(parts[1]) <= 599 or (len(parts) == 3 and not valid_value(parts[2].encode('latin-1'))):
            raise MessageError('line 1: not a status line for a final response')
        kind, status = 'response', int(parts[1])
    else:
        parts = start.split(' ')
        if len(parts) != 3 or not 1 <= len(parts[0]) <= 32 or any(c not in TCHAR for c in parts[0]) or not 1 <= len(parts[1]) <= 8000 or any(not 33 <= ord(c) <= 126 for c in parts[1]) or parts[2] not in VERSIONS:
            raise MessageError('line 1: not a request line or status line')
        kind, method = 'request', parts[0]
    if len(lines) - 1 > 200: raise MessageError('more than 200 header lines')
    fields = {}
    for n, line in enumerate(lines[1:], 2):
        name, sep, value = line.partition(b':')
        if not sep or not 1 <= len(name) <= 64 or any(chr(c) not in TCHAR for c in name): raise MessageError('line %d: not a header field line' % n)
        if not valid_value(value): raise MessageError('line %d: control character in field value' % n)
        fields.setdefault(name.decode('ascii').lower(), []).append(value.strip(b' \t').decode('latin-1'))
    return Message(kind, method, status, fields, data[pos:])
