"""Strict I-JSON reader for section 3 stage 1.

Rules: RFC 8259 grammar, RFC 7493 I-JSON (no lone surrogates, no noncharacters,
unique member names), plus the binding's restrictions: no number tokens, at most
1,048,576 bytes of UTF-8, nesting at most 64 open objects/arrays (envelope = 1).
"""

MAX_BYTES = 1048576
MAX_DEPTH = 64


class ParseError(Exception):
    pass


def _is_nonchar(cp):
    return (0xFDD0 <= cp <= 0xFDEF) or (cp & 0xFFFE) == 0xFFFE


class _Parser:
    def __init__(self, text):
        self.s = text
        self.i = 0
        self.n = len(text)

    def ws(self):
        s, i, n = self.s, self.i, self.n
        while i < n and s[i] in ' \t\n\r':
            i += 1
        self.i = i

    def value(self, depth):
        self.ws()
        if self.i >= self.n:
            raise ParseError('unexpected end')
        c = self.s[self.i]
        if c == '{':
            return self.obj(depth + 1)
        if c == '[':
            return self.arr(depth + 1)
        if c == '"':
            return self.string()
        if self.s.startswith('true', self.i):
            self.i += 4
            return True
        if self.s.startswith('false', self.i):
            self.i += 5
            return False
        if self.s.startswith('null', self.i):
            self.i += 4
            return None
        if c == '-' or c.isdigit():
            raise ParseError('number token')
        raise ParseError('unexpected character %r' % c)

    def obj(self, depth):
        if depth > MAX_DEPTH:
            raise ParseError('depth')
        self.i += 1
        out = {}
        self.ws()
        if self.i < self.n and self.s[self.i] == '}':
            self.i += 1
            return out
        while True:
            self.ws()
            if self.i >= self.n or self.s[self.i] != '"':
                raise ParseError('expected member name')
            k = self.string()
            if k in out:
                raise ParseError('duplicate key')
            self.ws()
            if self.i >= self.n or self.s[self.i] != ':':
                raise ParseError('expected colon')
            self.i += 1
            out[k] = self.value(depth)
            self.ws()
            if self.i >= self.n:
                raise ParseError('unexpected end in object')
            c = self.s[self.i]
            self.i += 1
            if c == '}':
                return out
            if c != ',':
                raise ParseError('expected , or }')

    def arr(self, depth):
        if depth > MAX_DEPTH:
            raise ParseError('depth')
        self.i += 1
        out = []
        self.ws()
        if self.i < self.n and self.s[self.i] == ']':
            self.i += 1
            return out
        while True:
            out.append(self.value(depth))
            self.ws()
            if self.i >= self.n:
                raise ParseError('unexpected end in array')
            c = self.s[self.i]
            self.i += 1
            if c == ']':
                return out
            if c != ',':
                raise ParseError('expected , or ]')

    def _hex4(self):
        h = self.s[self.i:self.i + 4]
        if len(h) != 4 or any(ch not in '0123456789abcdefABCDEF' for ch in h):
            raise ParseError('bad \\u escape')
        self.i += 4
        return int(h, 16)

    def string(self):
        s, n = self.s, self.n
        self.i += 1
        buf = []
        while True:
            if self.i >= n:
                raise ParseError('unterminated string')
            c = s[self.i]
            if c == '"':
                self.i += 1
                return ''.join(buf)
            if c == '\\':
                self.i += 1
                if self.i >= n:
                    raise ParseError('bad escape')
                e = s[self.i]
                self.i += 1
                if e in '"\\/':
                    buf.append(e)
                elif e == 'b':
                    buf.append('\b')
                elif e == 'f':
                    buf.append('\f')
                elif e == 'n':
                    buf.append('\n')
                elif e == 'r':
                    buf.append('\r')
                elif e == 't':
                    buf.append('\t')
                elif e == 'u':
                    cp = self._hex4()
                    if 0xD800 <= cp <= 0xDBFF:
                        if s[self.i:self.i + 2] != '\\u':
                            raise ParseError('lone high surrogate')
                        self.i += 2
                        lo = self._hex4()
                        if not (0xDC00 <= lo <= 0xDFFF):
                            raise ParseError('lone high surrogate')
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
                    elif 0xDC00 <= cp <= 0xDFFF:
                        raise ParseError('lone low surrogate')
                    if _is_nonchar(cp):
                        raise ParseError('noncharacter')
                    buf.append(chr(cp))
                else:
                    raise ParseError('bad escape')
                continue
            cp = ord(c)
            if cp < 0x20:
                raise ParseError('control character in string')
            if 0xD800 <= cp <= 0xDFFF:
                raise ParseError('surrogate code point')
            if _is_nonchar(cp):
                raise ParseError('noncharacter')
            buf.append(c)
            self.i += 1


def parse_document(text):
    """Return the parsed value or raise ParseError. `text` is the document as str."""
    if not isinstance(text, str):
        raise ParseError('not text')
    try:
        raw = text.encode('utf-8')
    except UnicodeEncodeError:
        raise ParseError('not encodable as UTF-8 (raw surrogate)')
    if len(raw) > MAX_BYTES:
        raise ParseError('too large')
    p = _Parser(text)
    v = p.value(0)
    p.ws()
    if p.i != p.n:
        raise ParseError('trailing content')
    return v
