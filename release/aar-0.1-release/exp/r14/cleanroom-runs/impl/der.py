"""Strict DER reader (X.690 DER subset) for section 10.1 step 1."""


class DerError(Exception):
    pass


class Node:
    __slots__ = ('cls', 'cons', 'tag', 'raw', 'content', 'children', 'hlen')

    def __init__(self, cls, cons, tag, raw, content, hlen):
        self.cls = cls          # 0 universal, 1 application, 2 context, 3 private
        self.cons = cons
        self.tag = tag
        self.raw = raw          # full TLV bytes
        self.content = content  # value bytes
        self.children = None
        self.hlen = hlen

    def is_u(self, tag):
        return self.cls == 0 and self.tag == tag

    def is_ctx(self, tag):
        return self.cls == 2 and self.tag == tag

    def __repr__(self):
        return 'Node(cls=%d,cons=%s,tag=%d,len=%d)' % (self.cls, self.cons, self.tag, len(self.content))


U_BOOLEAN, U_INTEGER, U_BITSTRING, U_OCTETSTRING, U_NULL, U_OID = 1, 2, 3, 4, 5, 6
U_ENUM, U_UTF8, U_SEQUENCE, U_SET, U_GENTIME, U_UTCTIME = 10, 12, 16, 17, 24, 23


def _read_tlv(b, pos, end):
    if pos >= end:
        raise DerError('missing element')
    start = pos
    t = b[pos]
    pos += 1
    cls = t >> 6
    cons = bool(t & 0x20)
    tag = t & 0x1f
    if tag == 0x1f:
        tag = 0
        first = True
        while True:
            if pos >= end:
                raise DerError('truncated tag')
            c = b[pos]
            pos += 1
            if first and c == 0x80:
                raise DerError('non-minimal tag')
            first = False
            tag = (tag << 7) | (c & 0x7f)
            if not c & 0x80:
                break
        if tag < 31:
            raise DerError('non-minimal tag')
    if pos >= end:
        raise DerError('truncated length')
    l0 = b[pos]
    pos += 1
    if l0 < 0x80:
        length = l0
    elif l0 == 0x80:
        raise DerError('indefinite length')
    else:
        n = l0 & 0x7f
        if n > 8 or pos + n > end:
            raise DerError('bad length')
        lb = b[pos:pos + n]
        pos += n
        if lb[0] == 0:
            raise DerError('non-minimal length')
        length = int.from_bytes(lb, 'big')
        if length < 0x80:
            raise DerError('non-minimal length')
    if pos + length > end:
        raise DerError('element extends past container')
    node = Node(cls, cons, tag, bytes(b[start:pos + length]), bytes(b[pos:pos + length]), pos - start)
    return node, pos + length


def _check_primitive(node):
    if node.cls != 0:
        return
    t = node.tag
    c = node.content
    if t in (U_BOOLEAN, U_INTEGER, U_NULL, U_OID, U_ENUM, U_OCTETSTRING, U_BITSTRING,
             U_UTF8, U_GENTIME, U_UTCTIME) and node.cons:
        raise DerError('constructed form of a primitive type')
    if t in (U_SEQUENCE, U_SET) and not node.cons:
        raise DerError('primitive SEQUENCE/SET')
    if t == U_BOOLEAN:
        if len(c) != 1 or c[0] not in (0x00, 0xff):
            raise DerError('BOOLEAN not DER')
    elif t in (U_INTEGER, U_ENUM):
        check_int_content(c)
    elif t == U_NULL:
        if c:
            raise DerError('NULL with content')
    elif t == U_OID:
        decode_oid(c)
    elif t == U_BITSTRING:
        if not c or c[0] > 7 or (len(c) == 1 and c[0] != 0):
            raise DerError('bad BIT STRING')
        if c[0] and (c[-1] & ((1 << c[0]) - 1)):
            raise DerError('BIT STRING unused bits not zero')


def check_int_content(c):
    if not c:
        raise DerError('empty INTEGER')
    if len(c) > 1 and ((c[0] == 0 and not c[1] & 0x80) or (c[0] == 0xff and c[1] & 0x80)):
        raise DerError('non-minimal INTEGER')


def parse(b, recurse=True):
    """Parse exactly one element spanning all of `b`."""
    node, pos = _read_tlv(b, 0, len(b))
    if pos != len(b):
        raise DerError('trailing bytes')
    if recurse:
        _fill(node)
    return node


def _fill(node):
    _check_primitive(node)
    if node.cons:
        kids = []
        b = node.content
        pos = 0
        while pos < len(b):
            k, pos = _read_tlv(b, pos, len(b))
            _fill(k)
            kids.append(k)
        node.children = kids


def decode_oid(c):
    if not c:
        raise DerError('empty OID')
    arcs = []
    val = 0
    start = True
    for i, byte in enumerate(c):
        if start and byte == 0x80:
            raise DerError('non-minimal OID subidentifier')
        start = False
        val = (val << 7) | (byte & 0x7f)
        if not byte & 0x80:
            arcs.append(val)
            val = 0
            start = True
    if not start:
        raise DerError('truncated OID')
    first = arcs[0]
    if first < 40:
        out = [0, first]
    elif first < 80:
        out = [1, first - 40]
    else:
        out = [2, first - 80]
    return '.'.join(str(x) for x in out + arcs[1:])


def int_value(node):
    check_int_content(node.content)
    return int.from_bytes(node.content, 'big', signed=True)
