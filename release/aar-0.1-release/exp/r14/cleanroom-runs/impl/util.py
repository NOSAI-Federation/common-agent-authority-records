"""JCS (RFC 8785) for number-free values, section 4 encodings, time arithmetic."""
import hashlib
import re

BINDING = 'agent-authority-record/jcs-ed25519/0.1'

# ---------------------------------------------------------------- JCS

def _jcs_str(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == '\\':
            out.append('\\\\')
        elif o < 0x20:
            m = {0x08: '\\b', 0x09: '\\t', 0x0a: '\\n', 0x0c: '\\f', 0x0d: '\\r'}
            out.append(m.get(o, '\\u%04x' % o))
        else:
            out.append(ch)
    out.append('"')
    return ''.join(out)


def _utf16_key(s):
    return s.encode('utf-16-be')


def jcs(v):
    if v is None:
        return 'null'
    if v is True:
        return 'true'
    if v is False:
        return 'false'
    if isinstance(v, str):
        return _jcs_str(v)
    if isinstance(v, list):
        return '[' + ','.join(jcs(x) for x in v) + ']'
    if isinstance(v, dict):
        keys = sorted(v.keys(), key=_utf16_key)
        return '{' + ','.join(_jcs_str(k) + ':' + jcs(v[k]) for k in keys) + '}'
    raise TypeError('JCS: unsupported value (numbers are excluded by stage 1)')


def jcs_bytes(v):
    return jcs(v).encode('utf-8')


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()

# ---------------------------------------------------------------- hex

_HEX = set('0123456789abcdef')


def is_lower_hex(s, length=None):
    if not isinstance(s, str):
        return False
    if length is not None and len(s) != length:
        return False
    return all(c in _HEX for c in s)


def is_proof_hex(s):
    return isinstance(s, str) and 0 < len(s) <= 131072 and len(s) % 2 == 0 and is_lower_hex(s)

# ---------------------------------------------------------------- times
# Integer nanoseconds since 0001-01-01T00:00:00Z (proleptic Gregorian). Python ints
# are unbounded, so no overflow for the 0001-9999 range.

_TIME_RE = re.compile(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.([0-9]{1,9}))?Z')


def _is_leap(y):
    return y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)


_MDAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]


def days_in_month(y, m):
    if m == 2 and _is_leap(y):
        return 29
    return _MDAYS[m - 1]


def _days_before_year(y):
    y1 = y - 1
    return y1 * 365 + y1 // 4 - y1 // 100 + y1 // 400


def _days_before_month(y, m):
    d = sum(_MDAYS[:m - 1])
    if m > 2 and _is_leap(y):
        d += 1
    return d


def civil_to_ns(y, mo, d, h, mi, s, frac_ns):
    days = _days_before_year(y) + _days_before_month(y, mo) + (d - 1)
    return ((days * 86400 + h * 3600 + mi * 60 + s) * 10**9) + frac_ns


def parse_time(s):
    """Return integer ns or None when `s` is not a section 4 time."""
    if not isinstance(s, str):
        return None
    if not s.isascii():
        return None
    m = _TIME_RE.fullmatch(s)
    if not m:
        return None
    y, mo, d, h, mi, sec = (int(m.group(i)) for i in range(1, 7))
    frac = m.group(8)
    if y < 1 or y > 9999 or mo < 1 or mo > 12:
        return None
    if d < 1 or d > days_in_month(y, mo):
        return None
    if h > 23 or mi > 59 or sec > 59:
        return None
    frac_ns = int(frac.ljust(9, '0')) if frac else 0
    return civil_to_ns(y, mo, d, h, mi, sec, frac_ns)


MAX_TIME_NS = civil_to_ns(9999, 12, 31, 23, 59, 59, 999999999)


def ns_to_time(ns):
    """Minimal RFC 3339 form (no zero fraction, no trailing zeros)."""
    secs, frac = divmod(ns, 10**9)
    days, rem = divmod(secs, 86400)
    h, rem = divmod(rem, 3600)
    mi, s = divmod(rem, 60)
    # days since 0001-01-01 -> civil
    y = 1
    # jump by 400-year cycles
    cyc, days = divmod(days, 146097)
    y += cyc * 400
    while True:
        ylen = 366 if _is_leap(y) else 365
        if days < ylen:
            break
        days -= ylen
        y += 1
    mo = 1
    while True:
        ml = days_in_month(y, mo)
        if days < ml:
            break
        days -= ml
        mo += 1
    d = days + 1
    out = '%04d-%02d-%02dT%02d:%02d:%02d' % (y, mo, d, h, mi, s)
    if frac:
        out += '.' + ('%09d' % frac).rstrip('0')
    return out + 'Z'

# ---------------------------------------------------------------- references


def is_ref(v):
    return (isinstance(v, dict) and set(v.keys()) == {'namespace', 'value'}
            and isinstance(v['namespace'], str) and v['namespace'] != ''
            and isinstance(v['value'], str) and v['value'] != '')


def ref_key(r):
    return (r['namespace'], r['value'])


def contains_null(v):
    if v is None:
        return True
    if isinstance(v, dict):
        return any(contains_null(x) for x in v.values())
    if isinstance(v, list):
        return any(contains_null(x) for x in v)
    return False
