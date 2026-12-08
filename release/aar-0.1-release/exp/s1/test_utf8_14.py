# Byte-boundary tests of section 3 stage 1 (round 14h, run C C07). Vectors carry documents as text, so they cannot hold bytes that
# are not UTF-8. These cases feed raw bytes to the reference's byte entry point. Exit status is the number of failing cases.
import json, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verifier14 as V
HERE = os.path.dirname(os.path.abspath(__file__))
vec = json.load(open(os.path.join(HERE, 'corpus', 'v14', 'V14-A01.json')))
good = list(vec['documents'].values())[0].encode('utf-8')
ok_state = V.read(good.decode('utf-8'))[0]
assert ok_state == 'established', ok_state
k = good.index(b'"', good.index(b'"') + 1)     # inside the first member name, so every edit lands in a JSON string
def put(raw): return good[:k] + raw + good[k:]
CASES = [
    ('the well-formed document', good, 'established'),
    ('a leading byte order mark', b'\xef\xbb\xbf' + good, 'failed:MALFORMED_ARTIFACT'),
    ('a truncated two-byte sequence at the end', good + b'\xc3', 'failed:MALFORMED_ARTIFACT'),
    ('a truncated three-byte sequence inside a string', put(b'\xe2\x82'), 'failed:MALFORMED_ARTIFACT'),
    ('an overlong form of "/" (C0 AF)', put(b'\xc0\xaf'), 'failed:MALFORMED_ARTIFACT'),
    ('an overlong three-byte form (E0 80 AF)', put(b'\xe0\x80\xaf'), 'failed:MALFORMED_ARTIFACT'),
    ('an encoded surrogate (ED A0 80)', put(b'\xed\xa0\x80'), 'failed:MALFORMED_ARTIFACT'),
    ('a code point above U+10FFFF (F4 90 80 80)', put(b'\xf4\x90\x80\x80'), 'failed:MALFORMED_ARTIFACT'),
    ('a lone continuation byte', put(b'\x80'), 'failed:MALFORMED_ARTIFACT'),
    ('the byte FF', put(b'\xff'), 'failed:MALFORMED_ARTIFACT'),
    ('text instead of bytes', good.decode('utf-8'), 'failed:MALFORMED_ARTIFACT'),
]
fails = 0
for name, data, want in CASES:
    got = V.read_bytes(data)[0]
    if got != want: fails += 1; print('FAIL', name, got, 'want', want)
print(f'{len(CASES) - fails}/{len(CASES)} byte cases pass'); sys.exit(fails)
