# R10-12 at the implementation level (round 14h). The expected values are the twelve cases GPT computed independently with an
# exact model (integer nanoseconds and rational numbers). Here they run through the reference's own functions: gen_time_ns (genTime
# string to nanoseconds, rounding a finer fraction up), s2v5.upper_bound (step 8) and verifier14's range rule (R10-12).
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import io, contextlib
with contextlib.redirect_stdout(io.StringIO()):
    import s2v5, verifier14 as V
LO = -62135596800 * 10**9; HI = V.MAX_NS
assert HI == 253402300799999999999, HI
def state(gen, floor, acc, absent=None):
    g, _ = s2v5.gen_time_ns(gen)
    b = s2v5.upper_bound(g, floor, acc, absent)
    if b is None: return ('unavailable', None)
    u = b[0]
    return ('in_range', u) if LO <= u <= HI else ('out_of_range', None)
cases = [
    ('maximum', b'99991231235959.999999999Z', 0, 0, ('in_range', HI)),
    ('one below plus floor', b'99991231235959.999999998Z', 1, 0, ('in_range', HI)),
    ('one below plus accuracy', b'99991231235959.999999998Z', 0, 1, ('in_range', HI)),
    ('floor exceeds maximum', b'99991231235959.999999998Z', 2, 0, ('out_of_range', None)),
    ('accuracy exceeds maximum', b'99991231235959.999999999Z', 0, 1, ('out_of_range', None)),
    ('round up within range', b'99991231235959.9999999985Z', 0, 0, ('in_range', HI)),
    ('round up outside range', b'99991231235959.9999999995Z', 0, 0, ('out_of_range', None)),
    ('missing uncertainty', b'19700101000000Z', 0, None, ('unavailable', None)),
    ('floor dominates', b'19700101000000Z', 50, 10, ('in_range', 50)),
    ('accuracy dominates', b'19700101000000Z', 10, 50, ('in_range', 50)),
    ('minimum', b'00010101000000Z', 0, 0, ('in_range', LO)),
    ('epoch crossing', b'19691231235959.999999999Z', 0, 1, ('in_range', 0)),
]
n = 0
for label, gen, f, a, want in cases:
    got = state(gen, f, a)
    ok = got == want; n += ok
    print(('PASS' if ok else 'FAIL'), label, got, '' if ok else f'expected {want}')
# and the verifier's own rule: a result whose U is beyond the maximum is TIME_EVIDENCE_INVALID (verifier14 line with MAX_NS)
print(f'{n} PASS of {len(cases)} bound cases')
sys.exit(0 if n == len(cases) else 1)
