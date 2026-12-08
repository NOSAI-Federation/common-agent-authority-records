# Round 14n checks outside the corpus, run by run_all.sh.
#
# Part 1, direct implementation controls. The round 14m survivor analysis found five reached checks of s2v5.py whose removal
# leaves only the generic exception handler, which still maps the input to the right code, so no suite noticed the loss.
# Each check now raises a stable diagnostic identifier (s2v5._diag). For each one this test calls the function that holds it
# with an input that breaks only that rule and requires that identifier. It then loads a copy of s2v5.py with that one check
# disabled, in the way mutate14.py and probe_unreached14m.py do, and requires that the identifier is no longer raised, so the
# removal of the check is detected. The identifiers are internal and never part of a result. The human-readable message is
# not checked.
#
# Part 2, trace commitments (trace14.record and trace14.recheck). A trace written by a real reference run is kept with its
# commitments record. The recheck must give the recorded verdict, and must report the trace incomplete after a line is
# replaced, removed or reordered, or after the record's digest is edited.
import base64, contextlib, copy, io, json, os, re, shutil, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__)); os.chdir(HERE); sys.path.insert(0, HERE)
with contextlib.redirect_stdout(io.StringIO()): import s2v5, trace14
SRC = open(os.path.join(HERE, 's2v5.py')).read().split('\n')

def module(disabled=None):
    L = SRC[:]
    if disabled:
        m = re.search(r'\braise (\w+\(.*\))(\s*#[^)]*)?$', L[disabled - 1]); assert m, disabled
        L[disabled - 1] = L[disabled - 1][:m.start()] + 'pass' + (m.group(2) or '')
    mod = types.ModuleType('s2v5_copy'); mod.__file__ = os.path.join(HERE, 's2v5.py')
    exec(compile('\n'.join(L), mod.__file__, 'exec'), mod.__dict__); return mod

def diag_of(fn):
    try: fn()
    except Exception as x: return getattr(x, 'diag', None)
    return None

V = json.load(open(os.path.join(HERE, 'corpus', 'v14', 'V14-TP01.json')))
POL = V['context']['timestamp_policy']
TOK = bytes.fromhex(json.loads(V['documents'][list(V['documents'])[0]])['evidence'][0]['proof'])
def tok_with_noncert(mod):
    """the V14-TP01 token with its first embedded certificate replaced by SEQUENCE { INTEGER 1 }: DER, not X.509"""
    def node(b, k):
        t, cs, ce = mod.tlv(b, k)
        if t in (0x30, 0x31, 0xa0) or (t & 0x20 and t != 0xa1):
            kids = []; j = cs
            while j < ce: kids.append(node(b, j)); j = mod.tlv(b, j)[2]
            return [t, kids]
        return [t, b[cs:ce]]
    import pki14 as P
    def ser(n): t, v = n; return P.der(t, v if isinstance(v, bytes) else b''.join(ser(c) for c in v))
    tr = node(TOK, 0); f = tr[1][1][1][0][1]
    certs = [x for x in f if x[0] == 0xa0][0]
    certs[1][0] = [0x30, [[0x02, b'\x01']]]
    return ser(tr)

bad_policy_time = copy.deepcopy(POL); bad_policy_time['entries'][0]['compromised_at'] = 'not a time'
CASES = [  # (line, identifier, call on a module)
    (94, 'S2V5-094-OID-EMPTY', lambda m: m.der_oid(b'')),
    (268, 'S2V5-268-EMBEDDED-CERT-NOT-X509', lambda m: m.parse_token_envelope(tok_with_noncert(m))),
    (371, 'S2V5-371-CERT-NOT-BASE64', lambda m: m.der_cert('not base64!')),
    (398, 'S2V5-398-POLICY-KEYS', lambda m: m.validate_policy({'policy_id': 'p', 'version': '1'})),
    (411, 'S2V5-411-COMPROMISED-AT', lambda m: m.validate_policy(bad_policy_time)),
]
n = ok = 0
base = module()
for line, ident, call in CASES:
    n += 1; got = diag_of(lambda: call(base))
    if got == ident: ok += 1
    else: print(f'FAIL line {line}: expected {ident}, got {got}')
    n += 1; got2 = diag_of(lambda: call(module(disabled=line)))
    if got2 != ident: ok += 1
    else: print(f'FAIL line {line}: the check was disabled and {ident} was still raised')

# Part 2. A real reference run on two corpus vectors writes a trace, then its commitments are recorded and rechecked.
with contextlib.redirect_stdout(io.StringIO()): import verifier14
with tempfile.TemporaryDirectory() as td:
    tr = os.path.join(td, 'trace.jsonl')
    os.environ['AAR_STEP6_TRACE'] = tr
    try:
        start = dict(s2v5.STEP6_TRACE); start_digest = s2v5.STEP6_TRACE['digest'].copy()
        for vid in ('V14-TP01', 'V14-B10'):
            v = json.load(open(os.path.join(HERE, 'corpus', 'v14', vid + '.json')))
            with contextlib.redirect_stdout(io.StringIO()): verifier14.verify(v['documents'], v['context'])
    finally:
        del os.environ['AAR_STEP6_TRACE']
    runs = trace14.runs_of(s2v5.STEP6_TRACE)
    if start['written']: runs = None   # the process traced before this test, so its counts cover more than this file
    if runs is None: print('trace part skipped: this process had traced before');
    else:
        line = trace14.record(tr, 0, runs)
        checks = [('the recorded trace rechecks to its recorded verdict, which is complete', lambda: trace14.recheck(tr)[0] == trace14.recheck(tr)[1] and 'complete,' in trace14.recheck(tr)[1])]
        raw = open(tr, 'rb').read().split(b'\n')[:-1]
        def tampered(lines, edit_record=None):
            d = tempfile.mkdtemp(dir=td); p = os.path.join(d, 'trace.jsonl')
            open(p, 'wb').write(b''.join(l + b'\n' for l in lines))
            c = json.load(open(tr + '.commitments.json'))
            if edit_record: edit_record(c)
            json.dump(c, open(p + '.commitments.json', 'w'))
            now, then = trace14.recheck(p); return now != then and 'INCOMPLETE' in now
        checks += [
            ('a line replaced by a copy of another is caught', lambda: len(raw) > 1 and tampered([raw[0]] + [raw[0]] + raw[2:])),
            ('a removed line is caught', lambda: tampered(raw[:-1])),
            ('reordered lines are caught', lambda: len(raw) > 1 and tampered(raw[::-1]) if raw[0] != raw[-1] else True),
            ('an edited digest in the record is caught', lambda: tampered(raw, lambda c: c['runs'].__setitem__('digest', '0' * 64))),
            ('the command line form reports the recorded verdict', lambda: os.system(f'"{sys.executable}" trace14.py --recheck "{tr}" > /dev/null') == 0),
        ]
        for what, f in checks:
            n += 1
            try: good = bool(f())
            except Exception as x: good = False; what += f' ({type(x).__name__}: {x})'
            ok += good
            if not good: print('FAIL ' + what)
print(f'{ok} PASS of {n} round 14n checks')
sys.exit(0 if ok == n else 1)
