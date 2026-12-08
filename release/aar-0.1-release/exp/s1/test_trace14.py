# Checks of step 6 trace handling, research evidence only (round 14m, GPT item 3, run A10).
# Part 1, verification independence: a real freetsa.org token, checked under its own anchor (accepted) and under an
# unrelated anchor (refused at step 6), gives the same two results with no trace, with a trace, with a trace whose folder
# does not exist, and with a trace path that cannot be appended to. The reference counts every entry it could not write.
# Part 2, trace completeness: trace14.report says complete only when the file holds exactly the lines its writers recorded,
# well formed and in order, and says INCOMPLETE for each alteration run A10 tried and for the earlier cases.
import hashlib, json, os, sys, tempfile, base64, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); os.chdir(os.path.dirname(os.path.abspath(__file__)))
import s2v5 as S, trace14 as T

def b64der(p): return base64.b64encode(subprocess.run(['openssl', 'x509', '-in', p, '-outform', 'DER'], capture_output=True).stdout).decode()
POLICY = {'policy_id': 'trace-check', 'version': '1', 'entries': [{'signer_certificate': b64der('tsa/tsa.crt'), 'trust_anchors': [b64der('tsa/cacert.pem')],
          'policy_oid': '1.2.3.4.1', 'floor_ns': 60 * S.NS, 'absent_accuracy_ns': 60 * S.NS, 'compromised_at': None}]}
from scenario6 import digest
A = json.load(open('s2_artifacts.json'))
def other_anchor(td):   # a self-signed certificate that is not in the token's chain, so step 6 refuses the token under it
    k, c = os.path.join(td, 'other.key'), os.path.join(td, 'other.pem')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=other anchor',
                    '-days', '2', '-keyout', k, '-out', c], capture_output=True, check=True)
    return dict(POLICY, policy_id='trace-check-other', entries=[dict(POLICY['entries'][0], trust_anchors=[b64der(c)])])
checks = []
def check(name, good): checks.append((name, bool(good)))
complete = lambda line: line.startswith('step 6 trace: complete, ')
incomplete = lambda line: line.startswith('step 6 trace: INCOMPLETE, ')

def run_all(trace):
    """Both tokens in one pass, with the reference's trace record reset first so it covers this pass only."""
    S.STEP6_TRACE.update(written=0, not_written=0, digest=hashlib.sha256())
    if trace is None: os.environ.pop('AAR_STEP6_TRACE', None)
    else: os.environ['AAR_STEP6_TRACE'] = trace
    out = [S.token_bound('tsa2/a2.tst', digest(A['a2']).hex(), pol) for pol in (POLICY, OTHER)]
    os.environ.pop('AAR_STEP6_TRACE', None)
    return out, T.runs_of(S.STEP6_TRACE)

with tempfile.TemporaryDirectory() as td:
    OTHER = other_anchor(td)
    plain, k0 = run_all(None)
    check('the token is accepted under its own anchor and refused at step 6 under another',
          [(r['state'], r['reason']) for r in plain] == [('established', None), ('failed', 'TIME_EVIDENCE_INVALID')])
    check('no trace, nothing counted', (k0['written'], k0['not_written']) == (0, 0))
    good = os.path.join(td, 'good.jsonl')
    traced, k1 = run_all(good)
    check('a trace leaves both results unchanged', traced == plain)
    check('every step 6 run of the traced pass was written', k1['written'] > 0 and k1['not_written'] == 0)
    check('the written trace is complete', complete(T.report(good, 0, k1)))
    missing = os.path.join(td, 'no-such-folder', 't.jsonl')
    r2, k2 = run_all(missing)
    check('a trace in a missing folder leaves both results unchanged', r2 == plain)
    check('a trace in a missing folder counts every run as not written', k2['written'] == 0 and k2['not_written'] == k1['written'])
    check('a trace in a missing folder is reported incomplete', incomplete(T.report(missing, 0, k2)))
    blocked = os.path.join(td, 'a-folder.jsonl'); os.mkdir(blocked)   # exists but cannot be opened for appending, even by a superuser
    r3, k3 = run_all(blocked)
    check('a path that cannot be appended to leaves both results unchanged', r3 == plain)
    check('a path that cannot be appended to is counted and reported incomplete', k3['not_written'] == k1['written'] and incomplete(T.report(blocked, 0, k3)))

    # Part 2. write() plays both writers on a sequence of entries and returns the file with what the writers recorded.
    def write(name, entries):
        p = os.path.join(td, name); runs = {'written': 0, 'not_written': 0, 'digest': hashlib.sha256()}
        marks = {'written': 0, 'not_written': 0, 'digest': hashlib.sha256(), 'positions': []}
        with open(p, 'wb') as f:
            for e in entries:
                line = (json.dumps(e) + '\n').encode(); f.write(line)
                if 'case' in e: marks['written'] += 1; marks['digest'].update(line); marks['positions'].append(runs['written'])
                else: runs['written'] += 1; runs['digest'].update(line)
        return p, dict(runs, digest=runs['digest'].hexdigest()), dict(marks, digest=marks['digest'].hexdigest())
    def run(i, rc=1, out='Verification: FAILED\n'): return {'attime': 1796536800 + i, 'argv': ['openssl', 'ts', '-verify', f'case{i}'], 'returncode': rc, 'stdout': out, 'stderr': ''}
    ok = lambda i: run(i, 0, 'Verification: OK\n')
    mark = lambda c: {'case': c, 'form': 'whole'}
    ENTRIES = [mark('a'), ok(1), run(2), mark('b'), ok(3), mark('c'), run(4), run(5)]
    p, R, M = write('real.jsonl', ENTRIES)
    lines = open(p, 'rb').read().split(b'\n')[:-1]
    def altered(name, new_lines, raw=None):
        q = os.path.join(td, name); open(q, 'wb').write(raw if raw is not None else b''.join(l + b'\n' for l in new_lines)); return q
    check('the unaltered trace is complete', T.report(p, 0, R, M) == 'step 6 trace: complete, 5 OpenSSL runs (2 exit 0, 3 nonzero, 0 exit and message disagreements), 3 case markers')
    check('an unwritten run entry is incomplete', incomplete(T.report(p, 0, dict(R, not_written=1), M)))
    check('an unwritten marker is incomplete', incomplete(T.report(p, 0, R, dict(M, not_written=1))))
    check('a file not created is incomplete', incomplete(T.report(p, 0, R, M, created=False)))
    check('a run line deleted is incomplete', incomplete(T.report(altered('del', lines[:2] + lines[3:]), 0, R, M)))
    check('a run line duplicated is incomplete', incomplete(T.report(altered('dup', lines + [lines[1]]), 0, R, M)))
    check('a run line deleted and replaced by a copy of another is incomplete (A10)', incomplete(T.report(altered('swap', lines[:2] + [lines[1]] + lines[3:]), 0, R, M)))
    check('every line reversed is incomplete (A10)', incomplete(T.report(altered('rev', lines[::-1]), 0, R, M)))
    check('two run lines exchanged is incomplete', incomplete(T.report(altered('xchg', lines[:1] + [lines[2], lines[1]] + lines[3:]), 0, R, M)))
    check('a marker moved among other runs is incomplete', incomplete(T.report(altered('move', [lines[0], lines[1], lines[3], lines[2]] + lines[4:]), 0, R, M)))
    check('a blank line is incomplete (A10)', incomplete(T.report(altered('blank', lines + [b'']), 0, R, M)))
    check('a last line cut short is incomplete', incomplete(T.report(altered('cut', None, b''.join(l + b'\n' for l in lines)[:-15]), 0, R, M)))
    check('the last newline missing is incomplete', incomplete(T.report(altered('nonl', None, b'\n'.join(lines)), 0, R, M)))
    check('a line that is not JSON is incomplete', incomplete(T.report(altered('notjson', lines + [b'not json']), 0, R, M)))
    def edit(i, **kw): e = json.loads(lines[i]); e.update(kw); return json.dumps(e).encode()
    check('attime and argv null, stderr an object, is malformed (A10)', T.read(altered('types', lines[:1] + [edit(1, attime=None, argv=None, stderr={})] + lines[2:]))['malformed'] == 1)
    check('returncode false is malformed (A10)', T.read(altered('bool', lines[:1] + [edit(1, returncode=False)] + lines[2:]))['malformed'] == 1)
    check('an empty argv is malformed', T.read(altered('argv0', lines[:1] + [edit(1, argv=[])] + lines[2:]))['malformed'] == 1)
    check('an unknown key is malformed', T.read(altered('extra', lines[:1] + [edit(1, extra=1)] + lines[2:]))['malformed'] == 1)
    check('a marker with case null and form a list is malformed (A10)', T.read(altered('mtypes', [edit(0, case=None, form=[])] + lines[1:]))['malformed'] == 1)
    check('a run with another time and command, well typed, is incomplete (A10)', incomplete(T.report(altered('edit', lines[:1] + [edit(1, attime=0, argv=['invented'])] + lines[2:]), 0, R, M)))
    check('stdout changed with exit 0 is incomplete and the disagreement counted (A10)',
          incomplete(T.report(q := altered('stdout', lines[:1] + [edit(1, stdout='Verification: FAILED\n')] + lines[2:]), 0, R, M)) and T.read(q)['disagree'] == 1)
    check('markers from another writer are incomplete for the corpus runner', incomplete(T.report(p, 0, R)))
    p2, R2, M2 = write('disagree.jsonl', [run(1, 0, 'x Verification: OK\n'), run(2, 1, 'Verification: OK\n'), ok(3)])
    check('exit and message disagreements written by the writer are counted and the trace stays complete',
          complete(line := T.report(p2, 0, R2)) and '2 exit and message disagreements' in line)
    q = os.path.join(td, 'offset.jsonl'); open(q, 'w').write(json.dumps(ok(9)) + '\n'); start = os.path.getsize(q)
    open(q, 'a').write(json.dumps(run(1)) + '\n')
    check('only lines after the start offset are checked', complete(T.report(q, start, {'written': 1, 'not_written': 0, 'digest': hashlib.sha256((json.dumps(run(1)) + '\n').encode()).hexdigest()})))
    check('nothing written and no file is complete', complete(T.report(os.path.join(td, 'never'), 0, {'written': 0, 'not_written': 0, 'digest': hashlib.sha256().hexdigest()})))

for name, good in checks: print(('PASS ' if good else 'FAIL ') + name)
bad = sum(not g for _, g in checks)
print(f'{len(checks) - bad} PASS of {len(checks)} trace checks')
sys.exit(1 if bad else 0)
