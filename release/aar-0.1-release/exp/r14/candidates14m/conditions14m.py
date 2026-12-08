# Runs each candidate vector's token through the reference's step 6 with AAR_STEP6_TRACE set, then prints for every OpenSSL
# run its instant, exit status and the error OpenSSL gives, so a refusal can be checked against its intended condition.
# Usage: python3 conditions14m.py VECTOR_DIR TRACE_FILE
import json, os, re, sys, glob, tempfile, io, contextlib
HERE = os.path.dirname(os.path.abspath(__file__)); S1 = os.path.join(HERE, '..', '..', 's1')
VD, TR = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
sys.path.insert(0, S1); os.chdir(S1); open(TR, 'w').close(); os.environ['AAR_STEP6_TRACE'] = TR
with contextlib.redirect_stdout(io.StringIO()): import s2v5
from scenario10 import digest
with tempfile.TemporaryDirectory() as td:
    for f in sorted(glob.glob(os.path.join(VD, '*.json'))):
        v = json.load(open(f)); d = json.loads(v['documents']['x'])
        open(TR, 'a').write(json.dumps({'case': v['vector'], 'form': '-'}) + '\n')
        p = os.path.join(td, v['vector'] + '.tst'); open(p, 'wb').write(bytes.fromhex(d['evidence'][0]['proof']))
        r = s2v5.token_bound(p, digest(d['artifact']).hex(), v['context']['timestamp_policy'])
        print(v['vector'], r['state'], r['reason'] or '', r['detail'].get('why') or '')
case = None
for l in open(TR):
    e = json.loads(l)
    if 'case' in e: case = e['case']; continue
    err = re.findall(r'[Vv]erify error:\s*([^\n]*)', e['stderr'])
    print(f"  {case} at {e['attime']}: exit {e['returncode']}, {err[-1] if err else 'Verification: OK' if 'Verification: OK' in e['stdout'] else 'no error text'}")
