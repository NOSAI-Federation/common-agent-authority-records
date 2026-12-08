# Runs the candidate vectors through the reference verifier on this machine's OpenSSL and through implementer 1, which
# validates certificate paths in its own code without OpenSSL, and compares each with the vector's stated key result and
# with the full expected result under section 8.5. Usage: python3 check_candidates14m.py VECTOR_DIR [IMPLEMENTER_1_DIR]
import json, os, sys, glob, subprocess
HERE = os.path.dirname(os.path.abspath(__file__)); S1 = os.path.join(HERE, '..', '..', 's1')
VD = os.path.abspath(sys.argv[1]); I1 = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else None
sys.path.insert(0, S1); os.chdir(S1)
import contextlib, io
with contextlib.redirect_stdout(io.StringIO()): import verifier14 as V
impl = None
if I1:
    sys.path.insert(0, I1)
    with contextlib.redirect_stdout(io.StringIO()): import verifier as impl
def resolve(res, path):
    v = res
    for p in path: v = res['artifacts'][res['inputs'][p[1:]]['artifact']] if isinstance(p, str) and p.startswith('@') else v[p]
    return v
print(subprocess.run(['openssl', 'version'], capture_output=True, text=True).stdout.strip())
bad = 0
for f in sorted(glob.glob(os.path.join(VD, '*.json'))):
    v = json.load(open(f)); kr = v['key_results'][0]
    ref = V.verify(v['documents'], v['context']); rk = resolve(ref, kr['path']); rd = V.compare(ref, v['expected'])
    line = f"{v['vector']}  stated {kr['value']:30} reference {rk:30} {'full result agrees' if not rd else 'FULL RESULT DIFFERS'}"
    ok = rk == kr['value'] and not rd
    if impl:
        try: got = impl.evaluate(v['documents'], v['context']); ik = resolve(got, kr['path']); idf = V.compare(got, v['expected'])
        except Exception as x: ik, idf = f'error {type(x).__name__}', ['error']
        line += f"  implementer 1 {ik:30} {'full result agrees' if not idf else 'FULL RESULT DIFFERS: ' + '; '.join(map(str, idf[:2]))}"
        ok = ok and ik == kr['value'] and not idf
    bad += not ok; print(line)
print(f'{len(glob.glob(os.path.join(VD, "*.json"))) - bad} of {len(glob.glob(os.path.join(VD, "*.json")))} candidate vectors agree everywhere')
sys.exit(1 if bad else 0)
