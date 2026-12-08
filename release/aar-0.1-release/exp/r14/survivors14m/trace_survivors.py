# Round 14m, GPT item 7. For each check of s2v5.py that some test input fires and whose removal alone changes no suite
# result, finds what decides those inputs without it. In a copy of exp/s1 the check is replaced by a marker that records
# that it would have refused, every other refusal records its line, and each outermost call of token_bound or
# validate_policy, or of a parser function the negative controls call directly (tlv, children, der_oid, gen_time_ns,
# parse_accuracy), writes its sequence and its result. The suites are the mutation suites of mutate14.py.
# The copy is made outside the release tree, so AAR_SCHEMAS points the schema checks at the release's schemas/ folder, as
# mutate14.py does. Every suite must exit 0 and print its summary, or the run stops, because a suite that fails early would
# reach fewer inputs and record fewer calls (run A10 found both gaps in the first version).
import json, os, re, shutil, subprocess, sys, tempfile
SRC = os.path.abspath(sys.argv[1]); OUT = sys.argv[2]; LINES = [int(x) for x in sys.argv[3].split(',')]
os.environ.setdefault('AAR_SCHEMAS', os.path.join(SRC, '..', '..', 'schemas'))
if not os.path.isfile(os.path.join(os.environ['AAR_SCHEMAS'], 'result.schema.json')): sys.exit(f'no result schema under {os.environ["AAR_SCHEMAS"]}')
src = open(os.path.join(SRC, 's2v5.py')).read().split('\n')
WANT = {'run_corpus14.py': r'^357/357 vectors agree', 'neg_s2v5.py': r'^116/116 negative controls pass$', 'run_s2v5.py': r"upper_bound': '2026-12-05T23:30:11Z",
        'schema10_cases.py': r'^112/112 schema cases pass$', 'run10.py': None, 'expect10.py': r'^20/20 expected lines present'}
def suites(d):
    for cmd, want in WANT.items():
        r = subprocess.run(['python3', cmd], cwd=d, capture_output=True, text=True, timeout=900)
        if r.returncode or (want and not re.search(want, r.stdout, re.M)) or re.search(r'(^| )skip(ped)?( |$|:)', r.stdout, re.I | re.M):
            raise SystemExit(f'{cmd} in {d} failed (exit {r.returncode}): {(r.stdout + r.stderr)[-400:]}')
def one(x):
    d = tempfile.mkdtemp(prefix='surv-'); shutil.rmtree(d); shutil.copytree(SRC, d, ignore=shutil.ignore_patterns('__pycache__'))
    log = os.path.join(d, 'seq.jsonl'); L = src[:]
    for i, l in enumerate(L):
        m = re.search(r'\braise (\w+\(.*\))(\s*#[^)]*)?$', l)
        if not m: continue
        if i + 1 == x: L[i] = l[:m.start()] + f'_REC.append(-{x})' + (m.group(2) or '')
        else: L[i] = l[:m.start()] + f'raise _F({i + 1}, {m.group(1)})' + (m.group(2) or '')
    k = [i for i, l in enumerate(L) if l.startswith('import ')][0]
    L.insert(k + 1, f"_REC = []\n_DEPTH = [0]\ndef _F(n, v):\n    _REC.append(n); return v")
    L.append(f'''
def _wrap(fn):
    def w(*a, **kw):
        if _DEPTH[0] == 0: _REC.clear()
        _DEPTH[0] += 1; r = None; err = None
        try: r = fn(*a, **kw); return r
        except Exception as e: err = type(e).__name__ + ': ' + str(e)[:120]; raise
        finally:
            _DEPTH[0] -= 1
            if _DEPTH[0] == 0 and -{x} in _REC:
                out = [r.get('state'), r.get('reason'), r.get('detail', {{}}).get('why')] if isinstance(r, dict) else None
                open({log!r}, 'a').write(json.dumps({{'fn': fn.__name__, 'seq': list(_REC), 'result': out, 'raised': err}}) + '\\n')
    return w
for _n in ("token_bound", "validate_policy", "tlv", "children", "der_oid", "gen_time_ns", "parse_accuracy"): globals()[_n] = _wrap(globals()[_n])
''')
    open(os.path.join(d, 's2v5.py'), 'w').write('\n'.join(L)); suites(d)
    recs = [json.loads(l) for l in open(log)] if os.path.exists(log) else []
    shutil.rmtree(d)
    return x, recs
from concurrent.futures import ThreadPoolExecutor
with ThreadPoolExecutor(2) as ex:
    for x, recs in ex.map(one, LINES):
        json.dump({'line': x, 'source': src[x - 1].strip(), 'calls': recs}, open(os.path.join(OUT, f'line{x}.json'), 'w'), indent=0)
        print(x, len(recs), flush=True)
