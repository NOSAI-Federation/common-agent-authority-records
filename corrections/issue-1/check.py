# Issue 1: an evidence entry whose `type` is the empty string.
# Applies the one-line correction to a temporary copy of the r16 reference verifier (the release folder is not
# touched, release/VERIFY.md), then checks:
#   0. the vector is packaged as schemas/vector.schema.json requires;
#   1. the r16 reference, unchanged, gives failed:TIME_EVIDENCE_INVALID for the vector (the reported difference);
#   2. the corrected reference gives every key result of the vector, the whole expected result, and a result that
#      passes result_problems;
#   3. the corrected reference still agrees with all 398 vectors of corpus v15 (run_corpus14.py, unchanged).
# Usage: python3 corrections/issue-1/check.py [--write]   (--write rebuilds V16-I01.json)
# Needs exp/s1/requirements.txt. Exit status 1 on any disagreement.
import hashlib, json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
S1 = os.path.normpath(os.path.join(HERE, '..', '..', 'release', 'aar-0.1-release', 'exp', 's1'))
VEC = os.path.join(HERE, 'V16-I01.json')
R16_SHA256 = 'b61e7ecf34d37949b31c20198f230859e5e30d996c8b884f03e29393952401e1'   # exp/s1/verifier14.py in r16
OLD = "not isinstance(entry['type'], str) or not entry['type'] \\\n"
NEW = "not isinstance(entry['type'], str) \\\n"
UNSUPPORTED = 'unresolved:UNSUPPORTED_EVIDENCE_MECHANISM'
# Key results, written from the text (section 3 stage 3, section 10 first paragraph) before any verifier runs.
KEYS = [(['@a1', 'integrity'], 'established'),
        (['@a1', 'evidence', 0, 'state'], UNSUPPORTED),
        (['@a1', 'existence', 'state'], UNSUPPORTED)]

def fail(msg): print('FAIL', msg); sys.exit(1)
def resolve(res, path):   # build_corpus15.py
    v = res
    for p in path: v = res['artifacts'][res['inputs'][p[1:]]['artifact']] if isinstance(p, str) and p.startswith('@') else v[p]
    return v
RUN = ("import sys, json, io, contextlib\n"
       "v = json.load(sys.stdin)\n"
       "with contextlib.redirect_stdout(io.StringIO()):\n"
       "    import verifier14 as V\n"
       "    res = V.verify(v['documents'], v['context'])\n"
       "    out = {'result': res, 'binding': V.BINDING, 'problems': V.result_problems(res),\n"
       "           'diffs': V.compare(res, v['expected']) if 'expected' in v else []}\n"
       "json.dump(out, sys.stdout)\n")
def run(folder, vector):   # the verifier's modules read files relative to exp/s1, so each run is a process started there
    p = subprocess.run([sys.executable, '-c', RUN], cwd=folder, input=json.dumps(vector), capture_output=True, text=True)
    if p.returncode != 0: fail('verifier run in ' + folder + ': ' + p.stderr[-400:])
    return json.loads(p.stdout)

src = open(os.path.join(S1, 'verifier14.py'), encoding='utf-8').read()
if hashlib.sha256(src.encode('utf-8')).hexdigest() != R16_SHA256: fail('exp/s1/verifier14.py is not the r16 file this correction was written against')
if src.count(OLD) != 1: fail('the line to correct was not found exactly once')

tmp = tempfile.mkdtemp(prefix='caar-issue1-')
try:
    fixed_dir = os.path.join(tmp, 'exp', 's1')          # same position relative to schemas/ as in the release
    shutil.copytree(S1, fixed_dir, ignore=shutil.ignore_patterns('__pycache__'))
    shutil.copytree(os.path.join(S1, '..', '..', 'schemas'), os.path.join(tmp, 'schemas'))
    with open(os.path.join(fixed_dir, 'verifier14.py'), 'w', encoding='utf-8') as f: f.write(src.replace(OLD, NEW))

    if '--write' in sys.argv:
        base = json.load(open(os.path.join(S1, 'corpus', 'v15', 'V14-A01.json'), encoding='utf-8'))
        doc = json.loads(base['documents']['a1'])
        doc['evidence'] = [{'type': '', 'proof': 'abcd'}]      # the signed artifact is not changed
        documents = {'a1': json.dumps(doc, ensure_ascii=False)}
        built = run(fixed_dir, {'documents': documents, 'context': base['context']}); res = built['result']
        if built['problems']: fail(f"result form problems {built['problems']}")
        for path, want in KEYS:
            if resolve(res, path) != want: fail(f'corrected reference gives {resolve(res, path)!r} at {path}, the text gives {want!r}')
        v = {'vector': 'V16-I01', 'binding': built['binding'],
             'description': 'an evidence entry whose type is the empty string is an unsupported mechanism, not an invalid entry',
             'requirements': ['R10-01', 'R3-07', 'R10-15'], 'documents': documents, 'context': base['context'],
             'key_results': [{'path': p, 'value': w} for p, w in KEYS], 'expected': res}
        with open(VEC, 'w', encoding='utf-8') as f: json.dump(v, f, ensure_ascii=False, indent=1); f.write('\n')
        print('wrote', os.path.relpath(VEC))

    v = json.load(open(VEC, encoding='utf-8'))
    import glob, jsonschema
    from referencing import Registry, Resource
    reg = Registry()
    for f in glob.glob(os.path.join(S1, '..', '..', 'schemas', '*.json')):
        sch = json.load(open(f, encoding='utf-8')); reg = reg.with_resource(sch['$id'], Resource.from_contents(sch))
        if f.endswith('vector.schema.json'): vsch = sch
    errs = [e.message[:160] for e in jsonschema.Draft202012Validator(vsch, registry=reg).iter_errors(v)]
    if errs: fail(f'the vector does not pass schemas/vector.schema.json: {errs}')
    print('0. the vector passes schemas/vector.schema.json')
    before = run(S1, v)['result']; got = run(fixed_dir, v); after = got['result']
    b = resolve(before, ['@a1', 'evidence', 0, 'state'])
    if b != 'failed:TIME_EVIDENCE_INVALID': fail(f'the r16 reference gives {b!r}; the reported difference is not present')
    print('1. r16 reference, unchanged:', b, '|', resolve(before, ['@a1', 'existence', 'state']))
    for k in v['key_results']:
        if resolve(after, k['path']) != k['value']: fail(f"key result {k['path']}: {resolve(after, k['path'])!r}")
    if got['diffs'] or got['problems']: fail(f"corrected reference against the vector: {got['diffs'] + got['problems']}")
    print('2. corrected reference:', resolve(after, ['@a1', 'evidence', 0, 'state']), '|', resolve(after, ['@a1', 'existence', 'state']), '| vector agrees')
    out = subprocess.run([sys.executable, 'run_corpus14.py', os.path.join('corpus', 'v15')], cwd=fixed_dir, capture_output=True, text=True)
    line = next((l for l in out.stdout.splitlines() if 'vectors agree' in l), '')
    if out.returncode != 0 or not line.startswith('398/398 '): fail('corpus v15 on the corrected reference: ' + (line or out.stderr[-400:]))
    print('3. corpus v15 on the corrected reference:', line)
    print('PASS')
finally:
    shutil.rmtree(tmp, ignore_errors=True)
