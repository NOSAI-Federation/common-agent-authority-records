# Coverage measurement by mutation, round 14n edition of mutate14.py: the same method, run against corpus v15 and test_r15.py
# (the direct controls of the five checks the generic handler follows), so a campaign on the final source covers the revised
# corpus. mutate14.py stays as it was, for the earlier campaigns and their corpus v14 scope. Coverage measurement (round 14f). For each refusal in s2v5.py (raise ...) and each guarded early return in
# scenario10.py (if ...: return ...), makes a copy of this folder with that one check disabled and runs the suites that judge
# behavior. A check whose removal changes no suite result is a survivor. A survivor is a coverage gap only when no test input
# ever reaches it: run with --fired to list which checks any input triggers. Usage: python3 mutate15.py [s2v5|scenario10] [--fired]
import re, os, sys, shutil, subprocess, json, tempfile
from concurrent.futures import ThreadPoolExecutor
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault('AAR_SCHEMAS', os.path.join(HERE, '..', '..', 'schemas'))   # copies made below are outside the package tree
which = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith('--') else 's2v5'
FILE = f'{which}.py'
PAT = r'\braise \w' if which == 's2v5' else r'^\s*if .+: return '
lines = open(os.path.join(HERE, FILE)).read().split('\n')
targets = [i for i, l in enumerate(lines) if re.search(PAT, l)]
def suites(d):
    out = {}
    for name, cmd in (('corpus', ['run_corpus14.py', 'corpus/v15']), ('neg', ['neg_s2v5.py']), ('real', ['run_s2v5.py']), ('schema', ['schema10_cases.py']), ('r15', ['test_r15.py'])):
        try: r = subprocess.run(['python3'] + cmd, cwd=d, capture_output=True, text=True, timeout=600); out[name] = r.stdout; out[name + '_rc'] = r.returncode
        except subprocess.TimeoutExpired: out[name] = 'timeout'; out[name + '_rc'] = -1
    subprocess.run(['python3', 'run10.py'], cwd=d, capture_output=True, timeout=600)
    r = subprocess.run(['python3', 'expect10.py'], cwd=d, capture_output=True, text=True, timeout=600); out['expect'] = r.stdout; out['expect_rc'] = r.returncode
    return out
def summary(o):
    return (re.findall(r'\d+/\d+ vectors agree', o['corpus']), re.findall(r'\d+/\d+ negative controls pass', o['neg']), o['real'].count("upper_bound': '2026-12-05T23:30:11Z"),
            re.findall(r'\d+/\d+ schema cases pass', o['schema']), re.findall(r'\d+/\d+ expected lines present', o['expect']), re.findall(r'\d+ PASS of \d+ round 14n checks', o['r15']))
def copy():
    d = tempfile.mkdtemp(prefix='mut-'); shutil.rmtree(d); shutil.copytree(HERE, d, ignore=shutil.ignore_patterns('__pycache__')); return d
if '--fired' in sys.argv:
    d = copy(); log = os.path.join(d, 'fired.txt'); L = lines[:]
    for i in targets:
        if which == 's2v5':
            m = re.search(r'\braise (\w+\(.*\))(\s*#[^)]*)?$', L[i])
            if m: L[i] = L[i][:m.start()] + f'raise _F({i + 1}, {m.group(1)})' + (m.group(2) or '')
        else:
            m = re.match(r'^(\s*if .+?: )return (.*?)(\s*#.*)?$', L[i])
            if m: L[i] = f'{m.group(1)}return _F({i + 1}, ({m.group(2)}))' + (m.group(3) or '')
    k = [i for i, l in enumerate(L) if l.startswith('import ')][0]
    L.insert(k + 1, f"def _F(n, v):\n    open({log!r}, 'a').write(f'{{n}}\\n'); return v")
    open(os.path.join(d, FILE), 'w').write('\n'.join(L)); suites(d)
    fired = sorted({int(x) for x in open(log).read().split()}) if os.path.exists(log) else []
    print(json.dumps({'file': FILE, 'checks': len(targets), 'fired': fired})); shutil.rmtree(d); sys.exit(0)
b0 = suites(HERE); base = summary(b0)
# Round 14h (run C, R2-04): a mutant counts as a survivor only against a baseline in which every suite exits 0 and reports full
# success. Otherwise the run stops, because a failing baseline would make mutants look like survivors.
nv = len([f for f in os.listdir(os.path.join(HERE, 'corpus', 'v15')) if f.endswith('.json')])
ok = all(b0[k + '_rc'] == 0 for k in ('corpus', 'neg', 'real', 'schema', 'expect', 'r15')) and base[0] == [f'{nv}/{nv} vectors agree'] \
     and base[1] and base[1][0].split()[0].split('/')[0] == base[1][0].split()[0].split('/')[1] and base[2] == 9 and base[5] == ['16 PASS of 16 round 14n checks']
print('baseline', 'passes every suite' if ok else 'FAILS', base)
if not ok: sys.exit(2)
def one(i):
    d = copy(); L = lines[:]
    L[i] = re.sub(r'\braise \w[^#]*', 'pass ', L[i]) if which == 's2v5' else re.sub(r'^(\s*)if (.+?): return ', r'\1if False: return ', L[i], count=1)
    open(os.path.join(d, FILE), 'w').write('\n'.join(L)); s = summary(suites(d)); shutil.rmtree(d)
    return i + 1, lines[i].strip()[:120], s != base
with ThreadPoolExecutor(os.cpu_count() or 2) as ex: res = list(ex.map(one, targets))
surv = [r for r in res if not r[2]]
print(f'{FILE}: {len(res)} checks, {len(surv)} survivors')
for r in surv: print(f'  line {r[0]}: {r[1]}')
