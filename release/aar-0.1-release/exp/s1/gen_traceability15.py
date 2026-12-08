# Round 14n edition of gen_traceability14.py for corpus v15: writes TRACEABILITY-v15.md from reqs14.py and corpus/coverage15.json.
# TRACEABILITY.md, for the pinned corpus v14, and Appendix F are unchanged and still come from gen_traceability14.py.
# Implementer 1's results on the V15 vectors are the author's runs of its code (exp/r15/impl1-v15). Implementer 3 has not run
# them yet: its blind run is the first independent track of round 14n.
import json, sys
from reqs14 import REQS, UNTESTED
cov = json.load(open('corpus/coverage15.json'))
F = ['## Appendix F. Requirement identifiers', '',
     'Stable identifiers for the normative requirements of this draft (' + str(len(REQS)) + ' after the round 14h additions). An identifier never changes meaning. A withdrawn requirement keeps its identifier. Corpus vectors cite these identifiers. TRACEABILITY.md lists, for each, the vectors, the outcome the key results of each vector check, whether an implementer other than the reference agreed on it, and the reason for each requirement without a vector. A requirement with vectors is mapped. Only the outcomes listed there are exercised.', '',
     '| id | section | requirement |', '| --- | --- | --- |']
_ord = lambda r: tuple(int(x) for x in r[1:].split('-'))
F += [f'| {r} | {REQS[r][0]} | {REQS[r][1]} |' for r in sorted(REQS, key=_ord)]
import os, sys as _s
_s.path.insert(0, '.'); import verifier14 as V
IMPL = '../r14/cleanroom-runs/latest-impl1'; IMPL15 = '../r15/impl1-v15'; IMPL3 = '../r14/builder3/results-mapped'
FIRST3 = set(json.load(open('../r14/builder3/opaque-id-map.json')).values()) if os.path.exists('../r14/builder3/opaque-id-map.json') else set()
def one(dirp, vid, name, later=''):
    p = os.path.join(dirp, vid + '.json')
    if not os.path.exists(p): return f'not run by {name}'
    ok = V.agree(json.load(open(p)), json.load(open(f'corpus/v15/{vid}.json'))['expected'])   # schema, form and 8.5 (round 14h, run A3)
    return f'{name} {"agrees" if ok else "differs"}{later}'
def status(vid):
    if vid.startswith('V15-'): return one(IMPL15, vid, 'implementer 1', ' (its code run by the author)') + '<br>implementer 3: pending its blind run'
    return one(IMPL, vid, 'implementer 1') + '<br>' + one(IMPL3, vid, 'implementer 3', '' if vid in FIRST3 else ' (its preserved binary on a later vector, run by the author)')
def fmt(v):
    s_ = json.dumps(v, ensure_ascii=False); return s_ if len(s_) < 70 else s_[:67] + '...'
def _vals(x): return {json.dumps(k['value'], sort_keys=True) for k in json.load(open(f'corpus/v15/{x}.json'))['key_results']}
PAIRS = sum(len(set().union(*[_vals(x) for x in cov[r]])) for r in REQS if cov.get(r))
T = ['# Traceability, BINDING-0.1-draft-10 to corpus v15 (round 14n)', '',
     f'Three measures are kept apart (round 14j). Requirement mapping: {sum(r in cov for r in REQS)} of {len(REQS)} requirements have a vector. Exercised outcomes: {PAIRS} distinct pairs of a requirement and an outcome its vectors check, listed under each requirement below. Implementation coverage: the mutation runs over the reference, in the research archive. None of them alone shows that every branch, combination or outcome of a requirement is exercised.', '',
     f'{sum(r in cov for r in REQS)} of {len(REQS)} requirements have at least one vector. The expected results of all ' + str(len(os.listdir('corpus/v15'))) + ' vectors are the reference\'s output on Linux (OpenSSL 3.0.13) in release r16, checked against key results stated before the reference ran. The 357 carried over from v14 were also reproduced on macOS (OpenSSL 4.1.0) in earlier rounds, and a macOS reproduction of r16 is the job of run A11. The last column says whether each implementer\'s latest output agrees under section 8.5. Implementer 1\'s latest outputs include runs of its code made by the author on vectors written after its submission. Implementer 3\'s results on vectors after its edition come from its preserved binary run by the author and are marked on each row.', '',
     'A requirement listed with vectors is mapped. The outcomes column is what those vectors exercise, which can be less than every outcome the requirement allows.', '']
for r, (sec, txt) in REQS.items():
    v = cov.get(r, [])
    T.append(f'## {r} ({sec})'); T.append(txt); T.append('')
    if not v: T.append(f'No vector: {UNTESTED.get(r, "NO REASON")}'); T.append(''); continue
    T += ['| vector | scenario | outcome checked | evidence |', '| --- | --- | --- | --- |']
    for x in v:
        vv = json.load(open(f'corpus/v15/{x}.json'))
        oc = '<br>'.join(f"{'.'.join(str(p) for p in k['path'])} = {fmt(k['value'])}" for k in vv['key_results'])
        T.append(f"| {x.replace('V14-', '').replace('V15-', 'V15 ')} | {vv['description']} | {oc} | {status(x)} |")
    T.append('')
open('../../TRACEABILITY-v15.md', 'w').write('\n'.join(T) + '\n')
noreason = [r for r in REQS if r not in cov and r not in UNTESTED]
if noreason: print('requirements with neither a vector nor a recorded reason:', ' '.join(noreason)); sys.exit(1)   # round 14h, run A
print(len(REQS), 'requirements,', sum(r in cov for r in REQS), 'with vectors,', PAIRS, 'requirement and outcome pairs')
