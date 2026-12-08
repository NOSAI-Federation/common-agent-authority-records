# Generates Appendix F (requirement identifiers) for the draft and TRACEABILITY.md (requirement to vectors) from reqs14.py and
# corpus/coverage14.json, so the identifiers, the spec appendix and the coverage matrix cannot drift apart.
import json, sys
from reqs14 import REQS, UNTESTED
cov = json.load(open('corpus/coverage14.json'))
F = ['## Appendix F. Requirement identifiers', '',
     'Stable identifiers for the normative requirements of this draft (' + str(len(REQS)) + ' after the round 14h additions). An identifier never changes meaning. A withdrawn requirement keeps its identifier. Corpus vectors cite these identifiers. TRACEABILITY.md lists, for each, the vectors, the outcome the key results of each vector check, whether an implementer other than the reference agreed on it, and the reason for each requirement without a vector. A requirement with vectors is mapped. Only the outcomes listed there are exercised.', '',
     '| id | section | requirement |', '| --- | --- | --- |']
_ord = lambda r: tuple(int(x) for x in r[1:].split('-'))
F += [f'| {r} | {REQS[r][0]} | {REQS[r][1]} |' for r in sorted(REQS, key=_ord)]
import os, sys as _s
_s.path.insert(0, '.'); import verifier14 as V
IMPL = '../r14/cleanroom-runs/latest-impl1'; IMPL3 = '../r14/builder3/results-mapped'
FIRST3 = set(json.load(open('../r14/builder3/opaque-id-map.json')).values()) if os.path.exists('../r14/builder3/opaque-id-map.json') else set()
def one(dirp, vid, name, later=''):
    p = os.path.join(dirp, vid + '.json')
    if not os.path.exists(p): return f'not run by {name}'
    ok = V.agree(json.load(open(p)), json.load(open(f'corpus/v14/{vid}.json'))['expected'])   # schema, form and 8.5 (round 14h, run A3)
    return f'{name} {"agrees" if ok else "differs"}{later}'
def status(vid):
    return one(IMPL, vid, 'implementer 1') + '<br>' + one(IMPL3, vid, 'implementer 3', '' if vid in FIRST3 else ' (its preserved binary on a later vector, run by the author)')
def fmt(v):
    s_ = json.dumps(v, ensure_ascii=False); return s_ if len(s_) < 70 else s_[:67] + '...'
def _vals(x): return {json.dumps(k['value'], sort_keys=True) for k in json.load(open(f'corpus/v14/{x}.json'))['key_results']}
PAIRS = sum(len(set().union(*[_vals(x) for x in cov[r]])) for r in REQS if cov.get(r))
T = ['# Traceability, BINDING-0.1-draft-10 to corpus v14', '',
     f'Three measures are kept apart (round 14j). Requirement mapping: {sum(r in cov for r in REQS)} of {len(REQS)} requirements have a vector. Exercised outcomes: {PAIRS} distinct pairs of a requirement and an outcome its vectors check, listed under each requirement below. Implementation coverage: the mutation runs over the reference, in the research archive. None of them alone shows that every branch, combination or outcome of a requirement is exercised.', '',
     f'{sum(r in cov for r in REQS)} of {len(REQS)} requirements have at least one vector. The expected results of all ' + str(len(os.listdir('corpus/v14'))) + ' vectors were reproduced by the reference from fresh extractions on Linux (OpenSSL 3.0.13) and macOS (OpenSSL 4.1.0). The last column says whether each implementer\'s latest output agrees under section 8.5. Implementer 1\'s latest outputs include runs of its code made by the author on vectors written after its submission. Implementer 3\'s results on vectors after its edition come from its preserved binary run by the author and are marked on each row.', '',
     'A requirement listed with vectors is mapped. The outcomes column is what those vectors exercise, which can be less than every outcome the requirement allows.', '']
for r, (sec, txt) in REQS.items():
    v = cov.get(r, [])
    T.append(f'## {r} ({sec})'); T.append(txt); T.append('')
    if not v: T.append(f'No vector: {UNTESTED.get(r, "NO REASON")}'); T.append(''); continue
    T += ['| vector | scenario | outcome checked | evidence |', '| --- | --- | --- | --- |']
    for x in v:
        vv = json.load(open(f'corpus/v14/{x}.json'))
        oc = '<br>'.join(f"{'.'.join(str(p) for p in k['path'])} = {fmt(k['value'])}" for k in vv['key_results'])
        T.append(f"| {x.replace('V14-', '')} | {vv['description']} | {oc} | {status(x)} |")
    T.append('')
open('../../appF.md', 'w').write('\n'.join(F) + '\n'); open('../../TRACEABILITY.md', 'w').write('\n'.join(T) + '\n')
noreason = [r for r in REQS if r not in cov and r not in UNTESTED]
if noreason: print('requirements with neither a vector nor a recorded reason:', ' '.join(noreason)); sys.exit(1)   # round 14h, run A
print(len(REQS), 'requirements,', sum(r in cov for r in REQS), 'with vectors,', PAIRS, 'requirement and outcome pairs')
