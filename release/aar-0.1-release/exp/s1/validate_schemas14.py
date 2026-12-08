# Validates corpus v14 against schemas/: every vector against vector.schema.json and its expected result against result.schema.json,
# every document with established structure against document.schema.json, and every context against context.schema.json. A
# context that fails the context schema must belong to a vector whose expected result contains CONTEXT_INVALID or CONTEXT_SHAPE_INVALID,
# or that cites R7-06 or R7-15 (a defect that reaches no result of that vector).
import json, os, sys, jsonschema
from referencing import Registry, Resource
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
S = {n: json.load(open(os.path.join(R, 'schemas', f'{n}.schema.json'))) for n in ('context', 'result', 'vector', 'document', 'blind')}
reg = Registry().with_resources([(s['$id'], Resource.from_contents(s)) for s in S.values()])
VV, VR, VD, VC = (jsonschema.Draft202012Validator(S[n], registry=reg) for n in ('vector', 'result', 'document', 'context'))
D = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'corpus', 'v14')
bad = []; invalid_ctx = 0
for f in sorted(os.listdir(D)):
    v = json.load(open(os.path.join(D, f)))
    for lab, val, x in (('vector', VV, v), ('result', VR, v['expected'])):
        e = list(val.iter_errors(x))
        if e: bad.append(f"{v['vector']} {lab}: {e[0].message[:120]}")
    for iid, t in v['documents'].items():
        if v['expected']['inputs'].get(iid, {}).get('structure') == 'established' and list(VD.iter_errors(json.loads(t))): bad.append(f"{v['vector']} document {iid} refused")
    if list(VC.iter_errors(v['context'])):
        invalid_ctx += 1
        if not any(c in json.dumps(v['expected']) for c in ('CONTEXT_INVALID', 'CONTEXT_SHAPE_INVALID')) and not {'R7-06', 'R7-15', 'R7-17'} & set(v['requirements']):
            bad.append(f"{v['vector']} context breaks the schema but no CONTEXT_INVALID is expected and it cites no defect-without-effect requirement")
print(f'{len(os.listdir(D))} vectors, {invalid_ctx} with deliberately invalid contexts, {len(bad)} problems')
for b in bad: print('  ', b)
sys.exit(1 if bad else 0)
