# Pinned corpus inventory (round 14h, run A and GPT). make: python3 inventory14.py make   check: python3 inventory14.py
# The release ships INVENTORY.json. The check fails when a vector is missing, added or changed, when coverage14.json no longer
# matches the requirements the vectors themselves cite, or when the set of requirements without a vector differs from the pinned one.
import json, os, sys, hashlib
HERE = os.path.dirname(os.path.abspath(__file__)); os.chdir(HERE)
sys.path.insert(0, HERE)
import reqs14
D = 'corpus/v14'
vec = {f[:-5]: hashlib.sha256(open(f'{D}/{f}', 'rb').read()).hexdigest() for f in sorted(os.listdir(D)) if f.endswith('.json')}
cited = {}
for vid in vec:
    for r in json.load(open(f'{D}/{vid}.json'))['requirements']: cited.setdefault(r, []).append(vid)
cited = {r: sorted(v) for r, v in cited.items()}
ids = sorted(reqs14.REQS)
unmapped = sorted(set(ids) - set(cited))
if sys.argv[1:] == ['make']:
    json.dump({'vectors': vec, 'requirements': ids, 'unmapped': unmapped}, open('INVENTORY.json', 'w'), indent=1)
    print(f'INVENTORY.json written: {len(vec)} vectors, {len(ids)} requirements, unmapped {" ".join(unmapped)}'); sys.exit(0)
pin = json.load(open('INVENTORY.json')); bad = []
for vid in sorted(set(pin['vectors']) | set(vec)):
    if vid not in vec: bad.append(f'{vid} missing')
    elif vid not in pin['vectors']: bad.append(f'{vid} not in the pinned inventory')
    elif vec[vid] != pin['vectors'][vid]: bad.append(f'{vid} changed')
if ids != pin['requirements']: bad.append('the requirement identifiers differ from the pinned list')
if unmapped != pin['unmapped']: bad.append(f'requirements without a vector are {unmapped}, pinned {pin["unmapped"]}')
cov = json.load(open('corpus/coverage14.json'))
if {r: sorted(v) for r, v in cov.items()} != cited: bad.append('corpus/coverage14.json does not match the requirements the vectors cite')
for b in bad: print('  ' + b)
print(f'{len(vec)}/{len(pin["vectors"])} vectors as pinned, {len(ids)} requirements, unmapped {" ".join(unmapped)}' if not bad else f'{len(bad)} inventory problems')
sys.exit(1 if bad else 0)
