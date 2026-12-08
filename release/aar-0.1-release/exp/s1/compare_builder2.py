# Compares implementer 2's first results (opaque ids X001 to X242) with corpus v14 under section 8.5 and the section 8.3 form check.
# Usage: python3 compare_builder2.py <results dir> [opaque-id-map.json]
# It never modifies the results. Differences are grouped by vector, with the first few paths, so each can be traced to the draft,
# the reference, implementer 2 or the vector. The 242 draft 8 vectors are unchanged in draft 9, checked when this was written.
import sys, os, json, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verifier14 as V
R = sys.argv[1]
mp = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'r14', 'builder2', 'opaque-id-map.json')
if not os.path.exists(mp): print(f'no opaque id map at {mp}. The map is in the research archive (builder2/). Usage: python3 compare_builder2.py <results dir> <opaque-id-map.json>'); sys.exit(2)
M = json.load(open(mp))
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'corpus', 'v14')
agree, differ, missing, unreadable = [], {}, [], []
for x, vid in sorted(M.items()):
    p = os.path.join(R, x + '.json')
    if not os.path.exists(p): missing.append((x, vid)); continue
    try: got = json.load(open(p))
    except Exception as e: unreadable.append((x, vid, str(e))); continue
    v = json.load(open(os.path.join(D, vid + '.json')))
    d = V.compare(got, v['expected']) + ['form: ' + f for f in V.result_form_problems(got)]
    key_ok = []
    for kr in v['key_results']:
        try:
            r = got
            for step in kr['path']:
                r = got['artifacts'][got['inputs'][step[1:]]['artifact']] if isinstance(step, str) and step.startswith('@') else r[step]
            key_ok.append(r == kr['value'])
        except Exception: key_ok.append(False)
    (differ.__setitem__(vid, (x, d, key_ok)) if d else agree.append(vid))
total_keys = sum(len(json.load(open(os.path.join(D, vid + '.json')))['key_results']) for vid in M.values())
bad_keys = sum(k.count(False) for _, _, k in differ.values())
print(f'agree {len(agree)}, differ {len(differ)}, missing {len(missing)}, unreadable {len(unreadable)} of {len(M)}')
print(f'key results: {total_keys - bad_keys}/{total_keys} agree')
for vid, (x, d, k) in sorted(differ.items()):
    print(f'\n{vid} ({x}): {len(d)} differences, key results {k.count(True)}/{len(k)}')
    for line in d[:4]: print('   ', line[:220])
