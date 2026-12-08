# Compares an independent implementation's results (one JSON per vector) with corpus v14 expected results under section 8.5,
# and groups the differences by the property they concern, so each can be traced to the draft, the reference verifier, the
# independent implementation or the vector. Usage: python3 compare_cleanroom14.py <results dir> [corpus dir]
import sys, os, json, re, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verifier14 as V
R = sys.argv[1]; D = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'corpus', 'v14')
agree, missing, differ = [], [], {}
by_prop = collections.Counter(); examples = collections.defaultdict(list)
for f in sorted(os.listdir(D)):
    v = json.load(open(os.path.join(D, f))); vid = v['vector']
    p = os.path.join(R, f)
    if not os.path.exists(p): missing.append(vid); continue
    try: got = json.load(open(p))
    except Exception as x: differ[vid] = [f'unreadable: {x}']; continue
    d = V.result_problems(got)[:5]   # the result schema and the form rules together (round 14h, run A3)
    try: d += V.compare(got, v['expected'])
    except Exception as x: d.append(f'comparison failed: {type(x).__name__}: {x}')
    if not d: agree.append(vid); continue
    differ[vid] = d
    for line in d:
        key = re.sub(r'\[\d+\]', '[]', re.sub(r'sha256:[0-9a-f]{64}', '<digest>', line.split(':')[0]))
        key = re.sub(r"\.assertions\.[^.]+", '.assertions.*', key)
        by_prop[key] += 1
        if len(examples[key]) < 3: examples[key].append(f'{vid}: {line[:200]}')
print(f'agree {len(agree)}, differ {len(differ)}, missing {len(missing)} of {len(agree) + len(differ) + len(missing)}')
print('\ndifferences by result path:')
for k, n in by_prop.most_common(): print(f'  {n:4d}  {k}'); [print('          ', e) for e in examples[k]]
key_hits = 0; key_total = 0
for f in sorted(os.listdir(D)):
    v = json.load(open(os.path.join(D, f))); p = os.path.join(R, f)
    if not os.path.exists(p): continue
    try: got = json.load(open(p))
    except Exception: continue
    for kr in v['key_results']:
        key_total += 1
        try:
            x = got
            for s in kr['path']:
                x = got['artifacts'][got['inputs'][s[1:]]['artifact']] if isinstance(s, str) and s.startswith('@') else x[s]
            key_hits += x == kr['value']
        except Exception: pass
print(f'\nkey results (the values each case is about): {key_hits}/{key_total} agree')
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'r14', 'compare', 'comparison-' + os.path.basename(os.path.normpath(R)) + '.json'); os.makedirs(os.path.dirname(OUT), exist_ok=True)
json.dump({'agree': agree, 'missing': missing, 'differ': differ}, open(OUT, 'w'), indent=1)
