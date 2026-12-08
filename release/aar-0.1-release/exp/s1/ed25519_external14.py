# External Ed25519 primitive vectors (gate 2, the first layer #271 proposed): ed25519-speccheck, pinned by commit and file hash.
# Under the five conditions of section 6 every one of its twelve cases must be rejected. Exit 1 otherwise or on a pin mismatch.
import json, hashlib, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from binding import strict_verify
PIN = {'repo': 'https://github.com/novifinancial/ed25519-speccheck', 'commit': '65519336fda78a3d016e947df6d82848aca0c9da',
       'file': 'cases.json', 'sha256': '08e47a36d9aead288664930505584f353fff113ab854f2800db1e4f5b3540450'}
p = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'corpus', 'external', 'ed25519-speccheck-cases.json')
raw = open(p, 'rb').read()
if hashlib.sha256(raw).hexdigest() != PIN['sha256']: print('pin mismatch'); sys.exit(1)
cases = json.loads(raw); rejected = 0
for i, c in enumerate(cases):
    r = strict_verify(bytes.fromhex(c['pub_key']), bytes.fromhex(c['message']), bytes.fromhex(c['signature']))
    rejected += r != 'ok'; print(f'case {i:2d}: {r}')
print(f'{rejected}/{len(cases)} speccheck cases rejected (commit {PIN["commit"][:12]})')
ok1 = rejected == len(cases)
# C2SP CCTV ed25519vectors.json: accept exactly when no flag names a condition of section 6
PIN2 = {'repo': 'https://github.com/C2SP/CCTV', 'commit': 'b88c4b206254ac543df240097e0f1fcc6a664821', 'file': 'ed25519/ed25519vectors.json',
        'sha256': 'b38e84caf3e7e89170ff520292dbeae421b0a794c27408ce5ce973018fe3d7f9'}
REJECT = {'low_order_A', 'low_order_component_A', 'non_canonical_A', 'non_canonical_R', 'low_order_residue'}
p2 = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'corpus', 'external', 'cctv-ed25519vectors.json')
raw2 = open(p2, 'rb').read()
if hashlib.sha256(raw2).hexdigest() != PIN2['sha256']: print('CCTV pin mismatch'); sys.exit(1)
agree = 0; acc = 0; vv = json.loads(raw2)
for v in vv:
    want = 'reject' if set(v.get('flags') or []) & REJECT else 'accept'
    got = 'accept' if strict_verify(bytes.fromhex(v['key']), v['msg'].encode(), bytes.fromhex(v['sig'])) == 'ok' else 'reject'
    agree += got == want; acc += got == 'accept'
    if got != want: print('CCTV disagreement', v['number'], v.get('flags'), got)
print(f'{agree}/{len(vv)} CCTV vectors as section 6 predicts from their flags ({acc} accepted), commit {PIN2["commit"][:12]}')
sys.exit(0 if ok1 and agree == len(vv) else 1)
