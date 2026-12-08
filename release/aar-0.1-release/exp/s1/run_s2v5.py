# S2 v5 (round 13): same cases, binding 10.2 policy shape, no resolution allowance. Earlier: S2 v4 (round 10) on the real freetsa.org tokens in tsa2/: the six S2 cases, now with authenticated signer pinning,
# DER-parsed TSTInfo, the separate existence graph and derivation paths. Attribution is evaluated by scenario4.
import sys, json, time, math; sys.path.insert(0, '.')
import s2v5 as s2v2, base64, subprocess
from scenario6 import *
A = json.load(open('s2_artifacts.json'))
def b64der(p): return base64.b64encode(subprocess.run(['openssl', 'x509', '-in', p, '-outform', 'DER'], capture_output=True).stdout).decode()
POLICY = {'policy_id': 'freetsa-r13', 'version': '1', 'entries': [{'signer_certificate': b64der('tsa/tsa.crt'), 'trust_anchors': [b64der('tsa/cacert.pem')],
          'policy_oid': '1.2.3.4.1', 'floor_ns': 60 * s2v2.NS, 'absent_accuracy_ns': 60 * s2v2.NS, 'compromised_at': None}]}
def structure_ok(art):
    try: verify_artifact(art); return envelope_structure(art['protected']['content'])
    except Malformed: return False
def anchor(key, tok):
    d = digest(A[key]).hex(); r = s2v2.token_bound(f'tsa2/{tok}.tst', d, POLICY)
    return r, ({'digest': 'sha256:' + d, 'upper_ns': r['upper_ns'], 'anchor': {'type': 'rfc3161', 'token': f'tsa2/{tok}.tst', 'signer_sha256': r['detail'].get('signer'), 'policy': r['detail'].get('policy')}} if r['state'] == 'established' else None)
TOK = {}
for k, t in (('a2', 'a2'), ('a4', 'a4'), ('a2_tampered', 'a2_tampered')):
    TOK[t] = anchor(k, t); print('token', t, TOK[t][0]['state'], TOK[t][0]['reason'], {k_: v for k_, v in TOK[t][0]['detail'].items() if k_ != 'gen_ns'})
GENS = [r['detail']['gen_ns'] for r, _ in TOK.values() if 'gen_ns' in r['detail']]   # a rejected token has no genTime (round 14h, run A)
if not GENS: print('no token was accepted, so the scenarios that need a genTime cannot run'); sys.exit(1)
GEN = min(GENS) // s2v2.NS
def iso(u): return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(u))
def isons(n): return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(n // s2v2.NS)) + ('.%09d' % (n % s2v2.NS)).rstrip('0').rstrip('.') + 'Z'
UNTIL = iso(GEN + 600)
base = {k: A[k] for k in ('a1', 'a2', 'a3', 'a4')}
C = {'S2-01 provider token, request inherits through the acknowledgement': (base, ['a2'], [], ('customer',)),
     'S2-02 no time evidence anywhere': (base, [], [], ('customer',)),
     'S2-03 bank token only, request reached through notification then request': (base, ['a4'], [], ('customer',)),
     'S2-04 token over a tampered provider record that still commits to the request': (dict(base, a2=A['a2_tampered']), ['a2_tampered'], [], ('customer',)),
     'S2-05 request observed, provider record does not inherit backwards': (base, [], [('a1', (GEN - 300) * s2v2.NS)], ('customer', 'provider')),
     'S2-06 changed request bytes, nothing commits to them': (dict(base, a1=A['a1_tampered']), ['a2'], [], ('customer',))}
OUT = {}
for name, (present, toks, obs, bnd) in C.items():
    anchors = [TOK[t][1] for t in toks] + [{'digest': ref(present[k]), 'upper_ns': u, 'anchor': {'type': 'trusted_observation'}} for k, u in obs]
    ex, stats = s2v2.existence(list(present.values()), anchors, digest, structure_ok)
    ctx = dict(evaluation_time='2026-12-07T00:00:00Z',
        party_records=[{'party_id': p, 'identifiers': [i]} for p, i in (('customer', 'customer:c-1'), ('provider', 'provider:p-1'), ('bank', 'bank:w-1'))],
        key_bindings=[{'key': KEYS[p][1], 'party': p, 'valid_from': None, 'valid_until': UNTIL if p in bnd else None} for p in ('customer', 'provider', 'bank')],
        representation=[], representation_complete=[], observations=[],
        existence_bounds={d: [isons(v['upper_ns'])] for d, v in ex.items()})
    ev = evaluate({k: {'artifact': v, 'evidence': []} for k, v in present.items()}, ctx)
    OUT[name] = {}
    print('##', name, stats)
    for k, v in present.items():
        e = ex.get(ref(v))
        row = {'existence': 'established' if e else 'not_established', 'upper_bound': isons(e['upper_ns']) if e else None,
               'derivation': ({'method': 'direct' if e['hops'] == 0 else 'digest_commitment', 'anchor': e['anchor']['type'], 'path': [x[7:19] for x in s2v2.path(ex, ref(v))]} if e else None),
               'integrity': ev[k]['integrity'], 'attribution': ev[k]['attribution']}
        OUT[name][k] = row; print('  ', k, row)
json.dump({'key_valid_until': UNTIL, 'policy': 'freetsa signer pinned by DER SHA-256, policy 1.2.3.4.1, floor 60 s, absent accuracy 60 s, no resolution allowance', 'results': OUT}, open('tsa2/s2v5-results.json', 'w'), indent=1)
