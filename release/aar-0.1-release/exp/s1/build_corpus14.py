# Corpus v14 for BINDING-0.1-draft-5 (round 14). Vectors cite requirement identifiers from reqs14.py. Each vector's key results are
# written from the case's intent. The build stops when the reference verifier disagrees with any of them.
import sys, os, json, copy, base64, subprocess, hashlib, shutil
sys.path.insert(0, '.')
import verifier14 as V, pki14 as PK, s2v5
from scenario10 import sign, record, ref, nv, AUTH, KEYS, digest, signing_input
from reqs14 import REQS
from ed import dec, enc, add, mul, B, H, L as ED_L, is_ident
OUT = 'corpus/v14'
if os.path.isdir(OUT): shutil.rmtree(OUT)
os.makedirs(OUT)
A = json.load(open('s2_artifacts.json'))
def b64der(p): return base64.b64encode(subprocess.run(['openssl', 'x509', '-in', p, '-outform', 'DER'], capture_output=True).stdout).decode()
FREETSA = {'policy_id': 'freetsa-1.2.3.4.1', 'version': '1', 'entries': [{'signer_certificate': b64der('tsa/tsa.crt'), 'trust_anchors': [b64der('tsa/cacert.pem')],
           'policy_oid': '1.2.3.4.1', 'floor_ns': 60_000_000_000, 'absent_accuracy_ns': 60_000_000_000, 'compromised_at': None}]}
NOPOL = {'policy_id': 'no-timestamps', 'version': '1', 'entries': []}
PARTIES = [{'party_id': 'customer', 'identifiers': ['customer:c-1']}, {'party_id': 'provider', 'identifiers': ['provider:p-1']},
           {'party_id': 'bank', 'identifiers': ['bank:w-1']}, {'party_id': 'bank-agent', 'identifiers': ['bank:agent-9']}]
def bindings(**until): return [{'key': KEYS[p][1], 'party': p, 'valid_from': None, 'valid_until': until.get(p)} for p in ('customer', 'provider', 'bank', 'bank-agent')]
def context(arts=(), observed_at='2026-12-05T11:00:00Z', **kw):
    c = {'context_id': 'ctx-' + kw.pop('cid', 'default'), 'evaluation_time': '2026-12-06T00:00:00Z', 'party_records': copy.deepcopy(PARTIES),
         'key_bindings': kw.pop('key_bindings', bindings()), 'observations': [{'artifact_digest': ref(a), 'observed_at': observed_at} for a in arts],
         'representation': [], 'representation_complete': [], 'authority_statements': [], 'action_authority_statements': [], 'timestamp_policy': NOPOL}
    c.update(kw); return c
def doc(art, evidence=()): return json.dumps({'artifact': art, 'evidence': list(evidence)}, ensure_ascii=False)
def resolve(res, path):
    v = res
    for p in path:
        if isinstance(p, str) and p.startswith('@'): v = res['artifacts'][res['inputs'][p[1:]]['artifact']]
        else: v = v[p]
    return v
N = [0]; USED = {}
def vector(vid, description, requirements, documents, ctx, key_results):
    for r in requirements: assert r in REQS, (vid, r)
    res = V.verify(documents, ctx)
    for path, want in key_results:
        try: got = resolve(res, path)
        except Exception as x: raise SystemExit(f'{vid}: key result path {path} does not resolve: {x!r}')
        if got != want: raise SystemExit(f'{vid}: key result {path} is {got!r}, stated {want!r}')
    v = {'vector': vid, 'binding': V.BINDING, 'description': description, 'requirements': requirements, 'documents': documents, 'context': ctx,
         'key_results': [{'path': p, 'value': w} for p, w in key_results], 'expected': res}
    json.dump(v, open(f'{OUT}/{vid}.json', 'w'), indent=1, ensure_ascii=False); N[0] += 1
    for r in requirements: USED.setdefault(r, []).append(vid)
REQ = lambda **kw: dict(dict(AUTH, assertion_id='r1', kind='request', actor='customer:c-1', basis='self', recipient='provider:p-1', scope={'extent': 'total'}, requested_at='2026-12-05T10:00:00Z'), **kw)
def one(p, i, assertions, rid='rec-x'): return sign(p, record(i, rid, '2026-12-05T10:10:00Z', assertions))
def ack(t, aid='r1', actor='provider:p-1', basis='self', party='provider', issuer='provider:p-1', rid='rec-ack', **kw):
    return one(party, issuer, [dict(kw, assertion_id='k1', kind='acknowledgement', actor=actor, basis=basis, related=[{'relation': 'answers', 'target': ref(t), 'assertion_id': aid}])], rid=rid)
def areq(**kw): r = {k: v for k, v in REQ().items() if k not in ('authority_ref', 'authority_instance')}; r.update(kw); return r
a1, a2, a3, a4 = (A[k] for k in ('a1', 'a2', 'a3', 'a4'))
BASE = {k: doc(A[k]) for k in ('a1', 'a2', 'a3', 'a4')}
G77, G99, GX, INST = AUTH['authority_ref'], nv('https://provider.example/grants', 'g-99'), nv('https://other.example/grants', 'G-77'), AUTH['authority_instance']
GSAME = nv('https://other.example/grants', 'g-77')   # equal value, other namespace
ACT = nv('https://argentum.example/actions', 'a-1')
L0 = ['@k', 'assertions', 'k1', 'links', 0]
ST = lambda iid: ['inputs', iid, 'structure']

# ===== S: reading a document (3, 4, 5)
vector('V14-S01', 'four linked records, all observed, all valid', ['R5-03', 'R5-04', 'R9-02', 'R13-03', 'R13-05', 'R13-07', 'R10-14', 'R8-01', 'R8-02', 'R8-04', 'R8-05'], BASE, context((a1, a2, a3, a4)),
       [(['@a1', 'integrity'], 'established'), (['@a2', 'assertions', 'k1', 'links', 0, 'relationship_support'], 'established'),
        (['@a2', 'assertions', 'k1', 'links', 0, 'recipient'], 'established'), (['@a2', 'assertions', 'k1', 'links', 0, 'provenance'], {'recipient': {'basis': 'issuer'}}),
        (['@a4', 'assertions', 'k2', 'links', 0, 'recipient'], 'established')])
vector('V14-S02', 'duplicate key, beside a valid document', ['R3-01', 'R3-06'], {'x': '{"artifact": {"protected": {}, "protected": {}}, "evidence": []}', 'a1': BASE['a1']}, context((a1,)),
       [(ST('x'), 'failed:MALFORMED_ARTIFACT'), (['@a1', 'integrity'], 'established')])
vector('V14-S03', 'JSON number token', ['R3-01'], {'x': BASE['a1'].replace('"evidence": []', '"evidence": [1]')}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
vector('V14-S04', 'lone surrogate in a string', ['R3-01'], {'x': BASE['a1'].replace('customer:c-1', 'customer:\\ud800', 1)}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
def nested(depth):   # envelope 1, artifact 2, protected 3, content 4, assertions 5, assertion 6, then nested objects in an unknown field
    inner = 'x'
    for _ in range(depth - 6): inner = {'n': inner}
    return one('customer', 'customer:c-1', [REQ(note=inner)], rid=f'depth{depth}')
d64, d65 = nested(64), nested(65)
vector('V14-S05', 'nesting of exactly 64 objects and arrays (unknown field)', ['R3-03', 'R3-09'], {'x': doc(d64)}, context((d64,)),
       [(ST('x'), 'established'), (['@x', 'assertions', 'r1', 'unknown_fields'], ['note']), (['@x', 'assertions', 'r1', 'assertion_structure'], 'established')])
vector('V14-S06', 'nesting of 65', ['R3-03'], {'x': doc(d65)}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
def sized(n):
    base = one('customer', 'customer:c-1', [REQ(pad='')], rid='size')
    over = n - len(doc(base).encode())
    art = one('customer', 'customer:c-1', [REQ(pad='a' * over)], rid='size')
    t = doc(art); assert len(t.encode()) == n, len(t.encode()); return art, t
s_ok, t_ok = sized(1_048_576); s_bad, t_bad = sized(1_048_577)
vector('V14-S07', 'document of exactly 1,048,576 bytes', ['R3-02'], {'x': t_ok}, context(), [(ST('x'), 'established')])
vector('V14-S08', 'document of 1,048,577 bytes', ['R3-02'], {'x': t_bad}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
ob = copy.deepcopy(a1); ob['protected']['binding'] = 'agent-authority-record/jcs-ed25519/0.2'; ob['signature'] = 'zz'
vector('V14-S09', 'document naming another binding, signature in another format', ['R3-04'], {'x': doc(ob)}, context(), [(ST('x'), 'unresolved:UNSUPPORTED_BINDING')])
for vid, lab, mut in (('V14-S10', 'uppercase hex signature', lambda a: a.__setitem__('signature', a['signature'].upper())),
                      ('V14-S11', 'trailing newline in the public key', lambda a: a['protected'].__setitem__('pub', a['protected']['pub'] + '\n')),
                      ('V14-S12', 'signature one byte short', lambda a: a.__setitem__('signature', a['signature'][:-2]))):
    x = copy.deepcopy(a1); mut(x); vector(vid, lab, ['R4-01'], {'x': doc(x)}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
vector('V14-S13', 'the same artifact in two documents', ['R5-06'], {'p': BASE['a1'], 'q': BASE['a1']}, context((a1,)),
       [(['findings'], [{'code': 'DUPLICATE_ARTIFACT', 'artifacts': [ref(a1)], 'inputs': ['p', 'q']}]), (['@p', 'inputs'], ['p', 'q'])])
vector('V14-S14', 'thirty-three evidence entries', ['R3-05'], {'x': doc(a1, [{'type': 'rfc3161', 'proof': '00'}] * 33)}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
many_a = one('customer', 'customer:c-1', [REQ(assertion_id=f'r{k}') for k in range(257)], rid='many')
vector('V14-S15', '257 assertions', ['R3-05'], {'x': doc(many_a)}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
alg = copy.deepcopy(a1); alg['protected']['alg'] = 'ES256'
vector('V14-S16', 'this binding with another algorithm', ['R5-01'], {'x': doc(alg)}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
xk_ = copy.deepcopy(a1); xk_['protected']['extra'] = 'x'
vector('V14-S17', 'protected content with an extra key', ['R3-08', 'R5-01'], {'x': doc(xk_)}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
env_x = json.loads(BASE['a1']); env_x['note'] = 'x'
vector('V14-S18', 'envelope with an extra key', ['R3-08'], {'x': json.dumps(env_x)}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
rx = sign('customer', dict(record('customer:c-1', 'r', '2026-12-05T10:00:00Z', [REQ()]), subject='s'))
vector('V14-S19', 'record content with an extra key', ['R3-08', 'R11-01'], {'x': doc(rx)}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
rf = sign('customer', dict(record('customer:c-1', 'r', '2026-12-05T10:00:00Z', [REQ()]), record_form='suspension_record'))
vector('V14-S20', 'record_form other than revocation_record', ['R11-01'], {'x': doc(rf)}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
for vid, lab, assertions in (('V14-S21', 'empty assertions list', []), ('V14-S22', 'an assertion without assertion_id', [{k: v for k, v in REQ().items() if k != 'assertion_id'}]),
                             ('V14-S23', 'two assertions with one assertion_id', [REQ(), REQ()])):
    x = sign('customer', record('customer:c-1', 'r', '2026-12-05T10:00:00Z', assertions)); vector(vid, lab, ['R5-02'], {'x': doc(x)}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
lz = sign('customer', record('customer:c-1', 'r', '2026-12-05T10:00:00z', [REQ()]))
vector('V14-S24', 'lowercase z in recorded_at', ['R4-02', 'R11-01'], {'x': doc(lz)}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
lt = one('customer', 'customer:c-1', [REQ(requested_at='2026-12-05t10:00:00Z')])
vector('V14-S25', 'lowercase t in requested_at', ['R4-02', 'R12-02'], {'x': doc(lt)}, context((lt,)), [(['@x', 'assertions', 'r1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND')])
for vid, lab, t in (('V14-S26', '31 February', '2026-02-31T10:00:00Z'), ('V14-S27', 'second 60', '2026-12-31T23:59:60Z'), ('V14-S28', 'ten fraction digits', '2026-12-05T10:00:00.1234567890Z')):
    x = one('customer', 'customer:c-1', [REQ(requested_at=t)], rid=vid); vector(vid, f'requested_at with {lab}', ['R4-02'], {'x': doc(x)}, context((x,)), [(['@x', 'assertions', 'r1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND')])
ns9 = one('customer', 'customer:c-1', [REQ(requested_at='2026-12-05T10:00:00.123456789Z')], rid='ns9')
vector('V14-S29', 'requested_at with nine fraction digits', ['R4-02'], {'x': doc(ns9)}, context((ns9,)), [(['@x', 'assertions', 'r1', 'assertion_structure'], 'established')])
# ===== I: integrity, signatures (5, 6)
t1 = copy.deepcopy(a2); t1['protected']['content']['assertions'][1]['applied_at'] = '2026-12-05T10:00:06Z'
vector('V14-I01', 'content changed after signing', ['R5-03', 'R13-04'], {'a1': BASE['a1'], 'a2': doc(t1)}, context((a1, t1)),
       [(['@a2', 'integrity'], 'failed:INVALID_SIGNATURE'), (['@a2', 'attribution'], 'not_established'), (['@a2', 'assertions', 'k1', 'links', 0, 'attributed_link_claim'], 'not_established')])
vector('V14-I02', 'evidence added later: same digest, one artifact', ['R5-05', 'R5-06'], {'p': doc(a1), 'q': doc(a1, [{'type': 'opentimestamps', 'proof': '00'}])}, context(),
       [(['inputs', 'p', 'artifact'], ref(a1)), (['inputs', 'q', 'artifact'], ref(a1)), (['@p', 'evidence', 0, 'input'], 'q')])
atk = copy.deepcopy(a1); atk = sign('bank-agent', atk['protected']['content'])
vector('V14-I03', 'public key replaced by an unbound key and the record signed again', ['R9-04', 'R9-06'], {'x': doc(atk)}, context((atk,), key_bindings=[b for b in bindings() if b['party'] != 'bank-agent']),
       [(['@x', 'integrity'], 'established'), (['@x', 'attribution'], 'unresolved:KEY_BINDING_UNAVAILABLE'), (['@x', 'assertions', 'r1', 'self_attestation'], 'unresolved:KEY_BINDING_UNAVAILABLE')])
def craft(pub_bytes, sig_bytes, rid='ed'):
    c = record('customer:c-1', rid, '2026-12-05T10:00:00Z', [REQ()])
    return {'protected': {'binding': V.BINDING, 'alg': 'Ed25519', 'pub': pub_bytes.hex(), 'content': c}, 'signature': sig_bytes.hex()}
ident = enc((0, 1, 1, 0))
x = craft(ident, ident + bytes(32), 'ident')
vector('V14-I04', 'public key is the identity point', ['R6-02'], {'x': doc(x)}, context((x,)), [(['@x', 'integrity'], 'failed:INVALID_VERIFICATION_KEY')])
T8 = dec(bytes.fromhex('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05'))
am = int.from_bytes(hashlib.sha256(b'v14-mixed').digest(), 'little') % ED_L; Am = enc(add(mul(am, B), T8))
rm = int.from_bytes(hashlib.sha256(b'v14-nonce-m').digest(), 'little') % ED_L; Rm = enc(mul(rm, B))
k_ = 0
while True:
    xm = craft(Am, bytes(64), f'mixed-{k_}'); kk = H(Rm + Am + signing_input(xm['protected'])) % ED_L
    if kk % 8 == 0: break
    k_ += 1
xm['signature'] = (Rm + ((rm + kk * am) % ED_L).to_bytes(32, 'little')).hex()
vector('V14-I05', 'mixed-order key, honest signature with k a multiple of 8 (passes without the subgroup check)', ['R6-02'], {'x': doc(xm)}, context((xm,)), [(['@x', 'integrity'], 'failed:INVALID_VERIFICATION_KEY')])
ap_ = int.from_bytes(hashlib.sha256(b'v14-prime').digest(), 'little') % ED_L; Ap = enc(mul(ap_, B))
rc = int.from_bytes(hashlib.sha256(b'v14-nonce-c').digest(), 'little') % ED_L; Rc = enc(add(mul(rc, B), T8))
xc = craft(Ap, bytes(64), 'torsion-r'); kc = H(Rc + Ap + signing_input(xc['protected'])) % ED_L
xc['signature'] = (Rc + ((rc + kc * ap_) % ED_L).to_bytes(32, 'little')).hex()
vector('V14-I06', 'prime-order key, R with an order-8 component (passes only the cofactored equation)', ['R6-05'], {'x': doc(xc)}, context((xc,)), [(['@x', 'integrity'], 'failed:INVALID_SIGNATURE')])
P_ = 2**255 - 19
def noncanon():
    for y in range(2, 19):
        b_ = (y + P_).to_bytes(32, 'little')
        try: pt = dec(b_)
        except Exception: pt = None
        if pt is not None or True: return b_
xn = craft(noncanon(), bytes(64), 'noncanon-key')
vector('V14-I07', 'public key with a non-canonical encoding (y + p)', ['R6-01'], {'x': doc(xn)}, context((xn,)), [(['@x', 'integrity'], 'failed:INVALID_VERIFICATION_KEY')])
good = copy.deepcopy(a1); sig = bytes.fromhex(good['signature'])
xr = copy.deepcopy(a1); xr['signature'] = (noncanon() + sig[32:]).hex()
vector('V14-I08', 'R with a non-canonical encoding', ['R6-03'], {'x': doc(xr)}, context((xr,)), [(['@x', 'integrity'], 'failed:INVALID_SIGNATURE')])
big = copy.deepcopy(a1); big['signature'] = (sig[:32] + (int.from_bytes(sig[32:], 'little') + ED_L).to_bytes(32, 'little')).hex()
vector('V14-I09', 'S + L, not reduced', ['R6-04'], {'x': doc(big)}, context((big,)), [(['@x', 'integrity'], 'failed:INVALID_SIGNATURE')])
vector('V14-I10', 'the malleated copy is another artifact: the digest covers the signature', ['R5-04'], {'a1': BASE['a1'], 'x': doc(big)}, context((a1,)),
       [(['inputs', 'x', 'artifact'], 'sha256:' + digest(big).hex()), (['@a1', 'integrity'], 'established')])
from binding import jcs as _jcs
nopre = copy.deepcopy(a1); nopre['signature'] = KEYS['customer'][0].sign(_jcs(nopre['protected']).encode()).hex()
vector('V14-I11', 'signature without the binding name and 0x00 prefix', ['R5-03'], {'x': doc(nopre)}, context((nopre,)), [(['@x', 'integrity'], 'failed:INVALID_SIGNATURE')])
# ===== A: attribution and context (7, 9)
vector('V14-A01', 'issuer key retired, artifact not time-bounded', ['R9-04', 'R9-05'], {'a1': BASE['a1']}, context((), key_bindings=bindings(customer='2026-12-05T12:00:00Z')),
       [(['@a1', 'attribution'], 'unresolved:KEY_VALIDITY_UNRESOLVED'), (['@a1', 'assertions', 'r1', 'self_attestation'], 'unresolved:KEY_VALIDITY_UNRESOLVED'),
        (['@a1', 'existence'], {'state': 'not_established', 'upper_bound': None, 'sources': []})])
vector('V14-A02', 'issuer key retired after the observed bound', ['R9-05', 'R10-14', 'R10-15'], {'a1': BASE['a1']}, context((a1,), key_bindings=bindings(customer='2026-12-05T12:00:00Z')),
       [(['@a1', 'attribution'], 'established'), (['@a1', 'existence'], {'state': 'established', 'upper_bound': '2026-12-05T11:00:00Z', 'sources': [{'observation': 0}]})])
vector('V14-A03', 'retired exactly at the observed bound: valid_until must be strictly after U', ['R9-05'], {'a1': BASE['a1']}, context((a1,), key_bindings=bindings(customer='2026-12-05T11:00:00Z')),
       [(['@a1', 'attribution'], 'unresolved:KEY_VALIDITY_UNRESOLVED')])
kb = [b for b in bindings() if b['party'] != 'provider'] + [{'key': KEYS['provider'][1], 'party': 'bank', 'valid_from': None, 'valid_until': None}]
vector('V14-A04', 'the key is bound to another party for all time', ['R9-03'], {'a2': BASE['a2']}, context((a2,), key_bindings=kb), [(['@a2', 'attribution'], 'failed:ATTRIBUTION_FAILED')])
pc = copy.deepcopy(PARTIES) + [{'party_id': 'impostor', 'identifiers': ['provider:p-1']}]
vector('V14-A05', 'issuer identifier in two party records', ['R7-03', 'R9-04'], {'a2': BASE['a2']}, context((a2,), party_records=pc), [(['@a2', 'attribution'], 'unresolved:CONTEXT_CONFLICT')])
k5 = one('provider', 'provider:p-1', [dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='provider:alt', basis='self', related=[{'relation': 'answers', 'target': ref(a1), 'assertion_id': 'r1'}])], rid='k5')
vector('V14-A06', 'actor identifier in two party records', ['R7-03', 'R9-06', 'R13-07'], {'a1': BASE['a1'], 'k': doc(k5)},
       context((a1, k5), party_records=copy.deepcopy(PARTIES) + [{'party_id': 'p1', 'identifiers': ['provider:alt']}, {'party_id': 'p2', 'identifiers': ['provider:alt']}]),
       [(['@k', 'assertions', 'k1', 'self_attestation'], 'unresolved:CONTEXT_CONFLICT'), (L0 + ['recipient'], 'unresolved:RECIPIENT_UNRESOLVED')])
kc_ = one('provider', 'provider:p-1', [dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='bank:w-1', basis='self', related=[{'relation': 'answers', 'target': ref(a1), 'assertion_id': 'r1'}])], rid='kc')
vector('V14-A07', 'self basis, actor is a different party', ['R9-06', 'R13-04', 'R13-05', 'R13-07'], {'a1': BASE['a1'], 'k': doc(kc_)}, context((a1, kc_)),
       [(['@k', 'assertions', 'k1', 'self_attestation'], 'failed:BASIS_CONTRADICTED'), (L0 + ['attributed_link_claim'], 'established'),
        (L0 + ['relationship_support'], 'not_established'), (L0 + ['recipient'], 'not_established')])
adj = [b for b in bindings() if b['party'] != 'customer'] + [{'key': KEYS['customer'][1], 'party': 'customer', 'valid_from': None, 'valid_until': '2026-06-01T00:00:00Z'},
                                                           {'key': KEYS['customer'][1], 'party': 'customer', 'valid_from': '2026-06-01T00:00:00Z', 'valid_until': None}]
vector('V14-A08', 'two adjacent intervals for the issuer cover all time', ['R9-05'], {'a1': BASE['a1']}, context((), key_bindings=adj), [(['@a1', 'attribution'], 'established')])
gap = [b for b in bindings() if b['party'] != 'customer'] + [{'key': KEYS['customer'][1], 'party': 'customer', 'valid_from': None, 'valid_until': '2026-06-01T00:00:00Z'},
                                                           {'key': KEYS['customer'][1], 'party': 'customer', 'valid_from': '2026-06-02T00:00:00Z', 'valid_until': None}]
vector('V14-A09', 'issuer intervals with a gap', ['R9-05'], {'a1': BASE['a1']}, context((), key_bindings=gap), [(['@a1', 'attribution'], 'unresolved:KEY_VALIDITY_UNRESOLVED')])
fin = [b for b in bindings() if b['party'] != 'customer'] + [{'key': KEYS['customer'][1], 'party': 'customer', 'valid_from': '2026-01-01T00:00:00Z', 'valid_until': None}]
vector('V14-A10', 'a finite valid_from alone cannot cover the unbounded past', ['R9-05'], {'a1': BASE['a1']}, context((a1,), key_bindings=fin), [(['@a1', 'attribution'], 'unresolved:KEY_VALIDITY_UNRESOLVED')])
twop = [b for b in bindings() if b['party'] != 'provider'] + [{'key': KEYS['provider'][1], 'party': 'bank', 'valid_from': None, 'valid_until': '2026-06-01T00:00:00Z'},
                                                            {'key': KEYS['provider'][1], 'party': 'customer', 'valid_from': '2026-06-01T00:00:00Z', 'valid_until': None}]
vector('V14-A11', 'two distinct non-issuer parties together cover all time', ['R9-03'], {'a2': BASE['a2']}, context((a2,), key_bindings=twop), [(['@a2', 'attribution'], 'failed:ATTRIBUTION_FAILED')])
absent = bindings() + [{'key': KEYS['customer'][1], 'party': 'nobody', 'valid_from': None, 'valid_until': None}]
vector('V14-A12', 'a key binding naming a party absent from the party records', ['R7-01', 'R7-06'], {'a1': BASE['a1'], 'a2': BASE['a2']}, context((a1, a2), key_bindings=absent),
       [(['@a1', 'attribution'], 'unresolved:CONTEXT_INVALID'), (['@a2', 'attribution'], 'established')])
ovl = bindings() + [{'key': KEYS['customer'][1], 'party': 'bank', 'valid_from': '2026-01-01T00:00:00Z', 'valid_until': None}]
vector('V14-A13', 'the key bound to two parties over intervals that overlap W', ['R7-04'], {'a1': BASE['a1']}, context((a1,), key_bindings=ovl), [(['@a1', 'attribution'], 'unresolved:CONTEXT_CONFLICT')])
ovl2 = bindings() + [{'key': KEYS['customer'][1], 'party': 'bank', 'valid_from': '2027-01-01T00:00:00Z', 'valid_until': None}]
vector('V14-A14', 'overlapping bindings entirely after U do not touch W', ['R7-04', 'R7-06'], {'a1': BASE['a1']}, context((a1,), key_bindings=[b if b['party'] != 'customer' else dict(b, valid_until='2028-01-01T00:00:00Z') for b in bindings()] + ovl2[-1:]),
       [(['@a1', 'attribution'], 'established')])
unk = sign('customer', record('customer:unknown', 'u', '2026-12-05T10:00:00Z', [REQ(actor='customer:unknown')]))
vector('V14-A15', 'issuer identifier in no party record', ['R9-04'], {'x': doc(unk)}, context((unk,)), [(['@x', 'attribution'], 'unresolved:ISSUER_IDENTITY_UNRESOLVED')])
vector('V14-A16', 'a trusted observation of another artifact bounds nothing here', ['R10-14'], {'a1': BASE['a1']}, context((a2,), key_bindings=bindings(customer='2026-12-05T12:00:00Z')),
       [(['@a1', 'attribution'], 'unresolved:KEY_VALIDITY_UNRESOLVED')])
obs_ = one('bank', 'bank:w-1', [REQ(basis='observed', recipient='bank:w-1')], rid='obs')
vector('V14-A17', 'observed basis is reported, never checked', ['R9-06'], {'x': doc(obs_)}, context((obs_,)),
       [(['@x', 'assertions', 'r1', 'claimed_basis'], 'observed'), (['@x', 'assertions', 'r1', 'self_attestation'], 'not_applicable')])
unkb = one('customer', 'customer:c-1', [REQ(basis='unknown')], rid='unkb')
vector('V14-A18', 'basis unknown', ['R12-01', 'R9-06'], {'x': doc(unkb)}, context((unkb,)), [(['@x', 'assertions', 'r1', 'assertion_structure'], 'established'), (['@x', 'assertions', 'r1', 'self_attestation'], 'not_applicable')])
# ===== P: profile (11, 12)
ref_ = one('provider', 'provider:p-1', [dict(AUTH, assertion_id='ap1', kind='application_report', actor='provider:p-1', basis='self', outcome='refused', authority_domain='https://provider.example', applied_at='2026-12-05T10:00:05Z')])
vector('V14-P01', 'refused outcome with applied_at', ['R12-03'], {'x': doc(ref_)}, context((ref_,)), [(['@x', 'assertions', 'ap1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND')])
for vid, outcome, extra in (('V14-P02', 'pending', {}), ('V14-P03', 'partially_applied', {'applied_at': '2026-12-05T10:00:05Z', 'scope': {'extent': 'partial', 'items': ['payments:send']}})):
    x = one('provider', 'provider:p-1', [dict(AUTH, **extra, assertion_id='ap1', kind='application_report', actor='provider:p-1', basis='self', outcome=outcome, authority_domain='https://provider.example')], rid=vid)
    vector(vid, f'application report {outcome}', ['R12-03', 'R12-05'], {'x': doc(x)}, context((x,)), [(['@x', 'assertions', 'ap1', 'assertion_structure'], 'established')])
r5 = REQ(); del r5['scope']; x5 = one('customer', 'customer:c-1', [r5])
vector('V14-P04', 'scope omitted is reported as derived unknown', ['R12-05', 'R8-03'], {'x': doc(x5)}, context((x5,)),
       [(['@x', 'assertions', 'r1', 'scope_extent'], 'unknown'), (['@x', 'assertions', 'r1', 'provenance', 'scope_extent'], {'derived': True})])
x8 = one('provider', 'provider:p-1', [dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', scope={'extent': 'bogus'}, recipient='', related=[{'relation': 'answers', 'target': ref(a1), 'assertion_id': 'r1'}])], rid='x8')
vector('V14-P05', 'fields the acknowledgement kind does not define, with values invalid for kinds that do', ['R3-09'], {'a1': BASE['a1'], 'k': doc(x8)}, context((a1, x8)),
       [(['@k', 'assertions', 'k1', 'assertion_structure'], 'established'), (['@k', 'assertions', 'k1', 'unknown_fields'], ['recipient', 'scope']), (L0 + ['recipient'], 'established')])
xk = one('customer', 'customer:c-1', [dict(AUTH, assertion_id='z1', kind='suspension', actor='customer:c-1', basis='self', related=[{'relation': 'answers', 'target': ref(a1), 'assertion_id': 'r1'}])])
vector('V14-P06', 'unsupported assertion kind: no links read, no unknown_fields', ['R12-04', 'R13-11'], {'x': doc(xk), 'a1': BASE['a1']}, context((xk,), verification_question={'authority_ref': G77}),
       [(['@x', 'assertions', 'z1', 'assertion_structure'], 'unresolved:UNSUPPORTED_ASSERTION_KIND'), (['@x', 'assertions', 'z1', 'question_relevance'], 'unresolved:UNSUPPORTED_ASSERTION_KIND'),
        (['@x', 'assertions', 'z1', 'links'], [])])
ai = one('customer', 'customer:c-1', [{k: v for k, v in REQ().items() if k != 'authority_ref'}], rid='ai')
vector('V14-P07', 'authority_instance without authority_ref', ['R12-06'], {'x': doc(ai)}, context((ai,)), [(['@x', 'assertions', 'r1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND')])
na = one('customer', 'customer:c-1', [{k: v for k, v in REQ().items() if k not in ('authority_ref', 'authority_instance')}], rid='na')
vector('V14-P08', 'request naming no authority', ['R12-02'], {'x': doc(na)}, context((na,)), [(['@x', 'assertions', 'r1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND')])
dcl_t = one('customer', 'customer:c-1', [dict(assertion_id='d1', kind='declaration', actor='customer:c-1', basis='self', action_ref=ACT, declared_at='2026-12-05T10:00:00Z', scope={'extent': 'total'})], rid='argentum')
vector('V14-P09', 'declaration with a declared time and no effective time (argentum-core revoked_at mapping)', ['R12-02'], {'x': doc(dcl_t)}, context((dcl_t,)),
       [(['@x', 'assertions', 'd1', 'assertion_structure'], 'established'), (['@x', 'assertions', 'd1', 'authority_resolution'], 'unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED')])
for vid, lab, a_ in (('V14-P10', 'basis outside the allowed values', REQ(basis='hearsay')), ('V14-P11', 'empty actor', REQ(actor='')), ('V14-P12', 'malformed event_ref', REQ(event_ref={'namespace': 'x'})),
                     ('V14-P13', 'required recipient null', REQ(recipient=None))):
    x = one('customer', 'customer:c-1', [a_], rid=vid); vector(vid, lab, ['R12-01', 'R12-02', 'R4-04'], {'x': doc(x)}, context((x,)), [(['@x', 'assertions', 'r1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND')])
nok = one('customer', 'customer:c-1', [{k: v for k, v in REQ().items() if k != 'kind'}], rid='nokind')
vector('V14-P14', 'assertion without kind: kind reported as null', ['R12-10', 'R8-04'], {'x': doc(nok)}, context((nok,)),
       [(['@x', 'assertions', 'r1', 'kind'], None), (['@x', 'assertions', 'r1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND'),
        (['@x', 'assertions', 'r1', 'self_attestation'], 'not_established'), (['@x', 'assertions', 'r1', 'links'], [])])
# ===== U: authority (7.2, 7.3, 12.4, 13.3)
qa = one('customer', 'customer:c-1', [areq(action_ref=ACT)])
vector('V14-U01', 'action_ref without a statement', ['R12-07', 'R12-08'], {'q': doc(qa)}, context((qa,)),
       [(['@q', 'assertions', 'r1', 'authority_resolution'], 'unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED'), (['@q', 'assertions', 'r1', 'action_authority_link'], 'unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED')])
vector('V14-U02', 'action_ref resolved by a statement', ['R12-07', 'R12-08', 'R8-03'], {'q': doc(qa)}, context((qa,), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G77, 'authority_instance': INST}]),
       [(['@q', 'assertions', 'r1', 'authority_resolution'], 'established'), (['@q', 'assertions', 'r1', 'provenance'], {'authority_resolution': {'source': 'statements', 'statements': [0]}, 'action_authority_link': {'statements': [0]}})])
qb = one('customer', 'customer:c-1', [dict(REQ(), action_ref=ACT)])
vector('V14-U03', 'both fields, no statement: written authority, action link not established', ['R12-07', 'R12-08'], {'q': doc(qb)}, context((qb,)),
       [(['@q', 'assertions', 'r1', 'authority_resolution'], 'established'), (['@q', 'assertions', 'r1', 'action_authority_link'], 'unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED'),
        (['@q', 'assertions', 'r1', 'provenance', 'authority_resolution'], {'source': 'written', 'statements': []})])
vector('V14-U04', 'both fields, the action maps to another grant', ['R12-07', 'R7-08'], {'q': doc(qb)}, context((qb,), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G99}]),
       [(['@q', 'assertions', 'r1', 'authority_resolution'], 'failed:SUBJECT_OR_AUTHORITY_MISMATCH')])
vector('V14-U05', 'both fields, the action maps to another namespace without a statement', ['R12-07', 'R7-09'], {'q': doc(qb)}, context((qb,), action_authority_statements=[{'action_ref': ACT, 'authority_ref': GX}]),
       [(['@q', 'assertions', 'r1', 'authority_resolution'], 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED')])
vector('V14-U06', 'both fields, another namespace joined by same_authority', ['R12-07', 'R7-07'], {'q': doc(qb)},
       context((qb,), action_authority_statements=[{'action_ref': ACT, 'authority_ref': GX}], authority_statements=[{'same_authority': [G77, GX]}]),
       [(['@q', 'assertions', 'r1', 'authority_resolution'], 'established'), (['@q', 'assertions', 'r1', 'provenance', 'authority_resolution'], {'source': 'written_and_statements', 'statements': [0]})])
vector('V14-U07', 'two statements map the action to different grants', ['R7-05'], {'q': doc(qa)}, context((qa,), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G77}, {'action_ref': ACT, 'authority_ref': G99}]),
       [(['@q', 'assertions', 'r1', 'authority_resolution'], 'unresolved:CONTEXT_CONFLICT')])
vector('V14-U08', 'two statements in unjoined namespaces: undetermined, not a conflict', ['R7-05', 'R7-09'], {'q': doc(qa)}, context((qa,), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G77}, {'action_ref': ACT, 'authority_ref': GX}]),
       [(['@q', 'assertions', 'r1', 'authority_resolution'], 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED')])
vector('V14-U09', 'a statement without instance combines with one with instance', ['R7-05'], {'q': doc(qa)}, context((qa,), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G77}, {'action_ref': ACT, 'authority_ref': G77, 'authority_instance': INST}]),
       [(['@q', 'assertions', 'r1', 'authority_resolution'], 'established'), (['@q', 'assertions', 'r1', 'provenance', 'authority_resolution'], {'source': 'statements', 'statements': [0, 1]})])
BANK = nv('https://bank.example/consents', 'c-9')
qg = one('customer', 'customer:c-1', [areq(authority_ref=G77)]); kg = ack(qg, authority_ref=BANK)
vector('V14-U10', 'link ends in different namespaces, no statement', ['R13-06', 'R13-05', 'R7-09'], {'q': doc(qg), 'k': doc(kg)}, context((qg, kg)),
       [(L0 + ['authority_match'], 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED'), (L0 + ['relationship_support'], 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED')])
ke = ack(qg, authority_ref=GSAME)
vector('V14-U11', 'equal values in two namespaces, no statement', ['R7-09', 'R13-06'], {'q': doc(qg), 'k': doc(ke)}, context((qg, ke)), [(L0 + ['authority_match'], 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED')])
vector('V14-U12', 'equal values in two namespaces, with a same_authority statement', ['R7-07', 'R13-06'], {'q': doc(qg), 'k': doc(ke)}, context((qg, ke), authority_statements=[{'same_authority': [G77, GSAME]}]),
       [(L0 + ['authority_match'], 'established')])
vector('V14-U13', 'statements combine transitively', ['R7-07'], {'q': doc(qg), 'k': doc(kg)}, context((qg, kg), authority_statements=[{'same_authority': [G77, nv('x', '1')]}, {'same_authority': [nv('x', '1'), BANK]}]),
       [(L0 + ['authority_match'], 'established')])
k99 = ack(qg, authority_ref=G99)
vector('V14-U14', 'link ends name different grants in one namespace', ['R13-06', 'R13-05', 'R7-08'], {'q': doc(qg), 'k': doc(k99)}, context((qg, k99)),
       [(L0 + ['authority_match'], 'failed:SUBJECT_OR_AUTHORITY_MISMATCH'), (L0 + ['relationship_support'], 'not_established')])
vector('V14-U15', 'malformed authority statement', ['R7-02', 'R13-06'], {'q': doc(qg), 'k': doc(kg)}, context((qg, kg), authority_statements=[{'same_authority': [G77]}]), [(L0 + ['authority_match'], 'unresolved:CONTEXT_INVALID')])
qi = one('customer', 'customer:c-1', [areq(authority_ref=G77, authority_instance=INST)]); BI = nv('https://bank.example/consent-auths', 'c-9/1'); ki_ = ack(qi, authority_ref=G77, authority_instance=BI)
vector('V14-U16', 'instances in different namespaces, a same_authority statement does not join them', ['R7-10', 'R13-06'], {'q': doc(qi), 'k': doc(ki_)}, context((qi, ki_), authority_statements=[{'same_authority': [INST, BI]}]),
       [(L0 + ['authority_match'], 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED')])
vector('V14-U17', 'instances joined by a same_instance statement', ['R7-07', 'R13-06'], {'q': doc(qi), 'k': doc(ki_)}, context((qi, ki_), authority_statements=[{'same_instance': [INST, BI]}]), [(L0 + ['authority_match'], 'established')])
kn = ack(qb)
vector('V14-U18', 'target contradicts the context, source names no authority', ['R13-05', 'R13-06'], {'q': doc(qb), 'k': doc(kn)}, context((qb, kn), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G99}]),
       [(L0 + ['authority_match'], 'not_applicable'), (L0 + ['relationship_support'], 'not_established'), (L0 + ['recipient'], 'established')])
k77 = ack(qg, authority_ref=G77)
vector('V14-U19', 'same grant, no instance, the question needs one', ['R13-06'], {'q': doc(qg), 'k': doc(k77)}, context((qg, k77), verification_question={'authority_ref': G77, 'authority_instance': INST, 'instance_required': True}),
       [(L0 + ['authority_match'], 'unresolved:INSTANCE_UNRESOLVED')])
qt = one('customer', 'customer:c-1', [areq(action_ref=nv('a', 'conflicted'))]); kt = ack(qt, action_ref=nv('a', 'unmapped'))
vector('V14-U20', 'both ends unresolved for different reasons: the source reason', ['R13-06'], {'q': doc(qt), 'k': doc(kt)},
       context((qt, kt), action_authority_statements=[{'action_ref': nv('a', 'conflicted'), 'authority_ref': G77}, {'action_ref': nv('a', 'conflicted'), 'authority_ref': G99}]),
       [(L0 + ['authority_match'], 'unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED')])
# ===== L: links and recipient (13.1 to 13.4)
km = one('provider', 'provider:p-1', [dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', related=[{'relation': 'answers', 'target': ref(a1), 'assertion_id': 'r9'}])], rid='km')
vector('V14-L01', 'link names an assertion absent from its target', ['R13-03', 'R13-06', 'R13-07'], {'a1': BASE['a1'], 'k': doc(km)}, context((a1, km)),
       [(L0 + ['reference_resolution'], 'failed:LINK_MISMATCH'), (L0 + ['authority_match'], 'not_applicable'), (L0 + ['recipient'], 'not_established')])
ku = ack(a1, **AUTH)
vector('V14-L02', 'link target not presented', ['R13-03', 'R13-05', 'R13-06', 'R13-07'], {'k': doc(ku)}, context((ku,)),
       [(L0 + ['reference_resolution'], 'unresolved:LINK_TARGET_UNAVAILABLE'), (L0 + ['authority_match'], 'unresolved:LINK_TARGET_UNAVAILABLE'),
        (L0 + ['relationship_support'], 'unresolved:LINK_TARGET_UNAVAILABLE'), (L0 + ['recipient'], 'unresolved:RECIPIENT_UNRESOLVED')])
dcl = one('customer', 'customer:c-1', [dict(AUTH, assertion_id='d1', kind='declaration', actor='customer:c-1', basis='self', declared_effective_at='2026-12-05T10:00:00Z')]); kd = ack(dcl, 'd1')
vector('V14-L03', 'acknowledgement of a declaration', ['R13-07'], {'d': doc(dcl), 'k': doc(kd)}, context((dcl, kd)), [(L0 + ['recipient'], 'not_applicable'), (L0 + ['relationship_support'], 'established')])
r3 = REQ(); del r3['recipient']; q3 = one('customer', 'customer:c-1', [r3]); k3 = ack(q3)
vector('V14-L04', 'target request without recipient', ['R13-05', 'R13-07'], {'q': doc(q3), 'k': doc(k3)}, context((q3, k3)), [(L0 + ['relationship_support'], 'not_established'), (L0 + ['recipient'], 'not_established')])
for vid, basis in (('V14-L05', 'observed'), ('V14-L06', 'relayed')):
    x = ack(a1, basis=basis, rid=vid); vector(vid, f'acknowledgement with basis {basis}: a report, not the recipient\'s own', ['R13-07'], {'a1': BASE['a1'], 'k': doc(x)}, context((a1, x)), [(L0 + ['recipient'], 'not_established')])
q4 = one('customer', 'customer:c-1', [REQ(recipient='bank:w-1')]); k4 = ack(q4)
vector('V14-L07', 'recipient identifier in two party records', ['R13-07', 'R7-03'], {'q': doc(q4), 'k': doc(k4)}, context((q4, k4), party_records=copy.deepcopy(PARTIES) + [{'party_id': 'dup', 'identifiers': ['bank:w-1']}]),
       [(L0 + ['recipient'], 'unresolved:CONTEXT_CONFLICT')])
qr = one('customer', 'customer:c-1', [REQ(recipient='bank:w-1')]); kr = ack(qr, actor='bank:agent-9', party='bank-agent', issuer='bank:agent-9', rid='kr')
def rep(f, u, kinds=('acknowledgement',), r='bank-agent', p='bank'): return {'representative': r, 'principal': p, 'kinds': list(kinds), 'valid_from': f, 'valid_until': u}
def cmp_(f, u, kinds=('acknowledgement',), p='bank'): return {'principal': p, 'kinds': list(kinds), 'valid_from': f, 'valid_until': u}
RQ = {'q': doc(qr), 'k': doc(kr)}
for vid, lab, kw, want, prov in (
    ('V14-L08', 'representative for all time', {'representation': [rep(None, None)]}, 'established', {'recipient': {'basis': 'representation', 'rows': [0]}}),
    ('V14-L09', 'representative until after the bound', {'representation': [rep(None, '2026-12-06T00:00:00Z')]}, 'established', None),
    ('V14-L10', 'adjacent representation intervals together cover W', {'representation': [rep(None, '2026-01-01T00:00:00Z'), rep('2026-01-01T00:00:00Z', None)]}, 'established', {'recipient': {'basis': 'representation', 'rows': [0, 1]}}),
    ('V14-L11', 'representative only from 2027', {'representation': [rep('2027-01-01T00:00:00Z', None)]}, 'unresolved:RECIPIENT_UNRESOLVED', None),
    ('V14-L12', 'representative ended before the bound', {'representation': [rep(None, '2026-12-05T10:30:00Z')]}, 'unresolved:RECIPIENT_UNRESOLVED', None),
    ('V14-L13', 'complete list without the acknowledging party', {'representation_complete': [cmp_(None, None)]}, 'failed:RECIPIENT_MISMATCH', {'recipient': {'basis': 'representation_complete', 'rows': [0]}}),
    ('V14-L14', 'complete list, an authorization for another kind only', {'representation': [rep(None, None, kinds=('notification',))], 'representation_complete': [cmp_(None, None)]}, 'failed:RECIPIENT_MISMATCH', None),
    ('V14-L15', 'complete list, an authorization overlapping part of W', {'representation': [rep('2026-06-01T00:00:00Z', None)], 'representation_complete': [cmp_(None, None)]}, 'unresolved:RECIPIENT_UNRESOLVED', None),
    ('V14-L16', 'completeness covers only part of W', {'representation_complete': [cmp_('2026-01-01T00:00:00Z', None)]}, 'unresolved:RECIPIENT_UNRESOLVED', None),
    ('V14-L17', 'the recipient has another representative: no effect on the issuer', {'representation': [rep(None, None, r='customer')], 'representation_complete': [cmp_(None, None)]}, 'failed:RECIPIENT_MISMATCH', None),
    ('V14-L18', 'representation row naming an unknown party', {'representation': [rep(None, None, r='nobody')]}, 'unresolved:CONTEXT_INVALID', None),
    ('V14-L19', 'completeness row with an unknown kind', {'representation_complete': [cmp_(None, None, kinds=('suspension',))]}, 'unresolved:CONTEXT_INVALID', None),
    ('V14-L20', 'a valid covering row beside an invalid one', {'representation': [rep(None, None), rep('2026-12-05T00:00:00Z', '2026-01-01T00:00:00Z')]}, 'unresolved:CONTEXT_INVALID', None),
    ('V14-L21', 'the context says nothing about the acknowledging party', {}, 'unresolved:RECIPIENT_UNRESOLVED', None)):
    req_ids = ['R13-08'] + (['R13-09'] if 'MISMATCH' in want or 'complete' in lab else []) + (['R13-10', 'R7-01', 'R7-02'] if 'INVALID' in want else [])
    kr_ = [(L0 + ['recipient'], want)] + ([(L0 + ['provenance'], prov)] if prov else [])
    vector(vid, lab, req_ids, RQ, context((qr, kr), **kw), kr_)
bsib = one('bank', 'bank:w-1', [REQ(basis='observed', recipient='bank:w-1'), dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='bank:w-1', basis='self', related=[{'relation': 'answers', 'assertion_id': 'r1'}])], rid='sib')
vector('V14-L22', 'sibling link inside one artifact', ['R13-03', 'R13-07'], {'b': doc(bsib)}, context((bsib,)),
       [(['@b', 'assertions', 'k1', 'links', 0, 'reference_resolution'], 'established'), (['@b', 'assertions', 'k1', 'links', 0, 'recipient'], 'established')])
bself = one('bank', 'bank:w-1', [dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='bank:w-1', basis='self', related=[{'relation': 'answers', 'assertion_id': 'k1'}])], rid='self')
vector('V14-L23', 'a sibling link to its own assertion', ['R13-03'], {'b': doc(bself)}, context((bself,)), [(['@b', 'assertions', 'k1', 'links', 0, 'reference_resolution'], 'failed:LINK_MISMATCH')])
kdup = one('provider', 'provider:p-1', [dict(assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', related=[{'relation': 'answers', 'target': ref(a1), 'assertion_id': 'r1'}] * 2)], rid='kdup')
vector('V14-L24', 'the same link twice', ['R13-01'], {'a1': BASE['a1'], 'k': doc(kdup)}, context((a1, kdup)),
       [(['@k', 'assertions', 'k1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND'), (['@k', 'assertions', 'k1', 'links'], [])])
kex = one('provider', 'provider:p-1', [dict(assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', related=[{'relation': 'answers', 'target': ref(a1), 'assertion_id': 'r1', 'note': 'x'}])], rid='kex')
vector('V14-L25', 'a link with an extra key', ['R13-01'], {'a1': BASE['a1'], 'k': doc(kex)}, context((a1, kex)), [(['@k', 'assertions', 'k1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND')])
kap = one('provider', 'provider:p-1', [dict(assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', related=[{'relation': 'answers', 'target': ref(a1), 'assertion_id': 'r1'}, {'relation': 'applies', 'target': ref(a1), 'assertion_id': 'r1'}])], rid='kap')
vector('V14-L26', 'an applies link from an acknowledgement', ['R13-02', 'R13-03'], {'a1': BASE['a1'], 'k': doc(kap)}, context((a1, kap)),
       [(['@k', 'assertions', 'k1', 'links', 0, 'reference_resolution'], 'established'), (['@k', 'assertions', 'k1', 'links', 1, 'reference_resolution'], 'failed:LINK_MISMATCH')])
TC2 = one('provider', 'provider:p-1', [dict(AUTH, assertion_id='ap1', kind='application_report', actor='provider:p-1', basis='self', outcome='refused', applied_at='2026-12-05T10:00:05Z', authority_domain='https://provider.example', related=[{'relation': 'applies', 'target': ref(a1), 'assertion_id': 'r1'}])], rid='tc2')
vector('V14-L27', 'a malformed report still has its link read, and cannot support it', ['R13-04', 'R13-05'], {'a1': BASE['a1'], 'x': doc(TC2)}, context((a1, TC2)),
       [(['@x', 'assertions', 'ap1', 'links', 0, 'attributed_link_claim'], 'not_established'), (['@x', 'assertions', 'ap1', 'links', 0, 'relationship_support'], 'not_established')])
vector('V14-L28', 'link from a record whose key is retired and not time-bounded', ['R13-04', 'R13-05'], {'a1': BASE['a1'], 'a2': BASE['a2']}, context((a1,), key_bindings=bindings(provider='2026-12-05T12:00:00Z')),
       [(['@a2', 'assertions', 'k1', 'links', 0, 'attributed_link_claim'], 'unresolved:KEY_VALIDITY_UNRESOLVED'), (['@a2', 'assertions', 'k1', 'links', 0, 'relationship_support'], 'unresolved:KEY_VALIDITY_UNRESOLVED')])
kna = one('provider', 'provider:p-1', [dict(assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', related=[{'relation': 'answers', 'target': ref(a1)}])], rid='kna')
vector('V14-L29', 'a link to another artifact without assertion_id', ['R13-01'], {'a1': BASE['a1'], 'k': doc(kna)}, context((a1, kna)), [(['@k', 'assertions', 'k1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND')])
# ===== Q: question relevance (13.5)
n2 = one('customer', 'customer:c-1', [dict(assertion_id='n1', kind='notification', actor='customer:c-1', basis='self', recipient='bank:w-1', related=[{'relation': 'notifies_about', 'target': ref(a1), 'assertion_id': 'r1'}])], rid='n')
kb2 = one('bank', 'bank:w-1', [dict(assertion_id='k2', kind='acknowledgement', actor='bank:w-1', basis='self', related=[{'relation': 'answers', 'target': ref(n2), 'assertion_id': 'n1'}])], rid='kb')
vector('V14-Q01', 'relevance through two links', ['R13-12'], {'a1': BASE['a1'], 'n': doc(n2), 'k': doc(kb2)}, context((a1, n2, kb2), verification_question={'authority_ref': G77}),
       [(['@k', 'assertions', 'k2', 'question_relevance'], 'established'), (['@k', 'assertions', 'k2', 'provenance', 'question_relevance'], {'links': [0]}), (['@n', 'assertions', 'n1', 'question_relevance'], 'established')])
vector('V14-Q02', 'the question asks another grant', ['R13-11', 'R13-12'], {'a1': BASE['a1'], 'k': doc(ack(a1))}, context((a1,), verification_question={'authority_ref': G99}),
       [(['@a1', 'assertions', 'r1', 'question_relevance'], 'failed:SUBJECT_OR_AUTHORITY_MISMATCH'), (['@k', 'assertions', 'k1', 'question_relevance'], 'failed:SUBJECT_OR_AUTHORITY_MISMATCH')])
vector('V14-Q03', 'acknowledgement without authority, target unavailable', ['R13-12'], {'k': doc(ack(a1))}, context((), verification_question={'authority_ref': G77}), [(['@k', 'assertions', 'k1', 'question_relevance'], 'unresolved:LINK_TARGET_UNAVAILABLE')])
vector('V14-Q04', 'a question that needs an instance and names none', ['R7-11'], {'a1': BASE['a1']}, context((a1,), verification_question={'authority_ref': G77, 'instance_required': True}),
       [(['@a1', 'assertions', 'r1', 'question_relevance'], 'unresolved:CONTEXT_INVALID')])
qa_ = one('customer', 'customer:c-1', [areq(authority_ref=G77)], rid='qa'); qb_ = one('customer', 'customer:c-1', [areq(authority_ref=G99)], rid='qb')
k2l = one('provider', 'provider:p-1', [dict(assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', related=[{'relation': 'answers', 'target': ref(qb_), 'assertion_id': 'r1'}, {'relation': 'answers', 'target': ref(qa_), 'assertion_id': 'r1'}])], rid='k2l')
vector('V14-Q05', 'acknowledgement answers requests about two grants: concerns the asked one', ['R13-12'], {'qa': doc(qa_), 'qb': doc(qb_), 'k': doc(k2l)}, context((qa_, qb_, k2l), verification_question={'authority_ref': G77}),
       [(['@k', 'assertions', 'k1', 'question_relevance'], 'established'), (['@k', 'assertions', 'k1', 'provenance', 'question_relevance'], {'links': [1]})])
bad_sig_req = copy.deepcopy(a1); bad_sig_req['signature'] = bad_sig_req['signature'][:-2] + ('00' if bad_sig_req['signature'][-2:] != '00' else '01')
kbs = ack(bad_sig_req)
vector('V14-Q06', 'relevance through a target with an invalid signature: the bytes are fixed by the digest', ['R13-13', 'R13-05'], {'q': doc(bad_sig_req), 'k': doc(kbs)}, context((kbs,), verification_question={'authority_ref': G77}),
       [(['@q', 'integrity'], 'failed:INVALID_SIGNATURE'), (['@k', 'assertions', 'k1', 'question_relevance'], 'established'), (L0 + ['relationship_support'], 'not_established')])
vector('V14-Q07', 'relevance through a malformed target', ['R13-13', 'R13-12'], {'q': doc(q3), 'k': doc(k3)}, context((q3, k3), verification_question={'authority_ref': G77}),
       [(['@k', 'assertions', 'k1', 'question_relevance'], 'not_established')])
qn = one('customer', 'customer:c-1', [areq(action_ref=nv('a', 'unmapped'))], rid='qn')
for vid, order, wantr in (('V14-Q08', ['missing', 'qn'], 'LINK_TARGET_UNAVAILABLE'), ('V14-Q09', ['qn', 'missing'], 'AUTHORITY_VIA_ACTION_UNRESOLVED')):
    links = [{'relation': 'answers', 'target': ('sha256:' + '1' * 64) if o == 'missing' else ref(qn), 'assertion_id': 'r1'} for o in order]
    ko2 = one('provider', 'provider:p-1', [dict(assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', related=links)], rid='ko' + order[0])
    vector(vid, f'two unresolved links, first in related order is {order[0]}', ['R13-12'], {'qn': doc(qn), 'k': doc(ko2)}, context((qn, ko2), verification_question={'authority_ref': G77}),
           [(['@k', 'assertions', 'k1', 'question_relevance'], f'unresolved:{wantr}')])
# ===== T: time evidence on real freetsa.org tokens (10)
TOK = {k: open(f'tsa2/{k}.tst', 'rb').read().hex() for k in ('a2', 'a4')}
ev = lambda k: [{'type': 'rfc3161', 'proof': TOK[k]}]
vector('V14-T01', 'freetsa token, no accuracy in the token, policy assumes 60 s', ['R10-07', 'R10-10', 'R10-15', 'R8-03', 'R8-06'], {'a2': doc(a2, ev('a2'))}, context((), timestamp_policy=FREETSA),
       [(['@a2', 'existence'], {'state': 'established', 'upper_bound': '2026-12-05T23:30:11Z', 'sources': [{'input': 'a2', 'index': 0}]}),
        (['@a2', 'evidence', 0, 'provenance', 'entry'], 0), (['@a2', 'evidence', 0, 'provenance', 'policy_id'], 'freetsa-1.2.3.4.1')])
vector('V14-T02', 'the same token presented for another artifact', ['R10-06'], {'a1': doc(a1, ev('a2'))}, context((), timestamp_policy=FREETSA),
       [(['@a1', 'evidence', 0, 'state'], 'failed:TIME_EVIDENCE_UNBOUND'), (['@a1', 'existence', 'state'], 'not_established'), (['@a1', 'evidence', 0, 'provenance'], {})])
vector('V14-T03', 'signer not accepted, its certificate embedded', ['R10-07', 'R10-15'], {'a2': doc(a2, ev('a2'))}, context((), timestamp_policy=NOPOL),
       [(['@a2', 'evidence', 0, 'state'], 'unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE'), (['@a2', 'existence', 'state'], 'unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE')])
comp = copy.deepcopy(FREETSA); comp['entries'][0]['compromised_at'] = '2099-01-01T00:00:00Z'
vector('V14-T04', 'entry marks the authority compromised, the time is not compared', ['R10-09'], {'a2': doc(a2, ev('a2'))}, context((), timestamp_policy=comp), [(['@a2', 'evidence', 0, 'state'], 'unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE')])
noacc = copy.deepcopy(FREETSA); noacc['entries'][0]['absent_accuracy_ns'] = None
vector('V14-T05', 'no accuracy in the token or the policy', ['R10-10'], {'a2': doc(a2, ev('a2'))}, context((), timestamp_policy=noacc), [(['@a2', 'evidence', 0, 'state'], 'unresolved:TIME_ACCURACY_UNAVAILABLE')])
fl = copy.deepcopy(FREETSA); fl['entries'][0]['floor_ns'] = 120_000_000_000
vector('V14-T06', 'floor wider than the assumed accuracy', ['R10-10'], {'a2': doc(a2, ev('a2'))}, context((), timestamp_policy=fl), [(['@a2', 'existence', 'upper_bound'], '2026-12-05T23:31:11Z')])
bad = bytearray.fromhex(TOK['a2']); bad[-5] ^= 1
vector('V14-T07', 'one byte of the token signature changed', ['R10-05'], {'a2': doc(a2, [{'type': 'rfc3161', 'proof': bad.hex()}])}, context((), timestamp_policy=FREETSA), [(['@a2', 'evidence', 0, 'state'], 'failed:TIME_EVIDENCE_INVALID')])
vector('V14-T08', 'an unsupported evidence type beside a valid token', ['R10-01', 'R3-07', 'R10-15'], {'a2': doc(a2, [{'type': 'opentimestamps', 'proof': '00'}] + ev('a2'))}, context((), timestamp_policy=FREETSA),
       [(['@a2', 'evidence', 0, 'state'], 'unresolved:UNSUPPORTED_EVIDENCE_MECHANISM'), (['@a2', 'existence', 'state'], 'established')])
for vid, lab, proof in (('V14-T09', 'proof in uppercase hex', TOK['a2'].upper()), ('V14-T10', 'empty proof', ''), ('V14-T11', 'odd-length proof', TOK['a2'][:-1])):
    vector(vid, lab, ['R4-01', 'R3-07'], {'a2': doc(a2, [{'type': 'rfc3161', 'proof': proof}])}, context((), timestamp_policy=FREETSA), [(ST('a2'), 'established'), (['@a2', 'evidence', 0, 'state'], 'failed:TIME_EVIDENCE_INVALID')])
vector('V14-T12', 'provider key retired after the token bound: attribution through time evidence', ['R9-01', 'R10-15'], {'a2': doc(a2, ev('a2'))}, context((), timestamp_policy=FREETSA, key_bindings=bindings(provider='2026-12-06T00:00:00Z')),
       [(['@a2', 'attribution'], 'established')])
vector('V14-T13', 'the same retired key without time evidence', ['R9-01'], {'a2': doc(a2)}, context((), timestamp_policy=FREETSA, key_bindings=bindings(provider='2026-12-06T00:00:00Z')), [(['@a2', 'attribution'], 'unresolved:KEY_VALIDITY_UNRESOLVED')])
vector('V14-T14', 'the same artifact in two documents, the token in one', ['R5-06', 'R10-15'], {'p': doc(a2, ev('a2')), 'q': doc(a2)}, context((), timestamp_policy=FREETSA),
       [(['@q', 'existence', 'state'], 'established'), (['findings', 0, 'code'], 'DUPLICATE_ARTIFACT')])
vector('V14-T15', 'one token twice: both entries are sources of the bound', ['R10-15', 'R8-05'], {'a2': doc(a2, ev('a2') * 2)}, context((), timestamp_policy=FREETSA),
       [(['@a2', 'existence', 'sources'], [{'input': 'a2', 'index': 0}, {'input': 'a2', 'index': 1}])])
vector('V14-T16', 'a trusted observation earlier than the token wins', ['R10-15', 'R10-14'], {'a2': doc(a2, ev('a2'))}, context((a2,), timestamp_policy=FREETSA),
       [(['@a2', 'existence', 'upper_bound'], '2026-12-05T11:00:00Z'), (['@a2', 'existence', 'sources'], [{'observation': 0}])])
# ===== TP: time evidence on the persistent synthetic PKI (10.1, 10.2)
M = PK.setup(); GEN = (M['gen'] + 'Z').encode(); D1 = digest(a1).hex()
acc = lambda s: PK.der(0x30, PK.i(s)); EMPTY = PK.der(0x30, b'')
POL = lambda *entries: {'policy_id': 'aar-test-pki', 'version': '1', 'entries': list(entries)}
E_RSA = PK.entry('rsa')
def gen_plus(sec): import calendar, time as _t; t = calendar.timegm(_t.strptime(M['gen'], '%Y%m%d%H%M%S')) + sec; return _t.strftime('%Y-%m-%dT%H:%M:%SZ', _t.gmtime(t))
def tv(vid, lab, reqs, name, signer, info, policy, want_state, want_bound=None, **tk):
    tok = PK.token(name, signer, info, **tk)
    kr = [(['@x', 'evidence', 0, 'state'], want_state)] + ([(['@x', 'existence', 'upper_bound'], want_bound)] if want_bound else [])
    vector(vid, lab, reqs, {'x': doc(a1, [{'type': 'rfc3161', 'proof': tok}])}, context((), timestamp_policy=policy), kr)
TI = lambda **kw: PK.tstinfo(D1, GEN, **kw)
tv('V14-TP01', 'RSA signer, accuracy 1 s, floor 1 s', ['R10-07', 'R10-08', 'R10-10'], 'rsa_ok', 'rsa', TI(accuracy_der=acc(1)), POL(E_RSA), 'established', gen_plus(1))
tv('V14-TP02', 'empty Accuracy sequence: zero, the floor applies', ['R10-11'], 'rsa_empty_acc', 'rsa', TI(accuracy_der=EMPTY), POL(PK.entry('rsa', floor_ns=5_000_000_000)), 'established', gen_plus(5))
tv('V14-TP03', 'accuracy 90 s widens a 60 s floor', ['R10-10'], 'rsa_acc90', 'rsa', TI(accuracy_der=acc(90)), POL(PK.entry('rsa', floor_ns=60_000_000_000)), 'established', gen_plus(90))
tv('V14-TP04', 'accuracy millis 0 is outside the domain', ['R10-11'], 'rsa_millis0', 'rsa', TI(accuracy_der=PK.der(0x30, PK.der(0x80, b'\x00'))), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tv('V14-TP05', 'accuracy millis and micros: bound includes 1.5 ms', ['R10-11', 'R8-06'], 'rsa_msus', 'rsa', TI(accuracy_der=PK.der(0x30, PK.i(2) + PK.der(0x80, b'\x01') + PK.der(0x81, b'\x01\xf4'))), POL(PK.entry('rsa', floor_ns=0)),
   'established', gen_plus(2)[:-1] + '.0015Z')
crit = PK.der(0xa1, PK.der(0x30, PK.oid('1.2.3.4.99') + PK.der(0x01, b'\xff') + PK.der(0x04, b'\x05\x00')))
noncrit = PK.der(0xa1, PK.der(0x30, PK.oid('1.2.3.4.99') + PK.der(0x04, b'\x05\x00')))
tv('V14-TP06', 'critical TSTInfo extension', ['R10-06'], 'rsa_crit', 'rsa', TI(accuracy_der=acc(1), tail=crit), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tv('V14-TP07', 'non-critical TSTInfo extension', ['R10-06'], 'rsa_noncrit_ext', 'rsa', TI(accuracy_der=acc(1), tail=noncrit), POL(E_RSA), 'established')
tv('V14-TP08', 'TSTInfo version 2', ['R10-06'], 'rsa_v2', 'rsa', TI(accuracy_der=acc(1), version=2), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tv('V14-TP09', 'policy OID 2.48 (bytes 81 00), only 2.49.0 accepted', ['R10-02', 'R10-07'], 'rsa_oid248', 'rsa', TI(accuracy_der=acc(1), policy='2.48'), POL(PK.entry('rsa', policy_oid='2.49.0')), 'unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE')
tv('V14-TP10', 'policy OID 2.48 accepted', ['R10-02', 'R10-07'], 'rsa_oid248', 'rsa', None, POL(PK.entry('rsa', policy_oid='2.48')), 'established')
tv('V14-TP11', 'ECDSA P-256 signer with SHA-256', ['R10-04'], 'ec_ok', 'ec', TI(accuracy_der=acc(1)), POL(PK.entry('ec')), 'established')
tv('V14-TP12', 'ECDSA written as ecdsa-with-SHA384 beside a SHA-256 digest', ['R10-04'], 'ec_relabel', 'ec', TI(accuracy_der=acc(1)), POL(PK.entry('ec')), 'failed:TIME_EVIDENCE_INVALID',
   patch=(bytes.fromhex('06082a8648ce3d040302'), bytes.fromhex('06082a8648ce3d040303')))
tv('V14-TP13', 'RSA written as sha512WithRSAEncryption beside a SHA-256 digest', ['R10-04'], 'rsa_relabel', 'rsa', TI(accuracy_der=acc(1)), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID',
   patch=(bytes.fromhex('06092a864886f70d010101'), bytes.fromhex('06092a864886f70d01010d')))
tv('V14-TP14', 'RSA-PSS signer: outside the 0.1 profile', ['R10-04'], 'rsa_pss', 'rsa', TI(accuracy_der=acc(1)), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID', keyopt=('rsa_padding_mode:pss', 'rsa_pss_saltlen:32'))
tv('V14-TP15', 'SHA-1 SignerInfo digest', ['R10-04'], 'rsa_sha1', 'rsa', TI(accuracy_der=acc(1)), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID', md='sha1')
tv('V14-TP16', 'extended key usage not critical', ['R10-08'], 'noncrit_eku', 'noncrit', TI(accuracy_der=acc(1)), POL(PK.entry('noncrit')), 'failed:TIME_EVIDENCE_INVALID')
tv('V14-TP17', 'self-signed timestamping signer as its own anchor', ['R10-08'], 'self_ok', 'self', TI(accuracy_der=acc(1)), POL(PK.entry('self', anchors=('self',))), 'established')
tv('V14-TP18', 'self-signed anchor with serverAuth instead of timeStamping', ['R10-08'], 'self_server', 'selfserver', TI(accuracy_der=acc(1)), POL(PK.entry('selfserver', anchors=('selfserver',))), 'failed:TIME_EVIDENCE_INVALID')
tv('V14-TP19', 'genTime before the signer certificate was valid', ['R10-08'], 'rsa_before', 'rsa', PK.tstinfo(D1, b'20261205120000Z', accuracy_der=acc(1)), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tv('V14-TP20', 'signer certificate not embedded, found through the policy', ['R10-05'], 'rsa_nocert', 'rsa', TI(accuracy_der=acc(1)), POL(E_RSA), 'established', nocerts=True)
tv('V14-TP21', 'signer certificate not embedded and not in the policy', ['R10-05'], 'rsa_nocert', 'rsa', None, POL(PK.entry('rsa2')), 'unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE')
tv('V14-TP22', 'two entries for one signer and policy with different floors', ['R10-07'], 'rsa_ok', 'rsa', None, POL(E_RSA, PK.entry('rsa', floor_ns=2_000_000_000)), 'unresolved:CONTEXT_CONFLICT')
tv('V14-TP23', 'two identical entries count once', ['R10-07'], 'rsa_ok', 'rsa', None, POL(E_RSA, copy.deepcopy(E_RSA)), 'established')
tv('V14-TP24', 'embedded signer is not the policy signer', ['R10-07'], 'rsa_ok', 'rsa', None, POL(PK.entry('rsa2')), 'unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE')
tv('V14-TP25', 'policy floor of 2^53 nanoseconds', ['R10-13'], 'rsa_ok', 'rsa', None, POL(PK.entry('rsa', floor_ns=2**53)), 'unresolved:CONTEXT_INVALID')
bl = PK.entry('rsa'); bl['signer_certificate'] = bl['signer_certificate'][:64] + '\n' + bl['signer_certificate'][64:]
tv('V14-TP26', 'policy certificate base64 with a line break', ['R10-13'], 'rsa_ok', 'rsa', None, POL(bl), 'unresolved:CONTEXT_INVALID')
tv('V14-TP27', 'policy entry with no trust anchors', ['R10-13'], 'rsa_ok', 'rsa', None, POL(dict(E_RSA, trust_anchors=[])), 'unresolved:CONTEXT_INVALID')
sdv = bytes.fromhex(PK.token('rsa_ok', 'rsa', None)); t0, a0, e0 = s2v5.tlv(sdv, 0); ci = s2v5.children(sdv, a0, e0); sd = s2v5.children(sdv, ci[1][1], ci[1][2]); fl_ = s2v5.children(sdv, sd[0][1], sd[0][2])
sdv1 = bytearray(sdv); sdv1[fl_[0][1]] = 1
vector('V14-TP28', 'SignedData version 1 (unsigned field) instead of 3', ['R10-03'], {'x': doc(a1, [{'type': 'rfc3161', 'proof': bytes(sdv1).hex()}])}, context((), timestamp_policy=POL(E_RSA)), [(['@x', 'evidence', 0, 'state'], 'failed:TIME_EVIDENCE_INVALID')])
# ===== round 14b: points raised by the independent build (AMBIGUITIES.md A1 to A34)
okd = one('customer', 'customer:c-1', [REQ(kind={'name': 'request'})], rid='kobj')
vector('V14-P17', 'kind that is an object, not a string', ['R12-10'], {'x': doc(okd)}, context((okd,)), [(['@x', 'assertions', 'r1', 'kind'], None), (['@x', 'assertions', 'r1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND')])
nul = one('customer', 'customer:c-1', [REQ(note={'a': None})], rid='nullunk')
vector('V14-P15', 'a null inside an unknown field', ['R12-12', 'R3-09'], {'x': doc(nul)}, context((nul,)), [(['@x', 'assertions', 'r1', 'assertion_structure'], 'established'), (['@x', 'assertions', 'r1', 'unknown_fields'], ['note'])])
nul2 = one('customer', 'customer:c-1', [REQ(requested_effective_at=None)], rid='nulldef')
vector('V14-P18', 'a null in an optional field the kind defines', ['R12-12'], {'x': doc(nul2)}, context((nul2,)), [(['@x', 'assertions', 'r1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND')])
ar = one('customer', 'customer:c-1', [REQ(actor_role='')], rid='role')
vector('V14-P16', 'empty actor_role', ['R12-11'], {'x': doc(ar)}, context((ar,)), [(['@x', 'assertions', 'r1', 'assertion_structure'], 'established')])
vector('V14-S30', 'a noncharacter U+FFFE in a string', ['R3-10'], {'x': BASE['a1'].replace('customer:c-1', 'customer:\\ufffe', 1)}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
vector('V14-S32', 'a noncharacter U+FDD0 in a member name', ['R3-10'], {'x': BASE['a1'].replace('"evidence"', '"evidence", "\\ufdd0": "x"', 1).replace('"evidence", "\\ufdd0": "x": []', '"evidence": [], "\\ufdd0": "x"')}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
ea = sign('customer', record('customer:c-1', 'r', '2026-12-05T10:00:00Z', [REQ(assertion_id='')]))
vector('V14-S31', 'an empty assertion_id', ['R5-07'], {'x': doc(ea)}, context(), [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
vector('V14-U21', 'equal references with a malformed authority statement', ['R7-15'], {'q': doc(qg), 'k': doc(k77)}, context((qg, k77), authority_statements=[{'same_authority': [G77]}]),
       [(L0 + ['authority_match'], 'established')])
dupp = copy.deepcopy(PARTIES) + [{'party_id': 'customer', 'identifiers': ['customer:c-2']}]
vector('V14-A19', 'party records with a duplicate party_id', ['R7-12'], {'a1': BASE['a1']}, context((a1,), party_records=dupp),
       [(['@a1', 'attribution'], 'unresolved:CONTEXT_INVALID'), (['@a1', 'assertions', 'r1', 'self_attestation'], 'unresolved:CONTEXT_INVALID')])
badkey = bindings() + [{'key': 'ZZ', 'party': 'bank', 'valid_from': None, 'valid_until': None}]
vector('V14-A20', 'a key binding whose key is not hex: every attribution is affected', ['R7-13'], {'a1': BASE['a1'], 'a2': BASE['a2']}, context((a1, a2), key_bindings=badkey),
       [(['@a1', 'attribution'], 'unresolved:CONTEXT_INVALID'), (['@a2', 'attribution'], 'unresolved:CONTEXT_INVALID')])
inv = [b for b in bindings() if b['party'] != 'customer'] + [{'key': KEYS['customer'][1], 'party': 'customer', 'valid_from': '2026-06-01T00:00:00Z', 'valid_until': '2026-01-01T00:00:00Z'}]
vector('V14-A21', 'a key binding that ends before it starts: only its key is affected', ['R7-13', 'R7-02', 'R7-06'], {'a1': BASE['a1'], 'a2': BASE['a2']}, context((a1, a2), key_bindings=inv),
       [(['@a1', 'attribution'], 'unresolved:CONTEXT_INVALID'), (['@a2', 'attribution'], 'established')])
unk2 = sign('bank-agent', record('someone:unknown', 'u2', '2026-12-05T10:00:00Z', [REQ(actor='someone:unknown')]))
vector('V14-A22', 'no binding for the key and an unknown issuer: the binding reason comes first', ['R9-07'], {'x': doc(unk2)}, context((unk2,), key_bindings=[b for b in bindings() if b['party'] != 'bank-agent']),
       [(['@x', 'attribution'], 'unresolved:KEY_BINDING_UNAVAILABLE')])
vector('V14-A23', 'issuer in two party records and a binding naming an absent party for its key: CONTEXT_INVALID comes first', ['R9-07'], {'a2': BASE['a2']},
       context((a2,), party_records=pc, key_bindings=bindings() + [{'key': KEYS['provider'][1], 'party': 'nobody', 'valid_from': None, 'valid_until': None}]),
       [(['@a2', 'attribution'], 'unresolved:CONTEXT_INVALID')])
ctxo = context((a1,)); ctxo['observations'].append({'artifact_digest': ref(a1), 'observed_at': 'yesterday'})
vector('V14-E01', 'a malformed observation of this artifact beside a valid one', ['R10-21'], {'a1': BASE['a1']}, ctxo, [(['@a1', 'existence', 'state'], 'unresolved:CONTEXT_INVALID')])
ctxo2 = context((a1,)); ctxo2['observations'].append({'artifact_digest': ref(a2), 'observed_at': 'yesterday'})
vector('V14-E02', 'a malformed observation of another artifact', ['R10-21', 'R7-06'], {'a1': BASE['a1']}, ctxo2, [(['@a1', 'existence', 'state'], 'established')])
ctxo3 = context((a1,)); ctxo3['observations'].append({'artifact_digest': 'sha256:XYZ', 'observed_at': '2026-12-05T11:00:00Z'})
vector('V14-E03', 'an observation whose digest is unreadable affects every artifact', ['R10-21'], {'a1': BASE['a1']}, ctxo3, [(['@a1', 'existence', 'state'], 'unresolved:CONTEXT_INVALID')])
cs = context(); del cs['observations']
vector('V14-C01', 'a context without observations', ['R7-14'], {'a1': BASE['a1']}, cs, [(['findings'], [{'code': 'CONTEXT_SHAPE_INVALID', 'artifacts': [], 'inputs': []}]), (['inputs'], {})])
cs2 = context(); cs2['timestamp_policy'] = {'policy_id': 1 if False else 'p', 'version': 'v', 'entries': {}}
vector('V14-C02', 'a timestamp policy whose entries is not a list', ['R7-14'], {'a1': BASE['a1']}, cs2, [(['findings', 0, 'code'], 'CONTEXT_SHAPE_INVALID')])
vector('V14-T17', 'an unsupported evidence type with a proof in uppercase hex: encoding first', ['R10-20'], {'a2': doc(a2, [{'type': 'opentimestamps', 'proof': 'AB'}])}, context(), [(['@a2', 'evidence', 0, 'state'], 'failed:TIME_EVIDENCE_INVALID')])
E_RSA2A = PK.entry('rsa', anchors=('ca', 'self')); E_RSA2B = PK.entry('rsa', anchors=('self', 'ca'))
tv('V14-TP29', 'two entries that differ only in anchor order are identical', ['R10-07'], 'rsa_ok', 'rsa', None, POL(E_RSA2A, E_RSA2B), 'established')
tv('V14-TP30', 'a valid entry for the signer beside an invalid entry for another signer', ['R10-16', 'R10-13'], 'rsa_ok', 'rsa', None, POL(E_RSA, dict(PK.entry('rsa2'), floor_ns=-1)), 'unresolved:CONTEXT_INVALID')
M2 = PK.setup_extra()
tv('V14-TP31', 'trust anchor expired at genTime, signer certificate still valid', ['R10-17'], 'late_root_expired', 'longtsa', PK.tstinfo(D1, (M2['gen_late'] + 'Z').encode(), accuracy_der=acc(1)), POL(PK.entry('longtsa', anchors=('shortroot',))), 'failed:TIME_EVIDENCE_INVALID')
plain = PK.token_plain('rsa_no_ess', 'rsa', TI(accuracy_der=acc(1)))
vector('V14-TP32', 'token without a signing certificate attribute', ['R10-18'], {'x': doc(a1, [{'type': 'rfc3161', 'proof': plain}])}, context((), timestamp_policy=POL(E_RSA)), [(['@x', 'evidence', 0, 'state'], 'failed:TIME_EVIDENCE_INVALID')])
tv('V14-TP33', 'genTime 31 February: refused while reading TSTInfo, no entry named', ['R10-19'], 'rsa_feb31', 'rsa', PK.tstinfo(D1, b'20260231000000Z', accuracy_der=acc(1)), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
vector('V14-TP34', 'accuracy millis 0: refused while reading TSTInfo, no entry named', ['R10-19', 'R10-11'], {'x': doc(a1, [{'type': 'rfc3161', 'proof': PK.token('rsa_millis0', 'rsa', None)}])}, context((), timestamp_policy=POL(E_RSA)),
       [(['@x', 'evidence', 0, 'state'], 'failed:TIME_EVIDENCE_INVALID'), (['@x', 'evidence', 0, 'provenance'], {})])
# ===== B: decisions on the second independent build's draft 6 ambiguities (draft 7, Appendix G)
cb1 = context(); del cb1['observations']
vector('V14-B01', 'context shape invalid and more documents than the limit: only the shape finding', ['R7-16', 'R7-14'], {f'x{k:03d}': BASE['a1'] for k in range(257)}, cb1,
       [(['findings'], [{'code': 'CONTEXT_SHAPE_INVALID', 'artifacts': [], 'inputs': []}])])
cb2 = context((a1,)); cb2['evaluation_time'] = 'yesterday'
vector('V14-B02', 'evaluation_time that is not a time changes nothing', ['R7-17'], {'a1': BASE['a1']}, cb2, [(['@a1', 'attribution'], 'established')])
cb3 = context((a1,)); cb3['operator_note'] = 'extra field'
vector('V14-B03', 'an extra top-level context field changes nothing', ['R7-17'], {'a1': BASE['a1']}, cb3, [(['@a1', 'attribution'], 'established'), (['findings'], [])])
vector('V14-B04', 'a key binding row that is a string affects every attribution', ['R7-18', 'R7-06'], {'a1': BASE['a1']}, context((a1,), key_bindings=bindings() + ['customer']),
       [(['@a1', 'attribution'], 'unresolved:CONTEXT_INVALID')])
cb5 = context((a1,)); cb5['verification_question'] = 'who revoked'
vector('V14-B05', 'a verification_question that is not an object is a shape defect', ['R7-14'], {'a1': BASE['a1']}, cb5, [(['findings', 0, 'code'], 'CONTEXT_SHAPE_INVALID')])
vector('V14-B06', 'signature fails and party records are invalid: attribution not_established', ['R8-07', 'R7-12'], {'a2': doc(t1)}, context((t1,), party_records=dupp),
       [(['@a2', 'integrity'], 'failed:INVALID_SIGNATURE'), (['@a2', 'attribution'], 'not_established')])
vector('V14-B07', 'invalid policy and a token that is not DER: the policy is checked first', ['R10-22'], {'x': doc(a1, [{'type': 'rfc3161', 'proof': '3080'}])},
       context((), timestamp_policy=POL(dict(E_RSA, floor_ns=-1))), [(['@x', 'evidence', 0, 'state'], 'unresolved:CONTEXT_INVALID'), (['@x', 'evidence', 0, 'provenance'], {})])
tv('V14-B08', 'token over another artifact with a critical extension: read completely before the imprint', ['R10-19', 'R10-06'], 'rsa_crit_other', 'rsa',
   PK.tstinfo(digest(a2).hex(), GEN, accuracy_der=acc(1), tail=crit), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
crit_false = PK.der(0xa1, PK.der(0x30, PK.oid('1.2.3.4.99') + PK.der(0x01, b'\x00') + PK.der(0x04, b'\x05\x00')))
tv('V14-B09', 'TSTInfo extension with critical FALSE encoded: DEFAULT value written', ['R10-06'], 'rsa_crit_false', 'rsa', TI(accuracy_der=acc(1), tail=crit_false), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tv('V14-B10', 'a valid anchor ends the path beside an anchor expired at genTime', ['R10-17'], 'rsa_late', 'rsa', PK.tstinfo(D1, (M2['gen_late'] + 'Z').encode(), accuracy_der=acc(1)),
   POL(PK.entry('rsa', anchors=('ca', 'shortroot'))), 'established')
tv('V14-B11', 'two compromised entries whose times are written differently are identical: compromise, not conflict', ['R10-23', 'R10-07'], 'rsa_ok', 'rsa', None,
   POL(PK.entry('rsa', compromised_at='2099-01-01T00:00:00Z'), PK.entry('rsa', compromised_at='2099-01-01T00:00:00.000Z')), 'unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE')
nul3 = one('customer', 'customer:c-1', [REQ(scope={'extent': 'partial', 'items': [None]})], rid='rec-nul2')
vector('V14-B12', 'a null nested inside a defined field fails assertion_structure', ['R3-09', 'R12-12'], {'x': doc(nul3)}, context((nul3,)),
       [(['@x', 'assertions', 'r1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND')])
vector('V14-B13', 'rfc3161 entry whose proof is not hex under an invalid policy: the entry check comes first', ['R10-20', 'R10-22', 'R7-06'], {'x': doc(a1, [{'type': 'rfc3161', 'proof': 'XYZ'}])},
       context((), timestamp_policy=POL(dict(E_RSA, floor_ns=-1))), [(['@x', 'evidence', 0, 'state'], 'failed:TIME_EVIDENCE_INVALID')])
tv('V14-B14', 'SHA-256 imprint of 31 bytes is not a SHA-256 value', ['R10-06'], 'rsa_short_imprint', 'rsa', PK.tstinfo(D1[:62], GEN, accuracy_der=acc(1)), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
bad_ext = PK.der(0xa1, PK.der(0x30, PK.oid('1.2.3.4.99') + PK.der(0x04, b'\x05\x00') + PK.der(0x04, b'\x05\x00')))
tv('V14-B15', 'TSTInfo extension with an extra field', ['R10-19'], 'rsa_ext_extra', 'rsa', TI(accuracy_der=acc(1), tail=bad_ext), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
# ===== D: decisions on the round 14d reviews (draft 8)
import binding as _B
jk = {'': '1', '\U0001F600': '2'}
assert _B.jcs(jk).index('\U0001F600') < _B.jcs(jk).index(''), 'RFC 8785 sorts by UTF-16 code units: U+1F600 (D83D) before U+E000'
jcs_doc = one('customer', 'customer:c-1', [REQ(**jk)], rid='jcs-order')
vector('V14-D01', 'unknown fields U+E000 and U+1F600: signed over RFC 8785 order (UTF-16 code units), reported in code point order', ['R5-03', 'R5-08', 'R3-09'], {'x': doc(jcs_doc)}, context((jcs_doc,)),
       [(['@x', 'integrity'], 'established'), (['@x', 'assertions', 'r1', 'unknown_fields'], ['', '\U0001F600'])])
esc_doc = one('customer', 'customer:c-1', [REQ()], rid='a/b<c>&\u001f\b\f\U0001F600 "\\')
assert '\\u001f' in _B.jcs({'r': 'a\u001f'}) and '\\b' in _B.jcs({'r': '\b'}) and '/' in _B.jcs({'r': '/'}) and ' ' in _B.jcs({'r': ' '})
vector('V14-D02', 'record_id with slash, <, >, &, U+001F, backspace, form feed, U+1F600, U+2028, quote and backslash: RFC 8785 escaping', ['R5-03', 'R5-08'], {'x': doc(esc_doc)}, context((esc_doc,)),
       [(['@x', 'integrity'], 'established')])
vector('V14-D03', 'another binding with an extra envelope key: not the shape stage 2 sets aside', ['R3-04', 'R3-08'], {'x': json.dumps({'artifact': {'protected': {'binding': 'other/1.0'}, 'signature': ''}, 'evidence': [], 'extra': 'x'})}, context(),
       [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
vector('V14-D04', 'another binding with evidence that is not a list', ['R3-04'], {'x': json.dumps({'artifact': {'protected': {'binding': 'other/1.0'}, 'signature': ''}, 'evidence': {}})}, context(),
       [(ST('x'), 'failed:MALFORMED_ARTIFACT')])
vector('V14-D05', 'classes are compared whole: a reference joined into one namespace differs from another value there', ['R7-19', 'R13-11'], {'a1': BASE['a1']},
       context((a1,), authority_statements=[{'same_authority': [G77, GSAME]}], verification_question={'authority_ref': GX}),
       [(['@a1', 'assertions', 'r1', 'question_relevance'], 'failed:SUBJECT_OR_AUTHORITY_MISMATCH')])
vector('V14-D06', 'an operator statement may join two values of one namespace', ['R7-19', 'R7-07'], {'a1': BASE['a1']},
       context((a1,), authority_statements=[{'same_authority': [G77, G99]}], verification_question={'authority_ref': G99}),
       [(['@a1', 'assertions', 'r1', 'question_relevance'], 'established')])
# V14-D07 withdrawn: V14-A22 already covers an unbound key with an unknown issuer (R-A item 7a)
qai = one('customer', 'customer:c-1', [areq(action_ref=ACT)], rid='qai')
vector('V14-D08', 'an instance resolved through an action statement answers a question that needs one', ['R13-15', 'R13-11', 'R12-07'], {'q': doc(qai)},
       context((qai,), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G77, 'authority_instance': INST}], verification_question={'authority_ref': G77, 'authority_instance': INST, 'instance_required': True}),
       [(['@q', 'assertions', 'r1', 'question_relevance'], 'established'), (['@q', 'assertions', 'r1', 'authority_resolution'], 'established')])
fk = one('customer', 'customer:c-1', [{'assertion_id': 'r1', 'kind': 'future_kind', 'actor': 'customer:c-1', 'basis': 'self', 'foo': 'bar'}], rid='future'); kfk = ack(fk, rid='kfk')
vector('V14-D09', 'an acknowledgement answering an assertion of an unsupported kind', ['R13-14', 'R13-03'], {'f': doc(fk), 'k': doc(kfk)}, context((fk, kfk)),
       [(L0 + ['reference_resolution'], 'failed:LINK_MISMATCH'), (['@f', 'assertions', 'r1', 'assertion_structure'], 'unresolved:UNSUPPORTED_ASSERTION_KIND'), (['@f', 'assertions', 'r1', 'links'], [])])
vector('V14-D10', 'a representation row disjoint from W is still named in provenance', ['R13-08', 'R8-03'], RQ, context((qr, kr), representation=[rep(None, None), rep('2028-01-01T00:00:00Z', '2029-01-01T00:00:00Z')]),
       [(L0 + ['recipient'], 'established'), (L0 + ['provenance'], {'recipient': {'basis': 'representation', 'rows': [0, 1]}})])
dmin = one('customer', 'customer:c-1', [{'assertion_id': 'd1', 'kind': 'declaration', 'actor': 'customer:c-1', 'basis': 'self', 'authority_ref': G77}], rid='dmin')
vector('V14-D11', 'declaration with no times and no scope', ['R12-02', 'R12-05'], {'x': doc(dmin)}, context((dmin,)),
       [(['@x', 'assertions', 'd1', 'assertion_structure'], 'established'), (['@x', 'assertions', 'd1', 'scope_extent'], 'unknown'), (['@x', 'assertions', 'd1', 'provenance'], {'scope_extent': {'derived': True}, 'authority_resolution': {'source': 'written', 'statements': []}})])
vector('V14-D12', 'an invalid timestamp policy and an artifact with no evidence', ['R10-22', 'R7-06'], {'a1': BASE['a1']}, context((), timestamp_policy=POL(dict(E_RSA, floor_ns=-1))),
       [(['@a1', 'existence', 'state'], 'not_established')])
tok_d13 = PK.token('rsa_ok', 'rsa', None)
vector('V14-D13', 'an invalid policy withholds the bound, so a retired key leaves attribution open', ['R10-22', 'R9-05', 'R7-06'], {'x': doc(a1, [{'type': 'rfc3161', 'proof': tok_d13}])},
       context((), timestamp_policy=POL(dict(E_RSA, floor_ns=-1)), key_bindings=bindings(customer='2026-12-05T12:00:00Z')),
       [(['@x', 'existence', 'state'], 'unresolved:CONTEXT_INVALID'), (['@x', 'attribution'], 'unresolved:KEY_VALIDITY_UNRESOLVED')])
MC = PK.setup_chain(); GENC = (MC['gen_chain'] + 'Z').encode()
for vid, lab, n, inter, want in (('V14-D14', 'signer under an intermediate whose name constraints it meets', 'nc_ok', 'ncint', 'established'),
                                ('V14-D15', 'signer under an intermediate whose name constraints it breaks', 'nc_bad', 'ncint', 'failed:TIME_EVIDENCE_INVALID'),
                                ('V14-D16', 'intermediate requires an explicit policy and the signer has none', 'pc_bad', 'pcint', 'failed:TIME_EVIDENCE_INVALID'),
                                ('V14-D17', 'intermediate requires an explicit policy and the chain carries one', 'pc_ok', 'pcint_ok', 'established')):
    tok = PK.token(f'{n}_chain', n, PK.tstinfo(D1, GENC, accuracy_der=acc(1)), certfile=f'{inter}.pem')
    vector(vid, lab, ['R10-25'], {'x': doc(a1, [{'type': 'rfc3161', 'proof': tok}])}, context((), timestamp_policy=POL(PK.entry(n))), [(['@x', 'evidence', 0, 'state'], want)])
def swap_certs(tok_hex):
    """the same token with its two embedded certificates in the other order. The certificate set is not signed, so the signature
    still verifies, and the total length is unchanged."""
    b = bytes.fromhex(tok_hex); t, s_, e_ = s2v5.tlv(b, 0); ci = s2v5.children(b, s_, e_); sd = s2v5.children(b, ci[1][1], ci[1][2])
    f = s2v5.children(b, sd[0][1], sd[0][2]); cs = [x for x in f if x[0] == 0xa0][0]; certs = s2v5.children(b, cs[1], cs[2])
    assert len(certs) == 2
    starts = []; k = cs[1]
    while k < cs[2]:
        tt, ss, ee = s2v5.tlv(b, k); starts.append((k, ee)); k = ee
    (a0, a1_), (b0, b1) = starts
    return (b[:a0] + b[b0:b1] + b[a0:a1_] + b[b1:]).hex()
import s2v5
tc = PK.token('rsa_with_root', 'rsa', TI(accuracy_der=acc(1)), certfile='ca.pem'); tcs = swap_certs(tc)
for vid, lab, tk in (('V14-D18', 'signer and root certificates embedded in one order', tc), ('V14-D19', 'the same two certificates in the other order', tcs)):
    vector(vid, lab, ['R10-24'], {'x': doc(a1, [{'type': 'rfc3161', 'proof': tk}])}, context((), timestamp_policy=POL(E_RSA)), [(['@x', 'evidence', 0, 'state'], 'established')])
# step 1 is the complete encoding contract, so each of its rules gets a portable vector (own check of draft 8)
def outer_indefinite(tok_hex):
    """the same token with its outermost ContentInfo written with an indefinite length (BER). Nothing signed changes."""
    b = bytes.fromhex(tok_hex); t, s_, e_ = s2v5.tlv(b, 0)
    return (b'\x30\x80' + b[s_:e_] + b'\x00\x00').hex()
def outer_long_length(tok_hex):
    """the same token with its outermost length written with one more length byte than needed (a leading zero)."""
    b = bytes.fromhex(tok_hex); t, s_, e_ = s2v5.tlv(b, 0); n = e_ - s_; nb = (n.bit_length() + 7) // 8
    return (b'\x30' + bytes([0x80 | (nb + 1)]) + b'\x00' + n.to_bytes(nb, 'big') + b[s_:e_]).hex()
base_tok = PK.token('rsa_ok', 'rsa', None)
for vid, lab, tk in (('V14-D20', 'outermost ContentInfo with an indefinite length', outer_indefinite(base_tok)),
                     ('V14-D21', 'outermost length written with a superfluous leading zero byte', outer_long_length(base_tok))):
    vector(vid, lab, ['R10-02'], {'x': doc(a1, [{'type': 'rfc3161', 'proof': tk}])}, context((), timestamp_policy=POL(E_RSA)), [(['@x', 'evidence', 0, 'state'], 'failed:TIME_EVIDENCE_INVALID')])
tv('V14-D22', 'accuracy seconds as a non-minimal INTEGER (00 01)', ['R10-02'], 'rsa_acc_nonmin', 'rsa', TI(accuracy_der=PK.der(0x30, PK.der(0x02, b'\x00\x01'))), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tv('V14-D23', 'TSTInfo ordering TRUE written as FF', ['R10-02'], 'rsa_order_ff', 'rsa', TI(accuracy_der=acc(1), tail=PK.der(0x01, b'\xff')), POL(E_RSA), 'established', gen_plus(1))
tv('V14-D24', 'TSTInfo ordering TRUE written as 01, a BER boolean', ['R10-02'], 'rsa_order_01', 'rsa', TI(accuracy_der=acc(1), tail=PK.der(0x01, b'\x01')), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tv('V14-D25', 'TSTInfo accuracy whose length runs past the end of TSTInfo', ['R10-02'], 'rsa_acc_overrun', 'rsa', TI(accuracy_der=b'\x30\x05\x02\x01\x01'), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tua = PK.token_unsorted_attrs('rsa_attrs_unsorted', 'rsa_ok')
vector('V14-D26', 'signed attributes out of DER order, signed over exactly those bytes', ['R10-02'], {'x': doc(a1, [{'type': 'rfc3161', 'proof': tua}])}, context((), timestamp_policy=POL(E_RSA)),
       [(['@x', 'evidence', 0, 'state'], 'failed:TIME_EVIDENCE_INVALID')])
vector('V14-D27', 'observed in 2200, key retired in 2300: nanosecond counts past 2262 overflow 64 bits', ['R4-03', 'R9-05'], {'a1': BASE['a1']},
       context((a1,), observed_at='2200-01-01T00:00:00Z', key_bindings=bindings(customer='2300-01-01T00:00:00Z')),
       [(['@a1', 'attribution'], 'established'), (['@a1', 'existence', 'upper_bound'], '2200-01-01T00:00:00Z')])
# ===== G: decisions on the round 14e reviews (draft 9)
def dnode(b, k):
    t, cs, ce = s2v5.tlv(b, k)
    if t & 0x20 and t not in (0xa1,) or t in (0x30, 0x31, 0xa0):
        kids = []; j = cs
        while j < ce:
            kids.append(dnode(b, j)); j = s2v5.tlv(b, j)[2]
        return [t, kids]
    return [t, b[cs:ce]]
def dser(n):
    t, v = n; body = v if isinstance(v, bytes) else b''.join(dser(c) for c in v)
    return PK.der(t, body)
def tok_tree(h): return dnode(bytes.fromhex(h), 0)
def sd_fields(tr): return tr[1][1][1][0][1]          # ContentInfo -> [0] -> SignedData -> fields
TOK = PK.token('rsa_ok', 'rsa', None)
assert dser(tok_tree(TOK)).hex() == TOK, 'the DER tree helper round-trips the token'
def tv_hex(vid, lab, reqs, tk, policy, want):
    vector(vid, lab, reqs, {'x': doc(a1, [{'type': 'rfc3161', 'proof': tk}])}, context((), timestamp_policy=policy), [(['@x', 'evidence', 0, 'state'], want)])
tv_hex('V14-G01', 'one byte after the ContentInfo', ['R10-02'], TOK + '00', POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tr = tok_tree(TOK); f_ = sd_fields(tr); enc_ = [x for x in f_ if x[0] == 0x30][0]
octet = enc_[1][1][1][0]; enc_[1][1][1][0] = [0x24, [octet]]
tv_hex('V14-G02', 'eContent as a constructed OCTET STRING (BER)', ['R10-02'], dser(tr).hex(), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def with_unsigned(h, raw_attr):
    tr = tok_tree(h); si = sd_fields(tr)[-1][1][0]
    si[1].append([0xa1, raw_attr]); return dser(tr).hex()
good_attr = PK.der(0x30, PK.oid('1.2.3.4.77') + PK.der(0x31, PK.der(0x04, b'note')))
bad_attr = b'\x30\x81' + bytes([len(good_attr) - 2]) + good_attr[2:]     # the same attribute with a non-minimal length
tv_hex('V14-G03', 'an unsigned attribute in DER', ['R10-02'], with_unsigned(TOK, good_attr), POL(E_RSA), 'established')
tv_hex('V14-G04', 'an unsigned attribute with a non-minimal length', ['R10-02'], with_unsigned(TOK, bad_attr), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
ca_der = base64.b64decode(PK.b64('ca')); assert b'\x01\x01\xff' in ca_der
bad_cert = ca_der.replace(b'\x01\x01\xff', b'\x01\x01\x01', 1)
tr = tok_tree(TOK); certset = [x for x in sd_fields(tr) if x[0] == 0xa0][0]; certset[1].append([bad_cert[0], bad_cert[s2v5.tlv(bad_cert, 0)[1]:]])
tv_hex('V14-G05', 'an unused embedded certificate that is not DER (BOOLEAN 01)', ['R10-27'], dser(tr).hex(), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
bits_attr = PK.der(0x30, PK.oid('1.2.3.4.78') + PK.der(0x31, PK.der(0x03, b'\x01\x01')))   # one unused bit, set to 1 (DER requires 0)
tv_hex('V14-H14', 'an unrecognized unsigned attribute holding a BIT STRING whose one unused bit is set', ['R10-02'], with_unsigned(TOK, bits_attr), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tr = tok_tree(TOK); si = sd_fields(tr)[-1][1][0]; dalg = si[1][2]; dalg[1].append([0x05, b'\x00'])
tv_hex('V14-G06', 'SignerInfo digest algorithm with a NULL parameter that has content', ['R10-02', 'R10-04'], dser(tr).hex(), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
TEC = PK.token('ec_ok', 'ec', None); tr = tok_tree(TEC); si = sd_fields(tr)[-1][1][0]; sigv = si[1][5][1]
st_, (rt, rv), (stt, sv) = s2v5.tlv(sigv, 0)[0], dnode(sigv, 0)[1][0], dnode(sigv, 0)[1][1]
si[1][5][1] = PK.der(0x30, PK.der(0x02, b'\x00' + rv) + PK.der(0x02, sv))
tv_hex('V14-G07', 'ECDSA signature value with r written with an extra leading zero', ['R10-28'], dser(tr).hex(), POL(PK.entry('ec')), 'failed:TIME_EVIDENCE_INVALID')
def flip_ess_serial(attrs):
    out = []
    for a_ in attrs:
        if PK.oid('1.2.840.113549.1.9.16.2.47') in a_[:20]:
            k = a_.rfind(b'\x02')                       # the last INTEGER in the attribute is the issuerSerial serial number
            n = a_[k + 1]; a_ = a_[:k + 2 + n - 1] + bytes([a_[k + 2 + n - 1] ^ 0x01]) + a_[k + 2 + n:]
        out.append(a_)
    return out
tv_hex('V14-G08', 'signing certificate attribute with a matching hash and a wrong issuerSerial, signed again', ['R10-29'], PK.token_resign('rsa_ess_wrong_serial', 'rsa_ok', flip_ess_serial), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
MR = PK.setup_renew(); GENR = (MR['gen_renew'] + 'Z').encode()
new_old = PK.token('renew_names_new', 'rsa_renew', PK.tstinfo(D1, GENR, accuracy_der=acc(1)), certfile='rsa.pem', extra=('-keyid',), inkey='rsa')
old_new = PK.token('renew_names_old', 'rsa', PK.tstinfo(D1, GENR, accuracy_der=acc(1)), certfile='rsa_renew.pem', extra=('-keyid',), inkey='rsa')
tv_hex('V14-G09', 'renewed certificate with the same key: the signing certificate attribute names the renewed one, the policy pins it', ['R10-26'], new_old, POL(PK.entry('rsa_renew')), 'established')
tv_hex('V14-G10', 'renewed certificate with the same key: the attribute names the old one, the policy pins the renewed one', ['R10-26'], old_new, POL(PK.entry('rsa_renew')), 'unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE')
G100 = nv('https://provider.example/grants', 'g-100'); B7 = nv('https://other.example/grants', 'b-7')
vector('V14-G11', 'two values of one namespace joined only through another namespace: a contradiction', ['R7-20'], {'a1': BASE['a1']},
       context((a1,), authority_statements=[{'same_authority': [G77, B7]}, {'same_authority': [G99, B7]}], verification_question={'authority_ref': G99}),
       [(['@a1', 'assertions', 'r1', 'question_relevance'], 'unresolved:CONTEXT_CONFLICT')])
vector('V14-G12', 'aliases joined within their namespace through a chain', ['R7-20', 'R7-19'], {'a1': BASE['a1']},
       context((a1,), authority_statements=[{'same_authority': [G99, G100]}, {'same_authority': [G77, G99]}], verification_question={'authority_ref': G100}),
       [(['@a1', 'assertions', 'r1', 'question_relevance'], 'established')])
vector('V14-G13', 'a malformed same_instance statement reaches authority comparisons too', ['R7-21'], {'a1': BASE['a1']},
       context((a1,), authority_statements=[{'same_instance': [INST]}], verification_question={'authority_ref': GX}),
       [(['@a1', 'assertions', 'r1', 'question_relevance'], 'unresolved:CONTEXT_INVALID')])
vector('V14-G14', 'a statement naming one reference twice is well formed and joins nothing', ['R7-21'], {'a1': BASE['a1']},
       context((a1,), authority_statements=[{'same_authority': [G77, G77]}], verification_question={'authority_ref': GX}),
       [(['@a1', 'assertions', 'r1', 'question_relevance'], 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED')])
E_EC = PK.entry('ec')
tok_e = PK.token('rsa_ok', 'rsa', None)
vector('V14-G15', 'identical entries count once and provenance names the lowest position', ['R10-30'], {'x': doc(a1, [{'type': 'rfc3161', 'proof': tok_e}])},
       context((), timestamp_policy=POL(E_EC, E_RSA, E_RSA)), [(['@x', 'evidence', 0, 'state'], 'established'), (['@x', 'evidence', 0, 'provenance', 'entry'], 1)])
vector('V14-G16', 'an evidence entry with a null type: the entry fails, the document stands', ['R10-20', 'R3-07'], {'x': doc(a1, [{'type': None, 'proof': '00'}])}, context((a1,)),
       [(ST('x'), 'established'), (['@x', 'evidence', 0, 'state'], 'failed:TIME_EVIDENCE_INVALID'), (['@x', 'evidence', 0, 'type'], None)])
rq_bad = REQ(recipient=None); rq_bad = {k: v for k, v in rq_bad.items() if k not in ('authority_ref', 'authority_instance')}; rq_bad['action_ref'] = ACT
qf = one('customer', 'customer:c-1', [rq_bad], rid='qfail-act'); kf = ack(qf, authority_ref=G77, rid='kfail-act')
vector('V14-G17', 'a failed target is resolved from its well-formed action_ref through a statement', ['R13-16', 'R13-06'], {'q': doc(qf), 'k': doc(kf)},
       context((qf, kf), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G77}]),
       [(['@q', 'assertions', 'r1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND'), (L0 + ['authority_match'], 'established'), (L0 + ['relationship_support'], 'not_established')])
rq_bi = dict(REQ(recipient=None), authority_instance='not-a-reference')
qi = one('customer', 'customer:c-1', [rq_bi], rid='qfail-inst'); ki = ack(qi, authority_ref=G77, authority_instance=INST, rid='kfail-inst')
vector('V14-G18', 'a failed target with a malformed instance: the instance is read as absent', ['R13-16', 'R13-06'], {'q': doc(qi), 'k': doc(ki)}, context((qi, ki)),
       [(L0 + ['authority_match'], 'established')])
pe = copy.deepcopy(PARTIES); pe[0]['party_id'] = ''
vector('V14-G19', 'a party record with an empty party_id', ['R7-12'], {'a1': BASE['a1']}, context((a1,), party_records=pe), [(['@a1', 'attribution'], 'unresolved:CONTEXT_INVALID')])
pd = copy.deepcopy(PARTIES); pd[0]['identifiers'] = ['customer:c-1', 'customer:c-1']
vector('V14-G20', 'one party record listing the same identifier twice', ['R7-22'], {'a1': BASE['a1']}, context((a1,), party_records=pd), [(['@a1', 'attribution'], 'established')])
sa_bad = one('customer', 'customer:c-1', [REQ(recipient=None)], rid='sa-struct')
vector('V14-G21', 'self_attestation: failed assertion_structure decides before unresolved attribution', ['R9-06'], {'x': doc(sa_bad)}, context((), key_bindings=bindings(customer='2026-12-05T12:00:00Z')),
       [(['@x', 'attribution'], 'unresolved:KEY_VALIDITY_UNRESOLVED'), (['@x', 'assertions', 'r1', 'self_attestation'], 'not_established')])
sa_fk = one('customer', 'customer:c-1', [{'assertion_id': 'r1', 'kind': 'future_kind', 'actor': 'customer:c-1', 'basis': 'self'}], rid='sa-kind')
vector('V14-G22', 'self_attestation of an unsupported kind with basis self', ['R9-06', 'R12-04'], {'x': doc(sa_fk)}, context((sa_fk,)),
       [(['@x', 'assertions', 'r1', 'self_attestation'], 'unresolved:UNSUPPORTED_ASSERTION_KIND')])
vector('V14-G23', 'self_attestation: integrity failed decides before the actor equals the issuer', ['R9-06', 'R8-07'], {'x': doc(t1)}, context((t1,)),
       [(['@x', 'integrity'], 'failed:INVALID_SIGNATURE'), (['@x', 'assertions', 'k1', 'self_attestation'], 'not_established')])
sa_dup = one('customer', 'customer:c-1', [REQ(actor='bank:w-1')], rid='sa-dup')
vector('V14-G24', 'self_attestation: unresolved attribution decides before the actor in two records', ['R9-06'], {'x': doc(sa_dup)},
       context((), key_bindings=[b for b in bindings() if b['party'] != 'customer'], party_records=copy.deepcopy(PARTIES) + [{'party_id': 'dup', 'identifiers': ['bank:w-1']}]),
       [(['@x', 'attribution'], 'unresolved:KEY_BINDING_UNAVAILABLE'), (['@x', 'assertions', 'r1', 'self_attestation'], 'unresolved:KEY_BINDING_UNAVAILABLE')])
tv('V14-G25', 'SignerInfo version 3 with a subject key identifier', ['R10-03'], 'rsa_keyid', 'rsa', TI(accuracy_der=acc(1)), POL(E_RSA), 'established', gen_plus(1), extra=('-keyid',))
def resign_tree(name, h, edit_attrs, keyname='rsa'):
    """a token whose signed attributes are rebuilt by edit_attrs (a list of attribute nodes), kept in DER order, and signed again
    over exactly the new SET. Cached in tokens-z, so later builds need no key."""
    fpath = PK.P / 'tokens-z' / f'{name}.tst'
    if not fpath.exists():
        from cryptography.hazmat.primitives import serialization, hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        tr = tok_tree(h); si = sd_fields(tr)[-1][1][0]; sa = si[1][3]
        kids = sorted(edit_attrs(sa[1]), key=dser); sa[1] = kids
        key = serialization.load_pem_private_key((PK.P / f'{keyname}.key').read_bytes(), None)
        si[1][5][1] = key.sign(dser([0x31, kids]), padding.PKCS1v15(), hashes.SHA256())
        fpath.write_bytes(dser(tr))
    return fpath.read_bytes().hex()
def ess_explicit_sha256(attrs):
    for a_ in attrs:
        if a_[1][0][1] == PK.oid('1.2.840.113549.1.9.16.2.47')[2:]:
            essid = a_[1][1][1][0][1][0][1][0]          # SET -> SigningCertificateV2 -> certs -> first ESSCertIDv2
            essid[1].insert(0, [0x30, [[0x06, PK.oid('2.16.840.1.101.3.4.2.1')[2:]], [0x05, b'']]])
    return attrs
tv_hex('V14-G26', 'ESSCertIDv2 writes id-sha256 with NULL parameters, which is not its DEFAULT value, signed again', ['R10-02', 'R10-31'], resign_tree('rsa_ess_explicit_sha256', TOK, ess_explicit_sha256), POL(E_RSA), 'established')
# ===== H: decisions on the round 14f reviews (draft 10)
def ess_edit(fn):
    def edit(attrs):
        for a_ in attrs:
            if a_[1][0][1] == PK.oid('1.2.840.113549.1.9.16.2.47')[2:]: fn(a_[1][1][1][0][1][0][1])   # the list of ESSCertIDv2
        return attrs
    return edit
def ins_alg(oid_s, params):
    def f(ids):
        ids[0][1].insert(0, [0x30, [[0x06, PK.oid(oid_s)[2:]]] + ([[0x05, b'']] if params else [])])
    return f
tv_hex('V14-H01', 'ESSCertIDv2 writes its DEFAULT value, id-sha256 without parameters, signed again', ['R10-02', 'R10-31'], resign_tree('rsa_ess_default_absent', TOK, ess_edit(ins_alg('2.16.840.1.101.3.4.2.1', False))), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
import hashlib as _h
signer_der = base64.b64decode(PK.b64('rsa')); ca_der2 = base64.b64decode(PK.b64('ca'))
def sha1_id(ids):
    ids[0][1] = [[0x30, [[0x06, PK.oid('1.3.14.3.2.26')[2:]]]], [0x04, _h.sha1(signer_der).digest()]]
tv_hex('V14-H02', 'ESSCertIDv2 with SHA-1, outside the three allowed hashes, signed again', ['R10-31'], resign_tree('rsa_ess_v2_sha1', TOK, ess_edit(sha1_id)), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def ca_first(ids):
    ids.insert(0, [0x30, [[0x04, _h.sha256(ca_der2).digest()]]])
tv_hex('V14-H03', 'signing certificate attribute naming the root first and the signer second, signed again', ['R10-29'], resign_tree('rsa_ess_ca_first', TOK, ess_edit(ca_first)), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def dup_attr(attrs):
    ess = [a_ for a_ in attrs if a_[1][0][1] == PK.oid('1.2.840.113549.1.9.16.2.47')[2:]][0]
    return attrs + [copy.deepcopy(ess)]
tv_hex('V14-H04', 'the signing certificate attribute twice in the signed attributes, signed again', ['R10-02', 'R10-35'], resign_tree('rsa_attr_dup', TOK, dup_attr), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def bad_signing_time(attrs):
    for a_ in attrs:
        if a_[1][0][1] == PK.oid('1.2.840.113549.1.9.5')[2:]:
            v = a_[1][1][1][0]; v[1] = v[1][:-1] + b'+0000' if v[0] == 0x17 else v[1]
    return attrs
st_tok = resign_tree('rsa_signing_time_offset', TOK, bad_signing_time)
tv_hex('V14-H05', 'signing time attribute written with a +0000 offset instead of Z, signed again', ['R10-02'], st_tok, POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
G100b = nv('https://provider.example/grants', 'g-100'); B7b = nv('https://other.example/grants', 'b-7'); B9b = nv('https://other.example/grants', 'b-9')
vector('V14-H06', 'one statement naming two values of a namespace and a value of another joins them as aliases', ['R7-20'], {'a1': BASE['a1']},
       context((a1,), authority_statements=[{'same_authority': [G77, G99, B7b]}], verification_question={'authority_ref': G99}),
       [(['@a1', 'assertions', 'r1', 'question_relevance'], 'established')])
vector('V14-H07', 'a ladder joins the second namespace only through the first: a contradiction in that namespace', ['R7-20'], {'a1': BASE['a1']},
       context((a1,), authority_statements=[{'same_authority': [G77, G99]}, {'same_authority': [G77, B7b]}, {'same_authority': [G99, B9b]}], verification_question={'authority_ref': B9b}),
       [(['@a1', 'assertions', 'r1', 'question_relevance'], 'unresolved:CONTEXT_CONFLICT')])
vector('V14-H08', 'a verification question with an extra key', ['R7-23'], {'a1': BASE['a1']}, context((a1,), verification_question={'authority_ref': G77, 'note': 'x'}),
       [(['@a1', 'assertions', 'r1', 'question_relevance'], 'unresolved:CONTEXT_INVALID')])
vector('V14-H09', 'instance_required that is not a boolean', ['R7-23'], {'a1': BASE['a1']}, context((a1,), verification_question={'authority_ref': G77, 'authority_instance': INST, 'instance_required': 'yes'}),
       [(['@a1', 'assertions', 'r1', 'question_relevance'], 'unresolved:CONTEXT_INVALID')])
ob_extra = context((a1,)); ob_extra['observations'][0]['note'] = 'x'
vector('V14-H10', 'an observation with an extra key', ['R7-23', 'R10-21'], {'a1': BASE['a1']}, ob_extra, [(['@a1', 'existence', 'state'], 'unresolved:CONTEXT_INVALID')])
mix = one('customer', 'customer:c-1', [dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='customer:c-1', basis='self',
          related=[{'relation': 'answers', 'target': ref(a1), 'assertion_id': 'r1'}, {'relation': 'cites', 'target': ref(a1), 'assertion_id': 'r1'}])], rid='mixrel')
vector('V14-H11', 'one valid link and one with an unknown relation: the assertion fails and no link is read', ['R13-01', 'R13-02'], {'a1': BASE['a1'], 'k': doc(mix)}, context((a1, mix)),
       [(['@k', 'assertions', 'k1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND'), (['@k', 'assertions', 'k1', 'links'], [])])
rq_orph = {k: v for k, v in REQ(recipient=None).items() if k != 'authority_ref'}; rq_orph['authority_ref'] = 'not-a-reference'; rq_orph['action_ref'] = ACT
qo = one('customer', 'customer:c-1', [rq_orph], rid='qorph'); ko = ack(qo, authority_ref=G77, authority_instance=nv('https://provider.example/instances', 'other'), rid='korph')
INST2 = dict(INST, value=INST['value'] + '-other')
vector('V14-H13', 'undetermined authorities and different instances for one action: the instance conflict decides', ['R7-24', 'R7-05'], {'q': doc(qa)},
       context((qa,), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G77, 'authority_instance': INST}, {'action_ref': ACT, 'authority_ref': GX, 'authority_instance': INST2}]),
       [(['@q', 'assertions', 'r1', 'authority_resolution'], 'unresolved:CONTEXT_CONFLICT')])
# ---- round 14f mutation run: rules no input exercised before (each vector breaks one rule and is otherwise valid)
def sd_edit(h, fn):
    tr = tok_tree(h); fn(sd_fields(tr), tr); return dser(tr).hex()
tv('V14-H15', 'TSTInfo writes ordering FALSE, its DEFAULT value, signed', ['R10-02'], 'rsa_ordering_false', 'rsa', TI(accuracy_der=acc(1), tail=PK.der(0x01, b'\x00')), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tv('V14-H16', 'genTime with a +0000 offset instead of Z, signed', ['R10-19', 'R10-02'], 'rsa_gentime_offset', 'rsa', PK.tstinfo(D1, GEN[:-1] + b'+0000', accuracy_der=acc(1)), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tv('V14-H20', 'a TSTInfo extension that is not a SEQUENCE, signed', ['R10-19'], 'rsa_ext_not_seq', 'rsa', TI(accuracy_der=acc(1), tail=PK.der(0xa1, PK.der(0x04, b'x'))), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def uattr(oid_s, value_der): return PK.der(0x30, PK.oid(oid_s) + PK.der(0x31, value_der))
tv_hex('V14-H17', 'an unrecognized unsigned attribute holding a constructed PrintableString', ['R10-02'], with_unsigned(TOK, uattr('1.2.3.4.79', PK.der(0x33, PK.der(0x13, b'abc')))), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tv_hex('V14-H18', 'an unrecognized unsigned attribute holding an empty OBJECT IDENTIFIER', ['R10-02'], with_unsigned(TOK, uattr('1.2.3.4.80', b'\x06\x00')), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tv_hex('V14-H19', 'an unrecognized unsigned attribute holding a tag number above 30', ['R10-32'], with_unsigned(TOK, uattr('1.2.3.4.81', b'\x1f\x21\x01\x00')), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
SHA384_ALG = [0x30, [[0x06, PK.oid('2.16.840.1.101.3.4.2.2')[2:]]]]
def not_listed(f, tr): f[1][1] = [SHA384_ALG]
tv_hex('V14-H21', 'the SignerInfo digest algorithm (SHA-256) is not listed in digestAlgorithms, which lists SHA-384', ['R10-03'], sd_edit(TOK, not_listed), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def dalg_int(f, tr): f[-1][1][0][1][2][1].append([0x02, b'\x00'])
tv_hex('V14-H22', 'the SignerInfo digest algorithm has INTEGER parameters', ['R10-04'], sd_edit(TOK, dalg_int), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def two_si(f, tr): f[-1][1].append(f[-1][1][0])
tv_hex('V14-H23', 'two identical SignerInfos', ['R10-03'], sd_edit(TOK, two_si), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def no_sa(f, tr): del f[-1][1][0][1][3]
tv_hex('V14-H24', 'a SignerInfo without signed attributes', ['R10-03'], sd_edit(TOK, no_sa), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def id_data(f, tr): tr[1][0] = [0x06, PK.oid('1.2.840.113549.1.7.1')[2:]]
tv_hex('V14-H25', 'ContentInfo type id-data instead of id-signedData', ['R10-03'], sd_edit(TOK, id_data), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def noncanon(b64s):
    import base64 as B
    A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    k = len(b64s.rstrip('=')) - 1
    for c in A:
        t = b64s[:k] + c + b64s[k + 1:]
        if t != b64s and B.b64decode(t) == B.b64decode(b64s): return t
    raise AssertionError('certificate base64 has no non-canonical twin (no padding)')
def anchor_variant(fn):
    e = dict(E_RSA); e['trust_anchors'] = [fn(e['trust_anchors'][0])] + e['trust_anchors'][1:]; return e
tv('V14-H26', 'the signer certificate in non-canonical base64 (padding bits set)', ['R10-13'], 'rsa_ok', 'rsa', None, POL(dict(E_RSA, signer_certificate=noncanon(E_RSA['signer_certificate']))), 'unresolved:CONTEXT_INVALID')
tv('V14-H27', 'a trust anchor whose base64 holds one byte after the certificate', ['R10-13'], 'rsa_ok', 'rsa', None, POL(anchor_variant(lambda a: base64.b64encode(base64.b64decode(a) + b'\x00').decode())), 'unresolved:CONTEXT_INVALID')
tv('V14-H28', 'an empty policy_id', ['R10-13'], 'rsa_ok', 'rsa', None, dict(POL(E_RSA), policy_id=''), 'unresolved:CONTEXT_INVALID')
tv_hex('V14-H29', 'an unrecognized unsigned attribute holding a NULL with content', ['R10-02'], with_unsigned(TOK, uattr('1.2.3.4.82', b'\x05\x01\x00')), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tv('V14-H30', 'TSTInfo with its nonce after its extensions, out of the ASN.1 order, signed', ['R10-19', 'R10-02'], 'rsa_nonce_after_ext', 'rsa', TI(accuracy_der=acc(1), tail=PK.der(0xa1, b'') + PK.i(5)), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
# ---- round 14f mutation run on the context and record logic: rules with no vector in which they are the only defect
AS = lambda iid, aid='r1': ['@' + iid, 'assertions', aid, 'assertion_structure']
def sole(vid, lab, reqs, a, aid='r1', who=('customer', 'customer:c-1')):
    x = one(who[0], who[1], [a], rid=vid.lower()); vector(vid, lab, reqs, {'x': doc(x)}, context((x,)), [(AS('x', aid), 'failed:STRUCTURE_INVALID_FOR_KIND')])
sole('V14-H31', 'a request whose recipient is a list, otherwise valid', ['R12-02'], REQ(recipient=['provider:p-1']))
sole('V14-H32', 'a request whose authority_ref is a plain string, otherwise valid', ['R12-07', 'R7-02'], REQ(authority_ref='g-77'))
sole('V14-H33', 'a request with authority_instance and action_ref but no authority_ref', ['R12-06'], areq(action_ref=ACT, authority_instance=INST))
sole('V14-H34', 'an acknowledgement whose only link is notifies_about, without the answers link it needs', ['R12-02', 'R13-02'],
     {'assertion_id': 'k1', 'kind': 'acknowledgement', 'actor': 'provider:p-1', 'basis': 'self', 'related': [{'relation': 'notifies_about', 'target': ref(a1), 'assertion_id': 'r1'}]}, aid='k1', who=('provider', 'provider:p-1'))
sole('V14-H35', 'an application report with outcome done, outside the four values', ['R12-03'],
     dict(AUTH, assertion_id='ap1', kind='application_report', actor='provider:p-1', basis='self', outcome='done', authority_domain='https://provider.example'), aid='ap1', who=('provider', 'provider:p-1'))
sole('V14-H36', 'a request whose scope extent is everything, outside the three values', ['R12-05'], REQ(scope={'extent': 'everything'}))
vector('V14-H37', 'an authority statement with an unknown key makes an unequal comparison CONTEXT_INVALID', ['R7-21', 'R7-02'], {'a1': BASE['a1']},
       context((a1,), authority_statements=[{'same_party': [G77, G99]}], verification_question={'authority_ref': G99}),
       [(['@a1', 'assertions', 'r1', 'question_relevance'], 'unresolved:CONTEXT_INVALID')])
vector('V14-H38', 'two action statements combined while an authority statement is malformed: CONTEXT_INVALID, not a conflict', ['R7-24', 'R7-21'], {'q': doc(qa)},
       context((qa,), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G77}, {'action_ref': ACT, 'authority_ref': G99}], authority_statements=[{'same_authority': [G77]}]),
       [(['@q', 'assertions', 'r1', 'authority_resolution'], 'unresolved:CONTEXT_INVALID')])
vector('V14-H39', 'two action statements whose authorities sit in a contradictory class', ['R7-24', 'R7-20'], {'q': doc(qa)},
       context((qa,), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G77}, {'action_ref': ACT, 'authority_ref': G99}], authority_statements=[{'same_authority': [G77, GX]}, {'same_authority': [G99, GX]}]),
       [(['@q', 'assertions', 'r1', 'authority_resolution'], 'unresolved:CONTEXT_CONFLICT')])
vector('V14-H40', 'a representation row with an extra key', ['R7-23', 'R13-10'], RQ, context((qr, kr), representation=[dict(rep(None, None), note='x')]),
       [(L0 + ['recipient'], 'unresolved:CONTEXT_INVALID')])
vector('V14-H41', 'a representation row whose valid_from is not a real date', ['R13-10', 'R7-02'], RQ, context((qr, kr), representation=[rep('2026-13-01T00:00:00Z', None)]),
       [(L0 + ['recipient'], 'unresolved:CONTEXT_INVALID')])
# ---- round 14g review findings
qsc = one('customer', 'customer:c-1', [REQ(authority_ref=GX, authority_instance=INST2, action_ref=ACT)], rid='qsc')
vector('V14-H42', 'both fields: undetermined authorities and different instances. The instances are compared only after the authorities are the same', ['R12-07'], {'q': doc(qsc)},
       context((qsc,), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G77, 'authority_instance': INST}]),
       [(['@q', 'assertions', 'r1', 'authority_resolution'], 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED')])
tv('V14-H43', 'accuracy millis written as a non-minimal INTEGER under its implicit tag, signed', ['R10-02', 'R10-11'], 'rsa_millis_nonminimal', 'rsa', TI(accuracy_der=PK.der(0x30, PK.i(1) + PK.der(0x80, b'\x00\x05'))), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def two_unsigned(f, tr):
    f[-1][1][0][1].append([0xa1, uattr('1.2.3.4.78', PK.der(0x04, b'b')) + uattr('1.2.3.4.77', PK.der(0x04, b'a'))])
tv_hex('V14-H44', 'two unsigned attributes out of DER order under their implicit SET OF tag', ['R10-24'], sd_edit(TOK, two_unsigned), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def md_twice(attrs):
    for a_ in attrs:
        if a_[1][0][1] == PK.oid('1.2.840.113549.1.9.4')[2:]: a_[1][1][1].append(a_[1][1][1][0])
    return attrs
tv_hex('V14-H45', 'a message-digest attribute with two identical values, signed', ['R10-33'], resign_tree('rsa_md_two_values', TOK, md_twice), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def ess_twice(attrs):
    for a_ in attrs:
        if a_[1][0][1] == PK.oid('1.2.840.113549.1.9.16.2.47')[2:]: a_[1][1][1].append(a_[1][1][1][0])
    return attrs
tv_hex('V14-H46', 'a signing certificate attribute with two identical values, signed', ['R10-33'], resign_tree('rsa_ess_two_values', TOK, ess_twice), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
vector('V14-H47', 'a representation row whose kinds is an empty list', ['R13-10', 'R7-02'], RQ, context((qr, kr), representation=[rep(None, None, kinds=())]),
       [(L0 + ['recipient'], 'unresolved:CONTEXT_INVALID')])
kn48 = one('provider', 'provider:p-1', [{'assertion_id': 'k1', 'kind': 'acknowledgement', 'actor': 'provider:p-1', 'basis': 'self', 'related': [{'relation': 'answers', 'target': ref(a1), 'assertion_id': 'r1'}, {'relation': 'notifies_about', 'target': ref(a1), 'assertion_id': 'r1'}]}], rid='kn48')
vector('V14-H48', 'a relation the source kind may not use, to a target that is not presented: LINK_MISMATCH from the source alone', ['R13-02', 'R13-03'], {'k': doc(kn48)}, context((kn48,)),
       [(['@k', 'assertions', 'k1', 'links', 0, 'reference_resolution'], 'unresolved:LINK_TARGET_UNAVAILABLE'), (['@k', 'assertions', 'k1', 'links', 1, 'reference_resolution'], 'failed:LINK_MISMATCH')])
# ---- round 14h: findings of conformance run B2, each reproduced before the fix
def kb(party_for):
    return [{'key': KEYS[p][1], 'party': party_for.get(p, p), 'valid_from': None, 'valid_until': None} for p in ('customer', 'provider', 'bank', 'bank-agent')]
pr49 = [{'party_id': 'customer:c-1', 'identifiers': ['customer:other']}] + copy.deepcopy(PARTIES[1:])
vector('V14-H49', 'a party_id equal to the issuer identifier, which no record lists as an identifier: the identifier is unknown', ['R7-25', 'R9-07'], {'a1': BASE['a1']},
       context((a1,), party_records=pr49, key_bindings=kb({'customer': 'customer:c-1'})), [(['@a1', 'attribution'], 'unresolved:ISSUER_IDENTITY_UNRESOLVED')])
pr50 = [{'party_id': 'CONFLICT', 'identifiers': ['customer:c-1']}] + copy.deepcopy(PARTIES[1:])
vector('V14-H50', 'a party whose party_id is the string CONFLICT is an ordinary party', ['R7-22', 'R9-01'], {'a1': BASE['a1']},
       context((a1,), party_records=pr50, key_bindings=kb({'customer': 'CONFLICT'})), [(['@a1', 'attribution'], 'established')])
x51 = one('provider', 'provider:p-1', [{'assertion_id': 'k1', 'kind': 'acknowledgement', 'actor': 'provider:p-1', 'basis': 'self', 'related': [{'relation': ['answers'], 'target': ref(a1), 'assertion_id': 'r1'}]}], rid='x51')
vector('V14-H51', 'a link whose relation is a list: the assertion fails and the other document is still evaluated', ['R13-01'], {'k': doc(x51), 'a1': BASE['a1']}, context((x51, a1)),
       [(['@k', 'assertions', 'k1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND'), (['@a1', 'assertions', 'r1', 'assertion_structure'], 'established')])
vector('V14-H52', 'a representation row whose principal is a list', ['R13-10', 'R7-02'], RQ, context((qr, kr), representation=[dict(rep(None, None), principal=['bank'])]),
       [(L0 + ['recipient'], 'unresolved:CONTEXT_INVALID')])
q53 = one('customer', 'customer:c-1', [areq(action_ref=ACT)], rid='q53'); k53 = ack(q53, rid='k53', authority_ref=G77, authority_instance=INST)
vector('V14-H53', 'instance_required at the top level of the context is not a field of the binding and changes nothing', ['R7-17', 'R13-15'], {'q': doc(q53), 'k': doc(k53)},
       context((q53, k53), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G77}], instance_required=True), [(L0 + ['authority_match'], 'established')])
vector('V14-H54', 'instance_required written as the string false: the question is invalid and instance identity is not required', ['R7-23', 'R13-15'], {'q': doc(q53), 'k': doc(k53)},
       context((q53, k53), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G77}], verification_question={'authority_ref': G77, 'instance_required': 'false'}),
       [(L0 + ['authority_match'], 'established'), (['@q', 'assertions', 'r1', 'question_relevance'], 'unresolved:CONTEXT_INVALID')])
vector('V14-H55', 'an empty verification question is present and invalid', ['R7-23', 'R13-11'], {'a1': BASE['a1']}, context((a1,), verification_question={}),
       [(['@a1', 'assertions', 'r1', 'question_relevance'], 'unresolved:CONTEXT_INVALID')])
# ---- round 14h: step 1 rules must fail before signer discovery. Certificates removed and no policy entry for the signer, so no candidate exists
NOC_RSA = PK.token('rsa_nocerts', 'rsa', TI(accuracy_der=acc(1)), nocerts=True)
P_OTHER = POL(PK.entry('rsa2'))
tv_hex('V14-H56', 'no candidate signer, and a message-digest attribute with two values: invalid at step 1, not trust unavailable', ['R10-33', 'R10-05'], resign_tree('rsa_nocerts_md_two', NOC_RSA, md_twice), P_OTHER, 'failed:TIME_EVIDENCE_INVALID')
tv('V14-H57', 'no candidate signer, and accuracy millis as a non-minimal implicit INTEGER: invalid at step 1', ['R10-02', 'R10-05'], 'rsa_nocerts_millis', 'rsa', TI(accuracy_der=PK.der(0x30, PK.i(1) + PK.der(0x80, b'\x00\x05'))), P_OTHER, 'failed:TIME_EVIDENCE_INVALID', nocerts=True)
def ec_sig_tail(f, tr): sig = f[-1][1][0][1][5]; sig[1] = sig[1] + b'\x00'   # one byte after the ECDSA-Sig-Value, inside the OCTET STRING
NOC_EC = PK.token('ec_nocerts', 'ec', TI(accuracy_der=acc(1)), nocerts=True)
tv_hex('V14-H58', 'no candidate signer, and an ECDSA signature value with a byte after the ECDSA-Sig-Value: invalid at step 1', ['R10-28', 'R10-05'], sd_edit(NOC_EC, ec_sig_tail), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def ess_empty(attrs):
    for a_ in attrs:
        if a_[1][0][1] == PK.oid('1.2.840.113549.1.9.16.2.47')[2:]: a_[1][1][1][0][1][0][1] = []
    return attrs
tv_hex('V14-H59', 'a signing certificate attribute whose certs list is empty, signed: no first identifier names the signer', ['R10-29'], resign_tree('rsa_ess_empty_certs', TOK, ess_empty), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
vector('V14-H73', 'a failure after the policy entry is selected keeps the provenance of that entry, even when the token structure raises while it is read (round 14h B2 item 19)', ['R8-03', 'R10-29'],
       {'x': doc(a1, [{'type': 'rfc3161', 'proof': resign_tree('rsa_ess_empty_certs', TOK, ess_empty)}])}, context((), timestamp_policy=POL(E_RSA)),
       [(['@x', 'evidence', 0, 'state'], 'failed:TIME_EVIDENCE_INVALID'), (['@x', 'evidence', 0, 'provenance', 'entry'], 0)])
PK.setup_expiring(); E_EXP = PK.entry('expiring')
tv('V14-H74', 'genTime 04:00:00.5 is half a second after the signer certificate ends at 04:00:00: invalid at genTime, though the same whole second is valid', ['R10-08'],
   'expiring_after', 'expiring', PK.tstinfo(D1, b'20261206040000.5Z', accuracy_der=acc(1)), POL(E_EXP), 'failed:TIME_EVIDENCE_INVALID')
tv('V14-H75', 'genTime 04:00:00 is the last second of the signer certificate: valid', ['R10-08'],
   'expiring_at', 'expiring', PK.tstinfo(D1, b'20261206040000Z', accuracy_der=acc(1)), POL(E_EXP), 'established')
tv('V14-H76', 'genTime 03:59:59.5 is inside the signer certificate validity: valid', ['R10-08'],
   'expiring_before', 'expiring', PK.tstinfo(D1, b'20261206035959.5Z', accuracy_der=acc(1)), POL(E_EXP), 'established')
tv('V14-H77', 'genTime 03:00:00 is the first second of the signer certificate: valid', ['R10-08'],
   'expiring_first', 'expiring', PK.tstinfo(D1, b'20261206030000Z', accuracy_der=acc(1)), POL(E_EXP), 'established')
tv('V14-H78', 'genTime 02:59:59.5 is half a second before the signer certificate begins: invalid at genTime', ['R10-08'],
   'expiring_early', 'expiring', PK.tstinfo(D1, b'20261206025959.5Z', accuracy_der=acc(1)), POL(E_EXP), 'failed:TIME_EVIDENCE_INVALID')
PK.setup_noski()
tv('V14-H79', 'SignerInfo names the key by identifier and the policy certificate for that key has no subject key identifier extension: no candidate, even though the identifier is the SHA-1 of its key', ['R10-36'],
   'skiwith_keyid_nocerts', 'skiwith', TI(accuracy_der=acc(1)), POL(PK.entry('noski')), 'unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE', nocerts=True, extra=('-keyid',))
tv('V14-H80', 'the same token with the policy certificate that carries the extension: established', ['R10-36', 'R10-03'],
   'skiwith_keyid_nocerts', 'skiwith', TI(accuracy_der=acc(1)), POL(PK.entry('skiwith')), 'established', nocerts=True, extra=('-keyid',))
def _reorder(o): return {k: _reorder(o[k]) for k in reversed(list(o))} if isinstance(o, dict) else [_reorder(x) for x in o] if isinstance(o, list) else o
_q81 = json.dumps(_reorder(json.loads(BASE['a1'])), indent=2, ensure_ascii=False)
assert _q81 != BASE['a1']
vector('V14-H81', 'the same artifact in two documents written with different member order and whitespace: one artifact, a duplicate', ['R3-12', 'R5-06'],
       {'p': BASE['a1'], 'q': _q81}, context((a1,)),
       [(['findings'], [{'code': 'DUPLICATE_ARTIFACT', 'artifacts': [ref(a1)], 'inputs': ['p', 'q']}]), (['@p', 'inputs'], ['p', 'q'])])
def iser_extra_name(attrs):
    for a_ in attrs:
        if a_[1][0][1] == PK.oid('1.2.840.113549.1.9.16.2.47')[2:]: a_[1][1][1][0][1][0][1][0][1][1][1][0][1].append([0x82, b'tsa.example'])
    return attrs
tv_hex('V14-H85', 'issuerSerial names the right issuer and serial and adds a dNSName: RFC 5035 5.4.1.1 allows only the directoryName, signed', ['R10-29'],
       resign_tree('rsa_iser_extra_name', TOK, iser_extra_name), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
PK.setup_twins(); E_TW = PK.entry('twinleaf')
for vid, lab, gen, want in (
        ('V14-H86', 'genTime 05:00:00.5 between two intermediate certificates of one name and key, one ending at 05:00:00 and one beginning at 05:00:01: no path is valid at genTime, though one is at each neighbouring second', b'20261206050000.5Z', 'failed:TIME_EVIDENCE_INVALID'),
        ('V14-H87', 'the same token family at 05:00:00, the last second of the first intermediate: valid through it', b'20261206050000Z', 'established'),
        ('V14-H88', 'the same token family at 05:00:01.5, inside the second intermediate: valid through it', b'20261206050001.5Z', 'established'),
        ('V14-H89', 'the same token family at 05:00:00.9999999995, a fraction finer than a nanosecond: still before the second intermediate begins, so no path is valid, although the upper bound rounds up to 05:00:01', b'20261206050000.9999999995Z', 'failed:TIME_EVIDENCE_INVALID')):
    tv(vid, lab, ['R10-08', 'R10-25'], 'twinleaf_' + gen.decode().replace('.', '_'), 'twinleaf', PK.tstinfo(D1, gen, accuracy_der=acc(1)), POL(E_TW), want, certfile='twins.pem')
def empty_unsigned(f, tr): f[-1][1][0][1].append([0xa1, b''])
tv_hex('V14-H60', 'no candidate signer, and unsigned attributes present but empty: invalid at step 1', ['R10-03', 'R10-05'], sd_edit(NOC_RSA, empty_unsigned), P_OTHER, 'failed:TIME_EVIDENCE_INVALID')
def crls_then_certs(f, tr): f[-1:-1] = [[0xa1, b''], [0xa0, b'']]
tv_hex('V14-H82', 'no candidate signer, and SignedData writes crls [1] before certificates [0]: invalid at step 2, before signer discovery', ['R10-03'], sd_edit(NOC_RSA, crls_then_certs), P_OTHER, 'failed:TIME_EVIDENCE_INVALID')
def si_trailing(f, tr): f[-1][1][0][1].append([0x04, b'x'])
tv_hex('V14-H83', 'no candidate signer, and a SignerInfo field after the signature that is not unsigned attributes: invalid at step 2', ['R10-03'], sd_edit(NOC_RSA, si_trailing), P_OTHER, 'failed:TIME_EVIDENCE_INVALID')
def dg_not_oid(f, tr): f[-1][1][0][1][2][1][0][0] = 0x04
tv_hex('V14-H84', 'no candidate signer, and the SignerInfo digest algorithm holds the SHA-256 identifier bytes as an OCTET STRING: invalid at step 2', ['R10-03'], sd_edit(NOC_RSA, dg_not_oid), P_OTHER, 'failed:TIME_EVIDENCE_INVALID')
E_DUP = dict(E_RSA, trust_anchors=E_RSA['trust_anchors'] + E_RSA['trust_anchors'][:1])
tv('V14-H61', 'two entries for one signer and policy whose anchor lists differ only by a repeated anchor are identical', ['R10-07', 'R10-13'], 'rsa_ok', 'rsa', None, POL(E_RSA, E_DUP), 'established')
tv('V14-H62', 'an entry whose policy_oid is 1.40, not a valid OID because the second arc under 1 is below 40', ['R10-13'], 'rsa_ok', 'rsa', None, POL(E_RSA, dict(PK.entry('rsa2'), policy_oid='1.40')), 'unresolved:CONTEXT_INVALID')
# ---- round 14h: the tsa field names the signer (RFC 3161 section 2.4.2), checked at step 4 by DER bytes
from cryptography import x509 as _x5
SUBJ = lambda n: _x5.load_der_x509_certificate(base64.b64decode(PK.b64(n))).subject.public_bytes()
TSA = lambda gn: PK.der(0xa0, gn)
tv('V14-H63', 'tsa names the root, not the signer: invalid at step 4', ['R10-34'], 'rsa_tsa_root', 'rsa', TI(accuracy_der=acc(1), tail=TSA(PK.der(0xa4, SUBJ('ca')))), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
tv('V14-H64', 'tsa names the signer by its subject', ['R10-34'], 'rsa_tsa_signer', 'rsa', TI(accuracy_der=acc(1), tail=TSA(PK.der(0xa4, SUBJ('rsa')))), POL(E_RSA), 'established')
tv('V14-H65', 'tsa is a DNS name the signer certificate does not carry', ['R10-34'], 'rsa_tsa_dns', 'rsa', TI(accuracy_der=acc(1), tail=TSA(PK.der(0x82, b'tsa.example'))), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
# ---- round 14h: review 2's remaining items
def feb31_signing_time(attrs):
    for a_ in attrs:
        if a_[1][0][1] == PK.oid('1.2.840.113549.1.9.5')[2:]:
            v = a_[1][1][1][0]; assert v[0] == 0x17; v[1] = b'260231' + v[1][6:]
    return attrs
tv_hex('V14-H66', 'signing time attribute on 31 February, signed: not a real calendar time', ['R10-02'], resign_tree('rsa_signing_time_feb31', TOK, feb31_signing_time), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
x67 = one('customer', 'customer:c-1', [dict(REQ(recipient=None), note='x')], rid='x67')
vector('V14-H67', 'a supported kind that fails its structure still reports its unknown fields', ['R3-09', 'R12-12'], {'x': doc(x67)}, context((x67,)),
       [(['@x', 'assertions', 'r1', 'assertion_structure'], 'failed:STRUCTURE_INVALID_FOR_KIND'), (['@x', 'assertions', 'r1', 'unknown_fields'], ['note'])])
vector('V14-H68', 'an action statement whose authority_instance is null', ['R7-02', 'R12-07'], {'q': doc(qa)}, context((qa,), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G77, 'authority_instance': None}]),
       [(['@q', 'assertions', 'r1', 'authority_resolution'], 'unresolved:CONTEXT_INVALID')])
tv_hex('V14-H69', 'an unrecognized unsigned attribute holding a context-specific tag number above 30', ['R10-32'], with_unsigned(TOK, uattr('1.2.3.4.83', b'\x9f\x21\x01\x00')), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
# ---- round 14h (run C, C09): the revocation information set is outside the signature and its order is not checked
def make_crls():
    """two CRLs from the test CA, cached so later builds need no key."""
    import datetime as _dt
    from cryptography import x509 as _x
    from cryptography.hazmat.primitives import hashes as _h, serialization as _s
    f = PK.P / 'tokens-z' / 'crls-two.der'
    if not f.exists():
        key = _s.load_pem_private_key((PK.P / 'ca.key').read_bytes(), None)
        ca = _x.load_der_x509_certificate(base64.b64decode(PK.b64('ca')))
        t = _dt.datetime(2026, 12, 1, tzinfo=_dt.timezone.utc)
        f.write_bytes(b''.join(_x.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(t).next_update(t + _dt.timedelta(days=d))
                               .sign(key, _h.SHA256()).public_bytes(_s.Encoding.DER) for d in (1, 2)))
    raw = f.read_bytes()
    return [raw[x[1]:x[3]] for x in s2v5.offsets(raw, 0, len(raw))]
CRLS = make_crls(); assert len(CRLS) == 2
def crls_unsorted(f, tr):
    crl_nodes = [dnode(c, 0) for c in sorted(CRLS, key=lambda c: c, reverse=True)]
    assert dser(crl_nodes[0]) > dser(crl_nodes[1])
    f.insert(len(f) - 1, [0xa1, crl_nodes])
tv_hex('V14-H70', 'two CRLs in the revocation information set in descending order: not checked, so the token stands', ['R10-24'], sd_edit(TOK, crls_unsorted), POL(E_RSA), 'established')
def dalgs_int(f, tr): f[1][1][0][1].append([0x02, b'\x00'])
tv_hex('V14-H71', 'a digestAlgorithms entry with INTEGER parameters', ['R10-03', 'R10-04'], sd_edit(TOK, dalgs_int), POL(E_RSA), 'failed:TIME_EVIDENCE_INVALID')
def dalgs_null(f, tr): f[1][1][0][1] = f[1][1][0][1][:1] + [[0x05, b'']]
tv_hex('V14-H72', 'a digestAlgorithms entry with NULL parameters lists a SignerInfo digest written with absent ones: membership is by object identifier', ['R10-03'], sd_edit(TOK, dalgs_null), POL(E_RSA), 'established')
vector('V14-H12', 'a failed target with a malformed authority_ref: its instance is not read beside action_ref', ['R13-16'], {'q': doc(qo), 'k': doc(ko)},
       context((qo, ko), action_authority_statements=[{'action_ref': ACT, 'authority_ref': G77}]), [(L0 + ['authority_match'], 'established')])

# ===== M: limits (14)
vector('V14-M01', 'more documents than the limit', ['R14-01'], {f'x{k:03d}': BASE['a1'] for k in range(257)}, context(),
       [(['findings'], [{'code': 'INPUT_LIMIT_EXCEEDED', 'artifacts': [], 'inputs': []}]), (['artifacts'], {}), (['inputs'], {})])
vector('V14-M02', 'exactly 256 documents are evaluated', ['R14-01'], {f'x{k:03d}': BASE['a1'] for k in range(256)}, context((a1,)), [(['@x000', 'integrity'], 'established')])
print(N[0], 'vectors written to', OUT)
json.dump({r: sorted(v) for r, v in USED.items()}, open(f'{OUT}/../coverage14.json', 'w'), indent=1)
