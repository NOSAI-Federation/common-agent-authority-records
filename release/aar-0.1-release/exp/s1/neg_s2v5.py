# Negative controls for s2v5 (round 13): the round 10 set through a converter into the binding 10.2 policy shape, two expectations changed on purpose (R13-CHANGED), then round 13 controls. Earlier: negative controls for s2v4 (round 10, extends round 9): the round 8 set ported to nanoseconds, then round 9 controls. Offline, synthetic PKI in a temporary directory, nothing leaves this machine.
# T: token verification. P: DER parser. G: existence graph. Each line prints PASS or FAIL with the observed value.
import sys, os, json, copy, hashlib, subprocess, tempfile, time, pathlib, calendar
sys.path.insert(0, '.')
import s2v2 as _old, s2v5 as s2v2, base64 as _b64
def _der_b64(path):
    der = subprocess.run(['openssl', 'x509', '-in', path, '-outform', 'DER'], capture_output=True).stdout
    return _b64.b64encode(der).decode() if der else '!unreadable'
def _ts(ns): return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(ns // 10**9)) + ('.%09d' % (ns % 10**9)).rstrip('0').rstrip('.') + 'Z'
def conv(p):
    """round 10 test policy ({'accepted': [{signer_cert path, ca path, ..., compromised_at_ns}]}) to binding 10.2 shape. Invalid
    values are carried over as invalid values, so the round 10 CONTEXT_INVALID controls still test the new validator."""
    if not isinstance(p, dict) or not isinstance(p.get('accepted'), list): return p
    out = []
    for a in p['accepted']:
        if not isinstance(a, dict): out.append(a); continue
        e = {k: v for k, v in a.items() if k not in ('signer_cert', 'ca', 'compromised_at_ns')}
        if 'signer_cert' in a: e['signer_certificate'] = _der_b64(a['signer_cert']) if isinstance(a['signer_cert'], str) and os.path.isfile(a['signer_cert']) else '!unreadable'
        if 'ca' in a: e['trust_anchors'] = [_der_b64(a['ca'])] if isinstance(a['ca'], str) and os.path.isfile(a['ca']) else ['!unreadable']
        if 'compromised_at_ns' in a:
            c = a['compromised_at_ns']; e['compromised_at'] = None if c is None else _ts(c) if type(c) is int else c
        out.append(e)
    return {'policy_id': 'test-policy', 'version': '1', 'entries': out}
_tb5 = s2v2.token_bound
s2v2.token_bound = lambda path, d, p: _tb5(path, d, conv(p))
from scenario6 import digest, verify_artifact, envelope_structure, Malformed, sign, record, ref, KEYS, AUTH, nv
A = json.load(open('s2_artifacts.json')); D = {k: digest(v).hex() for k, v in A.items()}
US = s2v2.NS   # name kept from round 8, the unit is now nanoseconds
N = [0, 0]
SKIPPED = []   # round 10 note: GPT saw 87/87 because R9-25 skips without pyasn1; skips are now counted
def check(name, got, want):
    ok = got == want; N[0] += ok; N[1] += 1
    print(('PASS' if ok else 'FAIL'), name, '->', got if ok else f'{got} (wanted {want})')
td = pathlib.Path(tempfile.mkdtemp(prefix='s2v4-neg-'))
def ossl(*a, ok=True):
    r = subprocess.run(['openssl', *a], cwd=td, capture_output=True, text=True)
    if ok and r.returncode: raise RuntimeError((a, r.stderr))
    return r
# --- synthetic PKI: one CA, TSAs alpha and beta (critical timestamping EKU), gamma (EKU not critical), delta (EKU with a second purpose)
ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=r8 test root', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2',
     '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
EXT = {'alpha': 'extendedKeyUsage=critical,timeStamping', 'beta': 'extendedKeyUsage=critical,timeStamping',
       'gamma': 'extendedKeyUsage=timeStamping', 'delta': 'extendedKeyUsage=critical,timeStamping,serverAuth'}
for n, eku in EXT.items():
    (td / f'{n}.ext').write_text(f'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n{eku}\n')
    ossl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', f'/CN=r8 TSA {n}', '-keyout', f'{n}.key', '-out', f'{n}.csr')
    ossl('x509', '-req', '-in', f'{n}.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '1', '-extfile', f'{n}.ext', '-out', f'{n}.pem')
(td / 'serial').write_text('01\n')
def tsa_token(signer, digest_hex, accuracy='secs:1', embed=True, out='t.tst'):
    cfg = f"[tsa]\ndefault_tsa=c\n[c]\nserial=serial\ncrypto_device=builtin\nsigner_cert={signer}.pem\ncerts=ca.pem\nsigner_key={signer}.key\nsigner_digest=sha256\ndefault_policy=1.2.3.4.1\ndigests=sha256\n{'accuracy=' + accuracy if accuracy else ''}\nordering=no\ness_cert_id_alg=sha256\n"
    (td / 'ts.cnf').write_text(cfg)
    ossl('ts', '-query', '-digest', digest_hex, '-sha256', *(['-cert'] if embed else []), '-out', 'q.tsq')
    ossl('ts', '-reply', '-config', 'ts.cnf', '-queryfile', 'q.tsq', '-out', 'r.tsr')
    ossl('ts', '-reply', '-in', 'r.tsr', '-token_out', '-out', out)
    return str(td / out)
# hand-built TSTInfo, then signed as a CMS token with CAdES signing-certificate-v2, for cases OpenSSL's TSA will not produce
def der(tag, body): n = len(body); return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, 'big')) + body
def b128(x):
    enc = [x & 0x7f]; x >>= 7
    while x: enc.append(0x80 | (x & 0x7f)); x >>= 7
    return bytes(reversed(enc))
def oid(s):
    p = list(map(int, s.split('.'))); return der(0x06, b''.join(b128(x) for x in [40 * p[0] + p[1], *p[2:]]))
def i(v): return der(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), 'big', signed=True))
def tstinfo(digest_hex, accuracy_der=b'', policy='1.2.3.4.1', gen=None, tail=b'', policy_der=None):
    gen = gen or time.strftime('%Y%m%d%H%M%SZ', time.gmtime()).encode()
    mi = der(0x30, der(0x30, oid('2.16.840.1.101.3.4.2.1') + der(0x05, b'')) + der(0x04, bytes.fromhex(digest_hex)))
    return der(0x30, i(1) + (policy_der or oid(policy)) + mi + i(7) + der(0x18, gen) + accuracy_der + tail)
def cms_token(signer, info, out, md='sha256'):
    (td / 'info.der').write_bytes(info)
    ossl('cms', '-sign', '-binary', '-nodetach', '-cades', '-outform', 'DER', '-econtent_type', '1.2.840.113549.1.9.16.1.4', '-md', md,
         '-in', 'info.der', '-signer', f'{signer}.pem', '-inkey', f'{signer}.key', '-out', out)
    return str(td / out)
def pol(*names, floor=1, absent=None, compromised=None):
    return {'accepted': [{'signer_cert': str(td / f'{n}.pem'), 'ca': str(td / 'ca.pem'), 'policy_oid': '1.2.3.4.1', 'floor_ns': floor * US,
                          'absent_accuracy_ns': None if absent is None else absent * US, 'compromised_at_ns': compromised} for n in names]}
def tb(path, d, p): r = s2v2.token_bound(path, d, p); return (r['state'], r['reason'], r['detail'].get('effective_accuracy_ns'))
d = D['a2']
print('--- T: token verification')
beta = tsa_token('beta', d, out='beta.tst')
check('T1 GPT two-TSA case: beta token, only alpha accepted', tb(beta, d, pol('alpha'))[:2], ('unresolved', 'TIME_EVIDENCE_TRUST_UNAVAILABLE'))
check('T2 beta accepted, token says 1 s, floor 1 s', tb(beta, d, pol('beta')), ('established', None, 1 * US))
check('T3 beta accepted, token says 1 s, floor 60 s: the token cannot go below the floor', tb(beta, d, pol('beta', floor=60)), ('established', None, 60 * US))
wide = tsa_token('beta', d, accuracy='secs:90', out='wide.tst')
check('T4 token says 90 s, floor 60 s: the token can widen', tb(wide, d, pol('beta', floor=60)), ('established', None, 90 * US))
noacc = tsa_token('beta', d, accuracy=None, out='noacc.tst')
check('T5 no accuracy in token, none in policy', tb(noacc, d, pol('beta'))[:2], ('unresolved', 'TIME_ACCURACY_UNAVAILABLE'))
check('T6 no accuracy in token, policy absent_accuracy 30 s', tb(noacc, d, pol('beta', absent=30)), ('established', None, 30 * US))
nocert = tsa_token('beta', d, embed=False, out='nocert.tst')
check('T7 certificate not embedded, beta accepted: found through the accepted list', tb(nocert, d, pol('beta')), ('established', None, 1 * US))
check('T8 certificate not embedded, only alpha accepted', tb(nocert, d, pol('alpha'))[:2], ('unresolved', 'TIME_EVIDENCE_TRUST_UNAVAILABLE'))
check('T9 token for a2 offered as evidence for a1', tb(beta, D['a1'], pol('beta'))[:2], ('failed', 'TIME_EVIDENCE_UNBOUND'))
check('T10 accepted TSA marked compromised, no renewal evidence', tb(beta, d, pol('beta', compromised=0))[:2], ('unresolved', 'TIME_EVIDENCE_TRUST_UNAVAILABLE'))
other_policy = dict(pol('beta')); other_policy['accepted'] = [dict(other_policy['accepted'][0], policy_oid='1.2.3.4.2')]
check('T11 accepted signer, different policy OID', tb(beta, d, other_policy)[:2], ('unresolved', 'TIME_EVIDENCE_TRUST_UNAVAILABLE'))
ctl = cms_token('beta', tstinfo(d, der(0x30, i(2))), 'ctl.tst')
check('T12 control: hand-built TSTInfo signed by beta through CMS with CAdES, 2 s', tb(ctl, d, pol('beta')), ('established', None, 2 * US))
empty = cms_token('beta', tstinfo(d, der(0x30, b'')), 'empty.tst')
check('T13 empty Accuracy sequence: zero by RFC 3161, the floor applies (floor 1 s)', tb(empty, d, pol('beta')), ('established', None, 1 * US))
check('T14 empty Accuracy sequence, floor 60 s, absent_accuracy 60 s', tb(empty, d, pol('beta', floor=60, absent=60)), ('established', None, 60 * US))
neg = cms_token('beta', tstinfo(d, der(0x30, i(-5))), 'neg.tst')
check('T15 negative seconds', tb(neg, d, pol('beta'))[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
m0 = cms_token('beta', tstinfo(d, der(0x30, der(0x80, b'\x00'))), 'm0.tst')
check('T16 millis 0, outside 1..999', tb(m0, d, pol('beta'))[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
for n, why in (('gamma', 'EKU not critical'), ('delta', 'EKU with a second purpose')):
    tok = cms_token(n, tstinfo(d, der(0x30, i(1))), f'{n}.tst')
    check(f'T17 {n} accepted in policy, {why}: OpenSSL RFC 3161 checks refuse it', tb(tok, d, pol(n))[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
# swap: a token whose embedded certificate list carries alpha too must still be judged by its actual signer
both = tsa_token('beta', d, out='both.tst')
check('T18 alpha and beta both accepted with different floors: beta floor is the one used', tb(both, d, {'accepted': pol('alpha', floor=5)['accepted'] + pol('beta', floor=7)['accepted']}), ('established', None, 7 * US))
print('--- P: DER accuracy parser')
for name, b_, want in (('P1 30 00', b'\x30\x00', 0), ('P2 seconds 3', der(0x30, i(3)), 3 * US), ('P3 millis 500', der(0x30, der(0x80, b'\x01\xf4')), 500_000_000),
                       ('P4 1 s 2 ms 3 us', der(0x30, i(1) + der(0x80, b'\x02') + der(0x81, b'\x03')), 1_002_003_000)):
    t_, s_, e_ = s2v2.tlv(b_, 0); check(name, s2v2.parse_accuracy(b_, s_, e_), want)
for name, b_ in (('P5 micros before millis', der(0x30, der(0x81, b'\x03') + der(0x80, b'\x02'))), ('P6 millis 1000', der(0x30, der(0x80, b'\x03\xe8'))),
                 ('P7 seconds twice', der(0x30, i(1) + i(1))), ('P8 unknown tag', der(0x30, der(0x82, b'\x01')))):
    t_, s_, e_ = s2v2.tlv(b_, 0)
    try: s2v2.parse_accuracy(b_, s_, e_); check(name, 'accepted', 'rejected')
    except s2v2.DerError: check(name, 'rejected', 'rejected')
print('--- G: existence graph')
def sok(a):
    try: verify_artifact(a); return envelope_structure(a['protected']['content'])
    except Malformed: return False
def ex(arts, anchors, **kw): return s2v2.existence(arts, anchors, digest, sok, **kw)
def an(a, u=100): return {'digest': ref(a), 'upper_ns': u, 'anchor': {'type': 'synthetic'}}
def carrier(targets, kind='acknowledgement', rid='c'):
    rel = [{'relation': 'answers', 'target': t, 'assertion_id': 'r1'} if t else {'relation': 'answers', 'assertion_id': 'r1'} for t in targets]
    return sign('provider', record('provider:p-1', rid, '2026-12-05T10:00:05Z', [dict(AUTH, assertion_id='k1', kind=kind, actor='provider:p-1', basis='self', related=rel)]))
for name, tgt in (('G1 sha512 prefix', 'sha512:' + D['a1']), ('G2 no prefix', D['a1']), ('G3 uppercase hex', 'sha256:' + D['a1'].upper()), ('G4 sibling link, no target', None)):
    c = carrier([tgt]); r, _ = ex([c, A['a1']], [an(c)])
    check(name + ': no edge, no crash', sorted(k[7:19] for k in r), [ref(c)[7:19]])
c = carrier(['sha256:' + D['a1']]); r, _ = ex([c, A['a1']], [an(c)])
check('G5 valid commitment', ref(A['a1']) in r and s2v2.path(r, ref(A['a1'])) == [ref(c), ref(A['a1'])], True)
fut = carrier(['sha256:' + D['a1']], kind='future_kind', rid='fk'); r, _ = ex([fut, A['a1']], [an(fut)])
check('G6 unknown assertion kind still commits (existence graph ignores semantics)', ref(A['a1']) in r, True)
po = carrier(['sha256:' + hashlib.sha256(json.dumps(A['a1']['protected'], sort_keys=True, separators=(',', ':')).encode()).hexdigest()], rid='po')
r, _ = ex([po, A['a1']], [an(po)])
check('G7 content-only digest cannot bound the signed artifact', ref(A['a1']) in r, False)
r, _ = ex([A['a1'], A['a2']], [an(A['a1'])])
check('G8 no backwards propagation', ref(A['a2']) in r, False)
r, st = ex([A['a1'], A['a1'], A['a2']], [an(A['a2'])])
check('G9 same artifact twice is one node', st['nodes'], 2)
r, _ = ex([A['a1'], A['a2']], [an(A['a2'], 100), an(A['a1'], 80)])
check('G10 earlier direct bound wins', (r[ref(A['a1'])]['upper_ns'], r[ref(A['a1'])]['hops']), (80, 0))
r, _ = ex([A['a1'], A['a2']], [an(A['a2'], 80), an(A['a1'], 100)])
check('G11 earlier inherited bound wins over a later direct one', (r[ref(A['a1'])]['upper_ns'], r[ref(A['a1'])]['hops']), (80, 1))
chain = []
for k in range(60): chain.append(carrier([ref(x) for x in chain[-2:]] or [None], rid=f'd{k}'))
r, st = ex(chain, [an(chain[-1])])
check('G12 60-artifact diamond: all bounded, each edge scanned once', (len(r), st['edge_scans']), (60, 117))
check('G13 edge budget', ex(chain, [an(chain[-1])], max_edges=116)[1]['inherited'], 'unresolved:VERIFIER_RESOURCE_LIMIT')
# G14 GPT's stolen-key forgery: re-signed request under the customer's synthetic key cannot inherit the provider bound
forged = copy.deepcopy(A['a1']); forged['protected']['content']['assertions'][0]['recipient'] = 'provider:other'
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from scenario6 import signing_input
forged['signature'] = KEYS['customer'][0].sign(signing_input(forged['protected'])).hex()
r, _ = ex([forged, A['a2']], [an(A['a2'])])
check('G14 stolen-key forgery inherits nothing', ref(forged) in r, False)
broken = copy.deepcopy(A['a2']); broken['signature'] = '00' * 64
r, _ = ex([broken, A['a1']], [an(broken)])
check('G15 carrier with an invalid signature still commits (S2-04)', ref(A['a1']) in r, True)
malformed = copy.deepcopy(A['a2']); malformed['protected']['content']['assertions'] = 'x'
r, _ = ex([malformed, A['a1']], [an(malformed)])
check('G16 carrier that fails binding structure commits nothing', ref(A['a1']) in r, False)
print('--- R9: round 9 controls (GPT and Gemini findings on s2v2, plus my own)')
pa = cms_token('beta', tstinfo(d, der(0x30, i(1)), policy='2.48'), 'oid248.tst')
check('R9-01 GPT policy 2.48 (81 00), only 2.49.0 accepted', tb(pa, d, dict(accepted=[dict(pol('beta')['accepted'][0], policy_oid='2.49.0')]))[:2], ('unresolved', 'TIME_EVIDENCE_TRUST_UNAVAILABLE'))
check('R9-02 GPT policy 2.48, 2.48 accepted', tb(pa, d, dict(accepted=[dict(pol('beta')['accepted'][0], policy_oid='2.48')])), ('established', None, 1 * US))
check('R9-03 old decoder read the same bytes as 2.49.0', _old.der_oid(bytes([0x81, 0x00])), '2.49.0')
for name, pd in (('non-minimal subidentifier', der(0x06, bytes([0x2a, 0x80, 0x03]))), ('unterminated', der(0x06, bytes([0x2a, 0x83])))):
    t_ = cms_token('beta', tstinfo(d, der(0x30, i(1)), policy_der=pd), f'oidbad{len(pd)}.tst')
    check(f'R9-04 policy OID {name}', tb(t_, d, pol('beta'))[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
nm = cms_token('beta', tstinfo(d, der(0x30, b'\x02\x02\x00\x01')), 'nmint.tst')
check('R9-05 non-minimal INTEGER in Accuracy', tb(nm, d, pol('beta'))[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
big = cms_token('beta', tstinfo(d, der(0x30, i(2**31))), 'big.tst')
check('R9-06 Accuracy seconds above 2^31-1', tb(big, d, pol('beta'))[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
a_ = pol('beta', floor=1)['accepted'][0]; b_ = dict(a_, compromised_at_ns=0)
check('R9-07 GPT conflicting entries, active first', tb(beta, d, dict(accepted=[a_, b_]))[:2], ('unresolved', 'CONTEXT_CONFLICT'))
check('R9-08 GPT conflicting entries, compromised first', tb(beta, d, dict(accepted=[b_, a_]))[:2], ('unresolved', 'CONTEXT_CONFLICT'))
check('R9-09 identical duplicate entries count once', tb(beta, d, dict(accepted=[a_, dict(a_)])), ('established', None, 1 * US))
check('R9-10 negative floor', tb(beta, d, dict(accepted=[dict(a_, floor_ns=-1)]))[:2], ('unresolved', 'CONTEXT_INVALID'))
for g, why in ((b'20260231000000Z', '31 February'), (b'20261301000000Z', 'month 13'), (b'20261205000060Z', 'second 60')):
    t_ = cms_token('beta', tstinfo(d, der(0x30, i(1)), gen=g), f'gen{why[:2]}.tst')
    r_ = s2v2.token_bound(t_, d, pol('beta'))
    check(f'R9-11 signed genTime {why}: no exception, invalid', (r_['state'], r_['reason']), ('failed', 'TIME_EVIDENCE_INVALID'))
now_ = time.strftime('%Y%m%d%H%M%S', time.gmtime(time.time() + 60)).encode()   # after the test certificates' notBefore
ws = cms_token('beta', tstinfo(d, der(0x30, i(2)), gen=now_ + b'Z'), 'whole.tst')
check('R9-12 (R13-CHANGED) whole-second genTime: bound = gen + max(floor, accuracy), no resolution allowance', s2v2.token_bound(ws, d, pol('beta'))['upper_ns'] - s2v2.gen_time_ns(now_ + b'Z')[0], 2 * US)
fr = cms_token('beta', tstinfo(d, der(0x30, i(2)), gen=now_ + b'.5Z'), 'frac.tst')
check('R9-13 (R13-CHANGED) genTime .5: bound = gen + accuracy', s2v2.token_bound(fr, d, pol('beta'))['upper_ns'] - s2v2.gen_time_ns(now_ + b'Z')[0], 2_500_000_000)
old_ = cms_token('beta', tstinfo(d, der(0x30, i(2)), gen=b'20261205120000Z'), 'beforecert.tst')
check('R9-13b genTime before the TSA certificate was valid: chain check at genTime refuses it', tb(old_, d, pol('beta'))[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
ext = lambda crit: der(0xa1, der(0x30, oid('1.2.3.4.99') + (der(0x01, b'\xff') if crit else b'') + der(0x04, b'\x05\x00')))
check('R9-14 critical TSTInfo extension (Gemini)', tb(cms_token('beta', tstinfo(d, der(0x30, i(1)), tail=ext(True)), 'cx.tst'), d, pol('beta'))[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
check('R9-15 non-critical TSTInfo extension', tb(cms_token('beta', tstinfo(d, der(0x30, i(1)), tail=ext(False)), 'ncx.tst'), d, pol('beta')), ('established', None, 1 * US))
sha1 = cms_token('beta', tstinfo(d, der(0x30, i(1))), 'sha1.tst', md='sha1')
r_ = s2v2.token_bound(sha1, d, pol('beta'))
check('R9-16 SHA-1 CMS digest (Gemini)', (r_['state'], r_['reason']), ('failed', 'TIME_EVIDENCE_INVALID'))
print('      openssl ts -verify alone on the SHA-1 token:', ossl('ts', '-verify', '-token_in', '-in', sha1, '-digest', d, '-CAfile', 'ca.pem', '-untrusted', 'beta.pem', ok=False).stdout.strip())
# Gemini: default trust store bleed. A second CA in SSL_CERT_DIR for this process, a TSA under it, a policy naming the first CA.
ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=r9 other root', '-keyout', 'ca2.key', '-out', 'ca2.pem', '-days', '2',
     '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
(td / 'eps.ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n')
ossl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=r9 TSA eps', '-keyout', 'eps.key', '-out', 'eps.csr')
ossl('x509', '-req', '-in', 'eps.csr', '-CA', 'ca2.pem', '-CAkey', 'ca2.key', '-CAcreateserial', '-days', '1', '-extfile', 'eps.ext', '-out', 'eps.pem')
store = td / 'store'; store.mkdir(); (store / 'ca2.pem').write_bytes((td / 'ca2.pem').read_bytes()); ossl('rehash', str(store), ok=False)
os.environ['SSL_CERT_DIR'] = str(store); os.environ['SSL_CERT_FILE'] = str(td / 'ca2.pem')
eps = cms_token('eps', tstinfo(d, der(0x30, i(1))), 'eps.tst')
wrong_ca = {'accepted': [{'signer_cert': str(td / 'eps.pem'), 'ca': str(td / 'ca.pem'), 'policy_oid': '1.2.3.4.1', 'floor_ns': US, 'absent_accuracy_ns': None, 'compromised_at_ns': None}]}
check('R9-17 TSA under another CA, that CA in the default store, policy names our CA', tb(eps, d, wrong_ca)[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
check('R9-18 control: policy names the right CA', tb(eps, d, dict(accepted=[dict(wrong_ca['accepted'][0], ca=str(td / 'ca2.pem'))])), ('established', None, 1 * US))
del os.environ['SSL_CERT_DIR'], os.environ['SSL_CERT_FILE']
print('--- R9: graph')
anc = lambda a, u, k: {'digest': ref(a), 'upper_ns': u, 'anchor': {'type': 'test', 'id': k}}
outs = [ex([A['a1']], seq)[0][ref(A['a1'])]['anchor']['id'] for seq in ([anc(A['a1'], 100, 'A'), anc(A['a1'], 100, 'B')], [anc(A['a1'], 100, 'B'), anc(A['a1'], 100, 'A')])]
check('R9-19 GPT equal-anchor tie: same choice in both orders', outs, ['A', 'A'])
base4 = [A[k] for k in ('a1', 'a2', 'a3', 'a4')]
pp = [s2v2.path(ex(arts_, seq)[0], ref(A['a1'])) for arts_, seq in ((base4, [anc(A['a2'], 100, 'Z'), anc(A['a4'], 100, 'A')]), (base4[::-1], [anc(A['a4'], 100, 'A'), anc(A['a2'], 100, 'Z')]))]
check('R9-20 equal bounds by different routes: fewest hops wins in both orders', (pp[0] == pp[1], len(pp[0])), (True, 2))
r_, _ = ex([A['a2'], A['a2'], A['a1']], [anc(A['a2'], 100, 'stamped')])
r2_, _ = ex([A['a1'], A['a2'], A['a2']], [anc(A['a2'], 100, 'stamped')])
check('R9-21 Gemini: same artifact in two envelopes, token in one, either order', (ref(A['a1']) in r_, ref(A['a1']) in r2_), (True, True))
odd = copy.deepcopy(A['a2']); odd['protected']['content']['assertions'][0]['related'] = 'not-a-list'; odd['protected']['content']['assertions'][1]['related'] = ['sha256:' + D['a1']]
r_, _ = ex([odd, A['a1']], [an(odd)])
check('R9-22 Gemini: related not a list, or a bare string entry: no edge, no crash', ref(A['a1']) in r_, False)
r_, st = ex(chain, [an(chain[-1]), an(chain[0], 50)], max_edges=10)
check('R9-23 resource limit: direct bounds kept, inherited unresolved', (len(r_), st['inherited']), (2, 'unresolved:VERIFIER_RESOURCE_LIMIT'))
long_ = [carrier([None], rid='L0')]
for k in range(1, 300): long_.append(carrier([ref(long_[-1])], rid=f'L{k}'))
r_, st = ex(long_, [an(long_[-1])])
check('R9-24 300-artifact chain: parent pointers, path rebuilt on demand', (len(r_), len(s2v2.path(r_, ref(long_[0])))), (300, 300))
print('--- R9: OID decoder against pyasn1')
try:
    from pyasn1.type import univ; from pyasn1.codec.der import encoder as penc
    import random; random.seed(9); bad = 0; tested = 0
    cases = ['2.48', '2.999.3', '1.2.3.4.1', '0.39', '1.39.5', '2.40', '2.100.0', '2.16.840.1.101.3.4.2.1']
    for _ in range(2000):
        a0 = random.choice([0, 1, 2]); a1_ = random.randrange(40) if a0 < 2 else random.choice([random.randrange(200), random.randrange(10**6), random.randrange(2**70)])
        cases.append('.'.join(map(str, [a0, a1_] + [random.choice([random.randrange(128), random.randrange(2**35), random.randrange(2**80)]) for _ in range(random.randrange(5))])))
    for c_ in cases:
        enc = penc.encode(univ.ObjectIdentifier(c_)); t_, s_, e_ = s2v2.tlv(enc, 0); tested += 1
        if s2v2.der_oid(enc[s_:e_]) != c_ or oid(c_) != enc: bad += 1
    check(f'R9-25 {tested} OIDs: s2v3 decoder and test encoder agree with pyasn1', bad, 0)
except ImportError:
    print('SKIP R9-25 pyasn1 not installed here'); SKIPPED.append('R9-25')
print('--- R10: round 10 controls (GPT attacks on s2v3)')
okp = pol('beta')['accepted'][0]
for name, bad in (('boolean floor', dict(okp, floor_ns=True)), ('boolean absent accuracy', dict(okp, absent_accuracy_ns=False)), ('unreadable CA', dict(okp, ca='/nonexistent')),
                  ('missing policy_oid', {k: v for k, v in okp.items() if k != 'policy_oid'}), ('null policy_oid', dict(okp, policy_oid=None)), ('policy_oid not dotted', dict(okp, policy_oid='1.2.x')),
                  ('float compromised_at', dict(okp, compromised_at_ns=1.5)), ('unknown key', dict(okp, trust='yes'))):
    check(f'R10-01 policy entry with {name}', tb(noacc, d, {'accepted': [bad]})[:2], ('unresolved', 'CONTEXT_INVALID'))
check('R10-02 policy not a dict', tb(noacc, d, None)[:2], ('unresolved', 'CONTEXT_INVALID'))
try: s2v2.children(b'\x30\x01\x04\x02ab', 2, 3); check('R10-03 GPT child crossing its parent', 'accepted', 'rejected')
except s2v2.DerError: check('R10-03 GPT child crossing its parent', 'rejected', 'rejected')
raw = pathlib.Path(ctl).read_bytes(); t0, a0, e0 = s2v2.tlv(raw, 0); ci = s2v2.children(raw, a0, e0); sd = s2v2.children(raw, ci[1][1], ci[1][2]); fl = s2v2.children(raw, sd[0][1], sd[0][2])
for v in (1, 4):
    x = bytearray(raw); x[fl[0][1]] = v; f_ = td / f'sdv{v}.tst'; f_.write_bytes(bytes(x))
    print(f'      openssl ts -verify alone, SignedData version {v}:', ossl('ts', '-verify', '-token_in', '-in', str(f_), '-digest', d, '-CAfile', 'ca.pem', '-untrusted', 'beta.pem', ok=False).stdout.strip())
    check(f'R10-04 GPT SignedData version {v} instead of 3', tb(str(f_), d, pol('beta'))[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
sis = s2v2.children(raw, fl[-1][1], fl[-1][2]); si = s2v2.children(raw, sis[0][1], sis[0][2])
x = bytearray(raw); x[si[0][1]] = 3; f_ = td / 'siv3.tst'; f_.write_bytes(bytes(x))
check('R10-05 SignerInfo version 3 with an issuerAndSerialNumber sid', tb(str(f_), d, pol('beta'))[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
bad = copy.deepcopy(A['a1']); bad['protected']['content']['assertions'] = [None]
r_, st = ex([bad, A['a2'], A['a1']], [an(A['a2'])])
check('R10-06 GPT malformed artifact in the graph: no crash, others propagate', ref(A['a1']) in r_, True)
r_, st = ex(chain, [an(chain[-1])], max_nodes=10)
check('R10-07 more artifacts than the total budget: refused before hashing', (len(r_), st['direct']), (0, 'unresolved:VERIFIER_RESOURCE_LIMIT'))
check('R10-08 control: the real chain within budget', len(ex(chain, [an(chain[-1])])[0]), 60)
exec(open('neg_s2v5_r13.py').read())
print(f'{N[0]}/{N[1]} negative controls pass' + (f', {len(SKIPPED)} skipped ({", ".join(SKIPPED)}), {N[1] + len(SKIPPED)} defined' if SKIPPED else ''))
