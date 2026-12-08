# Claude's independent prototype of agent-authority-record/jcs-ed25519/0.1 (test keys only).
import sys, json, hashlib, re
sys.path.insert(0, '.')
from ed import *
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
BIND = "agent-authority-record/jcs-ed25519/0.1"
HEX64, HEX128, NOTHEX = re.compile(r'[0-9a-f]{64}'), re.compile(r'[0-9a-f]{128}'), re.compile(r'[^0-9a-f]')
class Malformed(Exception): pass
def strict_load(text):
    def no_num(x): raise Malformed('JSON number')
    def pairs(kv):
        d = {}
        for k, v in kv:
            if k in d: raise Malformed('duplicate key')
            d[k] = v
        return d
    return json.loads(text, parse_int=no_num, parse_float=no_num, parse_constant=no_num, object_pairs_hook=pairs)
def jcs(v):
    if isinstance(v, dict):
        return '{' + ','.join(json.dumps(k, ensure_ascii=False) + ':' + jcs(v[k]) for k in sorted(v, key=lambda k: k.encode('utf-16-be'))) + '}'
    if isinstance(v, list): return '[' + ','.join(jcs(x) for x in v) + ']'
    if isinstance(v, str): return json.dumps(v, ensure_ascii=False)
    if v is True or v is False or v is None: return json.dumps(v)
    raise Malformed('non-string scalar')
def signing_input(protected): return BIND.encode() + b'\x00' + jcs(protected).encode('utf-8')
def digest(artifact): return hashlib.sha256(jcs(artifact).encode('utf-8')).digest()
def strict_verify(pub, msg, sig):
    A = dec(pub)
    if A is None or enc(A) != pub: return 'INVALID_VERIFICATION_KEY'
    if is_ident(A) or not is_ident(mul(L, A)): return 'INVALID_VERIFICATION_KEY'
    R = dec(sig[:32])
    if R is None or enc(R) != sig[:32]: return 'INVALID_SIGNATURE'
    S = int.from_bytes(sig[32:], 'little')
    if S >= L: return 'INVALID_SIGNATURE'
    k = H(sig[:32] + pub + msg) % L
    return 'ok' if enc(mul(S, B)) == enc(add(R, mul(k, A))) else 'INVALID_SIGNATURE'
def cofactored_verify(pub, msg, sig):   # deliberately weaker control
    A, R = dec(pub), dec(sig[:32]); S = int.from_bytes(sig[32:], 'little'); k = H(sig[:32] + pub + msg) % L
    return enc(mul(8, mul(S, B))) == enc(add(mul(8, R), mul(8 * k, A)))
def nosubgroup_verify(pub, msg, sig):   # strict except the [L]A check
    A, R = dec(pub), dec(sig[:32]); S = int.from_bytes(sig[32:], 'little'); k = H(sig[:32] + pub + msg) % L
    return not is_ident(A) and S < L and enc(mul(S, B)) == enc(add(R, mul(k, A)))
def verify_artifact(art):
    if set(art) != {'protected', 'signature'}: raise Malformed('artifact keys')
    p = art['protected']
    if set(p) != {'binding', 'alg', 'pub', 'content'} or p['binding'] != BIND or p['alg'] != 'Ed25519': raise Malformed('protected')
    for f, rx in (('pub', HEX64), ('signature', HEX128)):
        v = p['pub'] if f == 'pub' else art['signature']
        if not isinstance(v, str) or not rx.fullmatch(v) or NOTHEX.search(v): raise Malformed(f)
    a = p['content'].get('assertions')
    if not isinstance(a, list) or not a: raise Malformed('assertions')
    ids = [x.get('assertion_id') for x in a]
    if any(not isinstance(i, str) for i in ids) or len(set(ids)) != len(ids): raise Malformed('assertion_id')
    return strict_verify(bytes.fromhex(p['pub']), signing_input(p), bytes.fromhex(art['signature']))
def make(seed, content, pub=None, sigfn=None):
    sk = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed).digest())
    pb = pub or sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    p = {'binding': BIND, 'alg': 'Ed25519', 'pub': pb.hex(), 'content': content}
    sig = (sigfn or sk.sign)(signing_input(p))
    return {'protected': p, 'signature': sig.hex()}
def content(aid='a1'): return {'issuer': 'party:customer-1', 'assertions': [{'assertion_id': aid, 'kind': 'request', 'actor': 'party:customer-1', 'basis': 'self'}]}
R = {}
def chk(name, got, want): R[name] = ('PASS' if got == want else 'FAIL', got)
# 1 RFC 8032 section 7.1 test 1
sk1 = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
pk1 = bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
sg1 = bytes.fromhex('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b')
chk('01 RFC 8032 test 1, strict verifier', strict_verify(pk1, b'', sg1), 'ok')
art = make(b'test-issuer', content())
chk('02 valid record', verify_artifact(art), 'ok')
t = json.loads(json.dumps(art)); t['protected']['content']['assertions'][0]['assertion_id'] = 'a2'
chk('03 assertion_id changed after signing', verify_artifact(t), 'INVALID_SIGNATURE')
for n, mut in (('04 uppercase signature', lambda s: s.upper()), ('05 trailing newline in signature', lambda s: s + '\n')):
    t = json.loads(json.dumps(art)); t['signature'] = mut(t['signature'])
    try: verify_artifact(t); chk(n, 'accepted', 'MALFORMED')
    except Malformed: chk(n, 'MALFORMED', 'MALFORMED')
atk = make(b'attacker', content())
chk('06 key replaced and re-signed: integrity holds', verify_artifact(atk), 'ok')
chk('06b ...but pub differs from the issuer key', atk['protected']['pub'] != art['protected']['pub'], True)
# 7 identity key with R = identity, S = 0
ident = enc((0, 1, 1, 0)); sigI = ident + bytes(32)
idart = {'protected': {'binding': BIND, 'alg': 'Ed25519', 'pub': ident.hex(), 'content': content()}, 'signature': sigI.hex()}
chk('07 identity key, strict', verify_artifact(idart), 'INVALID_VERIFICATION_KEY')
try: Ed25519PublicKey.from_public_bytes(ident).verify(sigI, signing_input(idart['protected'])); lib = 'ACCEPT'
except Exception: lib = 'REJECT'
chk('07c control: OpenSSL accepts same record', lib, 'ACCEPT')
# 8 mixed-order key record vector, grind assertion_id until k mod 8 == 0
T8 = dec(bytes.fromhex('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05'))
a = int.from_bytes(hashlib.sha256(b'mixed').digest(), 'little') % L; Am = enc(add(mul(a, B), T8))
r = int.from_bytes(hashlib.sha256(b'nonce-m').digest(), 'little') % L; Rm = enc(mul(r, B))
i = 0
while True:
    p = {'binding': BIND, 'alg': 'Ed25519', 'pub': Am.hex(), 'content': content('m%d' % i)}
    k = H(Rm + Am + signing_input(p)) % L
    if k % 8 == 0: break
    i += 1
sigm = Rm + ((r + k * a) % L).to_bytes(32, 'little'); mart = {'protected': p, 'signature': sigm.hex()}
chk('08 mixed-order key record, strict', verify_artifact(mart), 'INVALID_VERIFICATION_KEY')
chk('08c control: same checks without [L]A accept', nosubgroup_verify(Am, signing_input(p), sigm), True)
R['08 grind tries'] = ('INFO', i + 1)
# 9 cofactor-only R record vector on a prime-order key
a2 = int.from_bytes(hashlib.sha256(b'prime').digest(), 'little') % L; A2 = enc(mul(a2, B))
r2 = int.from_bytes(hashlib.sha256(b'nonce-c').digest(), 'little') % L; Rc = enc(add(mul(r2, B), T8))
p9 = {'binding': BIND, 'alg': 'Ed25519', 'pub': A2.hex(), 'content': content('c1')}
k9 = H(Rc + A2 + signing_input(p9)) % L; sigc = Rc + ((r2 + k9 * a2) % L).to_bytes(32, 'little')
chk('09 cofactor-only R record, strict', verify_artifact({'protected': p9, 'signature': sigc.hex()}), 'INVALID_SIGNATURE')
chk('09c control: cofactored equation accepts', cofactored_verify(A2, signing_input(p9), sigc), True)
# 10 evidence envelope does not change artifact digest
env1 = {'artifact': art, 'evidence': []}; env2 = {'artifact': art, 'evidence': [{'type': 'rfc3161', 'proof': 'abcd'}]}
chk('10 evidence added, digest unchanged', digest(env1['artifact']) == digest(env2['artifact']), True)
# 11 UTF-16 key order (RFC 8785 section 3.2.3 style): U+1F600 sorts before U+FB33 in UTF-16
chk('11 UTF-16 property order', jcs({'דּ': 'x', '\U0001f600': 'y'}).startswith('{"\U0001f600"'), True)
for n, txt in (('12 JSON number refused', '{"a":1}'), ('13 duplicate key refused', '{"a":"x","a":"y"}')):
    try: strict_load(txt); chk(n, 'accepted', 'MALFORMED')
    except Malformed: chk(n, 'MALFORMED', 'MALFORMED')
for k_, v in R.items(): print(v[0], '|', k_, '|', v[1])
print(sum(v[0] == 'PASS' for v in R.values()), 'PASS of', sum(v[0] != 'INFO' for v in R.values()))
