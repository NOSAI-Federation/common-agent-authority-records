# Independent cryptographic re-verification (round 10). Uses none of binding.py, s2v3.py or the openssl CLI.
# Ed25519 through libsodium (PyNaCl). JCS written here from RFC 8785 for string-only JSON. RFC 3161 tokens parsed with
# asn1crypto, with RSA PKCS#1 v1.5 and ECDSA signatures checked with plain Python integer arithmetic, so no OpenSSL code path
# decides any result below.
import json, hashlib, glob, sys
from nacl.signing import VerifyKey
from nacl.exceptions import BadSignatureError
from asn1crypto import cms, tsp, x509, core
fails = []
def check(name, ok, detail=''):
    print(('OK  ' if ok else 'FAIL'), name, detail)
    if not ok: fails.append(name)

def jcs(v):
    """RFC 8785 for objects, arrays, strings, true, false, null (the binding forbids numbers)."""
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode('utf-16-be'))
        return '{' + ','.join(jcs(k) + ':' + jcs(v[k]) for k in keys) + '}'
    if isinstance(v, list): return '[' + ','.join(jcs(x) for x in v) + ']'
    if isinstance(v, str):
        out = '"'
        for ch in v:
            c = ord(ch)
            if ch == '"': out += '\\"'
            elif ch == '\\': out += '\\\\'
            elif c < 0x20: out += {8: '\\b', 9: '\\t', 10: '\\n', 12: '\\f', 13: '\\r'}.get(c, '\\u%04x' % c)
            else: out += ch
        return out + '"'
    if v is True: return 'true'
    if v is False: return 'false'
    if v is None: return 'null'
    raise ValueError('number or unknown type')

print('--- Ed25519 and digests (libsodium, own JCS)')
A = json.load(open('s2_artifacts.json'))
D = {}
for k, art in A.items():
    p = art['protected']
    msg = p['binding'].encode('ascii') + b'\x00' + jcs(p).encode('utf-8')
    try: VerifyKey(bytes.fromhex(p['pub'])).verify(msg, bytes.fromhex(art['signature'])); sig = True
    except BadSignatureError: sig = False
    D[k] = hashlib.sha256(jcs({'protected': p, 'signature': art['signature']}).encode('utf-8')).hexdigest()
    want = not k.endswith('_tampered')
    check(f'{k} signature {"valid" if sig else "invalid"}', sig == want, D[k][:16])
KNOWN = {   # full digests GPT computed with its own serializer in round 8 (exp/r8/gpt/s2_hostile_results.gpt.txt). Round 10: full equality, not prefixes
    'a1': '4c68a2c052b7a7165441d72dd70cca5cbb234bef49cb963a04a7a3eed58e7e7c', 'a2': '712147f56ce2f795039cf47d6ff44b77fb6bff87a113ba0d7d5d230c9dd31be5',
    'a3': '5b74db300017fd6cd265ff7a90aad79d4fea3c2e3f1d7cbabd3b524c31510640', 'a4': 'b3ff4fa09d095fa8111cc913fa624fe20c8f109940ea65e4e4e78e0495aedc71',
    'a2_tampered': 'dfaea512fb16044a3f07aed2a1c36da0314260897ba51aa9d156c1301473eaa0', 'a1_tampered': '20073fcd1780c83e50f54718b296ad6946e09ccfa30e15072d7acb9e962c275f'}
for k, v in KNOWN.items(): check(f'{k} full SHA-256 digest equals GPT round 8 value', D[k] == v)

def rsa_pkcs1v15_ok(pub, sig, data, hash_name):
    n, e = pub['modulus'].native, pub['public_exponent'].native
    k = (n.bit_length() + 7) // 8
    s = int.from_bytes(sig, 'big')
    if s >= n: return False
    em = pow(s, e, n).to_bytes(k, 'big')
    prefix = {'sha256': bytes.fromhex('3031300d060960864801650304020105000420'), 'sha512': bytes.fromhex('3051300d060960864801650304020305000440'),
              'sha384': bytes.fromhex('3041300d060960864801650304020205000430')}[hash_name]
    t = prefix + hashlib.new(hash_name, data).digest()
    return em == b'\x00\x01' + b'\xff' * (k - len(t) - 3) + b'\x00' + t

def pem_all(path):
    out, cur = [], None
    for l in open(path, 'rb').read().splitlines():
        if l.startswith(b'-----BEGIN'): cur = []
        elif l.startswith(b'-----END'): out.append(x509.Certificate.load(__import__('base64').b64decode(b''.join(cur)))); cur = None
        elif cur is not None: cur.append(l)
    return out
cas = pem_all('tsa/cacert.pem')
tsa = pem_all('tsa/tsa.crt')[0]
# ECDSA verification by hand on the NIST curves (affine arithmetic, Python integers), so no OpenSSL code path decides it
CURVES = {'secp384r1': dict(p=2**384 - 2**128 - 2**96 + 2**32 - 1, a=-3, b=0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef, n=0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
                             G=(0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
                                0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f)),
          'secp256r1': dict(p=2**256 - 2**224 + 2**192 + 2**96 - 1, a=-3, b=0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b, n=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                             G=(0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296, 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5))}
def ec_add(P, Q, c):
    if P is None: return Q
    if Q is None: return P
    p = c['p']
    if P[0] == Q[0] and (P[1] + Q[1]) % p == 0: return None
    l = ((3 * P[0] * P[0] + c['a']) * pow(2 * P[1], -1, p) if P == Q else (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p)) % p
    x = (l * l - P[0] - Q[0]) % p
    return (x, (l * (P[0] - x) - P[1]) % p)
def ec_mul(k, P, c):
    R = None
    while k:
        if k & 1: R = ec_add(R, P, c)
        P = ec_add(P, P, c); k >>= 1
    return R
def ecdsa_ok(pubkey_info, sig_der, data, hash_name):
    c = CURVES[pubkey_info.curve[1]]
    pt = pubkey_info['public_key'].native   # uncompressed point 04 || X || Y
    if pt[0] != 4: return False
    L = (len(pt) - 1) // 2; Q = (int.from_bytes(pt[1:1 + L], 'big'), int.from_bytes(pt[1 + L:], 'big'))
    if (Q[1] ** 2 - (Q[0] ** 3 + c['a'] * Q[0] + c['b'])) % c['p'] != 0: return False   # public key must be on the curve
    from asn1crypto.algos import DSASignature
    rs = DSASignature.load(sig_der).native; r, s_ = rs['r'], rs['s']; n = c['n']
    if not (0 < r < n and 0 < s_ < n): return False
    e = int.from_bytes(hashlib.new(hash_name, data).digest(), 'big')
    e >>= max(0, hashlib.new(hash_name).digest_size * 8 - n.bit_length())
    w = pow(s_, -1, n)
    X = ec_add(ec_mul(e * w % n, c['G'], c), ec_mul(r * w % n, Q, c), c)
    return X is not None and X[0] % n == r
print('--- TSA certificate')
issuer = next((c for c in cas if c.subject == tsa.issuer), None)
check('issuer found in cacert.pem', issuer is not None, tsa.issuer.human_friendly[:60])
sa = tsa['signature_algorithm']['algorithm'].native
hn = {'sha256_rsa': 'sha256', 'sha512_rsa': 'sha512', 'sha384_rsa': 'sha384'}.get(sa)
check(f'TSA certificate signed by the CA ({sa}), checked by hand', hn and rsa_pkcs1v15_ok(issuer.public_key['public_key'].parsed, tsa['signature_value'].native, tsa['tbs_certificate'].dump(), hn))
eku = [e for e in tsa['tbs_certificate']['extensions'] if e['extn_id'].native == 'extended_key_usage']
check('TSA EKU present, critical, timestamping only', len(eku) == 1 and eku[0]['critical'].native and eku[0]['extn_value'].parsed.native == ['time_stamping'], str(eku[0]['extn_value'].parsed.native if eku else None))
tsa_der = tsa.dump()

def verify_token(path, artifact_digest):
    ci = cms.ContentInfo.load(open(path, 'rb').read())
    r = {}
    r['contentType signed_data'] = ci['content_type'].native == 'signed_data'
    sd = ci['content']
    r['SignedData version 3'] = sd['version'].native == 'v3'
    enc = sd['encap_content_info']
    r['eContentType tst_info'] = enc['content_type'].native == 'tst_info'
    econtent = enc['content'].contents   # the octets the TSA signed over, as received
    sis = sd['signer_infos']; r['one SignerInfo'] = len(sis) == 1
    si = sis[0]; dalg = si['digest_algorithm']['algorithm'].native
    r[f'digest algorithm {dalg} allowed'] = dalg in ('sha256', 'sha384', 'sha512')
    attrs = {a['type'].native: a['values'] for a in si['signed_attrs']}
    r['signed contentType attribute tst_info'] = attrs['content_type'][0].native == 'tst_info'
    r['messageDigest = hash(eContent)'] = attrs['message_digest'][0].native == hashlib.new(dalg, econtent).digest()
    signed_attrs_der = si['signed_attrs'].untag().dump(force=True)   # signature covers the attributes as an explicit SET OF
    salg = si['signature_algorithm']['algorithm'].native
    if tsa.public_key.algorithm == 'ec': r[f'ECDSA signature over signed attributes ({salg}), by hand'] = ecdsa_ok(tsa.public_key, si['signature'].native, signed_attrs_der, dalg)
    else: r[f'RSA signature over signed attributes ({salg}), by hand'] = rsa_pkcs1v15_ok(tsa.public_key['public_key'].parsed, si['signature'].native, signed_attrs_der, dalg)
    tampered = bytearray(signed_attrs_der); tampered[-1] ^= 1
    if tsa.public_key.algorithm == 'ec': r['control: one flipped bit in signed attributes fails'] = not ecdsa_ok(tsa.public_key, si['signature'].native, bytes(tampered), dalg)
    if 'signing_certificate' in attrs:
        ids = attrs['signing_certificate'][0]['certs']; r['ESSCertID (SHA-1) matches tsa.crt'] = ids[0]['cert_hash'].native == hashlib.sha1(tsa_der).digest()
    if 'signing_certificate_v2' in attrs:
        ids = attrs['signing_certificate_v2'][0]['certs']; h = ids[0]['hash_algorithm']['algorithm'].native
        r[f'ESSCertIDv2 ({h}) matches tsa.crt'] = ids[0]['cert_hash'].native == hashlib.new(h, tsa_der).digest()
    sid = si['sid']
    if sid.name == 'issuer_and_serial_number': r['sid names tsa.crt'] = sid.chosen['serial_number'].native == tsa.serial_number and sid.chosen['issuer'] == tsa.issuer
    ti = enc['content'].parsed
    mi = ti['message_imprint']
    r['imprint SHA-256 = artifact digest'] = mi['hash_algorithm']['algorithm'].native == 'sha256' and mi['hashed_message'].native.hex() == artifact_digest
    info = {'genTime': ti['gen_time'].native.isoformat(), 'policy': ti['policy'].dotted, 'accuracy': ti['accuracy'].native if ti['accuracy'] else 'absent',
            'tsa field': ti['tsa'].native if ti['tsa'] else None}
    return r, info
print('--- RFC 3161 tokens (asn1crypto parse, hand ECDSA or RSA)')
targets = {'tsa2/a2.tst': 'a2', 'tsa2/a4.tst': 'a4', 'tsa2/a2_tampered.tst': 'a2_tampered'}
for path, k in targets.items():
    r, info = verify_token(path, D[k])
    for name, ok in r.items(): check(f'{path} {name}', ok)
    print('     ', path, info['genTime'], info['policy'], 'accuracy', info['accuracy'])
    # negative: the same token must not verify against any other artifact digest
    others = [o for o in D if o != k]
    check(f'{path} imprint matches no other artifact', all(verify_token(path, D[o])[0]['imprint SHA-256 = artifact digest'] is False for o in others))
print(f'{len(fails)} failures')
sys.exit(1 if fails else 0)
