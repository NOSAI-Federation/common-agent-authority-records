# Candidate vectors for the next corpus revision, round 14m (GPT item 6). Not part of corpus v14, which stays pinned.
# They cover step 6 cases that corpus v14 only reaches through the supplementary portability suite: a trust anchor that is
# not self-signed, and a CA-issued signer that a policy entry lists as its own anchor, each with validity and timestamping
# extended key usage controls.
#
# Each vector's key result is written here from the text of step 6, before the reference runs. The build stops when the
# reference disagrees, as build_corpus14.py does. Keys are made fresh in a temporary folder and deleted with it, so the
# certificates and tokens differ on every build. The vectors written here are the frozen output of one build. A corpus
# revision would make them again on the persistent PKI of pki14.py so that a rebuild gives the same bytes.
#
# Usage, from anywhere: python3 build_candidates14m.py OUT_DIR. It imports from exp/s1 of the same tree.
import base64, copy, datetime as dt, json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__)); S1 = os.path.join(HERE, '..', '..', 's1')
OUT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(HERE, 'vectors')
sys.path.insert(0, S1); os.chdir(S1)
import verifier14 as V, pki14 as P
from scenario10 import ref, KEYS, digest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU, NameOID

A = json.load(open('s2_artifacts.json')); a1 = A['a1']; D1 = digest(a1).hex()
T = dt.datetime(2026, 12, 6, 6, 0, 0, tzinfo=dt.timezone.utc)
WHOLE, HALF = b'20261206060000Z', b'20261206060000.5Z'
PARTIES = [{'party_id': 'customer', 'identifiers': ['customer:c-1']}, {'party_id': 'provider', 'identifiers': ['provider:p-1']},
           {'party_id': 'bank', 'identifiers': ['bank:w-1']}, {'party_id': 'bank-agent', 'identifiers': ['bank:agent-9']}]
def context(policy):
    return {'context_id': 'ctx-candidate', 'evaluation_time': '2026-12-06T00:00:00Z', 'party_records': copy.deepcopy(PARTIES),
            'key_bindings': [{'key': KEYS[p][1], 'party': p, 'valid_from': None, 'valid_until': None} for p in ('customer', 'provider', 'bank', 'bank-agent')],
            'observations': [], 'representation': [], 'representation_complete': [], 'authority_statements': [], 'action_authority_statements': [],
            'timestamp_policy': policy}

def key(): return rsa.generate_private_key(public_exponent=65537, key_size=2048)
def name(v): return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, v)])
def cert(subject, sk, issuer=None, ik=None, serial=1, ca=False, start=-86400, end=86400, eku=(EKU.TIME_STAMPING,), eku_critical=True):
    """start and end are seconds from genTime 06:00:00. A CA has no extended key usage. A signer has the purposes in eku,
    critical unless stated, and no extended key usage extension when eku is empty."""
    ik = ik or sk
    b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(issuer.subject if issuer is not None else name(subject))
         .public_key(sk.public_key()).serial_number(serial)
         .not_valid_before(T + dt.timedelta(seconds=start)).not_valid_after(T + dt.timedelta(seconds=end))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
         .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(sk.public_key()), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ik.public_key()), False))
    if not ca and eku: b = b.add_extension(x509.ExtendedKeyUsage(list(eku)), eku_critical)
    return b.sign(ik, hashes.SHA256())
pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
b64 = lambda c: base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode()

def token(td, n, signer, sk, others, gen):
    d = os.path.join(td, n); os.mkdir(d)
    open(os.path.join(d, 's.pem'), 'wb').write(pem(signer))
    open(os.path.join(d, 's.key'), 'wb').write(sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    open(os.path.join(d, 'info.der'), 'wb').write(P.tstinfo(D1, gen, accuracy_der=P.der(0x30, P.i(1))))
    cmd = ['openssl', 'cms', '-sign', '-binary', '-nodetach', '-cades', '-outform', 'DER', '-econtent_type', '1.2.840.113549.1.9.16.1.4',
           '-md', 'sha256', '-in', 'info.der', '-signer', 's.pem', '-inkey', 's.key', '-out', 't.tst']
    if others: open(os.path.join(d, 'c.pem'), 'wb').write(b''.join(pem(c) for c in others)); cmd += ['-certfile', 'c.pem']
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=d)
    if r.returncode: raise SystemExit(f'{n}: openssl cms failed: {r.stderr}')
    return open(os.path.join(d, 't.tst'), 'rb').read().hex()

def policy(signer, anchors):
    return {'policy_id': 'candidate-14m', 'version': '1', 'entries': [{'signer_certificate': b64(signer), 'trust_anchors': [b64(a) for a in anchors],
            'policy_oid': '1.2.3.4.1', 'floor_ns': 1_000_000_000, 'absent_accuracy_ns': None, 'compromised_at': None}]}

def resolve(res, path):
    v = res
    for p in path:
        v = res['artifacts'][res['inputs'][p[1:]]['artifact']] if isinstance(p, str) and p.startswith('@') else v[p]
    return v

os.makedirs(OUT, exist_ok=True)
written = []
with tempfile.TemporaryDirectory() as td:
    rk, ik, sk = key(), key(), key()
    R = cert('Candidate root', rk, serial=1, ca=True, start=-864000, end=864000)
    I = cert('Candidate intermediate', ik, R, rk, serial=2, ca=True)
    I_ended = cert('Candidate intermediate', ik, R, rk, serial=3, ca=True, end=-3600)       # ended an hour before genTime
    I_later = cert('Candidate intermediate', ik, R, rk, serial=4, ca=True, start=3600)       # begins an hour after genTime
    I_edge = cert('Candidate intermediate', ik, R, rk, serial=5, ca=True, end=0)            # notAfter is the genTime second
    S = cert('Candidate TSA', sk, I, ik, serial=10)
    S_ended = cert('Candidate TSA', sk, I, ik, serial=11, end=-3600)
    S_later = cert('Candidate TSA', sk, I, ik, serial=12, start=3600)
    S_server = cert('Candidate TSA', sk, I, ik, serial=13, eku=(EKU.SERVER_AUTH,))
    S_noncrit = cert('Candidate TSA', sk, I, ik, serial=14, eku_critical=False)
    S_under_edge = cert('Candidate TSA', sk, I_edge, ik, serial=15, end=86400)
    # round 14m, run A10's further controls
    S_two = cert('Candidate TSA', sk, I, ik, serial=16, eku=(EKU.TIME_STAMPING, EKU.SERVER_AUTH))   # critical, but not timestamping only
    S_none = cert('Candidate TSA', sk, I, ik, serial=17, eku=())                                    # no extended key usage
    S_end0 = cert('Candidate TSA', sk, I, ik, serial=18, end=0)                                     # notAfter is the genTime second
    S_start0 = cert('Candidate TSA', sk, I, ik, serial=19, start=0)                                 # notBefore is the genTime second
    S_start1 = cert('Candidate TSA', sk, I, ik, serial=20, start=1)                                 # begins at 06:00:01
    I_start0 = cert('Candidate intermediate', ik, R, rk, serial=6, ca=True, start=0)                # an anchor beginning at the genTime second
    ok_ = key()
    R_old = cert('Unrelated expired root', ok_, serial=7, ca=True, start=-864000, end=-86400)        # expired a day before genTime

    VALID, INVALID = 'established', 'failed:TIME_EVIDENCE_INVALID'
    CASES = [  # id, description, requirements, signer, others in the token, anchors, genTime, intended state of the evidence
        ('C15-01', 'the trust anchor is an intermediate CA that is not self-signed, and the token holds only the signer: valid', ['R10-08'], S, [], [I], WHOLE, VALID),
        ('C15-02', 'the same anchor with the intermediate and the root also in the token: the path ends at the listed intermediate, valid', ['R10-08'], S, [I, R], [I], WHOLE, VALID),
        ('C15-03', 'the anchor that is not self-signed ended an hour before genTime, the signer is valid: invalid', ['R10-17'], S, [], [I_ended], WHOLE, INVALID),
        ('C15-04', 'the anchor that is not self-signed begins an hour after genTime: invalid', ['R10-17'], S, [], [I_later], WHOLE, INVALID),
        ('C15-05', 'the anchor that is not self-signed ends at 06:00:00 and genTime is 06:00:00, its last second: valid', ['R10-17', 'R10-08'], S_under_edge, [], [I_edge], WHOLE, VALID),
        ('C15-06', 'the same anchor and genTime 06:00:00.5, half a second after it ends: invalid', ['R10-17', 'R10-08'], S_under_edge, [], [I_edge], HALF, INVALID),
        ('C15-07', 'a signer issued by a CA is listed as its own trust anchor and nothing else is given: valid', ['R10-08'], S, [], [S], WHOLE, VALID),
        ('C15-08', 'the same signer listed as its own anchor with its issuer and root in the token: valid', ['R10-08'], S, [I, R], [S], WHOLE, VALID),
        ('C15-09', 'a CA-issued signer listed as its own anchor ended an hour before genTime: invalid', ['R10-08', 'R10-17'], S_ended, [], [S_ended], WHOLE, INVALID),
        ('C15-10', 'a CA-issued signer listed as its own anchor begins an hour after genTime: invalid', ['R10-08', 'R10-17'], S_later, [], [S_later], WHOLE, INVALID),
        ('C15-11', 'a CA-issued signer listed as its own anchor has serverAuth instead of timeStamping: invalid', ['R10-08'], S_server, [], [S_server], WHOLE, INVALID),
        ('C15-12', 'a CA-issued signer listed as its own anchor has timeStamping not marked critical: invalid', ['R10-08'], S_noncrit, [], [S_noncrit], WHOLE, INVALID),
        ('C15-13', 'an anchor that is not self-signed and a signer under it with serverAuth instead of timeStamping: invalid', ['R10-08'], S_server, [], [I], WHOLE, INVALID),
        ('C15-14', 'a CA-issued signer listed as its own anchor with critical timeStamping and serverAuth, so not timestamping only: invalid', ['R10-08'], S_two, [], [S_two], WHOLE, INVALID),
        ('C15-15', 'a CA-issued signer listed as its own anchor with no extended key usage: invalid', ['R10-08'], S_none, [], [S_none], WHOLE, INVALID),
        ('C15-16', 'a CA-issued signer listed as its own anchor ends at 06:00:00 and genTime is 06:00:00, its last second: valid', ['R10-08', 'R10-17'], S_end0, [], [S_end0], WHOLE, VALID),
        ('C15-17', 'the same signer and genTime 06:00:00.5, half a second after it ends: invalid', ['R10-08', 'R10-17'], S_end0, [], [S_end0], HALF, INVALID),
        ('C15-18', 'a CA-issued signer listed as its own anchor begins at 06:00:00 and genTime is 06:00:00, its first second: valid', ['R10-08', 'R10-17'], S_start0, [], [S_start0], WHOLE, VALID),
        ('C15-19', 'a CA-issued signer listed as its own anchor begins at 06:00:01 and genTime is 06:00:00.5: invalid', ['R10-08', 'R10-17'], S_start1, [], [S_start1], HALF, INVALID),
        ('C15-20', 'an anchor that is not self-signed and a signer under it with timeStamping not marked critical: invalid', ['R10-08'], S_noncrit, [], [I], WHOLE, INVALID),
        ('C15-21', 'an anchor that is not self-signed, listed with an unrelated root that expired a day before genTime and ends no path: valid', ['R10-17'], S, [], [I, R_old], WHOLE, VALID),
        ('C15-22', 'an anchor that is not self-signed begins at 06:00:00 and genTime is 06:00:00, its first second: valid', ['R10-17'], S, [], [I_start0], WHOLE, VALID),
    ]
    for vid, label, reqs, signer, others, anchors, gen, want in CASES:
        tok = token(td, vid, signer, sk, others, gen)
        documents = {'x': json.dumps({'artifact': a1, 'evidence': [{'type': 'rfc3161', 'proof': tok}]}, ensure_ascii=False)}
        ctx = context(policy(signer, anchors))
        res = V.verify(documents, ctx)
        path = ['@x', 'evidence', 0, 'state']
        got = resolve(res, path)
        if got != want: raise SystemExit(f'{vid}: the reference gives {got!r}, the text gives {want!r}')
        v = {'vector': vid, 'binding': V.BINDING, 'description': label, 'requirements': reqs, 'documents': documents, 'context': ctx,
             'key_results': [{'path': path, 'value': want}], 'expected': res}
        json.dump(v, open(os.path.join(OUT, vid + '.json'), 'w'), indent=1, ensure_ascii=False); written.append(vid)
print(f'{len(written)} candidate vectors written, each agreeing with its stated intent')
