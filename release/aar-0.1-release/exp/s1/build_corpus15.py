# Corpus v15 (round 14n consolidation). Corpus v14 stays pinned and unchanged in corpus/v14. Corpus v15 holds every v14 vector,
# byte-identical, and the additions GPT's round 14n review promoted:
#   V15-T01 to T22: the trust anchor candidates C15-01 to C15-22 of round 14m, made again on a persistent PKI.
#   V15-P01 to P15: the 15 structural probes of round 14m that a token reaches (S15-089, S15-108 and S15-111 are not reachable
#                   through a token and stay research), with the full expected result. P05, P07 and P10 (S15-140, S15-146 and
#                   S15-170b) also pin that the refused token names no policy entry, which run A10 showed the check decides.
#   V15-X01 to X04: trust configuration controls GPT asked for that corpus v14 does not cover (see the corpus README for the
#                   coverage check of each requested control).
# Each key result is written here from the text before the reference runs, and the build stops when the reference disagrees.
# Certificate names and policy identifiers are neutral (CA 1, TSA 2, v15-a) so that a blind input does not hint at its outcome.
# Certificates and tokens live in corpus/pki/v15. Keys are made there once (corpus/pki/v15/keys, never in a release package),
# and every token is cached, so a rebuild needs no private key and gives the same bytes.
# Usage: python3 build_corpus15.py        (rewrites corpus/v15)
import base64, copy, datetime as dt, json, os, shutil, subprocess, sys, io, contextlib
HERE = os.path.dirname(os.path.abspath(__file__)); os.chdir(HERE); sys.path.insert(0, HERE)
with contextlib.redirect_stdout(io.StringIO()): import verifier14 as V, pki14 as P, s2v5
from scenario10 import KEYS, digest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU, NameOID
from cryptography.x509.name import _ASN1Type

PKI = os.path.join(HERE, 'corpus', 'pki', 'v15'); KD = os.path.join(PKI, 'keys'); TD = os.path.join(PKI, 'tokens')
OUT = os.path.join(HERE, 'corpus', 'v15'); V14 = os.path.join(HERE, 'corpus', 'v14')
A1 = json.load(open('s2_artifacts.json'))['a1']; D1 = digest(A1).hex()
T = dt.datetime(2026, 12, 6, 6, 0, 0, tzinfo=dt.timezone.utc)
WHOLE, HALF = b'20261206060000Z', b'20261206060000.5Z'
PARTIES = [{'party_id': 'customer', 'identifiers': ['customer:c-1']}, {'party_id': 'provider', 'identifiers': ['provider:p-1']},
           {'party_id': 'bank', 'identifiers': ['bank:w-1']}, {'party_id': 'bank-agent', 'identifiers': ['bank:agent-9']}]

# ---- persistent PKI: a key is made once, a certificate once, both kept in corpus/pki/v15
def key(n):
    p = os.path.join(KD, n + '.key')
    if not os.path.exists(p):
        os.makedirs(KD, exist_ok=True)
        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        open(p, 'wb').write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return serialization.load_pem_private_key(open(p, 'rb').read(), None)
def name(v, printable=False):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, v, _type=_ASN1Type.PrintableString) if printable else x509.NameAttribute(NameOID.COMMON_NAME, v)])
def cert(n, subject, kname, issuer=None, ikname=None, serial=1, ca=False, start=-86400, end=86400, eku=(EKU.TIME_STAMPING,), eku_critical=True,
         subject_name=None, issuer_name=None, eku_on_ca=False):
    """start and end are seconds from genTime 06:00:00. A CA has no extended key usage unless eku_on_ca (X05 only).
    A signer has the purposes in eku, critical unless stated, and no extended key usage extension when eku is empty."""
    p = os.path.join(PKI, n + '.pem')
    if not os.path.exists(p):
        sk, ik = key(kname), key(ikname or kname)
        sub = subject_name or name(subject)
        iss = issuer_name or (issuer.subject if issuer is not None else sub)
        b = (x509.CertificateBuilder().subject_name(sub).issuer_name(iss).public_key(sk.public_key()).serial_number(serial)
             .not_valid_before(T + dt.timedelta(seconds=start)).not_valid_after(T + dt.timedelta(seconds=end))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
             .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(sk.public_key()), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ik.public_key()), False))
        if eku and (not ca or eku_on_ca): b = b.add_extension(x509.ExtendedKeyUsage(list(eku)), eku_critical)
        os.makedirs(PKI, exist_ok=True)
        open(p, 'wb').write(b.sign(ik, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
    return x509.load_pem_x509_certificate(open(p, 'rb').read())
pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
b64 = lambda c: base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode()

def token(vid, info, signer, skname, others=()):
    """an RFC 3161 token over info, signed once with openssl cms and cached as hex in corpus/pki/v15/tokens"""
    f = os.path.join(TD, vid + '.hex')
    if not os.path.exists(f):
        import tempfile
        os.makedirs(TD, exist_ok=True)
        with tempfile.TemporaryDirectory() as td:
            open(os.path.join(td, 's.pem'), 'wb').write(pem(signer)); shutil.copy(os.path.join(KD, skname + '.key'), os.path.join(td, 's.key'))
            open(os.path.join(td, 'info.der'), 'wb').write(info)
            cmd = ['openssl', 'cms', '-sign', '-binary', '-nodetach', '-cades', '-outform', 'DER', '-econtent_type', '1.2.840.113549.1.9.16.1.4',
                   '-md', 'sha256', '-in', 'info.der', '-signer', 's.pem', '-inkey', 's.key', '-out', 't.tst']
            if others: open(os.path.join(td, 'c.pem'), 'wb').write(b''.join(pem(c) for c in others)); cmd += ['-certfile', 'c.pem']
            r = subprocess.run(cmd, capture_output=True, text=True, cwd=td)
            if r.returncode: raise SystemExit(f'{vid}: openssl cms failed: {r.stderr}')
            open(f, 'w').write(open(os.path.join(td, 't.tst'), 'rb').read().hex())
    return open(f).read().strip()
def cached(vid, make):
    """a token made by make() once (an edit of another token) and cached"""
    f = os.path.join(TD, vid + '.hex')
    if not os.path.exists(f): os.makedirs(TD, exist_ok=True); open(f, 'w').write(make().hex())
    return open(f).read().strip()

def info(gen=WHOLE): return P.tstinfo(D1, gen, accuracy_der=P.der(0x30, P.i(1)))
def policy(pid, signer, anchors):
    return {'policy_id': pid, 'version': '1', 'entries': [{'signer_certificate': b64(signer), 'trust_anchors': [b64(a) for a in anchors],
            'policy_oid': '1.2.3.4.1', 'floor_ns': 1_000_000_000, 'absent_accuracy_ns': None, 'compromised_at': None}]}
def context(pol):
    return {'context_id': 'ctx-v15', 'evaluation_time': '2026-12-06T00:00:00Z', 'party_records': copy.deepcopy(PARTIES),
            'key_bindings': [{'key': KEYS[p][1], 'party': p, 'valid_from': None, 'valid_until': None} for p in ('customer', 'provider', 'bank', 'bank-agent')],
            'observations': [], 'representation': [], 'representation_complete': [], 'authority_statements': [], 'action_authority_statements': [],
            'timestamp_policy': pol}
def resolve(res, path):
    v = res
    for p in path: v = res['artifacts'][res['inputs'][p[1:]]['artifact']] if isinstance(p, str) and p.startswith('@') else v[p]
    return v

if os.path.isdir(OUT): shutil.rmtree(OUT)
shutil.copytree(V14, OUT)                    # every v14 vector, byte-identical
written = []
def vector(vid, label, reqs, tok_hex, pol, keys):
    documents = {'x': json.dumps({'artifact': A1, 'evidence': [{'type': 'rfc3161', 'proof': tok_hex}]}, ensure_ascii=False)}
    ctx = context(pol)
    with contextlib.redirect_stdout(io.StringIO()): res = V.verify(documents, ctx)
    for path, want in keys:
        got = resolve(res, path)
        if got != want: raise SystemExit(f'{vid}: the reference gives {got!r} at {path}, the text gives {want!r}')
    probs = V.result_problems(res) if hasattr(V, 'result_problems') else []
    if probs: raise SystemExit(f'{vid}: result form problems {probs}')
    v = {'vector': vid, 'binding': V.BINDING, 'description': label, 'requirements': reqs, 'documents': documents, 'context': ctx,
         'key_results': [{'path': p, 'value': w} for p, w in keys], 'expected': res}
    json.dump(v, open(os.path.join(OUT, vid + '.json'), 'w'), indent=1, ensure_ascii=False); written.append(vid)
ST = ['@x', 'evidence', 0, 'state']; PROV = ['@x', 'evidence', 0, 'provenance']
VALID, INVALID = 'established', 'failed:TIME_EVIDENCE_INVALID'

# ===== T: trust anchors that are not self-signed and CA-issued signers listed as their own anchor (round 14m C15-01 to C15-22)
R = cert('t_root', 'AAR v15 CA 1', 't_root', serial=1, ca=True, start=-864000, end=864000)
I = cert('t_int', 'AAR v15 CA 2', 't_int', R, 't_root', serial=2, ca=True)
I_ended = cert('t_int_ended', 'AAR v15 CA 2', 't_int', R, 't_root', serial=3, ca=True, end=-3600)
I_later = cert('t_int_later', 'AAR v15 CA 2', 't_int', R, 't_root', serial=4, ca=True, start=3600)
I_edge = cert('t_int_edge', 'AAR v15 CA 2', 't_int', R, 't_root', serial=5, ca=True, end=0)
I_start0 = cert('t_int_start0', 'AAR v15 CA 2', 't_int', R, 't_root', serial=6, ca=True, start=0)
R_old = cert('t_root_old', 'AAR v15 CA 3', 't_root_old', serial=7, ca=True, start=-864000, end=-86400)
S = cert('t_tsa', 'AAR v15 TSA 1', 't_tsa', I, 't_int', serial=10)
S_ended = cert('t_tsa_ended', 'AAR v15 TSA 1', 't_tsa', I, 't_int', serial=11, end=-3600)
S_later = cert('t_tsa_later', 'AAR v15 TSA 1', 't_tsa', I, 't_int', serial=12, start=3600)
S_server = cert('t_tsa_server', 'AAR v15 TSA 1', 't_tsa', I, 't_int', serial=13, eku=(EKU.SERVER_AUTH,))
S_noncrit = cert('t_tsa_noncrit', 'AAR v15 TSA 1', 't_tsa', I, 't_int', serial=14, eku_critical=False)
S_under_edge = cert('t_tsa_under_edge', 'AAR v15 TSA 1', 't_tsa', I_edge, 't_int', serial=15)
S_two = cert('t_tsa_two', 'AAR v15 TSA 1', 't_tsa', I, 't_int', serial=16, eku=(EKU.TIME_STAMPING, EKU.SERVER_AUTH))
S_none = cert('t_tsa_none', 'AAR v15 TSA 1', 't_tsa', I, 't_int', serial=17, eku=())
S_end0 = cert('t_tsa_end0', 'AAR v15 TSA 1', 't_tsa', I, 't_int', serial=18, end=0)
S_start0 = cert('t_tsa_start0', 'AAR v15 TSA 1', 't_tsa', I, 't_int', serial=19, start=0)
S_start1 = cert('t_tsa_start1', 'AAR v15 TSA 1', 't_tsa', I, 't_int', serial=20, start=1)
TCASES = [  # id, round 14m id, description, requirements, signer, others in the token, anchors, genTime, intended state
    ('T01', 'C15-01', 'the trust anchor is an intermediate CA that is not self-signed, and the token holds only the signer: valid', ['R10-08'], S, [], [I], WHOLE, VALID),
    ('T02', 'C15-02', 'the same anchor with the intermediate and the root also in the token: the path ends at the listed intermediate, valid', ['R10-08'], S, [I, R], [I], WHOLE, VALID),
    ('T03', 'C15-03', 'the anchor that is not self-signed ended an hour before genTime, the signer is valid: invalid', ['R10-17'], S, [], [I_ended], WHOLE, INVALID),
    ('T04', 'C15-04', 'the anchor that is not self-signed begins an hour after genTime: invalid', ['R10-17'], S, [], [I_later], WHOLE, INVALID),
    ('T05', 'C15-05', 'the anchor that is not self-signed ends at 06:00:00 and genTime is 06:00:00, its last second: valid', ['R10-17', 'R10-08'], S_under_edge, [], [I_edge], WHOLE, VALID),
    ('T06', 'C15-06', 'the same anchor and genTime 06:00:00.5, half a second after it ends: invalid', ['R10-17', 'R10-08'], S_under_edge, [], [I_edge], HALF, INVALID),
    ('T07', 'C15-07', 'a signer issued by a CA is listed as its own trust anchor and nothing else is given: valid', ['R10-08'], S, [], [S], WHOLE, VALID),
    ('T08', 'C15-08', 'the same signer listed as its own anchor with its issuer and root in the token: valid', ['R10-08'], S, [I, R], [S], WHOLE, VALID),
    ('T09', 'C15-09', 'a CA-issued signer listed as its own anchor ended an hour before genTime: invalid', ['R10-08', 'R10-17'], S_ended, [], [S_ended], WHOLE, INVALID),
    ('T10', 'C15-10', 'a CA-issued signer listed as its own anchor begins an hour after genTime: invalid', ['R10-08', 'R10-17'], S_later, [], [S_later], WHOLE, INVALID),
    ('T11', 'C15-11', 'a CA-issued signer listed as its own anchor has serverAuth instead of timeStamping: invalid', ['R10-08'], S_server, [], [S_server], WHOLE, INVALID),
    ('T12', 'C15-12', 'a CA-issued signer listed as its own anchor has timeStamping not marked critical: invalid', ['R10-08'], S_noncrit, [], [S_noncrit], WHOLE, INVALID),
    ('T13', 'C15-13', 'an anchor that is not self-signed and a signer under it with serverAuth instead of timeStamping: invalid', ['R10-08'], S_server, [], [I], WHOLE, INVALID),
    ('T14', 'C15-14', 'a CA-issued signer listed as its own anchor with critical timeStamping and serverAuth, so not timestamping only: invalid', ['R10-08'], S_two, [], [S_two], WHOLE, INVALID),
    ('T15', 'C15-15', 'a CA-issued signer listed as its own anchor with no extended key usage: invalid', ['R10-08'], S_none, [], [S_none], WHOLE, INVALID),
    ('T16', 'C15-16', 'a CA-issued signer listed as its own anchor ends at 06:00:00 and genTime is 06:00:00, its last second: valid', ['R10-08', 'R10-17'], S_end0, [], [S_end0], WHOLE, VALID),
    ('T17', 'C15-17', 'the same signer and genTime 06:00:00.5, half a second after it ends: invalid', ['R10-08', 'R10-17'], S_end0, [], [S_end0], HALF, INVALID),
    ('T18', 'C15-18', 'a CA-issued signer listed as its own anchor begins at 06:00:00 and genTime is 06:00:00, its first second: valid', ['R10-08', 'R10-17'], S_start0, [], [S_start0], WHOLE, VALID),
    ('T19', 'C15-19', 'a CA-issued signer listed as its own anchor begins at 06:00:01 and genTime is 06:00:00.5: invalid', ['R10-08', 'R10-17'], S_start1, [], [S_start1], HALF, INVALID),
    ('T20', 'C15-20', 'an anchor that is not self-signed and a signer under it with timeStamping not marked critical: invalid', ['R10-08'], S_noncrit, [], [I], WHOLE, INVALID),
    ('T21', 'C15-21', 'an anchor that is not self-signed, listed with an unrelated root that expired a day before genTime and ends no path: valid', ['R10-17'], S, [], [I, R_old], WHOLE, VALID),
    ('T22', 'C15-22', 'an anchor that is not self-signed begins at 06:00:00 and genTime is 06:00:00, its first second: valid', ['R10-17'], S, [], [I_start0], WHOLE, VALID),
]
for vid, cid, label, reqs, signer, others, anchors, gen, want in TCASES:
    vector('V15-' + vid, f'{label} (round 14m {cid})', reqs, token('V15-' + vid, info(gen), signer, 't_tsa', others), policy('v15-a', signer, anchors), [(ST, want)])

# ===== X: trust configuration controls of round 14n that corpus v14 does not cover
I_start1 = cert('x_int_start1', 'AAR v15 CA 2', 't_int', R, 't_root', serial=8, ca=True, start=1)
U = cert('x_root_unrelated', 'AAR v15 CA 4', 'x_root_unrelated', serial=30, ca=True, start=-864000, end=864000)
S_exp_iss = cert('x_tsa_expired_issuer', 'AAR v15 TSA 1', 't_tsa', I_ended, 't_int', serial=21)
# the same intermediate key with its subject written as PrintableString, and a signer whose issuer field names it as UTF8String
IP = cert('x_int_printable', None, 't_int', R, 't_root', serial=9, ca=True, subject_name=name('AAR v15 CA 2 P', printable=True))
S_utf8 = cert('x_tsa_utf8_issuer', 'AAR v15 TSA 1', 't_tsa', None, 't_int', serial=22, issuer_name=name('AAR v15 CA 2 P'))
# an intermediate anchor carrying an extended key usage that names only serverAuth, which step 6 does not process
I_eku = cert('x_int_anchor_eku', 'AAR v15 CA 2', 't_int', R, 't_root', serial=31, ca=True, eku=(EKU.SERVER_AUTH,), eku_critical=False, eku_on_ca=True)
XCASES = [
    ('X01', 'the token embeds the signer, its issuer and that issuer\'s root, and the entry lists only an unrelated root: embedded certificates never extend the configured trust, no path, invalid',
     ['R10-08'], S, [I, R], [U], WHOLE, INVALID),
    ('X02', 'an anchor that is not self-signed begins at 06:00:01 and genTime is 06:00:00.5, half a second before it: invalid',
     ['R10-17', 'R10-08'], S, [], [I_start1], HALF, INVALID),
    ('X03', 'the signer names its issuer as UTF8String and the issuer\'s subject is the same name as PrintableString: RFC 5280 section 7.1 matches the two encodings, so the path to the root is valid',
     ['R10-25', 'R10-08'], S_utf8, [IP], [R], WHOLE, VALID),
    ('X04', 'an anchor that is not self-signed carries an extended key usage naming only serverAuth: step 6 does not process an anchor\'s extensions, so this changes nothing, valid',
     ['R10-25', 'R10-08'], S, [], [I_eku], WHOLE, VALID),
]
for vid, label, reqs, signer, others, anchors, gen, want in XCASES:
    vector('V15-' + vid, label, reqs, token('V15-' + vid, info(gen), signer, 't_tsa', others), policy('v15-a', signer, anchors), [(ST, want)])

# A requested control the reference cannot pass, kept outside the corpus as a research vector with the text's answer (CAPABILITY.md,
# known limitations): a CA-issued signer listed as its own anchor, with its expired issuer embedded in the token. The path of the
# signer alone ends at a listed anchor and is valid, so step 6 is met. OpenSSL builds the path through the embedded issuer instead,
# reports that issuer as expired and refuses. Corpus v14 and v15 never embed an expired issuer beside a signer that is its own anchor.
L_OUT = os.path.join(HERE, '..', 'r15', 'limits'); os.makedirs(L_OUT, exist_ok=True)
l_docs = {'x': json.dumps({'artifact': A1, 'evidence': [{'type': 'rfc3161', 'proof': token('L15-01', info(WHOLE), S_exp_iss, 't_tsa', [I_ended, R])}]}, ensure_ascii=False)}
l_ctx = context(policy('v15-a', S_exp_iss, [S_exp_iss]))
with contextlib.redirect_stdout(io.StringIO()): l_res = V.verify(l_docs, l_ctx)
json.dump({'vector': 'L15-01', 'binding': V.BINDING, 'status': 'research vector outside the corpus: a known limit of the reference',
           'description': 'a CA-issued signer listed as its own anchor, and the token embeds its issuer, which ended an hour before genTime: the path ends at the signer, so the expired issuer is not needed, valid by the text',
           'requirements': ['R10-08', 'R10-17'], 'documents': l_docs, 'context': l_ctx,
           'text_key_results': [{'path': ST, 'value': VALID}], 'reference_result_at_build': resolve(l_res, ST)},
          open(os.path.join(L_OUT, 'L15-01.json'), 'w'), indent=1, ensure_ascii=False)

# ===== P: the 15 structural probes of round 14m a token reaches (probe_unreached14m.py), on a persistent signer
PR = cert('p_root', 'AAR v15 CA 5', 'p_root', serial=1, ca=True)
PS = cert('p_tsa', 'AAR v15 TSA 2', 'p_tsa', PR, 'p_root', serial=2)
PPOL = policy('v15-b', PS, [PR])
def tst(gen=WHOLE, imprint=None, tail=b'', outer=0x30, acc=None, serial=True):
    alg = P.der(0x30, P.oid('2.16.840.1.101.3.4.2.1') + P.der(0x05, b''))
    mi = imprint if imprint is not None else P.der(0x30, alg + P.der(0x04, bytes.fromhex(D1)))
    acc = acc if acc is not None else P.der(0x30, P.i(1))
    return P.der(outer, P.i(1) + P.oid('1.2.3.4.1') + mi + (P.i(7) if serial else b'') + P.der(0x18, gen) + acc + tail)
def dnode(b, k):
    t, cs, ce = s2v5.tlv(b, k)
    if t & 0x20 and t not in (0xa1,) or t in (0x30, 0x31, 0xa0):
        kids = []; j = cs
        while j < ce: kids.append(dnode(b, j)); j = s2v5.tlv(b, j)[2]
        return [t, kids]
    return [t, b[cs:ce]]
def dser(n): t, v = n; return P.der(t, v if isinstance(v, bytes) else b''.join(dser(c) for c in v))
BASE = bytes.fromhex(token('V15-P-base', tst(), PS, 'p_tsa'))
def sdf(tr): return tr[1][1][1][0][1]
def si(tr): return sdf(tr)[-1][1][0][1]
def edit(fn):
    def make():
        tr = dnode(BASE, 0); fn(tr); return dser(tr)
    return make
def no_sa_with_unsigned(tr):
    s = si(tr); attrs = s[3]; del s[3]; s.append([0xa1, attrs[1]])
def sigalg_oid(tr):
    s = si(tr); s[4] = s[4][1][0]
signed = lambda vid, t: token(vid, t, PS, 'p_tsa')
PCASES = [  # id, round 14m probe, s2v5.py line, description, token, extra key results
    ('P01', 'S15-084', 84, 'Accuracy millis [0] with no content', lambda v: signed(v, tst(acc=P.der(0x30, P.i(1) + P.der(0x80, b'')))), []),
    ('P02', 'S15-142', 142, 'TSTInfo without its serialNumber', lambda v: signed(v, tst(serial=False)), []),
    ('P03', 'S15-148', 148, 'messageImprint hash algorithm that begins with NULL',
     lambda v: signed(v, tst(imprint=P.der(0x30, P.der(0x30, P.der(0x05, b'')) + P.der(0x04, bytes.fromhex(D1))))), []),
    ('P04', 'S15-170', 170, 'tsa [0] holding two GeneralNames, neither naming the signer',
     lambda v: signed(v, tst(tail=P.der(0xa0, P.der(0x82, b'a.example') + P.der(0x82, b'b.example')))), [(PROV, {})]),
    ('P05', 'S15-140', 140, 'TSTInfo written with outer tag [0] instead of SEQUENCE', lambda v: signed(v, tst(outer=0xa0)), [(PROV, {})]),
    ('P06', 'S15-219', 219, 'ContentInfo with a third element', lambda v: cached(v, edit(lambda tr: tr[1].append([0x05, b'']))), []),
    ('P07', 'S15-146', 146, 'messageImprint with a third element',
     lambda v: signed(v, tst(imprint=P.der(0x30, P.der(0x30, P.oid('2.16.840.1.101.3.4.2.1') + P.der(0x05, b'')) + P.der(0x04, bytes.fromhex(D1)) + P.der(0x05, b'')))), [(PROV, {})]),
    ('P08', 'S15-222', 222, 'SignedData wrapper [0] holding two elements', lambda v: cached(v, edit(lambda tr: tr[1][1][1].append([0x05, b'']))), []),
    ('P09', 'S15-224', 224, 'digestAlgorithms written as SEQUENCE instead of SET', lambda v: cached(v, edit(lambda tr: sdf(tr)[1].__setitem__(0, 0x30))), []),
    ('P10', 'S15-170b', 170, 'tsa [0] holding two GeneralNames, the first the signer\'s subject as a directoryName (the companion of P04)',
     lambda v: signed(v, tst(tail=P.der(0xa0, P.der(0xa4, PS.subject.public_bytes()) + P.der(0x82, b'b.example')))), [(PROV, {})]),
    ('P11', 'S15-228', 228, 'digestAlgorithms entry that is an OBJECT IDENTIFIER, not a SEQUENCE',
     lambda v: cached(v, edit(lambda tr: sdf(tr)[1].__setitem__(1, [sdf(tr)[1][1][0][1][0]]))), []),
    ('P12', 'S15-230', 230, 'digestAlgorithms entry that begins with NULL', lambda v: cached(v, edit(lambda tr: sdf(tr)[1].__setitem__(1, [[0x30, [[0x05, b'']]]]))), []),
    ('P13', 'S15-236', 236, 'encapContentInfo with a third element', lambda v: cached(v, edit(lambda tr: [x for x in sdf(tr) if x[0] == 0x30][0][1].append([0x05, b'']))), []),
    ('P14', 'S15-247', 247, 'SignerInfo without signed attributes, with unsigned attributes so it keeps six fields', lambda v: cached(v, edit(no_sa_with_unsigned)), []),
    ('P15', 'S15-249', 249, 'SignerInfo signature algorithm written as a bare OBJECT IDENTIFIER', lambda v: cached(v, edit(sigalg_oid)), []),
]
REQ_P = {140: ['R10-02', 'R10-19'], 146: ['R10-02', 'R10-19'], 170: ['R10-02', 'R10-34', 'R10-19']}
for vid, sid, line, label, make, extra in PCASES:
    note = ' The refused token names no policy entry: run A10 showed that without the check OpenSSL refuses it only after the entry is chosen.' if extra and sid != 'S15-170' else ''
    if sid == 'S15-170': note = ' Without the check, the rule that tsa names the signer still refuses it before entry selection, so it names no entry either way. P10 is the case where the check decides that.'
    vector('V15-' + vid, f'{label}: invalid at step 1 or 2 (round 14m probe {sid}, s2v5.py line {line}).{note}', REQ_P.get(line, ['R10-02']),
           make('V15-' + vid), PPOL, [(ST, INVALID)] + extra)

new = [w for w in written]
print(f'corpus v15 written: {len(os.listdir(OUT))} vectors, {len(os.listdir(V14))} from v14 byte-identical and {len(new)} new, each agreeing with its stated key results')
