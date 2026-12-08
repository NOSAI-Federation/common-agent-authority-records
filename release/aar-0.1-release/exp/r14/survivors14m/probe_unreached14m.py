# Round 14m, GPT item 7. Probes the checks of s2v5.py that no corpus input fires. For each, one token is built whose only
# intended defect is the structural rule that check states. TSTInfo edits are signed again, so the CMS signature over them
# holds. Edits outside the signed bytes keep the signature bytes, though a strict CMS reader may refuse the altered envelope.
# The token is run twice through an instrumented copy of s2v5.py loaded in this process, with the line numbers unchanged:
# once as it is, and once with the probed check disabled. The first run shows whether the check is reached and which check
# refuses first. The second shows what decides without it: the same refusal from another check, OpenSSL at step 6, or a
# different result. Both runs are also compared as full section 8.3 results under section 8.5, because a check can keep
# the state and reason while changing other fields, such as the provenance of the evidence (run A10). S15-170 inserts two
# names, neither naming the signer, so S15-170b repeats it with the signer's subject as the first name.
# Keys are made fresh in a temporary folder and deleted with it. Usage: python3 probe_unreached14m.py [S1_DIR]
import base64, datetime as dt, json, os, re, subprocess, sys, tempfile, types, io, contextlib
HERE = os.path.dirname(os.path.abspath(__file__)); S1 = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, '..', '..', 's1'))
sys.path.insert(0, S1); os.chdir(S1)
with contextlib.redirect_stdout(io.StringIO()): import pki14 as P, verifier14 as V
from scenario10 import digest, KEYS
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU, NameOID

SRC = open(os.path.join(S1, 's2v5.py')).read().split('\n')
def module(disabled=None):
    L = SRC[:]
    for i, l in enumerate(L):
        m = re.search(r'\braise (\w+\(.*\))(\s*#[^)]*)?$', l)
        if not m: continue
        L[i] = l[:m.start()] + (f'_REC.append(-{i + 1})' if i + 1 == disabled else f'raise _F({i + 1}, {m.group(1)})') + (m.group(2) or '')
    L.append('_REC = []\ndef _F(n, v):\n    _REC.append(n); return v')
    mod = types.ModuleType('s2v5_probe'); mod.__file__ = os.path.join(S1, 's2v5.py')
    exec(compile('\n'.join(L), mod.__file__, 'exec'), mod.__dict__); return mod

T = dt.datetime(2026, 12, 6, 6, 0, 0, tzinfo=dt.timezone.utc); GEN = b'20261206060000Z'
A1 = json.load(open('s2_artifacts.json'))['a1']; DIG = digest(A1).hex()   # tokens commit to artifact a1, so each probe is also a vector
def key(): return rsa.generate_private_key(public_exponent=65537, key_size=2048)
def name(v): return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, v)])
def cert(subject, sk, issuer=None, ik=None, serial=1, ca=False):
    ik = ik or sk
    b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(issuer.subject if issuer is not None else name(subject))
         .public_key(sk.public_key()).serial_number(serial).not_valid_before(T - dt.timedelta(days=1)).not_valid_after(T + dt.timedelta(days=1))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
         .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(sk.public_key()), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ik.public_key()), False))
    if not ca: b = b.add_extension(x509.ExtendedKeyUsage([EKU.TIME_STAMPING]), True)
    return b.sign(ik, hashes.SHA256())
pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
b64 = lambda c: base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode()
def tst(gen=GEN, imprint=None, tail=b'', outer=0x30, fields=None, acc=None, serial=True):
    alg = P.der(0x30, P.oid('2.16.840.1.101.3.4.2.1') + P.der(0x05, b''))
    mi = imprint if imprint is not None else P.der(0x30, alg + P.der(0x04, bytes.fromhex(DIG)))
    acc = acc if acc is not None else P.der(0x30, P.i(1))
    body = fields if fields is not None else P.i(1) + P.oid('1.2.3.4.1') + mi + (P.i(7) if serial else b'') + P.der(0x18, gen) + acc + tail
    return P.der(outer, body)

# DER tree, as in build_corpus14.py: constructed elements become [tag, [children]], primitive ones [tag, bytes]
def dnode(b, k, S):
    t, cs, ce = S.tlv(b, k)
    if t & 0x20 and t not in (0xa1,) or t in (0x30, 0x31, 0xa0):
        kids = []; j = cs
        while j < ce: kids.append(dnode(b, j, S)); j = S.tlv(b, j)[2]
        return [t, kids]
    return [t, b[cs:ce]]
def dser(n): t, v = n; return P.der(t, v if isinstance(v, bytes) else b''.join(dser(c) for c in v))

with tempfile.TemporaryDirectory() as td:
    rk, sk = key(), key()
    R = cert('Probe root', rk, serial=1, ca=True); S_ = cert('Probe TSA', sk, R, rk, serial=2)
    open(os.path.join(td, 's.pem'), 'wb').write(pem(S_))
    open(os.path.join(td, 's.key'), 'wb').write(sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    POLICY = {'policy_id': 'probe', 'version': '1', 'entries': [{'signer_certificate': b64(S_), 'trust_anchors': [b64(R)], 'policy_oid': '1.2.3.4.1',
              'floor_ns': 1_000_000_000, 'absent_accuracy_ns': None, 'compromised_at': None}]}
    n = [0]
    def sign(info):
        n[0] += 1; i_, o_ = os.path.join(td, f'i{n[0]}.der'), os.path.join(td, f't{n[0]}.tst'); open(i_, 'wb').write(info)
        r = subprocess.run(['openssl', 'cms', '-sign', '-binary', '-nodetach', '-cades', '-outform', 'DER', '-econtent_type', '1.2.840.113549.1.9.16.1.4',
                            '-md', 'sha256', '-in', i_, '-signer', 's.pem', '-inkey', 's.key', '-out', o_], capture_output=True, text=True, cwd=td)
        if r.returncode: raise SystemExit(r.stderr)
        return open(o_, 'rb').read()
    BASE = sign(tst())
    S0 = module()
    def tree(): return dnode(BASE, 0, S0)
    def sdf(tr): return tr[1][1][1][0][1]   # ContentInfo -> [0] -> SignedData -> fields
    def edit(fn): tr = tree(); fn(tr); return dser(tr)
    def si(tr): return sdf(tr)[-1][1][0][1]
    def no_sa_with_unsigned(tr):
        s = si(tr); attrs = s[3]; del s[3]; s.append([0xa1, attrs[1]])
    def sigalg_oid(tr):
        s = si(tr); s[4] = s[4][1][0]
    PROBES = [
        (84, 'Accuracy millis [0] with no content', sign(tst(acc=P.der(0x30, P.i(1) + P.der(0x80, b''))))),
        (89, 'TSTInfo ordering BOOLEAN with content 05', sign(tst(tail=P.der(0x01, b'\x05')))),
        (108, 'genTime with 13 digits', sign(tst(gen=b'2026120606000Z'))),
        (111, 'genTime in month 13', sign(tst(gen=b'20261306060000Z'))),
        (140, 'TSTInfo written with outer tag [0] instead of SEQUENCE', sign(tst(outer=0xa0))),
        (142, 'TSTInfo without its serialNumber', sign(tst(serial=False))),
        (146, 'messageImprint with a third element', sign(tst(imprint=P.der(0x30, P.der(0x30, P.oid('2.16.840.1.101.3.4.2.1') + P.der(0x05, b'')) + P.der(0x04, bytes.fromhex(DIG)) + P.der(0x05, b''))))),
        (148, 'messageImprint hash algorithm that begins with NULL', sign(tst(imprint=P.der(0x30, P.der(0x30, P.der(0x05, b'')) + P.der(0x04, bytes.fromhex(DIG)))))),
        (170, 'tsa [0] holding two GeneralNames, neither naming the signer', sign(tst(tail=P.der(0xa0, P.der(0x82, b'a.example') + P.der(0x82, b'b.example'))))),
        (170, 'tsa [0] holding two GeneralNames, the first the signer\'s subject as a directoryName (companion, run A10)',
         sign(tst(tail=P.der(0xa0, P.der(0xa4, S_.subject.public_bytes()) + P.der(0x82, b'b.example'))))),
        (219, 'ContentInfo with a third element', edit(lambda tr: tr[1].append([0x05, b'']))),
        (222, 'SignedData wrapper [0] holding two elements', edit(lambda tr: tr[1][1][1].append([0x05, b'']))),
        (224, 'digestAlgorithms written as SEQUENCE instead of SET', edit(lambda tr: sdf(tr)[1].__setitem__(0, 0x30))),
        (228, 'digestAlgorithms entry that is an OBJECT IDENTIFIER, not a SEQUENCE', edit(lambda tr: sdf(tr)[1].__setitem__(1, [sdf(tr)[1][1][0][1][0]]))),
        (230, 'digestAlgorithms entry that begins with NULL', edit(lambda tr: sdf(tr)[1].__setitem__(1, [[0x30, [[0x05, b'']]]]))),
        (236, 'encapContentInfo with a third element', edit(lambda tr: [x for x in sdf(tr) if x[0] == 0x30][0][1].append([0x05, b'']))),
        (247, 'SignerInfo without signed attributes, with unsigned attributes so it keeps six fields', edit(no_sa_with_unsigned)),
        (249, 'SignerInfo signature algorithm written as a bare OBJECT IDENTIFIER', edit(sigalg_oid)),
    ]
    def run(mod, raw):
        p = os.path.join(td, 'probe.tst'); open(p, 'wb').write(raw); mod._REC.clear()
        r = mod.token_bound(p, DIG, POLICY)
        return r, list(mod._REC)
    def first(seq): return next((x for x in seq if x > 0), None)
    def show(r, seq):
        f = first(seq)
        by = f'line {f}' if f else ('OpenSSL at step 6' if r['detail'].get('why') == 'RFC 3161 verification' else 'a refusal token_bound returns, not a raise')
        return f"{r['state']}{':' + r['reason'] if r['reason'] else ''} ({by}{', ' + str(r['detail'].get('why'))[:70] if r['detail'].get('why') else ''})"
    base_r, _ = run(S0, BASE)
    print(f"base token: {show(base_r, [])}")
    assert base_r['state'] == 'established', 'the unedited probe token must be accepted'
    PARTIES = [{'party_id': 'customer', 'identifiers': ['customer:c-1']}, {'party_id': 'provider', 'identifiers': ['provider:p-1']},
               {'party_id': 'bank', 'identifiers': ['bank:w-1']}, {'party_id': 'bank-agent', 'identifiers': ['bank:agent-9']}]
    ctx = {'context_id': 'ctx-probe', 'evaluation_time': '2026-12-06T00:00:00Z', 'party_records': PARTIES,
           'key_bindings': [{'key': KEYS[p][1], 'party': p, 'valid_from': None, 'valid_until': None} for p in ('customer', 'provider', 'bank', 'bank-agent')],
           'observations': [], 'representation': [], 'representation_complete': [], 'authority_statements': [], 'action_authority_statements': [], 'timestamp_policy': POLICY}
    def full(mod, raw):   # the full section 8.3 result of the vector this token makes, with mod as the RFC 3161 check
        docs = {'x': json.dumps({'artifact': A1, 'evidence': [{'type': 'rfc3161', 'proof': raw.hex()}]}, ensure_ascii=False)}
        keep = V.s2v5; V.s2v5 = mod
        try:
            with contextlib.redirect_stdout(io.StringIO()): return docs, V.verify(docs, ctx)
        finally: V.s2v5 = keep
    rows = []; ids = []
    for line, what, raw in PROBES:
        vid = f'S15-{line:03d}' + ('b' if f'S15-{line:03d}' in ids else ''); ids.append(vid)
        r1, s1 = run(S0, raw)
        reached = line in s1
        M2 = module(disabled=line)
        r2, s2 = run(M2, raw)
        _, full1 = full(module(), raw); _, full2 = full(M2, raw)
        fdiff = [str(x) for x in V.compare(full2, full1)]   # section 8.5 differences of the full result without the check (run A10)
        if not reached: cls = f'not reached: line {first(s1)} refuses this input first' if first(s1) else 'not reached by this input'
        elif (r2['state'], r2['reason']) != (r1['state'], r1['reason']): cls = 'DECISIVE: without it the state or reason changes'
        else:
            f2 = [x for x in s2 if x > 0]
            cls = ('same state and reason: ' + (f'line {f2[0]} refuses next' if f2 else 'OpenSSL refuses at step 6' if r2['detail'].get('why') == 'RFC 3161 verification' else 'a refusal token_bound returns, not a raise'))
            if fdiff: cls += f'. FULL RESULT DIFFERS without it, {len(fdiff)} differences'
        rows.append({'vector': vid, 'line': line, 'input': what, 'reached': reached, 'with_check': show(r1, s1), 'without_check': show(r2, [x for x in s2 if x > 0]),
                     'full_result_differences_without_check': fdiff, 'class': cls})
        print(f"{vid}, line {line}: {what}\n   with the check:    {show(r1, s1)}\n   without the check: {show(r2, [x for x in s2 if x > 0])}\n   {cls}"
              + ''.join(f'\n      {d}' for d in fdiff[:5]))
    json.dump(rows, open(os.path.join(HERE, 'probe-results.json'), 'w'), indent=1)
    # Each probe token as a candidate vector: the text refuses it at step 1 or 2, so its evidence is TIME_EVIDENCE_INVALID.
    VD = os.path.join(HERE, 'vectors'); os.makedirs(VD, exist_ok=True)
    path = ['@x', 'evidence', 0, 'state']
    for (line, what, raw), row in zip(PROBES, rows):
        docs, res = full(V.s2v5, raw)
        got = res['artifacts'][res['inputs']['x']['artifact']]['evidence'][0]['state']
        if got != 'failed:TIME_EVIDENCE_INVALID': raise SystemExit(f'probe {line}: the reference gives {got}')
        json.dump({'vector': row['vector'], 'binding': V.BINDING, 'description': what + ': invalid at step 1 or 2', 'requirements': ['R10-02'],
                   'documents': docs, 'context': ctx, 'key_results': [{'path': path, 'value': 'failed:TIME_EVIDENCE_INVALID'}], 'expected': res},
                  open(os.path.join(VD, row['vector'] + '.json'), 'w'), indent=1, ensure_ascii=False)
    print(f'{len(PROBES)} probe tokens written as candidate vectors')
