# Persistent synthetic PKI and RFC 3161 tokens for corpus v14. Generated once into corpus/pki (keys stay there, vectors embed only
# certificates and tokens), then reused, so rebuilding the corpus gives the same bytes. Tokens are verified at their genTime, so
# they do not expire. Offline, test keys only.
import os, json, time, subprocess, pathlib, base64
P = pathlib.Path(os.path.dirname(os.path.abspath(__file__))) / 'corpus' / 'pki'
def ossl(*a, ok=True):
    r = subprocess.run(['openssl', *a], cwd=P, capture_output=True, text=True)
    if ok and r.returncode: raise RuntimeError((a, r.stderr))
    return r
def der(tag, body): n = len(body); return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, 'big')) + body
def b128(x):
    enc = [x & 0x7f]; x >>= 7
    while x: enc.append(0x80 | (x & 0x7f)); x >>= 7
    return bytes(reversed(enc))
def oid(s):
    p = list(map(int, s.split('.'))); return der(0x06, b''.join(b128(x) for x in [40 * p[0] + p[1], *p[2:]]))
def i(v): return der(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), 'big', signed=True))
def tstinfo(digest_hex, gen, accuracy_der=b'', policy='1.2.3.4.1', tail=b'', policy_der=None, version=1):
    mi = der(0x30, der(0x30, oid('2.16.840.1.101.3.4.2.1') + der(0x05, b'')) + der(0x04, bytes.fromhex(digest_hex)))
    return der(0x30, i(version) + (policy_der or oid(policy)) + mi + i(7) + der(0x18, gen) + accuracy_der + tail)
def meta(): return json.loads((P / 'meta.json').read_text())
def setup():
    if (P / 'meta.json').exists(): return meta()
    P.mkdir(parents=True, exist_ok=True)
    ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=AAR corpus test root', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '3650',
         '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    for n, key, eku in (('rsa', ['-newkey', 'rsa:2048'], 'extendedKeyUsage=critical,timeStamping'), ('ec', ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256'], 'extendedKeyUsage=critical,timeStamping'),
                        ('rsa2', ['-newkey', 'rsa:2048'], 'extendedKeyUsage=critical,timeStamping'), ('noncrit', ['-newkey', 'rsa:2048'], 'extendedKeyUsage=timeStamping')):
        (P / f'{n}.ext').write_text(f'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n{eku}\n')
        ossl('req', '-new', *key, '-nodes', '-subj', f'/CN=AAR corpus TSA {n}', '-keyout', f'{n}.key', '-out', f'{n}.csr')
        ossl('x509', '-req', '-in', f'{n}.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '3650', '-extfile', f'{n}.ext', '-out', f'{n}.pem')
    for n, eku in (('self', 'extendedKeyUsage=critical,timeStamping'), ('selfserver', 'extendedKeyUsage=critical,serverAuth')):
        ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', f'/CN=AAR corpus self-signed {n}', '-keyout', f'{n}.key', '-out', f'{n}.pem', '-days', '3650',
             '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'keyUsage=critical,digitalSignature', '-addext', eku)
    gen = time.strftime('%Y%m%d%H%M%S', time.gmtime(time.time() + 120))
    m = {'gen': gen, 'created': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
    (P / 'meta.json').write_text(json.dumps(m)); (P / 'tokens-z').mkdir(exist_ok=True)
    return m
def b64(name): return base64.b64encode(subprocess.run(['openssl', 'x509', '-in', str(P / f'{name}.pem'), '-outform', 'DER'], capture_output=True).stdout).decode()
def token(name, signer, info, md='sha256', nocerts=False, keyopt=(), patch=None, certfile=None, extra=(), inkey=None):
    """cached token bytes, signed CMS id-ct-TSTInfo with CAdES signing-certificate-v2."""
    f = P / 'tokens-z' / f'{name}.tst'
    if not f.exists():
        (P / 'info.der').write_bytes(info)
        ko = [x for k in keyopt for x in ('-keyopt', k)]
        ossl('cms', '-sign', '-binary', '-nodetach', '-cades', '-outform', 'DER', '-econtent_type', '1.2.840.113549.1.9.16.1.4', '-md', md,
             *(['-nocerts'] if nocerts else []), *(['-certfile', certfile] if certfile else []), '-in', 'info.der', '-signer', f'{signer}.pem', '-inkey', f'{inkey or signer}.key', *ko, *extra, '-out', str(f))
        if patch:
            raw = f.read_bytes(); old, new = patch; k = raw.rfind(old)
            if k < 0: raise RuntimeError(f'{name}: patch target not found')
            f.write_bytes(raw[:k] + new + raw[k + len(old):])
    return f.read_bytes().hex()
def entry(signer, anchors=('ca',), policy_oid='1.2.3.4.1', floor_ns=1_000_000_000, absent_accuracy_ns=None, compromised_at=None):
    return {'signer_certificate': b64(signer), 'trust_anchors': [b64(a) for a in anchors], 'policy_oid': policy_oid, 'floor_ns': floor_ns,
            'absent_accuracy_ns': absent_accuracy_ns, 'compromised_at': compromised_at}
def setup_extra():
    """round 14b additions, created once: a root that expires after one day with a long-lived TSA under it, and a genTime three
    days after creation, so the root has expired at genTime while the TSA certificate is still valid (draft 5.1, builder A16)."""
    m = meta()
    if 'gen_late' in m: return m
    ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=AAR corpus short-lived root', '-keyout', 'shortroot.key', '-out', 'shortroot.pem', '-days', '1',
         '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    (P / 'longtsa.ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n')
    ossl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=AAR corpus TSA under short root', '-keyout', 'longtsa.key', '-out', 'longtsa.csr')
    ossl('x509', '-req', '-in', 'longtsa.csr', '-CA', 'shortroot.pem', '-CAkey', 'shortroot.key', '-CAcreateserial', '-days', '30', '-extfile', 'longtsa.ext', '-out', 'longtsa.pem')
    m['gen_late'] = time.strftime('%Y%m%d%H%M%S', time.gmtime(time.time() + 3 * 86400))
    (P / 'meta.json').write_text(json.dumps(m)); return m
def token_plain(name, signer, info):
    """a CMS token without the CAdES signing-certificate attribute (no -cades), cached."""
    f = P / 'tokens-z' / f'{name}.tst'
    if not f.exists():
        (P / 'info.der').write_bytes(info)
        ossl('cms', '-sign', '-binary', '-nodetach', '-outform', 'DER', '-econtent_type', '1.2.840.113549.1.9.16.1.4', '-md', 'sha256', '-in', 'info.der', '-signer', f'{signer}.pem', '-inkey', f'{signer}.key', '-out', str(f))
    return f.read_bytes().hex()
def setup_chain():
    """draft 8 additions, created once: intermediates under the test root carrying name constraints and a policy constraint, with
    timestamp signers that satisfy or break them (GPT F2, RFC 5280 sections 4.2.1.10, 4.2.1.11, 6.1). Constraints sit on
    intermediates because RFC 5280 path validation does not process a trust anchor's extensions."""
    m = meta()
    if 'gen_chain' in m: return m
    def ext(name, body): (P / f'{name}.ext').write_text(body)
    ca_ext = 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n'
    tsa_ext = 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n'
    for n, body in (('ncint', ca_ext + 'nameConstraints=critical,permitted;DNS:allowed.example\n'),
                    ('pcint', ca_ext + 'policyConstraints=critical,requireExplicitPolicy:0\n'),
                    ('pcint_ok', ca_ext + 'policyConstraints=critical,requireExplicitPolicy:0\ncertificatePolicies=1.2.3.4.5\n')):
        ext(n, body)
        ossl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', f'/CN=AAR corpus intermediate {n}', '-keyout', f'{n}.key', '-out', f'{n}.csr')
        ossl('x509', '-req', '-in', f'{n}.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '3650', '-extfile', f'{n}.ext', '-out', f'{n}.pem')
    for n, issuer, body in (('nc_ok', 'ncint', tsa_ext + 'subjectAltName=DNS:tsa.allowed.example\n'), ('nc_bad', 'ncint', tsa_ext + 'subjectAltName=DNS:tsa.other.example\n'),
                            ('pc_bad', 'pcint', tsa_ext), ('pc_ok', 'pcint_ok', tsa_ext + 'certificatePolicies=1.2.3.4.5\n')):
        ext(n, body)
        ossl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', f'/CN=AAR corpus TSA {n}', '-keyout', f'{n}.key', '-out', f'{n}.csr')
        ossl('x509', '-req', '-in', f'{n}.csr', '-CA', f'{issuer}.pem', '-CAkey', f'{issuer}.key', '-CAcreateserial', '-days', '3650', '-extfile', f'{n}.ext', '-out', f'{n}.pem')
    m['chain'] = True; m['gen_chain'] = time.strftime('%Y%m%d%H%M%S', time.gmtime(time.time() + 120))
    (P / 'meta.json').write_text(json.dumps(m)); return m
def token_unsorted_attrs(name, base_name, signer='rsa'):
    """a token whose signed attributes are written out of DER order and signed over exactly those bytes, so the CMS signature
    verifies while the encoding breaks RFC 5652 section 5.3 (draft 8, own check). Cached, so later builds need no key."""
    f = P / 'tokens-z' / f'{name}.tst'
    if not f.exists():
        import s2v5
        from cryptography.hazmat.primitives import serialization, hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        b = (P / 'tokens-z' / f'{base_name}.tst').read_bytes()
        t, s_, e_ = s2v5.tlv(b, 0); ci = s2v5.children(b, s_, e_); sd = s2v5.children(b, ci[1][1], ci[1][2]); fl = s2v5.children(b, sd[0][1], sd[0][2])
        sis = s2v5.children(b, fl[-1][1], fl[-1][2]); si = s2v5.children(b, sis[0][1], sis[0][2]); sa, sig = si[3], si[5]
        attrs = []; k = sa[1]
        while k < sa[2]:
            tt, ss, ee = s2v5.tlv(b, k); attrs.append(b[k:ee]); k = ee
        body = b''.join(sorted(attrs, reverse=True))   # descending: not DER order for distinct attributes, same length
        i = sa[1] - 1
        while b[i] != 0xa0: i -= 1                     # back over the length bytes to the [0] tag
        signed_input = b'\x31' + b[i + 1:sa[1]] + body  # RFC 5652 5.4: the signature covers the SET OF with an explicit SET tag
        key = serialization.load_pem_private_key((P / f'{signer}.key').read_bytes(), None)
        sig_value = key.sign(signed_input, padding.PKCS1v15(), hashes.SHA256())
        assert len(sig_value) == sig[2] - sig[1]
        new = b[:sa[1]] + body + b[sa[2]:sig[1]] + sig_value + b[sig[2]:]
        f.write_bytes(new)
    return f.read_bytes().hex()
def setup_renew():
    """draft 8 round 14e: a renewed certificate for the rsa signer's key, so two certificates share the key and its subject key
    identifier (R10-26), with a genTime after it was issued."""
    m = meta()
    if 'gen_renew' in m: return m
    ossl('x509', '-req', '-in', 'rsa.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '3650', '-extfile', 'rsa.ext', '-out', 'rsa_renew.pem')
    m['gen_renew'] = time.strftime('%Y%m%d%H%M%S', time.gmtime(time.time() + 120)); (P / 'meta.json').write_text(json.dumps(m)); return m
def token_resign(name, base_name, edit, signer='rsa'):
    """a token whose signed attributes are rewritten by edit(list of attribute DER) and signed again over exactly the new bytes,
    so the CMS signature verifies. The attribute set keeps DER order unless edit says otherwise. Cached. (draft 8 round 14e)"""
    f = P / 'tokens-z' / f'{name}.tst'
    if not f.exists():
        import s2v5
        from cryptography.hazmat.primitives import serialization, hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        b = (P / 'tokens-z' / f'{base_name}.tst').read_bytes()
        t, s_, e_ = s2v5.tlv(b, 0); ci = s2v5.children(b, s_, e_); sd = s2v5.children(b, ci[1][1], ci[1][2]); fl = s2v5.children(b, sd[0][1], sd[0][2])
        sis = s2v5.children(b, fl[-1][1], fl[-1][2]); si = s2v5.children(b, sis[0][1], sis[0][2]); sa, sig = si[3], si[5]
        attrs = [b[st:ce] for tg, st, cs, ce in s2v5.offsets(b, sa[1], sa[2])]
        body = b''.join(edit(attrs))
        assert len(body) == sa[2] - sa[1], 'edit must keep the attribute length'
        i = sa[1] - 1
        while b[i] != 0xa0: i -= 1
        key = serialization.load_pem_private_key((P / f'{signer}.key').read_bytes(), None)
        sig_value = key.sign(b'\x31' + b[i + 1:sa[1]] + body, padding.PKCS1v15(), hashes.SHA256())
        assert len(sig_value) == sig[2] - sig[1]
        f.write_bytes(b[:sa[1]] + body + b[sa[2]:sig[1]] + sig_value + b[sig[2]:])
    return f.read_bytes().hex()
def setup_expiring():
    """round 14h (run C, C13): a timestamp signer under the test root whose certificate ends at exactly 2026-12-06 04:00:00 UTC,
    so a genTime half a second later falls outside its validity while the same second does not. Built with the cryptography
    package because OpenSSL 3.0 cannot set an exact end time. Created once."""
    m = meta()
    if 'expiring' in m: return m
    import datetime as _d
    from cryptography import x509 as X
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    ca = X.load_pem_x509_certificate((P / 'ca.pem').read_bytes()); cak = serialization.load_pem_private_key((P / 'ca.key').read_bytes(), None)
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    utc = _d.timezone.utc
    c = (X.CertificateBuilder().subject_name(X.Name([X.NameAttribute(NameOID.COMMON_NAME, 'AAR corpus TSA expiring')])).issuer_name(ca.subject)
         .public_key(k.public_key()).serial_number(X.random_serial_number())
         .not_valid_before(_d.datetime(2026, 12, 6, 3, 0, 0, tzinfo=utc)).not_valid_after(_d.datetime(2026, 12, 6, 4, 0, 0, tzinfo=utc))
         .add_extension(X.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(X.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
         .add_extension(X.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
         .add_extension(X.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
         .add_extension(X.AuthorityKeyIdentifier.from_issuer_public_key(cak.public_key()), critical=False)
         .sign(cak, hashes.SHA256()))
    (P / 'expiring.pem').write_bytes(c.public_bytes(serialization.Encoding.PEM))
    (P / 'expiring.key').write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    m['expiring'] = True; (P / 'meta.json').write_text(json.dumps(m)); return m
def setup_noski():
    """round 14h (run C, C16): one RSA key under the test root in two certificates, 'skiwith' with a subject key identifier
    extension and 'noski' without one. A SignerInfo naming the key by identifier matches only a certificate that carries the
    extension (10.1 step 3). Created once."""
    m = meta()
    if 'noski' in m: return m
    import datetime as _d
    from cryptography import x509 as X
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    ca = X.load_pem_x509_certificate((P / 'ca.pem').read_bytes()); cak = serialization.load_pem_private_key((P / 'ca.key').read_bytes(), None)
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048); utc = _d.timezone.utc
    for name, ski in (('skiwith', True), ('noski', False)):
        b = (X.CertificateBuilder().subject_name(X.Name([X.NameAttribute(NameOID.COMMON_NAME, f'AAR corpus TSA {name}')])).issuer_name(ca.subject)
             .public_key(k.public_key()).serial_number(X.random_serial_number())
             .not_valid_before(_d.datetime(2026, 12, 6, 0, 0, 0, tzinfo=utc)).not_valid_after(_d.datetime(2036, 12, 1, 0, 0, 0, tzinfo=utc))
             .add_extension(X.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(X.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
             .add_extension(X.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
             .add_extension(X.AuthorityKeyIdentifier.from_issuer_public_key(cak.public_key()), critical=False))
        if ski: b = b.add_extension(X.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
        (P / f'{name}.pem').write_bytes(b.sign(cak, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
        (P / f'{name}.key').write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    m['noski'] = True; (P / 'meta.json').write_text(json.dumps(m)); return m
def setup_twins():
    """round 14i: one intermediate key in two certificates with the same name, 'twin_a' ending at 2026-12-06 05:00:00 UTC and
    'twin_b' beginning at 05:00:01, and a timestamp signer 'twinleaf' under that name. At 05:00:00.5 neither intermediate is
    valid, so no path is, while a path through twin_a exists at 05:00:00 and one through twin_b at 05:00:01. Created once."""
    m = meta()
    if 'twins' in m: return m
    import datetime as _d
    from cryptography import x509 as X
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    ca = X.load_pem_x509_certificate((P / 'ca.pem').read_bytes()); cak = serialization.load_pem_private_key((P / 'ca.key').read_bytes(), None)
    ik = rsa.generate_private_key(public_exponent=65537, key_size=2048); lk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    utc = _d.timezone.utc; T = lambda *a: _d.datetime(*a, tzinfo=utc)
    iname = X.Name([X.NameAttribute(NameOID.COMMON_NAME, 'AAR corpus intermediate twin')])
    for name, nb, na in (('twin_a', T(2026, 12, 6, 0, 0, 0), T(2026, 12, 6, 5, 0, 0)), ('twin_b', T(2026, 12, 6, 5, 0, 1), T(2036, 12, 1, 0, 0, 0))):
        c = (X.CertificateBuilder().subject_name(iname).issuer_name(ca.subject).public_key(ik.public_key()).serial_number(X.random_serial_number())
             .not_valid_before(nb).not_valid_after(na)
             .add_extension(X.BasicConstraints(ca=True, path_length=0), critical=True)
             .add_extension(X.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
             .add_extension(X.SubjectKeyIdentifier.from_public_key(ik.public_key()), critical=False)
             .add_extension(X.AuthorityKeyIdentifier.from_issuer_public_key(cak.public_key()), critical=False)
             .sign(cak, hashes.SHA256()))
        (P / f'{name}.pem').write_bytes(c.public_bytes(serialization.Encoding.PEM))
    (P / 'twin.key').write_bytes(ik.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (P / 'twins.pem').write_bytes((P / 'twin_a.pem').read_bytes() + (P / 'twin_b.pem').read_bytes())
    leaf = (X.CertificateBuilder().subject_name(X.Name([X.NameAttribute(NameOID.COMMON_NAME, 'AAR corpus TSA under twins')])).issuer_name(iname)
            .public_key(lk.public_key()).serial_number(X.random_serial_number())
            .not_valid_before(T(2026, 12, 6, 0, 0, 0)).not_valid_after(T(2036, 11, 30, 0, 0, 0))
            .add_extension(X.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(X.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(X.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
            .add_extension(X.SubjectKeyIdentifier.from_public_key(lk.public_key()), critical=False)
            .add_extension(X.AuthorityKeyIdentifier.from_issuer_public_key(ik.public_key()), critical=False)
            .sign(ik, hashes.SHA256()))
    (P / 'twinleaf.pem').write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (P / 'twinleaf.key').write_bytes(lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    m['twins'] = True; (P / 'meta.json').write_text(json.dumps(m)); return m
