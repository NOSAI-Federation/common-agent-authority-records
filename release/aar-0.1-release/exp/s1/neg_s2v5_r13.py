# Round 13 controls for s2v5, run from neg_s2v5.py (same synthetic PKI, helpers and counters).
print('--- R13: round 13 controls (GPT round 12, second review, own)')
def mk_tsa(n, keyspec, eku='extendedKeyUsage=critical,timeStamping', self_signed=False):
    (td / f'{n}.ext').write_text(f'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n{eku}\n')
    if self_signed:
        ossl('req', '-x509', '-new', *keyspec, '-nodes', '-subj', f'/CN=r13 self-signed {n}', '-keyout', f'{n}.key', '-out', f'{n}.pem', '-days', '1',
             '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'keyUsage=critical,digitalSignature', *(['-addext', eku.replace('extendedKeyUsage=', 'extendedKeyUsage=')] if eku else []))
    else:
        ossl('req', '-new', *keyspec, '-nodes', '-subj', f'/CN=r13 TSA {n}', '-keyout', f'{n}.key', '-out', f'{n}.csr')
        ossl('x509', '-req', '-in', f'{n}.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '1', '-extfile', f'{n}.ext', '-out', f'{n}.pem')
def pol_ss(n, **kw):   # a self-signed signer that is also the only trust anchor
    p = pol(n, **kw); p['accepted'][0]['ca'] = str(td / f'{n}.pem'); return p
def patch_last(path, old, new, out):
    raw = pathlib.Path(path).read_bytes(); k = raw.rfind(old)
    if k < 0: return None
    f_ = td / out; f_.write_bytes(raw[:k] + new + raw[k + len(old):]); return str(f_)
def why_(path, p): return s2v2.token_bound(path, d, p)['detail'].get('why', '')
# R13-T1 monotonic bound (second review): 1 ms later genTime never gives an earlier bound. Empty Accuracy, floor 10 ms.
g0 = time.strftime('%Y%m%d%H%M%S', time.gmtime(time.time() + 60)).encode()
u = [s2v2.token_bound(cms_token('beta', tstinfo(d, der(0x30, b''), gen=g), f'mono{k}.tst'), d, pol('beta', floor=0))['upper_ns'] for k, g in enumerate((g0 + b'Z', g0 + b'.001Z'))]
pz = pol('beta', floor=0); pz['accepted'][0]['floor_ns'] = 10_000_000
u = [s2v2.token_bound(str(td / f'mono{k}.tst'), d, pz)['upper_ns'] for k in (0, 1)]
check('R13-T1 genTime 1 ms later gives a bound 1 ms later (was 998 ms earlier with the resolution allowance)', u[1] - u[0], 1_000_000)
# R13-T2 ECDSA: the signature hash must equal the digest
mk_tsa('ec', ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256'])
ect = cms_token('ec', tstinfo(d, der(0x30, i(1))), 'ec.tst')
check('R13-T2a control: ECDSA-SHA256 with a SHA-256 digest', tb(ect, d, pol('ec')), ('established', None, 1 * US))
ec384 = patch_last(ect, bytes.fromhex('06082a8648ce3d040302'), bytes.fromhex('06082a8648ce3d040303'), 'ec384.tst')
check('R13-T2b ECDSA-SHA384 written beside a SHA-256 digest (unsigned field)', (tb(ec384, d, pol('ec'))[:2], 'differs' in why_(ec384, pol('ec'))), (('failed', 'TIME_EVIDENCE_INVALID'), True))
# R13-T3 RSA: sha512WithRSAEncryption written beside a SHA-256 digest
rsa_bytes = bytes.fromhex('06092a864886f70d010101')
r512 = patch_last(ctl, rsa_bytes, bytes.fromhex('06092a864886f70d01010d'), 'rsa512.tst')
print('      SignerInfo signatureAlgorithm in the control token is rsaEncryption:', r512 is not None)
if r512: check('R13-T3 sha512WithRSAEncryption beside a SHA-256 digest', (tb(r512, d, pol('beta'))[:2], 'differs' in why_(r512, pol('beta'))), (('failed', 'TIME_EVIDENCE_INVALID'), True))
# R13-T4 Ed25519 is outside the 0.1 profile: OpenSSL 3.0.13 cannot sign a CMS token with it (no default digest), so no vector exists
mk_tsa('ed', ['-newkey', 'ed25519'])
try: cms_token('ed', tstinfo(d, der(0x30, i(1))), 'ed512.tst', md='sha512'); print('      this OpenSSL produced an Ed25519 token')
except RuntimeError: print('      OpenSSL refuses to produce an Ed25519 CMS token here')
check('R13-T4 Ed25519 SignerInfo: refused by the 0.1 profile', 'not in the 0.1 profile' in (s2v2.algorithm_problem({'digest_alg': '2.16.840.1.101.3.4.2.3', 'sig_alg': s2v2.OID_ED25519, 'sig_params': []}) or ''), True)
# R13-T5 RSA-PSS is outside the 0.1 profile: the CMS signature verifies, openssl ts -verify refuses it (PKCS#1 v1.5 only)
(td / 'info.der').write_bytes(tstinfo(d, der(0x30, i(1))))
ossl('cms', '-sign', '-binary', '-nodetach', '-cades', '-outform', 'DER', '-econtent_type', '1.2.840.113549.1.9.16.1.4', '-md', 'sha256', '-in', 'info.der',
     '-signer', 'beta.pem', '-inkey', 'beta.key', '-keyopt', 'rsa_padding_mode:pss', '-keyopt', 'rsa_pss_saltlen:32', '-out', 'pss.tst')
pss = str(td / 'pss.tst')
print('      openssl cms -verify on the PSS token:', ossl('cms', '-verify', '-inform', 'DER', '-in', pss, '-noverify', '-certfile', 'beta.pem', '-binary', '-out', '/dev/null', ok=False).stderr.strip())
print('      openssl ts -verify on the PSS token:', ossl('ts', '-verify', '-token_in', '-in', pss, '-digest', d, '-CAfile', 'ca.pem', '-untrusted', 'beta.pem', ok=False).stdout.strip())
check('R13-T5a RSA-PSS token: refused by the 0.1 profile', (tb(pss, d, pol('beta'))[:2], 'not in the 0.1 profile' in why_(pss, pol('beta'))), (('failed', 'TIME_EVIDENCE_INVALID'), True))
sha = lambda h: der(0x30, oid({256: '2.16.840.1.101.3.4.2.1', 384: '2.16.840.1.101.3.4.2.2'}[h]))
mgf = lambda h: der(0x30, oid('1.2.840.113549.1.1.8') + sha(h))
def pssp(*fields): return [(0x30, b''.join(fields))]
for name, prm, want in (('hash and MGF1 SHA-256', pssp(der(0xa0, sha(256)), der(0xa1, mgf(256))), (256, 256)),
                        ('no hashAlgorithm (default SHA-1)', pssp(der(0xa1, mgf(256))), 'error'),
                        ('no maskGenAlgorithm (default MGF1-SHA-1)', pssp(der(0xa0, sha(256))), 'error'),
                        ('MGF1 with SHA-384', pssp(der(0xa0, sha(256)), der(0xa1, mgf(384))), (256, 384)),
                        ('trailer 2', pssp(der(0xa0, sha(256)), der(0xa1, mgf(256)), der(0xa3, i(2))), 'error'),
                        ('fields out of order', pssp(der(0xa1, mgf(256)), der(0xa0, sha(256))), 'error')):
    try: got = s2v2.pss_hashes(prm)
    except s2v2.DerError: got = 'error'
    check(f'R13-T5b PSS parameter parser kept for a later profile, {name}', got, want)
# R13-T6 a self-signed signer that is also the trust anchor: validity and the timestamping purpose are still checked
mk_tsa('ss', ['-newkey', 'rsa:2048'], self_signed=True)
mk_tsa('ssx', ['-newkey', 'rsa:2048'], eku='extendedKeyUsage=critical,serverAuth', self_signed=True)
mk_tsa('ssn', ['-newkey', 'rsa:2048'], eku='', self_signed=True)
check('R13-T6a control: self-signed timestamping signer as its own anchor', tb(cms_token('ss', tstinfo(d, der(0x30, i(1))), 'ss.tst'), d, pol_ss('ss')), ('established', None, 1 * US))
check('R13-T6b self-signed anchor with serverAuth instead of timeStamping', tb(cms_token('ssx', tstinfo(d, der(0x30, i(1))), 'ssx.tst'), d, pol_ss('ssx'))[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
check('R13-T6c self-signed anchor with no extended key usage', tb(cms_token('ssn', tstinfo(d, der(0x30, i(1))), 'ssn.tst'), d, pol_ss('ssn'))[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
check('R13-T6d self-signed anchor, genTime before its notBefore', tb(cms_token('ss', tstinfo(d, der(0x30, i(1)), gen=b'20261205120000Z'), 'ssold.tst'), d, pol_ss('ss'))[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
# R13-T7 TSTInfo version must be 1
v2 = tstinfo(d, der(0x30, i(1))); k_ = v2.index(b'\x02\x01\x01'); v2 = v2[:k_] + b'\x02\x01\x02' + v2[k_ + 3:]
check('R13-T7 TSTInfo version 2', tb(cms_token('beta', v2, 'tv2.tst'), d, pol('beta'))[:2], ('failed', 'TIME_EVIDENCE_INVALID'))
# R13-T8 policy shape of binding 10.2, integer range, compromised_at never compared, conditional provenance
P = conv(pol('beta'))
def P_(**kw): q_ = copy.deepcopy(P); q_['entries'][0].update(kw); return q_
raw_tb = lambda p: (lambda r: (r['state'], r['reason']))(_tb5(beta, d, p))
check('R13-T8a control in the binding shape', raw_tb(P), ('established', None))
check('R13-T8b trust_anchors empty', raw_tb(P_(trust_anchors=[])), ('unresolved', 'CONTEXT_INVALID'))
check('R13-T8c base64 with a line break', raw_tb(P_(signer_certificate=P['entries'][0]['signer_certificate'][:64] + '\n' + P['entries'][0]['signer_certificate'][64:])), ('unresolved', 'CONTEXT_INVALID'))
check('R13-T8d floor 2^53', raw_tb(P_(floor_ns=2**53)), ('unresolved', 'CONTEXT_INVALID'))
check('R13-T8e floor 2^53-1 accepted', raw_tb(P_(floor_ns=2**53 - 1)), ('established', None))
check('R13-T8f compromised_at long after genTime: still unavailable, the time is not compared', raw_tb(P_(compromised_at='2099-01-01T00:00:00Z')), ('unresolved', 'TIME_EVIDENCE_TRUST_UNAVAILABLE'))
check('R13-T8g compromised_at not a time', raw_tb(P_(compromised_at='yesterday')), ('unresolved', 'CONTEXT_INVALID'))
check('R13-T8h policy without policy_id', raw_tb({k: v for k, v in P.items() if k != 'policy_id'}), ('unresolved', 'CONTEXT_INVALID'))
check('R13-T8i a CA certificate given as trust anchor and signer: the signer entry must be the signer', raw_tb(P_(signer_certificate=_der_b64(str(td / 'ca.pem')))), ('unresolved', 'TIME_EVIDENCE_TRUST_UNAVAILABLE'))
ok_ = _tb5(beta, d, P)['detail']; other_ = _tb5(beta, d, conv(pol('alpha')))['detail']
check('R13-T8j provenance named when an entry was used, absent when none was', ({k: ok_.get(k) for k in ('policy_id', 'version', 'entry')}, 'policy_id' in other_), ({'policy_id': 'test-policy', 'version': '1', 'entry': 0}, False))
check('R13-T8k policy with no entries, signer certificate embedded: trust unavailable, not invalid (corpus V13-T03)', raw_tb({'policy_id': 'none', 'version': '1', 'entries': []}), ('unresolved', 'TIME_EVIDENCE_TRUST_UNAVAILABLE'))
