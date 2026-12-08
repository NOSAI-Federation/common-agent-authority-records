# S2 v5, round 13 (GPT round 12 and the second review of BINDING-0.1-draft-2.md).
#  1. No resolution allowance: U = genTime + max(floor, accuracy). The allowance made U fall when genTime moved later, because
#     DER removes trailing zeros, so a whole-second genTime says nothing about the clock (second review, reproduced in exp/r13).
#  2. The SignerInfo signature algorithm must match its digest algorithm: SHA-2 RSA and ECDSA by hash. rsaEncryption pairs with
#     any allowed digest. RSA-PSS and Ed25519 are outside the 0.1 profile: OpenSSL 3.0.13 cannot verify an RSA-PSS token with
#     ts -verify and cannot produce an Ed25519 one, so no vector exercises them (neg_s2v5 R13-T4, T5). pss_hashes stays for later.
#  3. The timestamp policy has the shape of binding 10.2: {policy_id, version, entries}, each entry with base64 DER
#     signer_certificate and trust_anchors, policy_oid, floor_ns, absent_accuracy_ns, compromised_at (time or null, never
#     compared with genTime in 0.1). Integers are 0 to 2^53-1, so every JSON reader keeps them exact.
#  5. A policy with no entries passes no candidate file to OpenSSL, which refuses an empty one (found by corpus vector V13-T03).
#  4. Results name the policy_id, version, signer certificate digest and policy OID only when an entry was selected.
# Round 10 header follows.
# S2 v4, round 10 (GPT's attacks on s2v3, Claude's independent re-verification, Codex second opinion pending).
#  1. A DER child may not extend past its parent (GPT Q). SignedData version must be 3, SignerInfo version must match
#     its sid form, and digestAlgorithms must list the SignerInfo digest (GPT U).
#  2. The timestamp policy is validated as a whole: exact integer types (booleans refused, GPT L and T), required string
#     fields, readable files, a dotted OID, no unknown keys. Any defect is CONTEXT_INVALID, never an exception (GPT M N O P).
#  3. The graph never crashes on a malformed artifact (GPT R), and the input count is checked before any hashing, so the
#     total work of the existence step is bounded, separately from the propagation budget.
# Round 9 header follows.
# S2 v3: RFC 3161 verification and existence graph, round 9 (after GPT's and Gemini's reviews of s2v2).
# Changes from s2v2.py:
#  1. Strict DER: minimal lengths, minimal INTEGERs, DER BOOLEANs, X.690 OID decoding with multi-byte first
#     subidentifier (GPT's 2.48 vs 2.49.0 policy substitution), calendar-checked genTime, no leap second.
#  2. Times in integer nanoseconds, matching RFC 3339 times with up to nine fraction digits in C v7.
#  3. genTime resolution is added to the bound: a genTime in whole seconds means the token was made before gen + 1 s.
#  4. TSTInfo extensions: any critical extension is unrecognized here and invalidates the token.
#  5. SignerInfo algorithms checked against an allow list (no SHA-1 or MD5 digests or signatures).
#  6. Timestamp policy validated first: duplicate (signer, policy OID) entries that differ give CONTEXT_CONFLICT
#     for tokens that need them, identical duplicates count once, negative floors are CONTEXT_INVALID.
#  7. OpenSSL runs with an empty default certificate directory and file, so only the entry's CA anchors the chain.
#  8. Graph: deterministic choice among equal bounds (upper, hops, anchor key, parent digest), parent pointers
#     instead of stored paths, and a resource limit that keeps direct bounds and marks inherited ones unresolved.
import hashlib, json, re, subprocess, tempfile, os, heapq, calendar, datetime, base64

OID_SIGNED_DATA = '1.2.840.113549.1.7.2'
OID_TSTINFO = '1.2.840.113549.1.9.16.1.4'
OID_SHA256 = '2.16.840.1.101.3.4.2.1'
DIGESTS_OK = {'2.16.840.1.101.3.4.2.1', '2.16.840.1.101.3.4.2.2', '2.16.840.1.101.3.4.2.3'}   # SHA-256, 384, 512
SIGS_OK = {'1.2.840.113549.1.1.1', '1.2.840.113549.1.1.10', '1.2.840.113549.1.1.11', '1.2.840.113549.1.1.12', '1.2.840.113549.1.1.13',
           '1.2.840.10045.4.3.2', '1.2.840.10045.4.3.3', '1.2.840.10045.4.3.4', '1.3.101.112'}  # RSA, PSS, RSA-SHA2, ECDSA-SHA2, Ed25519
COMMIT = re.compile(r'sha256:[0-9a-f]{64}')
NS = 1_000_000_000
MAX_ACCURACY_SECONDS = 2**31 - 1
MAX_JSON_INT = 2**53 - 1
OID_RSA, OID_PSS, OID_MGF1, OID_ED25519 = '1.2.840.113549.1.1.1', '1.2.840.113549.1.1.10', '1.2.840.113549.1.1.8', '1.3.101.112'
SHA = {'2.16.840.1.101.3.4.2.1': 256, '2.16.840.1.101.3.4.2.2': 384, '2.16.840.1.101.3.4.2.3': 512}
SIG_HASH = {'1.2.840.113549.1.1.11': 256, '1.2.840.113549.1.1.12': 384, '1.2.840.113549.1.1.13': 512,
            '1.2.840.10045.4.3.2': 256, '1.2.840.10045.4.3.3': 384, '1.2.840.10045.4.3.4': 512}
RFC3339 = re.compile(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z', re.ASCII)

class DerError(Exception): pass
class ResourceLimit(Exception): pass

def tlv(b, i, limit=None):
    limit = len(b) if limit is None else limit
    if i + 2 > limit: raise DerError('truncated')
    tag = b[i]
    if tag & 0x1f == 0x1f: raise DerError('high tag number')
    n = b[i + 1]; j = i + 2
    if n == 0x80: raise DerError('indefinite length')
    if n & 0x80:
        k = n & 0x7f
        if k > 4 or j + k > limit or b[j] == 0: raise DerError('length encoding')
        n = int.from_bytes(b[j:j + k], 'big'); j += k
        if n < 128: raise DerError('non-minimal length')
    if j + n > limit: raise DerError('value extends past its container')
    return tag, j, j + n

def elements(b, start, end):
    """like children, with each element's whole encoding: (tag, tlv_bytes)."""
    out, i = [], start
    while i < end:
        t, s, e = tlv(b, i, end); out.append((t, b[i:e])); i = e
    return out

def children(b, start, end):
    out, i = [], start
    while i < end:
        t, s, e = tlv(b, i, end); out.append((t, s, e)); i = e
    return out

def der_int(v):
    if not v: raise DerError('empty integer')
    if len(v) > 1 and ((v[0] == 0 and v[1] < 0x80) or (v[0] == 0xff and v[1] >= 0x80)): raise DerError('non-minimal integer')
    return int.from_bytes(v, 'big', signed=True)

def der_bool(v):
    if v not in (b'\x00', b'\xff'): raise DerError('DER boolean')
    return v == b'\xff'

def der_oid(v):
    """X.690 8.19: base-128 subidentifiers, the first one combining the first two arcs, any length."""
    if not v: raise _diag('S2V5-094-OID-EMPTY', DerError('empty oid'))
    subs, n, fresh = [], 0, True
    for c in v:
        if fresh and c == 0x80: raise DerError('non-minimal oid subidentifier')
        n = (n << 7) | (c & 0x7f); fresh = False
        if not c & 0x80: subs.append(n); n = 0; fresh = True
    if not fresh: raise DerError('unterminated oid')
    first = subs.pop(0); a = 0 if first < 40 else 1 if first < 80 else 2
    return '.'.join(map(str, [a, first - 40 * a, *subs]))

def gen_time_ns(v):
    """GeneralizedTime as RFC 3161 2.4.2 requires: YYYYMMDDhhmmss[.s+]Z, no trailing zero in the fraction.
    Returns (time_ns, resolution_ns). A fraction finer than a nanosecond rounds up."""
    m = re.fullmatch(rb'(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.(\d*[1-9]))?Z', v)
    if not m: raise DerError('genTime form')
    Y, M, D, h, mi, s = (int(x) for x in m.groups()[:6])
    try: datetime.datetime(Y, M, D, h, mi, s)   # rejects 31 February, month 13, second 60
    except ValueError as x: raise DerError(f'genTime calendar: {x}')
    base = calendar.timegm((Y, M, D, h, mi, s, 0, 0, 0)) * NS
    frac = (m.group(7) or b'').decode()
    if not frac: return base, NS
    if len(frac) <= 9: return base + int(frac.ljust(9, '0')), 10 ** (9 - len(frac))
    return base + int(frac[:9]) + 1, 1

def parse_accuracy(b, s, e):
    """RFC 3161 2.4.2 Accuracy. Missing components are zero. millis and micros 1..999. Returns nanoseconds."""
    secs = ms = mic = 0; seen = []
    for t, cs, ce in children(b, s, e):
        if t == 0x02 and not seen: secs = der_int(b[cs:ce]); seen.append('s')
        elif t == 0x80 and 'm' not in seen and 'u' not in seen: ms = der_int(b[cs:ce]); seen.append('m')
        elif t == 0x81 and 'u' not in seen: mic = der_int(b[cs:ce]); seen.append('u')
        else: raise DerError('accuracy component order or tag')
    if not 0 <= secs <= MAX_ACCURACY_SECONDS or ('m' in seen and not 1 <= ms <= 999) or ('u' in seen and not 1 <= mic <= 999): raise DerError('accuracy range')
    return secs * NS + ms * 1_000_000 + mic * 1000

def parse_extensions(b, s, e):
    for t, xs, xe in children(b, s, e):
        if t != 0x30: raise DerError('extension')
        f = children(b, xs, xe)
        if len(f) == 3 and f[0][0] == 0x06 and f[1][0] == 0x01 and f[2][0] == 0x04:
            if not der_bool(b[f[1][1]:f[1][2]]): raise DerError('DER: critical FALSE must be omitted')
            raise DerError('unrecognized critical extension ' + der_oid(b[f[0][1]:f[0][2]]))
        if not (len(f) == 2 and f[0][0] == 0x06 and f[1][0] == 0x04): raise DerError('extension fields')

def parse_tstinfo(b):
    t, s, e = tlv(b, 0)
    if t != 0x30 or e != len(b): raise DerError('TSTInfo outer')
    c = children(b, s, e)
    if len(c) < 5 or [x[0] for x in c[:5]] != [0x02, 0x06, 0x30, 0x02, 0x18]: raise DerError('TSTInfo fields')
    if der_int(b[c[0][1]:c[0][2]]) != 1: raise DerError('TSTInfo version')
    der_int(b[c[3][1]:c[3][2]])
    mi = children(b, c[2][1], c[2][2])
    if len(mi) != 2 or mi[0][0] != 0x30 or mi[1][0] != 0x04: raise DerError('messageImprint')
    alg = children(b, mi[0][1], mi[0][2])
    if not alg or alg[0][0] != 0x06: raise DerError('hash algorithm')
    params_ok = len(alg) == 1 or (len(alg) == 2 and alg[1][0] == 0x05 and alg[1][1] == alg[1][2])
    gen, res = gen_time_ns(b[c[4][1]:c[4][2]])
    gt = b[c[4][1]:c[4][2]]
    # Exact whole second and whether a fraction exists, for validity. gen_ns rounds a fraction finer than a nanosecond up, which is
    # right for the upper bound but would turn 03:59:59.9999999995 into the whole second 04:00:00 (round 14i, run A5).
    gen_sec = calendar.timegm(tuple(int(gt[i:i + n]) for i, n in ((0, 4), (4, 2), (6, 2), (8, 2), (10, 2), (12, 2))) + (0, 0, 0))
    out = {'policy': der_oid(b[c[1][1]:c[1][2]]), 'hash_alg': der_oid(b[alg[0][1]:alg[0][2]]), 'hash_params_ok': params_ok,
           'imprint': b[mi[1][1]:mi[1][2]].hex(), 'gen_ns': gen, 'resolution_ns': res, 'accuracy_ns': None,
           'gen_sec': gen_sec, 'gen_has_fraction': gt[14:15] == b'.'}
    rest = c[5:]
    if rest and rest[0][0] == 0x30: out['accuracy_ns'] = parse_accuracy(b, rest[0][1], rest[0][2]); rest = rest[1:]
    order = [0x01, 0x02, 0xa0, 0xa1]; k = 0
    for t, fs, fe in rest:   # ordering, nonce, tsa, extensions, in that order, each at most once
        while k < len(order) and order[k] != t: k += 1
        if k == len(order): raise DerError('TSTInfo trailing fields')
        if t == 0x01:
            if not der_bool(b[fs:fe]): raise DerError('DER: ordering FALSE must be omitted')
        elif t == 0x02: der_int(b[fs:fe])
        elif t == 0xa1: parse_extensions(b, fs, fe)
        elif t == 0xa0:   # tsa [0] GeneralName, a CHOICE, so explicitly tagged: exactly one GeneralName inside (round 14h)
            g = children(b, fs, fe)
            if len(g) != 1 or not (0x80 <= g[0][0] <= 0x88 or 0xa0 <= g[0][0] <= 0xa8): raise DerError('tsa is not one GeneralName')
            out['tsa'] = b[fs:fe]
        k += 1
    return out

CONSTRUCTED_STRINGS = {0x23, 0x24, 0x2c, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e}
def der_strict(b, s, e, is_set=False, skip=frozenset(), sets=frozenset()):
    """X.690 DER over the elements in b[s:e]: definite minimal lengths (tlv), primitive encoding of string types, minimal INTEGERs,
    booleans 00 or FF, NULL with no content, valid object identifiers, and SET OF elements in ascending order of their encodings
    (X.690 11.6). skip holds element offsets whose contents are not walked (the certificate set), sets holds offsets of IMPLICIT
    SET OF elements (signed and unsigned attributes). Used on the whole token and on TSTInfo (draft 8 round 14e)."""
    prev = None; k = s
    while k < e:
        t, cs, ce = tlv(b, k, e)
        if is_set and prev is not None:
            a_, b_ = b[prev[0]:prev[1]], b[k:ce]; n = max(len(a_), len(b_))
            if a_.ljust(n, b'\0') > b_.ljust(n, b'\0'): raise DerError('SET OF elements not in DER order')
        if t in CONSTRUCTED_STRINGS: raise DerError('constructed string encoding')
        if t == 0x01 and b[cs:ce] not in (b'\x00', b'\xff'): raise DerError('BOOLEAN must be 00 or FF')
        if t == 0x05 and ce != cs: raise DerError('NULL with content')
        if t == 0x02:
            v = b[cs:ce]
            if not v or (len(v) > 1 and ((v[0] == 0 and v[1] < 0x80) or (v[0] == 0xff and v[1] >= 0x80))): raise DerError('non-minimal INTEGER')
        if t == 0x06: der_oid(b[cs:ce])
        if t == 0x03:   # X.690 11.2.1: unused bits 0 to 7, none when empty, and those bits zero
            v = b[cs:ce]
            if not v or v[0] > 7 or (len(v) == 1 and v[0] != 0) or (len(v) > 1 and v[-1] & ((1 << v[0]) - 1)): raise DerError('BIT STRING unused bits')
        if t == 0x17 and not re.fullmatch(rb'[0-9]{12}Z', b[cs:ce]): raise DerError('UTCTime not in DER form')   # X.690 11.8
        if t == 0x18 and not re.fullmatch(rb'[0-9]{14}(\.[0-9]*[1-9])?Z', b[cs:ce]): raise DerError('GeneralizedTime not in DER form')   # X.690 11.7
        if t in (0x17, 0x18):   # a real calendar time everywhere in the token, not only genTime (round 14h, review 2)
            v = b[cs:ce].decode('ascii')
            y = int(v[:4]) if t == 0x18 else (1900 if int(v[:2]) >= 50 else 2000) + int(v[:2])   # RFC 5280 4.1.2.5.1 for UTCTime
            m_, d_, hh, mm, ss = (int(v[i:i + 2]) for i in ((4, 6, 8, 10, 12) if t == 0x18 else (2, 4, 6, 8, 10)))
            if not (1 <= m_ <= 12 and 1 <= d_ <= calendar.monthrange(y, m_)[1] and hh <= 23 and mm <= 59 and ss <= 59):
                raise DerError('UTCTime or GeneralizedTime is not a real calendar time')
        if t & 0x20 and k not in skip: der_strict(b, cs, ce, is_set=(t == 0x31 or k in sets), skip=skip, sets=sets)
        prev = (k, ce); k = ce
def offsets(b, start, end):
    """[(tag, element start, content start, content end)] of the elements in b[start:end]."""
    out = []; k = start
    while k < end:
        t, cs, ce = tlv(b, k, end); out.append((t, k, cs, ce)); k = ce
    return out
def parse_token_envelope(b):
    """ContentInfo { id-signedData, SignedData { version, digestAlgorithms, encapContentInfo { id-ct-TSTInfo, eContent },
    [0] certificates, [1] crls, signerInfos } }, with exactly one SignerInfo."""
    t, s, e = tlv(b, 0)
    if t != 0x30 or e != len(b): raise DerError('ContentInfo outer')
    ci = children(b, s, e)
    if len(ci) != 2 or ci[0][0] != 0x06 or ci[1][0] != 0xa0: raise DerError('ContentInfo fields')
    if der_oid(b[ci[0][1]:ci[0][2]]) != OID_SIGNED_DATA: raise DerError('not signedData')
    sd = children(b, ci[1][1], ci[1][2])
    if len(sd) != 1 or sd[0][0] != 0x30: raise DerError('SignedData wrapper')
    f = children(b, sd[0][1], sd[0][2])
    if len(f) < 4 or f[0][0] != 0x02 or f[1][0] != 0x31 or f[2][0] != 0x30 or f[-1][0] != 0x31: raise DerError('SignedData fields')
    if der_int(b[f[0][1]:f[0][2]]) != 3: raise DerError('SignedData version must be 3 for id-ct-TSTInfo (RFC 5652 5.1)')
    listed = set()
    for t, s_, e_ in children(b, f[1][1], f[1][2]):
        if t != 0x30: raise DerError('digestAlgorithms entry')
        a_ = children(b, s_, e_)
        if not a_ or a_[0][0] != 0x06: raise DerError('digestAlgorithms OID')
        if not (len(a_) == 1 or (len(a_) == 2 and a_[1][0] == 0x05 and a_[1][1] == a_[1][2])): raise DerError('digestAlgorithms entry parameters must be absent or NULL (RFC 5754 section 2, round 14h C10)')
        listed.add(der_oid(b[a_[0][1]:a_[0][2]]))   # membership is by object identifier alone
    opt = [x[0] for x in f[3:-1]]   # certificates [0] then crls [1], each at most once (RFC 5652 5.1, round 14h B2 item 14)
    if any(x not in (0xa0, 0xa1) for x in opt) or opt != sorted(set(opt)): raise DerError('SignedData optional fields')
    enc = children(b, f[2][1], f[2][2])
    if len(enc) != 2 or enc[0][0] != 0x06 or enc[1][0] != 0xa0: raise DerError('encapContentInfo')
    oc = children(b, enc[1][1], enc[1][2])
    if len(oc) != 1 or oc[0][0] != 0x04: raise DerError('eContent')
    sis = children(b, f[-1][1], f[-1][2])
    if len(sis) != 1 or sis[0][0] != 0x30: raise DerError('exactly one SignerInfo')
    si = children(b, sis[0][1], sis[0][2])
    # SignerInfo: version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature, [1] unsignedAttrs
    if len(si) < 6 or si[0][0] != 0x02 or si[2][0] != 0x30: raise DerError('SignerInfo fields')
    siv = der_int(b[si[0][1]:si[0][2]])
    if not ((siv == 1 and si[1][0] == 0x30) or (siv == 3 and si[1][0] == 0x80)): raise DerError('SignerInfo version does not match its sid (RFC 5652 5.3)')
    k = 3
    if si[k][0] != 0xa0: raise DerError('signed attributes required for id-ct-TSTInfo')
    k += 1
    if si[k][0] != 0x30 or si[k + 1][0] != 0x04: raise DerError('SignerInfo signature fields')
    dg = children(b, si[2][1], si[2][2]); sg = children(b, si[k][1], si[k][2])
    if not dg or dg[0][0] != 0x06 or not sg or sg[0][0] != 0x06: raise DerError('SignerInfo algorithm identifiers must begin with an OBJECT IDENTIFIER')
    if len(si) > k + 3 or (len(si) == k + 3 and si[k + 2][0] != 0xa1): raise DerError('SignerInfo fields after the signature: only unsigned attributes [1]')
    if der_oid(b[dg[0][1]:dg[0][2]]) not in listed: raise DerError('SignerInfo digest algorithm missing from digestAlgorithms')
    if not (len(dg) == 1 or (len(dg) == 2 and dg[1][0] == 0x05 and dg[1][1] == dg[1][2])): raise DerError('SignerInfo digest algorithm parameters must be absent or NULL (RFC 5754 section 2)')
    t_, ts_, te_ = tlv(b, oc[0][1], oc[0][2]); der_strict(b, oc[0][1], oc[0][2])   # TSTInfo must be DER in full (RFC 3161 2.4.2)
    # Step 1 (draft 8 round 14e): the whole token is DER, except the order of the certificate set, which is not signed. Every
    # embedded certificate must itself be DER: it must parse as an X.509 certificate and re-encode to the same bytes.
    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives.serialization import Encoding as _Enc
    sdo = offsets(b, sd[0][1], sd[0][2]); skip, sets, certs = set(), set(), []
    for tg, st, cs_, ce_ in sdo:
        if tg == 0xa0:
            skip.add(st)
            for t2, s2, c2, e2 in offsets(b, cs_, ce_):
                c = b[s2:e2]
                try: ok = _x509.load_der_x509_certificate(c).public_bytes(_Enc.DER) == c
                except Exception: ok = False
                if not ok: raise _diag('S2V5-268-EMBEDDED-CERT-NOT-X509', DerError('embedded certificate is not a DER X.509 certificate'))
                certs.append(c)
    for tg, st, cs_, ce_ in offsets(b, f[-1][1], f[-1][2]):
        for t3, s3, c3, e3 in offsets(b, cs_, ce_):
            if t3 in (0xa0, 0xa1): sets.add(s3)
    der_strict(b, 0, len(b), skip=frozenset(skip), sets=frozenset(sets))
    # The one DEFAULT field outside TSTInfo and the certificates: ESSCertIDv2.hashAlgorithm DEFAULT sha256 (RFC 5035). DER omits it.
    sa_ = b[si[3][1]:si[3][2]]; ess_hash_bad = False
    for t9, st9, cs9, ce9 in offsets(sa_, 0, len(sa_)):
        a9 = offsets(sa_, cs9, ce9)
        if der_oid(sa_[a9[0][2]:a9[0][3]]) != '1.2.840.113549.1.9.16.2.47': continue
        val9 = offsets(sa_, a9[1][2], a9[1][3])[0]; seq9 = offsets(sa_, val9[2], val9[3])[0]
        for idt in offsets(sa_, seq9[2], seq9[3]):
            fl9 = offsets(sa_, idt[2], idt[3])
            if fl9 and fl9[0][0] == 0x30:
                alg9 = offsets(sa_, fl9[0][2], fl9[0][3]); h9 = der_oid(sa_[alg9[0][2]:alg9[0][3]])
                # The DEFAULT value is id-sha256 with parameters absent. {id-sha256, NULL} is a different value and stays (round 14f).
                if h9 == '2.16.840.1.101.3.4.2.1' and len(alg9) == 1: raise DerError('ESSCertIDv2 writes its DEFAULT hash algorithm')
                # Allowed hashes are a step 6 check, after the entry is chosen (10.1 step 1, last sentence). Implementer 3 found the
                # reference refusing here, at step 1, so its results named no entry (round 14h, V14-H02).
                if h9 not in ('2.16.840.1.101.3.4.2.1', '2.16.840.1.101.3.4.2.2', '2.16.840.1.101.3.4.2.3') or not (len(alg9) == 1 or (len(alg9) == 2 and sa_[alg9[1][1]:alg9[1][3]] == b'\x05\x00')):
                    ess_hash_bad = True
    types9 = [der_oid(sa_[offsets(sa_, c9, e9)[0][2]:offsets(sa_, c9, e9)[0][3]]) for t9, st9, c9, e9 in offsets(sa_, 0, len(sa_))]
    if len(types9) != len(set(types9)): raise DerError('an attribute type appears more than once in the signed attributes')
    # Step 1 checks the reference used to leave to later steps or to OpenSSL (round 14h, runs B2 and C). They must fail at step 1, before
    # signer discovery, so a token with no candidate signer is still TIME_EVIDENCE_INVALID.
    SINGLE = {'1.2.840.113549.1.9.3', '1.2.840.113549.1.9.4', '1.2.840.113549.1.9.5', '1.2.840.113549.1.9.16.2.12', '1.2.840.113549.1.9.16.2.47'}
    for t9, st9, c9, e9 in offsets(sa_, 0, len(sa_)):
        a9 = offsets(sa_, c9, e9)
        if der_oid(sa_[a9[0][2]:a9[0][3]]) in SINGLE and len(offsets(sa_, a9[1][2], a9[1][3])) != 1:
            raise DerError('content-type, message-digest, signing-time and the signing certificate attributes have exactly one value (RFC 5652 section 11, RFC 5035 section 5.4)')
    if any(x[0] == 0xa1 and x[1] == x[2] for x in si[k + 2:]): raise DerError('unsigned attributes present and empty (RFC 5652 section 5.3, SIZE 1..MAX)')
    if der_oid(b[sg[0][1]:sg[0][2]]).startswith('1.2.840.10045.4.3.'):
        sv = b[si[k + 1][1]:si[k + 1][2]]
        try:
            t8, s8, e8 = tlv(sv, 0)
            ints = children(sv, s8, e8) if t8 == 0x30 else []
            ok8 = t8 == 0x30 and e8 == len(sv) and len(ints) == 2 and all(x[0] == 0x02 for x in ints)
            if ok8: der_strict(sv, 0, len(sv)); [der_int(sv[x[1]:x[2]]) for x in ints]
        except DerError: ok8 = False
        if not ok8: raise DerError('ECDSA signature value is not a DER ECDSA-Sig-Value with nothing after it')
    tst_ = b[oc[0][1]:oc[0][2]]; tc_ = children(tst_, *tlv(tst_, 0)[1:])
    if len(tc_) > 5 and tc_[5][0] == 0x30:   # Accuracy: millis [0] and micros [1] are IMPLICIT INTEGERs, minimal at step 1
        for t7, s7, e7 in children(tst_, tc_[5][1], tc_[5][2]):
            if t7 in (0x80, 0x81): der_int(tst_[s7:e7])
    return {'ess_hash_bad': ess_hash_bad, 'certs': certs, 'sid': (siv, b[si[1][1]:si[1][2]]), 'signed_attrs': b[si[3][1]:si[3][2]], 'signature_range': (si[k + 1][1], si[k + 1][2]),
            'econtent_type': der_oid(b[enc[0][1]:enc[0][2]]), 'tstinfo': b[oc[0][1]:oc[0][2]],
            'digest_alg': der_oid(b[dg[0][1]:dg[0][2]]), 'sig_alg': der_oid(b[sg[0][1]:sg[0][2]]),
            'sig_params': [(t_, b[s_:e_]) for t_, s_, e_ in sg[1:]]}

def alg_hash(b):
    """AlgorithmIdentifier of a SHA-2 hash with absent or NULL parameters: returns 256, 384, 512, or raises."""
    t, s, e = tlv(b, 0)
    if t != 0x30 or e != len(b): raise DerError('hash AlgorithmIdentifier')
    f = children(b, s, e)
    if not f or f[0][0] != 0x06 or not (len(f) == 1 or (len(f) == 2 and f[1][0] == 0x05 and f[1][1] == f[1][2])): raise DerError('hash AlgorithmIdentifier fields')
    h = SHA.get(der_oid(b[f[0][1]:f[0][2]]))
    if h is None: raise DerError('hash not SHA-2')
    return h

def pss_hashes(params):
    """RSASSA-PSS-params (RFC 4055): hashAlgorithm [0] and maskGenAlgorithm [1] MGF1 must be present, since their defaults
    are SHA-1. Returns (hash, mgf1 hash). trailerField, when present, must be 1."""
    if len(params) != 1 or params[0][0] != 0x30: raise DerError('PSS parameters')
    b = params[0][1]; f = children(b, 0, len(b))
    tags = [x[0] for x in f]
    if tags != sorted(set(tags)) or not set(tags) <= {0xa0, 0xa1, 0xa2, 0xa3}: raise DerError('PSS parameter order')
    inner = {}
    for t, s, e in f:   # each [n] is EXPLICIT: its content is exactly one element
        el = elements(b, s, e)
        if len(el) != 1: raise DerError('PSS explicit tag content')
        inner[t] = el[0][1]
    if 0xa0 not in inner or 0xa1 not in inner: raise DerError('PSS without explicit SHA-2 hash and MGF1 (defaults are SHA-1)')
    h = alg_hash(inner[0xa0])
    mg = inner[0xa1]; t, s, e = tlv(mg, 0)
    m = elements(mg, s, e)
    if t != 0x30 or e != len(mg) or len(m) != 2 or m[0][0] != 0x06: raise DerError('PSS mask generation algorithm')
    _, os_, oe_ = tlv(m[0][1], 0)
    if der_oid(m[0][1][os_:oe_]) != OID_MGF1: raise DerError('PSS mask generation is not MGF1')
    mh = alg_hash(m[1][1])
    for tag in (0xa2, 0xa3):
        if tag in inner:
            t2, s2, e2 = tlv(inner[tag], 0)
            if t2 != 0x02: raise DerError('PSS integer')
            v = der_int(inner[tag][s2:e2])
            if v < 0 or (tag == 0xa3 and v != 1): raise DerError('PSS salt or trailer')
    return h, mh

def algorithm_problem(env):
    """None when the SignerInfo digest and signature algorithms are allowed and paired, else the reason."""
    dh = SHA.get(env['digest_alg'])
    if dh is None: return f"digest algorithm {env['digest_alg']} not allowed"
    sa, prm = env['sig_alg'], env['sig_params']
    if sa == OID_RSA: return None if not prm or (len(prm) == 1 and prm[0][0] == 0x05 and prm[0][1] == b'') else 'rsaEncryption parameters'
    if sa in SIG_HASH:
        if sa.startswith('1.2.840.10045') and prm: return 'ECDSA parameters must be absent'
        if sa.startswith('1.2.840.113549') and prm and not (len(prm) == 1 and prm[0][0] == 0x05 and prm[0][1] == b''): return 'RSA parameters'
        return None if SIG_HASH[sa] == dh else f'signature hash SHA-{SIG_HASH[sa]} differs from digest SHA-{dh}'
    if sa in (OID_PSS, OID_ED25519): return f'signature algorithm {sa} is not in the 0.1 profile'
    return f'signature algorithm {sa} not allowed'

def der_cert(b64):
    """strict base64 (RFC 4648, padded, canonical) of one DER certificate that OpenSSL reads and re-encodes to the same bytes."""
    if not isinstance(b64, str) or not b64 or not re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', b64, re.ASCII): raise _diag('S2V5-371-CERT-NOT-BASE64', ValueError('certificate is not base64'))
    raw = base64.b64decode(b64, validate=True)
    if base64.b64encode(raw).decode() != b64: raise ValueError('certificate base64 is not canonical')
    out = subprocess.run(['openssl', 'x509', '-inform', 'DER', '-outform', 'DER'], input=raw, capture_output=True).stdout
    if out != raw: raise ValueError('certificate is not one DER certificate')
    return raw

def pem(raw): return b'-----BEGIN CERTIFICATE-----\n' + b'\n'.join(base64.b64encode(raw)[i:i + 64] for i in range(0, len(base64.b64encode(raw)), 64)) + b'\n-----END CERTIFICATE-----\n'

def ok_time(t):
    m = RFC3339.fullmatch(t) if isinstance(t, str) else None
    if not m: return False
    try: datetime.datetime(*(int(x) for x in m.groups()[:6])); return True
    except ValueError: return False

ENTRY_KEYS = {'signer_certificate', 'trust_anchors', 'policy_oid', 'floor_ns', 'absent_accuracy_ns', 'compromised_at'}
def nonneg_int(x): return type(x) is int and 0 <= x <= MAX_JSON_INT   # bool is an int subclass in Python and is refused
def time_ns(t):
    """section 4 time to integer nanoseconds since 1970 (None stays None). Assumes ok_time(t)."""
    if t is None: return None
    import calendar
    g = RFC3339.fullmatch(t).groups()
    return calendar.timegm(tuple(int(x) for x in g[:6]) + (0, 0, 0)) * NS + int((g[6] or '').ljust(9, '0'))

def validate_policy(policy):
    """binding 10.2. Returns ({(signer_sha256, policy_oid): (entry, index) or 'CONFLICT'}, policy_id, version), or raises
    ValueError, which the caller reports as CONTEXT_INVALID."""
    if not isinstance(policy, dict) or set(policy) != {'policy_id', 'version', 'entries'}: raise _diag('S2V5-398-POLICY-KEYS', ValueError('policy keys must be policy_id, version, entries'))
    if not isinstance(policy['policy_id'], str) or not policy['policy_id'] or not isinstance(policy['version'], str) or not policy['version']: raise ValueError('policy_id and version must be non-empty strings')
    if not isinstance(policy['entries'], list): raise ValueError('entries must be a list')
    groups = {}
    for n, a in enumerate(policy['entries']):
        if not isinstance(a, dict) or set(a) != ENTRY_KEYS: raise ValueError('entry keys must be exactly ' + ', '.join(sorted(ENTRY_KEYS)))
        signer = der_cert(a['signer_certificate'])
        if not isinstance(a['trust_anchors'], list) or not a['trust_anchors']: raise ValueError('trust_anchors must be a non-empty list')
        anchors = tuple(sorted(set(der_cert(x) for x in a['trust_anchors'])))   # a set of anchors, duplicates count once (10.2, round 14h B2)
        if not isinstance(a['policy_oid'], str) or not re.fullmatch(r'[0-2](\.(0|[1-9][0-9]*))+', a['policy_oid'], re.ASCII): raise ValueError('policy_oid must be a dotted OID')
        if a['policy_oid'][0] in '01' and int(a['policy_oid'].split('.')[1]) >= 40: raise ValueError('policy_oid second arc must be below 40 when the first is 0 or 1 (X.660)')
        if not nonneg_int(a['floor_ns']): raise ValueError('floor_ns must be an integer from 0 to 2^53-1')
        if a['absent_accuracy_ns'] is not None and not nonneg_int(a['absent_accuracy_ns']): raise ValueError('absent_accuracy_ns must be null or an integer from 0 to 2^53-1')
        if a['compromised_at'] is not None and not ok_time(a['compromised_at']): raise _diag('S2V5-411-COMPROMISED-AT', ValueError('compromised_at must be null or an RFC 3339 time'))
        key = (hashlib.sha256(signer).hexdigest(), a['policy_oid'])
        facts = (anchors, a['floor_ns'], a['absent_accuracy_ns'], time_ns(a['compromised_at']))   # times compare as nanoseconds (section 4, builder B12)
        groups.setdefault(key, {}).setdefault(facts, ({'signer': signer, 'anchors': anchors, **a}, n))
    table = {k: (next(iter(v.values())) if len(v) == 1 else 'CONFLICT') for k, v in groups.items()}
    return table, policy['policy_id'], policy['version']

OID_SIGNING_CERT, OID_SIGNING_CERT_V2 = '1.2.840.113549.1.9.16.2.12', '1.2.840.113549.1.9.16.2.47'
HASH_BY_OID = {'2.16.840.1.101.3.4.2.1': 'sha256', '2.16.840.1.101.3.4.2.2': 'sha384', '2.16.840.1.101.3.4.2.3': 'sha512', '1.3.14.3.2.26': 'sha1'}
def tsa_names_signer(gn, cert_der):
    """10.1 step 4 (round 14h): a directoryName equal to the signer's subject, or a GeneralName equal to one of its subject
    alternative names, both by DER bytes."""
    from cryptography import x509 as _x509
    c = _x509.load_der_x509_certificate(cert_der)
    t, cs, ce = tlv(gn, 0)
    if t == 0xa4: return gn[cs:ce] == c.subject.public_bytes()
    try: san = c.extensions.get_extension_for_class(_x509.SubjectAlternativeName).value.public_bytes()
    except _x509.ExtensionNotFound: return False
    return any(san[st:e] == gn for tg, st, s2, e in offsets(san, *tlv(san, 0)[1:]))
def sid_matches(sid, cert_der):
    """does the SignerInfo identifier name this certificate: issuer and serial for version 1, subject key identifier for 3."""
    from cryptography import x509 as _x509
    c = _x509.load_der_x509_certificate(cert_der)
    ver, body = sid
    if ver == 3:
        try: return c.extensions.get_extension_for_class(_x509.SubjectKeyIdentifier).value.digest == body
        except _x509.ExtensionNotFound: return False
    parts = offsets(body, 0, len(body))
    if len(parts) != 2: return False
    return body[parts[0][1]:parts[0][3]] == c.issuer.public_bytes() and der_int(body[parts[1][2]:parts[1][3]]) == c.serial_number
def ess_first_id(signed_attrs):
    """(hash name, certHash) of the first certificate identifier in the signing certificate attribute, preferring version 2,
    or None when there is no such attribute."""
    found = {}
    for t, st, cs, ce in offsets(signed_attrs, 0, len(signed_attrs)):
        a = offsets(signed_attrs, cs, ce)
        oid = der_oid(signed_attrs[a[0][2]:a[0][3]])
        if oid not in (OID_SIGNING_CERT, OID_SIGNING_CERT_V2): continue
        val = offsets(signed_attrs, a[1][2], a[1][3])[0]                 # the single value in the SET
        certs_seq = offsets(signed_attrs, val[2], val[3])[0]              # certs SEQUENCE OF
        first = offsets(signed_attrs, certs_seq[2], certs_seq[3])[0]      # first ESSCertID(v2)
        f = offsets(signed_attrs, first[2], first[3])
        if oid == OID_SIGNING_CERT: found['v1'] = ('sha1', signed_attrs[f[0][2]:f[0][3]])
        else:
            alg = 'sha256'
            if f[0][0] == 0x30:                                           # hashAlgorithm present
                alg = HASH_BY_OID.get(der_oid(signed_attrs[offsets(signed_attrs, f[0][2], f[0][3])[0][2]:offsets(signed_attrs, f[0][2], f[0][3])[0][3]]), 'unknown'); f = f[1:]
            found['v2'] = (alg, signed_attrs[f[0][2]:f[0][3]])
    return found.get('v2') or found.get('v1')
def ess_ids(signed_attrs):
    """{'v1' or 'v2': (hash name, certHash, issuerSerial bytes or None)} for the first certificate identifier of each signing
    certificate attribute present (round 14f)."""
    out = {}
    for t, st, cs, ce in offsets(signed_attrs, 0, len(signed_attrs)):
        a = offsets(signed_attrs, cs, ce); oid = der_oid(signed_attrs[a[0][2]:a[0][3]])
        if oid not in (OID_SIGNING_CERT, OID_SIGNING_CERT_V2): continue
        val = offsets(signed_attrs, a[1][2], a[1][3])[0]; seq = offsets(signed_attrs, val[2], val[3])[0]
        first = offsets(signed_attrs, seq[2], seq[3])[0]; f = offsets(signed_attrs, first[2], first[3]); alg = 'sha1' if oid == OID_SIGNING_CERT else 'sha256'
        if oid == OID_SIGNING_CERT_V2 and f[0][0] == 0x30:
            ai = offsets(signed_attrs, f[0][2], f[0][3]); alg = HASH_BY_OID.get(der_oid(signed_attrs[ai[0][2]:ai[0][3]]), 'unknown'); f = f[1:]
        out['v2' if oid == OID_SIGNING_CERT_V2 else 'v1'] = (alg, signed_attrs[f[0][2]:f[0][3]], signed_attrs[f[1][2]:f[1][3]] if len(f) > 1 else None)
    return out
def ess_names(ident, cert_der):
    """does one certificate identifier name this certificate: its hash, and its issuerSerial when present (RFC 5035)."""
    from cryptography import x509 as _x509
    alg, h, iser = ident
    if alg not in ('sha1', 'sha256', 'sha384', 'sha512') or hashlib.new(alg, cert_der).digest() != h: return False
    if iser is None: return True
    c = _x509.load_der_x509_certificate(cert_der); parts = offsets(iser, 0, len(iser))
    if len(parts) != 2: return False
    names = offsets(iser, parts[0][2], parts[0][3])   # GeneralNames: one directoryName [4] holding the issuer Name
    return len(names) == 1 and names[0][0] == 0xa4 and iser[names[0][2]:names[0][3]] == c.issuer.public_bytes() and der_int(iser[parts[1][2]:parts[1][3]]) == c.serial_number
def for_openssl_ts(b, signer_der):
    """a copy of the token for OpenSSL's ts -verify: the certificate set removed and the SignerInfo identifier rewritten as version 1
    with the chosen signer's issuer and serial. Neither field is signed, so every signature is unchanged. Needed because ts -verify
    reads tokens through PKCS #7, which cannot read a version 3 (subject key identifier) SignerInfo, and because the signer is
    already chosen in step 3 (draft 8 round 14e)."""
    from cryptography import x509 as _x509
    c = _x509.load_der_x509_certificate(signer_der)
    def enc(tag, body):
        n = len(body); return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, 'big')) + body
    def int_der(v): return enc(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), 'big', signed=True))
    ias = enc(0x30, c.issuer.public_bytes() + int_der(c.serial_number))
    t, s_, e_ = tlv(b, 0); ci = offsets(b, s_, e_); sd = offsets(b, ci[1][2], ci[1][3])[0]
    parts = []
    for tg, st, cs, ce in offsets(b, sd[2], sd[3]):
        if tg == 0xa0: continue
        if tg == 0x31 and st == offsets(b, sd[2], sd[3])[-1][1]:          # signerInfos: rewrite the one SignerInfo
            si = offsets(b, cs, ce)[0]; f = offsets(b, si[2], si[3])
            body = int_der(1) + ias + b''.join(b[x[1]:x[3]] for x in f[2:])
            parts.append(enc(0x31, enc(0x30, body)))
        else: parts.append(b[st:ce])
    return enc(0x30, b[ci[0][1]:ci[0][3]] + enc(0xa0, enc(0x30, b''.join(parts))))
_NOTAFTER_INCLUSIVE = None
def openssl_notafter_inclusive():
    """does the installed openssl accept a certificate at its notAfter second? OpenSSL 3.0 refuses it and 4.1 accepts it, while
    RFC 5280 4.1.2.5 includes it. Learned once per process from a throwaway self-signed certificate (round 14h, run C C13)."""
    global _NOTAFTER_INCLUSIVE
    if _NOTAFTER_INCLUSIVE is not None: return _NOTAFTER_INCLUSIVE
    import datetime as _d
    from cryptography import x509 as X
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    k = ec.generate_private_key(ec.SECP256R1()); n = X.Name([X.NameAttribute(NameOID.COMMON_NAME, 'notAfter probe')])
    nb, na = _d.datetime(2000, 1, 1, tzinfo=_d.timezone.utc), _d.datetime(2000, 1, 2, tzinfo=_d.timezone.utc)
    c = (X.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1).not_valid_before(nb).not_valid_after(na)
         .add_extension(X.BasicConstraints(ca=True, path_length=None), critical=True).sign(k, hashes.SHA256()))
    with tempfile.TemporaryDirectory() as td:
        f = os.path.join(td, 'probe.pem'); open(f, 'wb').write(c.public_bytes(serialization.Encoding.PEM))
        empty = os.path.join(td, 'empty'); os.mkdir(empty); nofile = os.path.join(td, 'none.pem'); open(nofile, 'w').close()
        env = dict(os.environ, SSL_CERT_DIR=empty, SSL_CERT_FILE=nofile)
        def ok(t): return subprocess.run(['openssl', 'verify', '-CAfile', 'probe.pem', '-CApath', 'empty', '-attime', str(t), 'probe.pem'], capture_output=True, text=True, env=env, cwd=td).returncode == 0
        end = int(na.timestamp())
        if not ok(end - 1) or ok(end + 1): raise RuntimeError('openssl notAfter probe gave an impossible answer')
        _NOTAFTER_INCLUSIVE = ok(end)
    return _NOTAFTER_INCLUSIVE
def token_bound(tst_path, artifact_digest_hex, policy):
    """{'state', 'reason', 'upper_ns', 'detail'} for one RFC 3161 token over one artifact digest, under a binding 10.2 policy.
    detail names policy_id, version, signer certificate digest, policy OID and entry only once an entry was selected."""
    def res(state, reason=None, upper=None, **d): return {'state': state, 'reason': reason, 'upper_ns': upper, 'detail': d}
    try: table, pid, pver = validate_policy(policy)
    except Exception as x: return res('unresolved', 'CONTEXT_INVALID', why=str(x))
    used = {}   # provenance, set once a policy entry is selected and kept on every later failure, exceptions included (round 14h B2 item 19)
    try:
        raw = open(tst_path, 'rb').read()
        env = parse_token_envelope(raw)
        if env['econtent_type'] != OID_TSTINFO: return res('failed', 'TIME_EVIDENCE_INVALID', why='eContentType')
        prob = algorithm_problem(env)
        if prob: return res('failed', 'TIME_EVIDENCE_INVALID', why=f'SignerInfo algorithms: {prob}')
        with tempfile.TemporaryDirectory() as td:
            empty = os.path.join(td, 'empty'); os.mkdir(empty); nofile = os.path.join(td, 'none.pem'); open(nofile, 'w').close()
            osenv = dict(os.environ, SSL_CERT_DIR=empty, SSL_CERT_FILE=nofile)   # no default trust store, whatever the platform
            content = os.path.join(td, 'tstinfo.der')
            # Every OpenSSL command runs inside td with plain file names, because OpenSSL 4.1 splits some file arguments at a space,
            # so an absolute path such as a TMPDIR under "AEOESS - PROTOCOL" broke -untrusted (round 14h, run A3).
            open(os.path.join(td, 'token.tst'), 'wb').write(raw)
            B_ = os.path.basename
            # Step 3 (draft 8 round 14e): candidates are the embedded certificates and the policy's signer certificates whose
            # identifier matches the SignerInfo. Each is tried alone (-nointern), so OpenSSL cannot substitute another. When several
            # verify, as with a renewed certificate that keeps its key, the signing certificate attribute names the signer.
            pool = []
            for c in env['certs'] + [der_cert(a['signer_certificate']) for a in policy['entries']]:
                if c not in pool: pool.append(c)
            matching = [c for c in pool if sid_matches(env['sid'], c)]
            if not matching: return res('unresolved', 'TIME_EVIDENCE_TRUST_UNAVAILABLE', why='no candidate certificate matches the SignerInfo')
            verified = []
            for n, c in enumerate(matching):
                cf = os.path.join(td, f'cand{n}.pem'); open(cf, 'wb').write(pem(c))
                v = subprocess.run(['openssl', 'cms', '-verify', '-inform', 'DER', '-in', 'token.tst', '-noverify', '-nointern', '-certfile', B_(cf),
                                    '-binary', '-out', B_(content)], capture_output=True, text=True, env=osenv, cwd=td)
                if v.returncode == 0: verified.append(c)
            if not verified: return res('failed', 'TIME_EVIDENCE_INVALID', why='CMS signature')
            if len(verified) == 1: sder = verified[0]
            else:
                ess = ess_first_id(env['signed_attrs'])
                named = [c for c in verified if ess and ess[0] in ('sha1', 'sha256', 'sha384', 'sha512') and hashlib.new(ess[0], c).digest() == ess[1]]
                if len(named) != 1: return res('failed', 'TIME_EVIDENCE_INVALID', why='several certificates verify and the signing certificate attribute names none of them')
                sder = named[0]
                cf = os.path.join(td, 'chosen.pem'); open(cf, 'wb').write(pem(sder))
                subprocess.run(['openssl', 'cms', '-verify', '-inform', 'DER', '-in', 'token.tst', '-noverify', '-nointern', '-certfile', B_(cf),
                                '-binary', '-out', B_(content)], capture_output=True, text=True, env=osenv, cwd=td)
            signed = open(content, 'rb').read()
            if signed != env['tstinfo']: return res('failed', 'TIME_EVIDENCE_INVALID', why='signed content differs from parsed eContent')
            fp = hashlib.sha256(sder).hexdigest()
            ti = parse_tstinfo(signed)
            if ti.get('tsa') is not None and not tsa_names_signer(ti['tsa'], sder): return res('failed', 'TIME_EVIDENCE_INVALID', why='tsa does not name the signer (RFC 3161 section 2.4.2)')
            if ti['hash_alg'] != OID_SHA256 or not ti['hash_params_ok']: return res('failed', 'TIME_EVIDENCE_INVALID', why='imprint algorithm')
            if len(ti['imprint']) != 64: return res('failed', 'TIME_EVIDENCE_INVALID', why='SHA-256 imprint is not 32 bytes (draft 8, R-A C2)')
            if ti['imprint'] != artifact_digest_hex: return res('failed', 'TIME_EVIDENCE_UNBOUND')
            # Step 5: policy entry by authenticated signer and the token's policy OID.
            got = table.get((fp, ti['policy']))
            if got is None: return res('unresolved', 'TIME_EVIDENCE_TRUST_UNAVAILABLE', why='signer and policy not accepted')
            if got == 'CONFLICT': return res('unresolved', 'CONTEXT_CONFLICT', why='conflicting entries for this signer and policy')
            entry, index = got
            used = dict(policy_id=pid, version=pver, entry=index, signer=fp, policy=ti['policy'])
            ca = os.path.join(td, 'anchors.pem'); open(ca, 'wb').write(b''.join(pem(x) for x in entry['anchors']))
            # The chosen signer and the other embedded certificates (never another certificate that also verifies) go to OpenSSL as
            # untrusted certificates, with the token's own set removed, so OpenSSL validates exactly the signer chosen in step 3.
            # Step 6, checked here on the original token and again by OpenSSL: the first identifier of every signing certificate
            # attribute present names the signer, by hash and by issuerSerial when that is present (round 14f).
            if env['ess_hash_bad']: return res('failed', 'TIME_EVIDENCE_INVALID', why='ESSCertIDv2 hash outside SHA-256, SHA-384, SHA-512 with absent or NULL parameters', **used)
            ids = ess_ids(env['signed_attrs'])
            if not ids or not all(ess_names(i, sder) for i in ids.values()):
                return res('failed', 'TIME_EVIDENCE_INVALID', why='signing certificate attribute does not name the signer first', **used)
            from cryptography import x509 as _x509
            sc = _x509.load_der_x509_certificate(sder)
            def same_issuer_serial(c):
                x = _x509.load_der_x509_certificate(c); return x.issuer == sc.issuer and x.serial_number == sc.serial_number
            others = [c for c in env['certs'] if c not in verified and not same_issuer_serial(c)]
            unt = os.path.join(td, 'untrusted.pem'); open(unt, 'wb').write(b''.join(pem(x) for x in [sder] + others))
            bare = os.path.join(td, 'bare.tst'); open(bare, 'wb').write(for_openssl_ts(raw, sder))
            # Step 6: RFC 3161 checks at genTime against the entry's anchors only. OpenSSL checks validity and the timestamping
            # purpose on the signer even when the signer is itself one of the anchors (R13-T5 controls).
            # Validity at the genTime instant (RFC 5280 4.1.2.5 includes notBefore and notAfter). OpenSSL takes whole seconds and
            # always accepts the notBefore second. Whether it accepts the notAfter second depends on its version (3.0 refuses, 4.1
            # accepts), so the rule is learned once. Certificate times are whole seconds. With g the second at or below genTime
            # (round 14h C13 and round 14i):
            #   notAfter accepted, fraction above g: one run at g + 1 with every certificate whose notBefore is g + 1 removed from
            #     both pools, and a signer with that notBefore refused. Valid at g + 1 under that rule, with notBefore at most g,
            #     is exactly valid at genTime, and one run keeps one path.
            #   notAfter accepted, whole second: one run at g.
            #   notAfter refused, fraction above g: one run at g, exact under that rule.
            #   notAfter refused, whole second: a run at g, and when it fails a run at g - 1. A path that passes at g - 1 is valid
            #     at g. Refused although valid: a path where one certificate ends at g and another begins at g (CAPABILITY.md).
            g = ti['gen_sec']
            def ossl_at(at, anchors_file=ca, untrusted_file=unt):
                r = subprocess.run(['openssl', 'ts', '-verify', '-token_in', '-in', B_(bare), '-digest', artifact_digest_hex, '-CAfile', B_(anchors_file),
                                       '-CApath', B_(empty), '-untrusted', B_(untrusted_file), '-attime', str(at),
                                       '-policy_check', '-policy', '2.5.29.32.0',   # RFC 5280 6.1.1 inputs: any-policy, explicit policy not required (draft 8, GPT F2)
                                       '-partial_chain'],   # a path may end at any listed anchor, self-signed or not (10.2, step 6, round 14k)
                                      capture_output=True, text=True, env=osenv, cwd=td)
                trace = os.environ.get('AAR_STEP6_TRACE')   # research evidence only, never part of a result (round 14l)
                if trace:
                    try:
                        line = json.dumps({'attime': at, 'argv': [os.path.basename(a) if os.sep in a else a for a in r.args],
                                           'returncode': r.returncode, 'stdout': r.stdout, 'stderr': r.stderr}) + '\n'
                        with open(trace, 'a') as f: f.write(line)
                        STEP6_TRACE['written'] += 1; STEP6_TRACE['digest'].update(line.encode())   # the lines written, in order (round 14m, run A10)
                    except Exception: STEP6_TRACE['not_written'] += 1   # never changes a result (round 14l, run A9), but is counted (round 14m)
                return r
            def passed(r): return r.returncode == 0 and 'Verification: OK' in [l.strip() for l in r.stdout.splitlines()]   # exit 0 and the message as a whole line (round 14l)
            def begins_at(c, t): return int(_x509.load_der_x509_certificate(c).not_valid_before_utc.timestamp()) == t
            frac = ti['gen_has_fraction']   # a fraction in DER has a nonzero last digit, so its presence means genTime is above g
            if openssl_notafter_inclusive() and frac:
                if begins_at(sder, g + 1): return res('failed', 'TIME_EVIDENCE_INVALID', why='signer not yet valid at genTime', **used)
                ca1 = os.path.join(td, 'anchors-at.pem'); open(ca1, 'wb').write(b''.join(pem(x) for x in entry['anchors'] if not begins_at(x, g + 1)))
                unt1 = os.path.join(td, 'untrusted-at.pem'); open(unt1, 'wb').write(b''.join(pem(x) for x in [sder] + others if not begins_at(x, g + 1)))
                r = ossl_at(g + 1, ca1, unt1)
            else:
                r = ossl_at(g)
                if not openssl_notafter_inclusive() and not frac and not passed(r): r = ossl_at(g - 1)
            if not passed(r): return res('failed', 'TIME_EVIDENCE_INVALID', why='RFC 3161 verification', **used)
    except DerError as x: return res('failed', 'TIME_EVIDENCE_INVALID', why=str(x), **used)
    except Exception as x: return res('failed', 'TIME_EVIDENCE_INVALID', why=f'unexpected {type(x).__name__}: {x}', **used)
    if entry['compromised_at'] is not None:   # its value is kept for future renewal profiles and never compared with genTime in 0.1
        return res('unresolved', 'TIME_EVIDENCE_TRUST_UNAVAILABLE', why='entry marks the authority compromised', **used)
    b = upper_bound(ti['gen_ns'], entry['floor_ns'], ti['accuracy_ns'], entry['absent_accuracy_ns'])
    if b is None: return res('unresolved', 'TIME_ACCURACY_UNAVAILABLE', **used)
    u, acc, src, eff = b
    return res('established', None, u, **used, gen_ns=ti['gen_ns'], accuracy_ns=acc, accuracy_source=src, effective_accuracy_ns=eff)

def upper_bound(gen_ns, floor_ns, token_accuracy_ns, absent_accuracy_ns):
    """10.1 step 8: U = genTime + max(floor, accuracy), all integer nanoseconds, genTime already rounded up to a nanosecond.
    Returns (U, accuracy, source, effective) or None when the token has no accuracy and the entry no absent_accuracy. Whether U
    is beyond 9999-12-31T23:59:59.999999999Z is decided by the caller (verifier14, R10-12), tested in test_bound14.py."""
    if token_accuracy_ns is not None: acc, src = token_accuracy_ns, 'token'
    elif absent_accuracy_ns is not None: acc, src = absent_accuracy_ns, 'policy'
    else: return None
    eff = max(acc, floor_ns)
    return gen_ns + eff, acc, src, eff

def commitments(artifact):
    """Designated commitment locations: content.assertions[*].related[*].target, full match only. Type-guarded."""
    out = []
    try: assertions = artifact['protected']['content']['assertions']
    except Exception: return out
    for a in assertions if isinstance(assertions, list) else []:
        rel = a.get('related', []) if isinstance(a, dict) else []
        if not isinstance(rel, list): continue
        for l in rel:
            t = l.get('target') if isinstance(l, dict) else None
            if isinstance(t, str) and COMMIT.fullmatch(t): out.append(t)
    return out

def anchor_key(an): return json.dumps(an['anchor'], sort_keys=True, separators=(',', ':'))

def existence(artifacts, anchors, digest_fn, structure_ok, max_nodes=4096, max_edges=65536):
    """artifacts: signed artifacts. anchors: [{'digest': 'sha256:..', 'upper_ns', 'anchor': {...}}], collected from every
    envelope that presents the digest. Returns (results, stats). Each result: upper_ns, hops, anchor, parent.
    Among equal bounds the choice is (fewest hops, smallest anchor key, smallest parent digest), so input order never matters."""
    if len(artifacts) > max_nodes:   # total work: refuse before hashing anything
        return {}, {'nodes': None, 'inherited': 'unresolved:VERIFIER_RESOURCE_LIMIT', 'direct': 'unresolved:VERIFIER_RESOURCE_LIMIT'}
    idx = {}
    for a in artifacts:
        try: ok = structure_ok(a) is True
        except Exception: ok = False
        if ok: idx.setdefault('sha256:' + digest_fn(a).hex(), a)
    direct = {}
    for an in anchors:
        if an['digest'] in idx:
            cand = (an['upper_ns'], anchor_key(an))
            if an['digest'] not in direct or cand < direct[an['digest']][0]: direct[an['digest']] = (cand, an)
    graph = None
    if len(idx) <= max_nodes:
        graph = {d: sorted({t for t in commitments(a) if t in idx and t != d}) for d, a in idx.items()}
        if sum(map(len, graph.values())) > max_edges: graph = None
    if graph is None:   # budget exceeded: direct bounds stay, inherited ones are unresolved
        out = {d: {'upper_ns': c[0], 'hops': 0, 'anchor': an['anchor'], 'parent': None} for d, (c, an) in direct.items()}
        return out, {'nodes': len(idx), 'inherited': 'unresolved:VERIFIER_RESOURCE_LIMIT'}
    q, out, scans = [], {}, 0
    for d, ((u, k), an) in direct.items(): heapq.heappush(q, (u, 0, k, '', d, an))
    while q:
        u, h, k, par, d, an = heapq.heappop(q)
        if d in out: continue
        out[d] = {'upper_ns': u, 'hops': h, 'anchor': an['anchor'], 'parent': par or None}
        for t in graph[d]:
            scans += 1
            if t not in out: heapq.heappush(q, (u, h + 1, k, d, t, an))
    return out, {'nodes': len(idx), 'edges': sum(map(len, graph.values())), 'edge_scans': scans, 'inherited': 'evaluated'}

def path(results, d):
    p = [d]
    while results[p[-1]]['parent'] is not None: p.append(results[p[-1]]['parent'])
    return p[::-1]

# Step 6 trace bookkeeping, research evidence only and never read by any check (round 14m). It sits at the end so
# that the line numbers of every check stay those of the earlier mutation runs. With AAR_STEP6_TRACE set, every
# step 6 OpenSSL run adds one to 'written' when its trace line was saved and to 'not_written' when it could not be. A
# collector compares these counts with the file to tell a complete trace from an incomplete one. 'digest' is a SHA-256 over the
# exact bytes of the lines written, in order, so a line lost and replaced, reordered or edited shows in the file (run A10).
STEP6_TRACE = {'written': 0, 'not_written': 0, 'digest': hashlib.sha256()}

# Round 14n: a stable diagnostic identifier on the five checks that only the generic exception handler follows (survivor
# analysis of round 14m). It changes no result and no line number above. test_r15.py checks that each check raises its
# identifier and that its removal is detected. The identifier is internal, never part of a result.
def _diag(code, exc):
    exc.diag = code
    return exc
