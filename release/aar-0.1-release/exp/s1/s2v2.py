# S2 v2: existence graph and RFC 3161 verification, rewritten after the GPT and Gemini hostile reviews (round 8).
# Changes from s2.py:
#  1. The TSA policy entry is chosen by the SHA-256 of the DER certificate that actually signed the token,
#     never by a certificate the verifier passed in (GPT's two-TSA bypass).
#  2. TSTInfo is read from DER, not from OpenSSL's display text (GPT's 0x01 accuracy crash).
#  3. Accuracy: effective = max(floor, token accuracy, or the entry's absent_accuracy when the token states none).
#     The token's claim can widen the bound but never go below the floor. An empty Accuracy sequence is zero by
#     RFC 3161 2.4.2, so the floor applies. No accuracy in the token and none in the entry gives TIME_ACCURACY_UNAVAILABLE.
#  4. A commitment is only a related[].target string that fully matches sha256:<64 lowercase hex>. Anything else
#     (sha512 prefix, no colon, sibling links without target) adds no edge and never crashes.
#  5. The existence graph is separate from the semantic graph. It needs binding structure only, never a valid
#     signature, attribution or a supported assertion kind.
#  6. Priority queue propagation, each node settled once, node and edge budgets, and a derivation path per bound.
import hashlib, json, re, subprocess, tempfile, os, heapq, calendar, itertools

OID_SIGNED_DATA = '1.2.840.113549.1.7.2'
OID_TSTINFO = '1.2.840.113549.1.9.16.1.4'
OID_SHA256 = '2.16.840.1.101.3.4.2.1'
COMMIT = re.compile(r'sha256:[0-9a-f]{64}')
US = 1_000_000

class DerError(Exception): pass

def tlv(b, i):
    if i + 2 > len(b): raise DerError('truncated')
    tag = b[i]
    if tag & 0x1f == 0x1f: raise DerError('high tag number')
    n = b[i + 1]; j = i + 2
    if n & 0x80:
        k = n & 0x7f
        if k == 0 or k > 4 or j + k > len(b): raise DerError('length')
        n = int.from_bytes(b[j:j + k], 'big'); j += k
    if j + n > len(b): raise DerError('truncated value')
    return tag, j, j + n

def children(b, start, end):
    out, i = [], start
    while i < end:
        t, s, e = tlv(b, i); out.append((t, s, e)); i = e
    if i != end: raise DerError('trailing')
    return out

def der_int(v):
    if not v: raise DerError('empty integer')
    return int.from_bytes(v, 'big', signed=True)

def der_oid(v):
    if not v: raise DerError('empty oid')
    first = v[0]; parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]; x = 0
    for c in v[1:]:
        x = (x << 7) | (c & 0x7f)
        if not c & 0x80: parts.append(x); x = 0
    return '.'.join(map(str, parts))

def gen_time_us(v):
    m = re.fullmatch(rb'(\d{14})(?:\.(\d*[1-9]))?Z', v)
    if not m: raise DerError('genTime form')
    sec = calendar.timegm(tuple(int(m.group(1)[a:b]) for a, b in ((0, 4), (4, 6), (6, 8), (8, 10), (10, 12), (12, 14))) + (0, 0, 0))
    frac = (m.group(2) or b'').decode()
    us = int((frac + '000000')[:6])
    if len(frac) > 6: us += 1   # finer than a microsecond, round up so the upper bound stays an upper bound
    return sec * US + us

def parse_accuracy(b, s, e):
    """RFC 3161 2.4.2 Accuracy. Missing components are zero. millis and micros must be 1..999."""
    secs = ms = mic = 0; seen = []
    for t, cs, ce in children(b, s, e):
        if t == 0x02 and not seen: secs = der_int(b[cs:ce]); seen.append('s')
        elif t == 0x80 and 'm' not in seen and 'u' not in seen: ms = der_int(b[cs:ce]); seen.append('m')
        elif t == 0x81 and 'u' not in seen: mic = der_int(b[cs:ce]); seen.append('u')
        else: raise DerError('accuracy component order or tag')
    if secs < 0 or ('m' in seen and not 1 <= ms <= 999) or ('u' in seen and not 1 <= mic <= 999): raise DerError('accuracy range')
    return secs * US + ms * 1000 + mic

def parse_tstinfo(b):
    t, s, e = tlv(b, 0)
    if t != 0x30 or e != len(b): raise DerError('TSTInfo outer')
    c = children(b, s, e)
    if len(c) < 5 or [x[0] for x in c[:5]] != [0x02, 0x06, 0x30, 0x02, 0x18]: raise DerError('TSTInfo fields')
    if der_int(b[c[0][1]:c[0][2]]) != 1: raise DerError('TSTInfo version')
    mi = children(b, c[2][1], c[2][2])
    if len(mi) != 2 or mi[0][0] != 0x30 or mi[1][0] != 0x04: raise DerError('messageImprint')
    alg = children(b, mi[0][1], mi[0][2])
    if not alg or alg[0][0] != 0x06: raise DerError('hash algorithm')
    params_ok = len(alg) == 1 or (len(alg) == 2 and alg[1][0] == 0x05 and alg[1][1] == alg[1][2])
    out = {'policy': der_oid(b[c[1][1]:c[1][2]]), 'hash_alg': der_oid(b[alg[0][1]:alg[0][2]]), 'hash_params_ok': params_ok,
           'imprint': b[mi[1][1]:mi[1][2]].hex(), 'gen_us': gen_time_us(b[c[4][1]:c[4][2]]), 'accuracy_us': None}
    rest = c[5:]
    if rest and rest[0][0] == 0x30: out['accuracy_us'] = parse_accuracy(b, rest[0][1], rest[0][2]); rest = rest[1:]
    order = [0x01, 0x02, 0xa0, 0xa1]; k = 0
    for t, _, _ in rest:   # ordering, nonce, tsa, extensions, in that order, each at most once
        while k < len(order) and order[k] != t: k += 1
        if k == len(order): raise DerError('TSTInfo trailing fields')
        k += 1
    return out

def parse_token_envelope(b):
    """ContentInfo { id-signedData, SignedData { ..., encapContentInfo { id-ct-TSTInfo, eContent }, ..., signerInfos } }."""
    t, s, e = tlv(b, 0)
    if t != 0x30 or e != len(b): raise DerError('ContentInfo outer')
    ci = children(b, s, e)
    if len(ci) != 2 or ci[0][0] != 0x06 or ci[1][0] != 0xa0: raise DerError('ContentInfo fields')
    if der_oid(b[ci[0][1]:ci[0][2]]) != OID_SIGNED_DATA: raise DerError('not signedData')
    sd = children(b, ci[1][1], ci[1][2])
    if len(sd) != 1 or sd[0][0] != 0x30: raise DerError('SignedData wrapper')
    f = children(b, sd[0][1], sd[0][2])
    if len(f) < 4 or f[0][0] != 0x02 or f[1][0] != 0x31 or f[2][0] != 0x30 or f[-1][0] != 0x31: raise DerError('SignedData fields')
    enc = children(b, f[2][1], f[2][2])
    if len(enc) != 2 or enc[0][0] != 0x06 or enc[1][0] != 0xa0: raise DerError('encapContentInfo')
    ectype = der_oid(b[enc[0][1]:enc[0][2]])
    oc = children(b, enc[1][1], enc[1][2])
    if len(oc) != 1 or oc[0][0] != 0x04: raise DerError('eContent')
    return {'econtent_type': ectype, 'signer_count': len(children(b, f[-1][1], f[-1][2])), 'tstinfo': b[oc[0][1]:oc[0][2]]}

def cert_der_sha256(path):
    der = subprocess.run(['openssl', 'x509', '-in', path, '-outform', 'DER'], capture_output=True).stdout
    return hashlib.sha256(der).hexdigest() if der else None

def token_bound(tst_path, artifact_digest_hex, policy):
    """Return {'state', 'reason', 'upper_us', 'detail'} for one RFC 3161 token over one artifact digest.
    policy = {'accepted': [{'signer_cert': path, 'ca': path, 'policy_oid', 'floor_us', 'absent_accuracy_us' or None,
                             'compromised_at_us' or None}]}"""
    def res(state, reason=None, upper=None, **d): return {'state': state, 'reason': reason, 'upper_us': upper, 'detail': d}
    raw = open(tst_path, 'rb').read()
    try: env = parse_token_envelope(raw)
    except DerError as x: return res('failed', 'TIME_EVIDENCE_INVALID', why=str(x))
    if env['econtent_type'] != OID_TSTINFO or env['signer_count'] != 1: return res('failed', 'TIME_EVIDENCE_INVALID', why='content type or signer count')
    with tempfile.TemporaryDirectory() as td:
        certs = os.path.join(td, 'accepted.pem')
        open(certs, 'wb').write(b''.join(open(a['signer_cert'], 'rb').read() for a in policy['accepted']))
        signer, content = os.path.join(td, 'signer.pem'), os.path.join(td, 'tstinfo.der')
        # Step 1: check the CMS signature and learn which certificate actually signed. Chain checks come in step 3.
        v = subprocess.run(['openssl', 'cms', '-verify', '-inform', 'DER', '-in', tst_path, '-noverify', '-certfile', certs,
                            '-signer', signer, '-binary', '-out', content], capture_output=True, text=True)
        if v.returncode != 0:
            if 'signer certificate not found' in v.stderr.lower():   # the token is not shown invalid, the verifier lacks the signer
                return res('unresolved', 'TIME_EVIDENCE_TRUST_UNAVAILABLE', why='signer certificate not embedded and not accepted')
            return res('failed', 'TIME_EVIDENCE_INVALID', why='CMS signature')
        signed = open(content, 'rb').read()
        if signed != env['tstinfo']: return res('failed', 'TIME_EVIDENCE_INVALID', why='signed content differs from parsed eContent')
        fp = cert_der_sha256(signer)
        try: ti = parse_tstinfo(signed)
        except DerError as x: return res('failed', 'TIME_EVIDENCE_INVALID', why=str(x), signer=fp)
        if ti['hash_alg'] != OID_SHA256 or not ti['hash_params_ok']: return res('failed', 'TIME_EVIDENCE_INVALID', why='imprint algorithm', signer=fp)
        if ti['imprint'] != artifact_digest_hex: return res('failed', 'TIME_EVIDENCE_UNBOUND', signer=fp)
        # Step 2: pick the policy entry by the authenticated signer and the token's policy OID.
        entry = next((a for a in policy['accepted'] if cert_der_sha256(a['signer_cert']) == fp and a['policy_oid'] == ti['policy']), None)
        if entry is None: return res('unresolved', 'TIME_EVIDENCE_TRUST_UNAVAILABLE', why='signer and policy not accepted', signer=fp, policy=ti['policy'])
        # Step 3: full RFC 3161 checks by OpenSSL at genTime: chain to the entry's CA, ESS certificate identifier,
        # critical timestamping-only EKU, imprint. The pinned certificate is the only extra certificate offered.
        at = str(ti['gen_us'] // US)
        r = subprocess.run(['openssl', 'ts', '-verify', '-token_in', '-in', tst_path, '-digest', artifact_digest_hex,
                            '-CAfile', entry['ca'], '-untrusted', entry['signer_cert'], '-attime', at], capture_output=True, text=True)
        if 'Verification: OK' not in r.stdout: return res('failed', 'TIME_EVIDENCE_INVALID', why='RFC 3161 verification', signer=fp)
    if entry.get('compromised_at_us') is not None:
        # genTime from a compromised TSA key proves nothing by itself. Needs renewal evidence (RFC 4998 style), not in 0.1.
        return res('unresolved', 'TIME_EVIDENCE_TRUST_UNAVAILABLE', why='TSA key compromised, no renewal evidence', signer=fp)
    if ti['accuracy_us'] is not None: acc, src = ti['accuracy_us'], 'token'
    elif entry.get('absent_accuracy_us') is not None: acc, src = entry['absent_accuracy_us'], 'policy'
    else: return res('unresolved', 'TIME_ACCURACY_UNAVAILABLE', signer=fp, policy=ti['policy'])
    eff = max(acc, entry['floor_us'])
    return res('established', None, ti['gen_us'] + eff, signer=fp, policy=ti['policy'], gen_us=ti['gen_us'], accuracy_us=acc,
               accuracy_source=src, effective_accuracy_us=eff)

def commitments(artifact):
    """Designated commitment locations: content.assertions[*].related[*].target, full match only."""
    out = []
    for a in artifact['protected']['content']['assertions']:
        rel = a.get('related', []) if isinstance(a, dict) else []
        if not isinstance(rel, list): continue
        for l in rel:
            t = l.get('target') if isinstance(l, dict) else None
            if isinstance(t, str) and COMMIT.fullmatch(t): out.append(t)
    return out

def existence(artifacts, anchors, digest_fn, structure_ok, max_nodes=4096, max_edges=65536):
    """artifacts: list of signed artifacts. anchors: list of {'digest': 'sha256:..', 'upper_us', 'anchor': {...}}.
    Returns ({digest: {'upper_us', 'derivation'}}, stats) or raises ResourceLimit."""
    idx = {}
    for a in artifacts:
        if structure_ok(a): idx.setdefault('sha256:' + digest_fn(a).hex(), a)   # the same bytes twice are one node
    if len(idx) > max_nodes: raise ResourceLimit('nodes')
    graph = {d: sorted({t for t in commitments(a) if t in idx and t != d}) for d, a in idx.items()}
    if sum(map(len, graph.values())) > max_edges: raise ResourceLimit('edges')
    q, done, out, scans, tick = [], set(), {}, 0, itertools.count()
    for an in anchors:
        if an['digest'] in idx: heapq.heappush(q, (an['upper_us'], next(tick), an['digest'], None, an))
    parent = {}
    while q:
        u, _, d, par, an = heapq.heappop(q)
        if d in done: continue
        done.add(d); parent[d] = par
        path = [d]
        while parent[path[-1]] is not None: path.append(parent[path[-1]])
        path.reverse()
        out[d] = {'upper_us': u, 'derivation': {'method': 'direct' if par is None else 'digest_commitment', 'anchor': an['anchor'], 'path': path}}
        for t in graph[d]:
            scans += 1
            if t not in done: heapq.heappush(q, (u, next(tick), t, d, an))
    return out, {'nodes': len(idx), 'edges': sum(map(len, graph.values())), 'edge_scans': scans}

class ResourceLimit(Exception): pass
