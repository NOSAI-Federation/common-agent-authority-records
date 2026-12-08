"""RFC 3161 / RFC 5816 TimeStampToken validation for section 10.1 (steps 1 to 8)."""
import base64
import hashlib
import re

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtensionOID

import der
from der import DerError
from util import MAX_TIME_NS, civil_to_ns, days_in_month, parse_time

OID_SIGNED_DATA = '1.2.840.113549.1.7.2'
OID_TSTINFO = '1.2.840.113549.1.9.16.1.4'
OID_CONTENT_TYPE = '1.2.840.113549.1.9.3'
OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4'
OID_SIGNING_CERT = '1.2.840.113549.1.9.16.2.12'
OID_SIGNING_CERT_V2 = '1.2.840.113549.1.9.16.2.47'
OID_SHA1 = '1.3.14.3.2.26'
OID_SHA256 = '2.16.840.1.101.3.4.2.1'
OID_SHA384 = '2.16.840.1.101.3.4.2.2'
OID_SHA512 = '2.16.840.1.101.3.4.2.3'
OID_RSA = '1.2.840.113549.1.1.1'
SIG_RSA = {'1.2.840.113549.1.1.11': OID_SHA256, '1.2.840.113549.1.1.12': OID_SHA384,
           '1.2.840.113549.1.1.13': OID_SHA512}
SIG_ECDSA = {'1.2.840.10045.4.3.2': OID_SHA256, '1.2.840.10045.4.3.3': OID_SHA384,
             '1.2.840.10045.4.3.4': OID_SHA512}
DIGESTS = {OID_SHA256: (hashlib.sha256, hashes.SHA256), OID_SHA384: (hashlib.sha384, hashes.SHA384),
           OID_SHA512: (hashlib.sha512, hashes.SHA512)}
OID_EKU_TIMESTAMP = '1.3.6.1.5.5.7.3.8'

INVALID = 'failed:TIME_EVIDENCE_INVALID'
UNBOUND = 'failed:TIME_EVIDENCE_UNBOUND'
TRUST = 'unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE'
CONFLICT = 'unresolved:CONTEXT_CONFLICT'
CINVALID = 'unresolved:CONTEXT_INVALID'
NOACC = 'unresolved:TIME_ACCURACY_UNAVAILABLE'

MAX_I53 = 2**53 - 1


class Fail(Exception):
    def __init__(self, state):
        self.state = state


def _alg(node):
    """AlgorithmIdentifier -> (oid, params_node or None)."""
    if not node.is_u(der.U_SEQUENCE) or not (1 <= len(node.children) <= 2):
        raise Fail(INVALID)
    o = node.children[0]
    if not o.is_u(der.U_OID):
        raise Fail(INVALID)
    return der.decode_oid(o.content), (node.children[1] if len(node.children) == 2 else None)


def _params_absent_or_null(p):
    return p is None or (p.is_u(der.U_NULL))

# ------------------------------------------------------------------ policy (10.2)

_OID_RE = re.compile(r'[0-2](\.(0|[1-9][0-9]*))+')


def valid_oid_string(s):
    if not isinstance(s, str) or not _OID_RE.fullmatch(s):
        return False
    arcs = s.split('.')
    if arcs[0] in ('0', '1') and int(arcs[1]) > 39:
        return False
    return True


def decode_b64_cert(s):
    """Return (der_bytes, x509 cert) or None if not a strict single DER certificate."""
    if not isinstance(s, str) or not s or len(s) % 4:
        return None
    if not re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', s):
        return None
    try:
        b = base64.b64decode(s, validate=True)
    except Exception:
        return None
    if base64.b64encode(b).decode('ascii') != s:
        return None
    try:
        der.parse(b)
        c = x509.load_der_x509_certificate(b)
        from cryptography.hazmat.primitives.serialization import Encoding
        if c.public_bytes(Encoding.DER) != b:
            return None
    except Exception:
        return None
    return b, c


def _int53(v, nullable=False):
    if v is None:
        return nullable
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= MAX_I53


def check_entry(e):
    """Validate one policy entry. Returns dict with parsed parts and 'valid' flag."""
    info = {'valid': False, 'cert_hash': None, 'oid': None, 'raw': e}
    if not isinstance(e, dict):
        return info
    sc = decode_b64_cert(e.get('signer_certificate'))
    if sc:
        info['cert_hash'] = hashlib.sha256(sc[0]).hexdigest()
        info['signer'] = sc
    if valid_oid_string(e.get('policy_oid')):
        info['oid'] = e['policy_oid']
    keys_ok = set(e.keys()) == {'signer_certificate', 'trust_anchors', 'policy_oid', 'floor_ns',
                                 'absent_accuracy_ns', 'compromised_at'}
    if not keys_ok or not sc or not info['oid']:
        return info
    ta = e.get('trust_anchors')
    if not isinstance(ta, list) or not ta:
        return info
    anchors = []
    for a in ta:
        d = decode_b64_cert(a)
        if not d:
            return info
        anchors.append(d)
    if not _int53(e.get('floor_ns')) or not _int53(e.get('absent_accuracy_ns'), nullable=True):
        return info
    ca = e.get('compromised_at')
    if ca is not None and parse_time(ca) is None:
        return info
    info.update(valid=True, anchors=anchors, floor=e['floor_ns'], absent=e['absent_accuracy_ns'],
                compromised=ca)
    return info


def check_policy(tp):
    """Return (policy_valid, [entry infos]). Draft 6 section 10.2: a defect in the
    header or in any entry makes the whole policy invalid."""
    if not isinstance(tp, dict):
        return False, []
    ok = (set(tp.keys()) == {'policy_id', 'version', 'entries'}
          and isinstance(tp.get('policy_id'), str) and tp['policy_id'] != ''
          and isinstance(tp.get('version'), str) and tp['version'] != ''
          and isinstance(tp.get('entries'), list))
    ents = tp.get('entries') if isinstance(tp.get('entries'), list) else []
    infos = [check_entry(e) for e in ents]
    if not all(i['valid'] for i in infos):
        ok = False
    return ok, infos


def entries_identical(a, b):
    """Draft 6 10.2: same signer certificate, policy OID, floor, absent accuracy,
    compromised_at, and the same set of anchors by DER bytes in any order."""
    return (a['signer'][0] == b['signer'][0] and a['oid'] == b['oid'] and a['floor'] == b['floor']
            and a['absent'] == b['absent']
            and (None if a['compromised'] is None else parse_time(a['compromised']))
            == (None if b['compromised'] is None else parse_time(b['compromised']))
            and {x[0] for x in a['anchors']} == {x[0] for x in b['anchors']})


# ------------------------------------------------------------------ token parsing


def _gentime_ns(s):
    """GeneralizedTime string (DER form) -> ns, rounding sub-ns fractions up. Raise Fail."""
    m = re.fullmatch(r'([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})(\.([0-9]+))?Z', s)
    if not m:
        raise Fail(INVALID)
    y, mo, d, h, mi, sec = (int(m.group(i)) for i in range(1, 7))
    frac = m.group(8)
    if y < 1 or not (1 <= mo <= 12) or not (1 <= d <= days_in_month(y, mo)) or h > 23 or mi > 59 or sec > 59:
        raise Fail(INVALID)
    if frac is not None and frac.endswith('0'):
        raise Fail(INVALID)
    fns = 0
    if frac:
        if len(frac) <= 9:
            fns = int(frac.ljust(9, '0'))
        else:
            fns = int(frac[:9])
            if int(frac[9:]) > 0:
                fns += 1
    return civil_to_ns(y, mo, d, h, mi, sec, 0) + fns


def _parse_tstinfo(b):
    try:
        t = der.parse(b)
    except DerError:
        raise Fail(INVALID)
    if not t.is_u(der.U_SEQUENCE):
        raise Fail(INVALID)
    ch = t.children
    i = 0

    def need(cond):
        if not cond:
            raise Fail(INVALID)

    need(len(ch) >= 5)
    info = {}
    need(ch[0].is_u(der.U_INTEGER))
    info['version'] = der.int_value(ch[0])
    need(ch[1].is_u(der.U_OID))
    info['policy'] = der.decode_oid(ch[1].content)
    mi = ch[2]
    need(mi.is_u(der.U_SEQUENCE) and len(mi.children) == 2 and mi.children[1].is_u(der.U_OCTETSTRING))
    info['imprint_alg'] = _alg(mi.children[0])
    info['imprint'] = mi.children[1].content
    need(ch[3].is_u(der.U_INTEGER))
    need(ch[4].is_u(der.U_GENTIME))
    try:
        info['gentime'] = ch[4].content.decode('ascii')
    except UnicodeDecodeError:
        raise Fail(INVALID)
    i = 5
    info['accuracy'] = None
    if i < len(ch) and ch[i].is_u(der.U_SEQUENCE):
        info['accuracy'] = ch[i]
        i += 1
    if i < len(ch) and ch[i].is_u(der.U_BOOLEAN):
        # DER: DEFAULT FALSE must not be encoded
        need(ch[i].content == b'\xff')
        i += 1
    if i < len(ch) and ch[i].is_u(der.U_INTEGER):
        i += 1
    if i < len(ch) and ch[i].is_ctx(0) and ch[i].cons:
        i += 1
    info['extensions'] = None
    if i < len(ch) and ch[i].is_ctx(1) and ch[i].cons:
        info['extensions'] = ch[i]
        i += 1
    need(i == len(ch))
    return info


def _tst_defaults_ok(t):
    """Draft 6 step 1: no encoded DEFAULT value in TSTInfo (ordering, extension critical)."""
    if not t.is_u(der.U_SEQUENCE):
        return True
    for k in t.children:
        if k.is_u(der.U_BOOLEAN) and k.content == b'\x00':
            return False
        if k.is_ctx(1) and k.cons:
            for ext in k.children:
                if ext.cons and ext.children:
                    for x in ext.children:
                        if x.is_u(der.U_BOOLEAN) and x.content == b'\x00':
                            return False
    return True


def _accuracy_ns(node):
    """Section 10.1 step 8 accuracy domain. Raise Fail(INVALID)."""
    kids = node.children
    secs = millis = micros = 0
    stage = 0
    for k in kids:
        if k.is_u(der.U_INTEGER) and stage < 1:
            secs = der.int_value(k)
            if not (0 <= secs <= 2**31 - 1):
                raise Fail(INVALID)
            stage = 1
        elif k.is_ctx(0) and not k.cons and stage < 2:
            millis = der.int_value(k)
            if not (1 <= millis <= 999):
                raise Fail(INVALID)
            stage = 2
        elif k.is_ctx(1) and not k.cons and stage < 3:
            micros = der.int_value(k)
            if not (1 <= micros <= 999):
                raise Fail(INVALID)
            stage = 3
        else:
            raise Fail(INVALID)
    return secs * 10**9 + millis * 10**6 + micros * 10**3


def _name_and_serial(cert):
    return cert.issuer.public_bytes(), cert.serial_number


def _ski(cert):
    try:
        return cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value.digest
    except x509.ExtensionNotFound:
        return None
    except Exception:
        return None


def _verify_sig(cert, sig_oid, dig_oid, data, sig):
    pub = cert.public_key()
    h = DIGESTS[dig_oid][1]()
    try:
        if sig_oid == OID_RSA or sig_oid in SIG_RSA:
            if not isinstance(pub, rsa.RSAPublicKey):
                return False
            pub.verify(sig, data, padding.PKCS1v15(), h)
        elif sig_oid in SIG_ECDSA:
            if not isinstance(pub, ec.EllipticCurvePublicKey):
                return False
            pub.verify(sig, data, ec.ECDSA(h))
        else:
            return False
    except InvalidSignature:
        return False
    except Exception:
        return False
    return True


def _cert_verifies(child, issuer):
    try:
        child.verify_directly_issued_by(issuer)
        return True
    except Exception:
        return False


def _within(cert, t_ns):
    nb = cert.not_valid_before_utc
    na = cert.not_valid_after_utc
    nb_ns = civil_to_ns(nb.year, nb.month, nb.day, nb.hour, nb.minute, nb.second, nb.microsecond * 1000)
    na_ns = civil_to_ns(na.year, na.month, na.day, na.hour, na.minute, na.second, na.microsecond * 1000)
    return nb_ns <= t_ns <= na_ns


_KNOWN_EXT = {ExtensionOID.BASIC_CONSTRAINTS, ExtensionOID.KEY_USAGE, ExtensionOID.EXTENDED_KEY_USAGE,
              ExtensionOID.SUBJECT_KEY_IDENTIFIER, ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
              ExtensionOID.CERTIFICATE_POLICIES, ExtensionOID.SUBJECT_ALTERNATIVE_NAME,
              ExtensionOID.ISSUER_ALTERNATIVE_NAME, ExtensionOID.CRL_DISTRIBUTION_POINTS,
              ExtensionOID.AUTHORITY_INFORMATION_ACCESS}


def _unknown_critical(cert):
    try:
        for ext in cert.extensions:
            if ext.critical and ext.oid not in _KNOWN_EXT:
                return True
    except Exception:
        return True
    return False


def _is_ca(cert):
    try:
        bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
    except x509.ExtensionNotFound:
        return False, None
    return bc.ca, bc.path_length


def _can_sign_certs(cert):
    try:
        ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
    except x509.ExtensionNotFound:
        return True
    return ku.key_cert_sign


def _validate_path(signer_der, signer, anchors, pool, t_ns):
    """RFC 5280 path validation from signer up to an anchor at time t_ns. True/False.

    Anchors are trusted name+key inputs (RFC 5280 6.1.1 d): their own validity and
    extensions are not checked. Every non-anchor certificate on the path is.
    """
    # Draft 6: trust anchors are also checked for validity at genTime. An anchor that is
    # not valid at genTime cannot end a path (AMBIGUITIES B4).
    anchors = [a for a in anchors if _within(a[1], t_ns)]
    anchor_ders = {a[0] for a in anchors}
    if signer_der in anchor_ders:
        return True
    candidates = []
    seen = set()
    for d, c in list(anchors) + [x for x in pool if x[0] not in anchor_ders]:
        if d not in seen:
            seen.add(d)
            candidates.append((d, c, d in anchor_ders))

    def walk(cur_der, cur, depth, below_ca_count, visited):
        if depth > 8:
            return False
        for d, c, is_anchor in candidates:
            if d in visited:
                continue
            if c.subject.public_bytes() != cur.issuer.public_bytes():
                continue
            if not _cert_verifies(cur, c):
                continue
            if is_anchor:
                return True
            # intermediate CA checks
            if not _within(c, t_ns) or _unknown_critical(c):
                continue
            ca, plen = _is_ca(c)
            if not ca or not _can_sign_certs(c):
                continue
            if plen is not None and below_ca_count > plen:
                continue
            if walk(d, c, depth + 1, below_ca_count + 1, visited | {d}):
                return True
        return False

    return walk(signer_der, signer, 0, 0, {signer_der})


def _eku_ok(cert):
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE)
    except x509.ExtensionNotFound:
        return False
    except Exception:
        return False
    if not ext.critical:
        return False
    usages = [u.dotted_string for u in ext.value]
    return usages == [OID_EKU_TIMESTAMP]


def _ess_ok(attrs, signer_der, signer):
    """ESSCertID (SHA-1) or ESSCertIDv2 in signed attributes matches the signer."""
    found = False
    for oid, values in attrs:
        if oid not in (OID_SIGNING_CERT, OID_SIGNING_CERT_V2):
            continue
        found = True
        if len(values) != 1:
            return False
        sc = values[0]
        if not sc.is_u(der.U_SEQUENCE) or not sc.children:
            return False
        certs = sc.children[0]
        if not certs.is_u(der.U_SEQUENCE) or not certs.children:
            return False
        cid = certs.children[0]
        if not cid.is_u(der.U_SEQUENCE) or not cid.children:
            return False
        k = cid.children
        idx = 0
        if oid == OID_SIGNING_CERT:
            hfun = hashlib.sha1
        else:
            hfun = hashlib.sha256
            if k[0].is_u(der.U_SEQUENCE):
                try:
                    halg, _ = _alg(k[0])
                except Fail:
                    return False
                if halg == OID_SHA1:
                    hfun = hashlib.sha1
                elif halg in DIGESTS:
                    hfun = DIGESTS[halg][0]
                else:
                    return False
                idx = 1
        if idx >= len(k) or not k[idx].is_u(der.U_OCTETSTRING):
            return False
        if k[idx].content != hfun(signer_der).digest():
            return False
        if idx + 1 < len(k):
            iss = k[idx + 1]
            # IssuerSerial ::= SEQUENCE { issuer GeneralNames, serialNumber INTEGER }
            if not iss.is_u(der.U_SEQUENCE) or len(iss.children) != 2:
                return False
            gns, ser = iss.children
            if not ser.is_u(der.U_INTEGER) or der.int_value(ser) != signer.serial_number:
                return False
            match = False
            for gn in gns.children or []:
                if gn.is_ctx(4) and gn.cons and gn.children and gn.children[0].raw == signer.issuer.public_bytes():
                    match = True
            if not match:
                return False
    return found


def verify_token(proof_bytes, artifact_digest, policy_valid, entries, policy_meta):
    """Return (state, provenance, bound_ns or None)."""
    prov = {}
    try:
        return _verify(proof_bytes, artifact_digest, policy_valid, entries, policy_meta, prov)
    except Fail as f:
        return f.state, prov, None
    except DerError:
        return INVALID, prov, None


def _verify(b, artifact_digest, policy_valid, entries, policy_meta, prov):
    # ---- step 0 (draft 7): the policy is checked before any token is read
    if not policy_valid:
        raise Fail(CINVALID)
    # ---- step 1: strict DER over the token and its TSTInfo
    try:
        ci = der.parse(b)
    except DerError:
        raise Fail(INVALID)

    def need(cond, state=INVALID):
        if not cond:
            raise Fail(state)

    # locate eContent early so its DER is checked in step 1
    econtent = None
    try:
        sd_ = ci.children[1].children[0]
        eci_ = sd_.children[2]
        if len(eci_.children) == 2 and eci_.children[1].is_ctx(0):
            oc = eci_.children[1].children[0]
            if oc.is_u(der.U_OCTETSTRING):
                econtent = oc.content
    except Exception:
        econtent = None
    if econtent is not None:
        try:
            tnode = der.parse(econtent)
        except DerError:
            raise Fail(INVALID)
        if not _tst_defaults_ok(tnode):
            raise Fail(INVALID)

    # ---- step 2: structure and algorithms
    need(ci.is_u(der.U_SEQUENCE) and len(ci.children) == 2)
    need(ci.children[0].is_u(der.U_OID) and der.decode_oid(ci.children[0].content) == OID_SIGNED_DATA)
    c0 = ci.children[1]
    need(c0.is_ctx(0) and c0.cons and len(c0.children) == 1)
    sd = c0.children[0]
    need(sd.is_u(der.U_SEQUENCE) and len(sd.children) >= 4)
    k = sd.children
    need(k[0].is_u(der.U_INTEGER) and der.int_value(k[0]) == 3)
    need(k[1].is_u(der.U_SET))
    digest_algs = [_alg(a)[0] for a in k[1].children]
    eci = k[2]
    need(eci.is_u(der.U_SEQUENCE) and len(eci.children) == 2)
    need(eci.children[0].is_u(der.U_OID) and der.decode_oid(eci.children[0].content) == OID_TSTINFO)
    ec0 = eci.children[1]
    need(ec0.is_ctx(0) and ec0.cons and len(ec0.children) == 1 and ec0.children[0].is_u(der.U_OCTETSTRING))
    econtent = ec0.children[0].content
    idx = 3
    embedded = []
    if idx < len(k) and k[idx].is_ctx(0):
        need(k[idx].cons)
        for cc in k[idx].children:
            if cc.is_u(der.U_SEQUENCE):
                try:
                    embedded.append((cc.raw, x509.load_der_x509_certificate(cc.raw)))
                except Exception:
                    pass
        idx += 1
    if idx < len(k) and k[idx].is_ctx(1):
        idx += 1
    need(idx == len(k) - 1)
    sis = k[idx]
    need(sis.is_u(der.U_SET) and len(sis.children) == 1)
    si = sis.children[0]
    need(si.is_u(der.U_SEQUENCE) and len(si.children) >= 5)
    s = si.children
    need(s[0].is_u(der.U_INTEGER))
    si_ver = der.int_value(s[0])
    sid = s[1]
    if si_ver == 1:
        need(sid.is_u(der.U_SEQUENCE) and len(sid.children) == 2 and sid.children[1].is_u(der.U_INTEGER))
    elif si_ver == 3:
        need(sid.is_ctx(0) and not sid.cons)
    else:
        raise Fail(INVALID)
    dig_oid, dig_params = _alg(s[2])
    need(dig_oid in DIGESTS and _params_absent_or_null(dig_params))
    need(dig_oid in digest_algs)
    sa = s[3]
    need(sa.is_ctx(0) and sa.cons)          # signed attributes required
    sig_oid, sig_params = _alg(s[4])
    if sig_oid == OID_RSA:
        need(_params_absent_or_null(sig_params))
    elif sig_oid in SIG_RSA:
        need(_params_absent_or_null(sig_params) and SIG_RSA[sig_oid] == dig_oid)
    elif sig_oid in SIG_ECDSA:
        need(sig_params is None and SIG_ECDSA[sig_oid] == dig_oid)
    else:
        raise Fail(INVALID)
    need(len(s) >= 6 and s[5].is_u(der.U_OCTETSTRING))
    signature = s[5].content
    need(len(s) == 6 or (len(s) == 7 and s[6].is_ctx(1) and s[6].cons))
    attrs = []
    for a in sa.children:
        need(a.is_u(der.U_SEQUENCE) and len(a.children) == 2 and a.children[0].is_u(der.U_OID)
             and a.children[1].is_u(der.U_SET))
        attrs.append((der.decode_oid(a.children[0].content), a.children[1].children))

    # ---- step 3: signer
    cands = list(embedded)
    for e in entries:
        if e.get('signer'):
            cands.append(e['signer'])
    uniq, seen = [], set()
    for d, c in cands:
        if d not in seen:
            seen.add(d)
            uniq.append((d, c))
    matches = []
    for d, c in uniq:
        if si_ver == 1:
            iss, ser = sid.children
            try:
                if c.issuer.public_bytes() == iss.raw and c.serial_number == der.int_value(ser):
                    matches.append((d, c))
            except Exception:
                pass
        else:
            if _ski(c) == sid.content:
                matches.append((d, c))
    if not matches:
        raise Fail(TRUST)
    signed_bytes = b'\x31' + sa.raw[1:]
    ct = [v for o, v in attrs if o == OID_CONTENT_TYPE]
    md = [v for o, v in attrs if o == OID_MESSAGE_DIGEST]
    need(len(ct) == 1 and len(ct[0]) == 1 and ct[0][0].is_u(der.U_OID)
         and der.decode_oid(ct[0][0].content) == OID_TSTINFO)
    need(len(md) == 1 and len(md[0]) == 1 and md[0][0].is_u(der.U_OCTETSTRING)
         and md[0][0].content == DIGESTS[dig_oid][0](econtent).digest())
    signer = None
    for d, c in matches:
        if _verify_sig(c, sig_oid, dig_oid, signed_bytes, signature):
            signer = (d, c)
            break
    if signer is None:
        raise Fail(INVALID)
    signer_der, signer_cert = signer

    # ---- step 4 (draft 7): read TSTInfo completely, extensions included, then the imprint
    tst = _parse_tstinfo(econtent)
    need(tst['version'] == 1)
    gt_ns = _gentime_ns(tst['gentime'])
    acc_ns = _accuracy_ns(tst['accuracy']) if tst['accuracy'] is not None else None
    if tst['extensions'] is not None:
        for ext in tst['extensions'].children:
            k_ = ext.children or []
            need(ext.is_u(der.U_SEQUENCE) and len(k_) in (2, 3) and k_[0].is_u(der.U_OID)
                 and k_[-1].is_u(der.U_OCTETSTRING) and (len(k_) == 2 or k_[1].is_u(der.U_BOOLEAN)))
            if len(k_) == 3 and k_[1].content == b'\xff':
                raise Fail(INVALID)
    ia_oid, ia_params = tst['imprint_alg']
    need(ia_oid == OID_SHA256 and _params_absent_or_null(ia_params))
    if tst['imprint'] != artifact_digest:
        raise Fail(UNBOUND)

    # ---- step 5: policy entry
    chash = hashlib.sha256(signer_der).hexdigest()
    pol = tst['policy']
    if not policy_valid:
        raise Fail(CINVALID)
    sel = [pos for pos, e in enumerate(entries) if e['cert_hash'] == chash and e['oid'] == pol]
    if not sel:
        raise Fail(TRUST)
    first = entries[sel[0]]
    for p in sel[1:]:
        if not entries_identical(entries[p], first):
            raise Fail(CONFLICT)
    entry = first
    prov.update({'policy_id': policy_meta[0], 'version': policy_meta[1], 'entry': sel[0],
                 'signer_certificate_sha256': chash, 'policy_oid': pol})

    # ---- step 6: path and attributes at genTime
    pool = list(embedded) + [entry['signer']]
    need(_validate_path(signer_der, signer_cert, entry['anchors'], pool, gt_ns))
    need(_within(signer_cert, gt_ns))
    need(not _unknown_critical(signer_cert))
    need(_eku_ok(signer_cert))
    need(_ess_ok(attrs, signer_der, signer_cert))

    # ---- step 7: compromise
    if entry['compromised'] is not None:
        raise Fail(TRUST)

    # ---- step 8: bound
    f = entry['floor']
    if acc_ns is not None:
        a = acc_ns
    elif entry['absent'] is not None:
        a = entry['absent']
    else:
        raise Fail(NOACC)
    u = gt_ns + max(f, a)
    if u > MAX_TIME_NS:
        raise Fail(INVALID)
    return 'established', prov, u
