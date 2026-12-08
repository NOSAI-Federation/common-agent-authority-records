# Supplementary portability suite for step 6 of section 10.1 (round 14j, after run A5). Separate from the corpus: the corpus
# states normative expected results, and this suite records how the reference, through the installed OpenSSL, compares with
# an exact RFC 5280 calculation on certificate configurations the corpus does not carry.
#
# Each configuration lists its candidate paths to a trust anchor and states, for each path, whether it meets the conditions
# of step 6 other than time (signatures, names, basic constraints, path length, name constraints in the path, the trust
# anchor's own extensions not processed), with the reason. That statement is the author's, made per configuration from the
# text. The suite computes only the time condition itself: a token is valid at genTime when some path stated acceptable has
# every certificate valid at the exact genTime instant, both endpoints included (RFC 5280 section 4.1.2.5), by exact
# arithmetic. So the normative answer is exact for time and as good as the per-path statements for everything else.
# It then runs the reference and classifies each case with classify(), which a self test checks before any case runs:
#   agrees              the reference gives the normative answer
#   known limit         a listed limit of the reference (CAPABILITY.md). It counts only when the reference refuses at the
#                       step 6 OpenSSL run ('RFC 3161 verification') and OpenSSL itself, run on the same certificates at the
#                       same instants, reports the error that limit predicts. Any other refusal is a new difference.
#   outside the profile the configuration breaks RFC 5280 itself, checked on its certificates, so no normative answer is
#                       claimed. The reference's answer is printed.
#   NEW DIFFERENCE      anything else, including an acceptance the text refuses. The suite then exits 1.
# A listed limit that no longer shows is reported, so an improvement is visible, and does not fail the suite.
# Throwaway certificates and keys are made in a temporary folder that is deleted at the end. Nothing is written elsewhere.
import base64, datetime as dt, hashlib, json, os, re, subprocess, sys, tempfile
from fractions import Fraction
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import s2v5 as S, pki14 as P
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

NS = 10**9
T = dt.datetime(2026, 12, 6, 5, 0, 0, tzinfo=dt.timezone.utc); G = int(T.timestamp())
DIGEST = '01' * 32
FORMS = [('whole', b'20261206050000Z', Fraction(0)), ('fraction', b'20261206050000.5Z', Fraction(1, 2)),
         ('subnanosecond', b'20261206050000.9999999991Z', Fraction(9999999991, 10**10))]

# Listed limits, by configuration and by whether the installed OpenSSL accepts the notAfter second.
ENDPOINT = 'endpoint limit: a whole-second genTime equal to one notAfter and one notBefore on the path (two certificates, or one whose validity is a single instant), under an OpenSSL that refuses the notAfter second'
DISCOVERY = 'path discovery limit: OpenSSL tries an invalid candidate issuer first and does not search further'
ANCHOR_NC = "library behaviour: OpenSSL processes the trust anchor's own extensions, here its name constraints, which step 6 does not process"
ANCHOR_PATHLEN = "library behaviour: OpenSSL processes the trust anchor's own extensions, here its path length constraint, which step 6 does not process"
ANCHOR_KU = "library behaviour: OpenSSL processes the trust anchor's own extensions, here a key usage without certificate signing, which step 6 does not process"
OUTSIDE = 'outside the profile: one issuer reuses a serial number, which RFC 5280 section 4.1.2.2 forbids'
def classify_known(label, form, inclusive):
    if label in ('touching-path-boundaries', 'leaf-single-instant') and form == 'whole' and not inclusive: return ENDPOINT
    if label == 'alternative-issuers-bad-first': return DISCOVERY
    if label == 'anchor-name-constraint': return ANCHOR_NC
    if label == 'anchor-pathlen-zero': return ANCHOR_PATHLEN
    if label == 'anchor-keyusage-no-certsign': return ANCHOR_KU
    return None
# The OpenSSL error each limit predicts, as `openssl verify` prints it.
# The OpenSSL errors each limit predicts, by OpenSSL's stable X509_V_ERR codes, because the message wording differs between
# versions: every error must be allowed, and one required error must appear, in every OpenSSL run the reference makes.
#   2 unable to get issuer certificate      9 certificate is not yet valid       10 certificate has expired
#  20 unable to get local issuer certificate 25 path length constraint exceeded  26 unsuitable certificate purpose
#  32 key usage does not include certificate signing                           34 unhandled critical extension
#  47 permitted subtree violation           79 invalid CA certificate
#  NO_ANCHOR is the suite's own marker for a run in which every anchor began after genTime and was removed, so OpenSSL
#  had no anchor to report a path error against.
NO_ANCHOR = -1
# UNRECOGNIZED marks an output line of no known form. No case allows it, so unexpected OpenSSL output fails the suite
# instead of being discarded (run A8).
UNRECOGNIZED = -2
VALIDITY = {9, 10}
CA_SIGNING = {79, 26, 32}
PREDICTS = {ENDPOINT: (VALIDITY, VALIDITY), DISCOVERY: ({20},) * 2, ANCHOR_NC: ({47},) * 2, ANCHOR_PATHLEN: ({25},) * 2,
            ANCHOR_KU: (CA_SIGNING, {32})}
# The refusal each negative control must show, so that a refusal for another reason does not count as agreement.
NEGATIVE = {'intermediate-name-constraint': ({47},) * 2, 'intermediate-pathlen-zero': ({25},) * 2,
            'intermediate-non-ca': (CA_SIGNING, {79}), 'intermediate-keyusage-no-certsign': (CA_SIGNING, {32}),
            'intermediate-unknown-critical': ({34},) * 2}
# Certificates beginning at g + 1 are removed when the reference runs at g + 1, so OpenSSL may then miss an issuer or have no anchor.
REMOVED = {2, 20, NO_ANCHOR}
OUTSIDE_PROFILE = {'equal-names-reused-serial'}

def key(): return rsa.generate_private_key(public_exponent=65537, key_size=2048)
def name(v): return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, v)])
def cert(subject, sk, issuer=None, ik=None, serial=1, ca=False, start=-10000, end=10000, constrained=False, path_length=None, san='outside.example', key_cert_sign=None, anchor_eku=None, unknown_critical=False):
    ik = ik or sk
    b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(issuer.subject if issuer is not None else name(subject))
         .public_key(sk.public_key()).serial_number(serial)
         .not_valid_before(T + dt.timedelta(seconds=start)).not_valid_after(T + dt.timedelta(seconds=end))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), True)
         .add_extension(x509.KeyUsage(True, False, False, False, False, ca if key_cert_sign is None else key_cert_sign, ca, False, False), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(sk.public_key()), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ik.public_key()), False))
    if not ca:
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), True)
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), False)
    if unknown_critical:
        b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier('1.3.6.1.4.1.32473.1'), b'\x05\x00'), True)
    if anchor_eku is not None:
        b = b.add_extension(x509.ExtendedKeyUsage([anchor_eku]), True)
    if constrained:
        b = b.add_extension(x509.NameConstraints(permitted_subtrees=[x509.DNSName('inside.example')], excluded_subtrees=None), True)
    return b.sign(ik, hashes.SHA256())
pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
der = lambda c: c.public_bytes(serialization.Encoding.DER)

OK = (True, 'meets every condition of step 6 other than time')
ANCHOR_EXT = (True, "the trust anchor's own extensions are not processed as path constraints, a choice of step 6 that RFC 5280 section 6.2 permits")
def configurations():
    # (label, signer, signer key, other certificates in the token, trust anchors, [(path, (acceptable, reason))])
    F = []
    rk, ik, lk = key(), key(), key()
    root = cert('Root', rk, serial=1, ca=True); inter = cert('Intermediate', ik, root, rk, serial=2, ca=True)
    leaf = cert('TSA', lk, inter, ik, serial=3)
    F.append(('single-path', leaf, lk, [inter], [root], [([leaf, inter, root], OK)]))
    c = cert('TSA', lk, inter, ik, serial=4, end=0); F.append(('leaf-ending-at-g', c, lk, [inter], [root], [([c, inter, root], OK)]))
    c = cert('TSA', lk, inter, ik, serial=5, start=0); F.append(('leaf-starting-at-g', c, lk, [inter], [root], [([c, inter, root], OK)]))
    c = cert('TSA', lk, inter, ik, serial=6, start=1); F.append(('leaf-starting-at-g-plus-1', c, lk, [inter], [root], [([c, inter, root], OK)]))
    r2 = cert('Root', rk, serial=7, ca=True, start=1); F.append(('anchor-starting-at-g-plus-1', leaf, lk, [inter], [r2], [([leaf, inter, r2], OK)]))
    r3 = cert('Root', rk, serial=8, ca=True, end=0); F.append(('anchor-ending-at-g', leaf, lk, [inter], [r3], [([leaf, inter, r3], OK)]))
    c = cert('TSA', lk, inter, ik, serial=19, start=0, end=0); F.append(('leaf-single-instant', c, lk, [inter], [root], [([c, inter, root], OK)]))
    ie = cert('Intermediate', ik, root, rk, serial=9, ca=True, end=0); t = cert('TSA', lk, ie, ik, serial=10, start=0)
    F.append(('touching-path-boundaries', t, lk, [ie], [root], [([t, ie, root], OK)]))
    ck, ci, cl = key(), key(), key()
    cr = cert('Collision', ck, serial=1, ca=True); cm = cert('Collision', ci, cr, ck, serial=7, ca=True); ct = cert('TSA', cl, cm, ci, serial=7)
    F.append(('equal-names-reused-serial', ct, cl, [cm], [cr], [([ct, cm, cr], (None, 'outside the profile: two certificates share issuer and serial number, RFC 5280 section 4.1.2.2'))]))
    uk = key(); ur = cert('Unavailable Root', uk, serial=11, ca=True)
    bad = cert('Intermediate', ik, ur, uk, serial=12, ca=True); good = cert('Intermediate', ik, root, rk, serial=13, ca=True)
    m = cert('TSA', lk, good, ik, serial=14)
    F.append(('alternative-issuers-bad-first', m, lk, [bad, good], [root], [([m, good, root], OK)]))
    F.append(('alternative-issuers-good-first', m, lk, [good, bad], [root], [([m, good, root], OK)]))
    nc = cert('Root', rk, serial=15, ca=True, constrained=True); F.append(('anchor-name-constraint', leaf, lk, [inter], [nc], [([leaf, inter, nc], ANCHOR_EXT)]))
    p0 = cert('Root', rk, serial=20, ca=True, path_length=0); F.append(('anchor-pathlen-zero', leaf, lk, [inter], [p0], [([leaf, inter, p0], ANCHOR_EXT)]))
    ic = cert('Intermediate', ik, root, rk, serial=21, ca=True, constrained=True)
    lo = cert('TSA', lk, ic, ik, serial=22, san='outside.example')
    F.append(('intermediate-name-constraint', lo, lk, [ic], [root], [([lo, ic, root], (False, 'the intermediate permits only inside.example and the signer names outside.example. Name constraints in the path are processed (step 6, RFC 5280 section 6.1.3)'))]))
    li = cert('TSA', lk, ic, ik, serial=23, san='inside.example')
    F.append(('intermediate-name-constraint-met', li, lk, [ic], [root], [([li, ic, root], OK)]))
    i0k = key(); i0 = cert('Upper Intermediate', i0k, root, rk, serial=24, ca=True, path_length=0)
    i1 = cert('Lower Intermediate', ik, i0, i0k, serial=25, ca=True); l1 = cert('TSA', lk, i1, ik, serial=26)
    F.append(('intermediate-pathlen-zero', l1, lk, [i1, i0], [root], [([l1, i1, i0, root], (False, 'the upper intermediate allows no intermediate below it (RFC 5280 section 6.1.4)'))]))
    wk = key(); wr = cert('Root', wk, serial=16, ca=True)
    F.append(('same-name-anchor-wrong-key-first', leaf, lk, [inter], [wr, root], [([leaf, inter, root], OK)]))
    ex = cert('Root', rk, serial=17, ca=True, end=-100)
    F.append(('same-key-anchor-expired-first', leaf, lk, [inter], [ex, root], [([leaf, inter, root], OK)]))
    F.append(('unused-expired-anchor', leaf, lk, [inter], [cert('Other Root', wk, serial=18, ca=True, end=-100), root], [([leaf, inter, root], OK)]))
    # Added after run A7, which proposed these four configurations.
    ku = cert('Root', rk, serial=101, ca=True, key_cert_sign=False)
    F.append(('anchor-keyusage-no-certsign', leaf, lk, [inter], [ku], [([leaf, inter, ku], ANCHOR_EXT)]))
    ek = cert('Root', rk, serial=102, ca=True, anchor_eku=ExtendedKeyUsageOID.SERVER_AUTH)
    F.append(('anchor-eku-serverauth', leaf, lk, [inter], [ek], [([leaf, inter, ek], ANCHOR_EXT)]))
    ni = cert('Not a CA', ik, root, rk, serial=103, ca=False); nl = cert('TSA', lk, ni, ik, serial=104)
    F.append(('intermediate-non-ca', nl, lk, [ni], [root], [([nl, ni, root], (False, 'an intermediate must be a CA allowed to sign certificates (RFC 5280 section 6.1.4 (k) and (n))'))]))
    sk = key(); si = cert('Intermediate', sk, ic, ik, serial=105, ca=True)
    cb = (x509.CertificateBuilder().subject_name(si.subject).issuer_name(si.issuer).public_key(si.public_key())
          .serial_number(si.serial_number).not_valid_before(si.not_valid_before_utc).not_valid_after(si.not_valid_after_utc))
    for e in si.extensions: cb = cb.add_extension(e.value, e.critical)
    si = cb.add_extension(x509.SubjectAlternativeName([x509.DNSName('outside.example')]), False).sign(ik, hashes.SHA256())
    sl = cert('TSA', lk, si, sk, serial=106, san='inside.example')
    F.append(('self-issued-ca-nc-exempt', sl, lk, [si, ic], [root], [([sl, si, ic, root], (True, 'a self-issued CA that is not last is exempt from name checks (RFC 5280 section 6.1.3 (b) and (c)), and the signer meets the constraint'))]))
    # Added in round 14k after GPT's review: categories no corpus vector or earlier configuration covers.
    F.append(('non-self-signed-anchor', leaf, lk, [], [inter], [([leaf, inter], (True, 'the policy lists DER certificates as anchors and does not require them to be self-signed. The path ends at the intermediate as anchor'))]))
    ie2 = cert('Intermediate', ik, root, rk, serial=116, ca=True, end=-100)
    F.append(('non-self-signed-anchor-expired', leaf, lk, [], [ie2], [([leaf, ie2], (True, 'as non-self-signed-anchor, but the anchor ended before genTime, and step 6 requires the anchor the path ends at to be valid'))]))
    F.append(('issued-signer-as-anchor', leaf, lk, [inter], [leaf], [([leaf], (True, 'the signer is itself the trust anchor. Step 6 still checks its validity and its timestamping key usage, which it meets'))]))
    ku2 = cert('Intermediate', ik, root, rk, serial=110, ca=True, key_cert_sign=False); lu = cert('TSA', lk, ku2, ik, serial=111)
    F.append(('intermediate-keyusage-no-certsign', lu, lk, [ku2], [root], [([lu, ku2, root], (False, 'the intermediate is a CA whose key usage does not allow certificate signing (RFC 5280 section 6.1.4 (n))'))]))
    uc = cert('Intermediate', ik, root, rk, serial=112, ca=True, unknown_critical=True); lc = cert('TSA', lk, uc, ik, serial=113)
    F.append(('intermediate-unknown-critical', lc, lk, [uc], [root], [([lc, uc, root], (False, 'the intermediate carries a critical extension the verifier does not recognize (RFC 5280 section 6.1.4 (o))'))]))
    rk2 = key(); ro = cert('Upper Intermediate', rk2, i0, i0k, serial=114, ca=True); lr = cert('TSA', lk, ro, rk2, serial=115)
    F.append(('self-issued-ca-under-pathlen', lr, lk, [ro, i0], [root], [([lr, ro, i0, root], (True, 'a self-issued CA does not count toward the upper intermediate\'s path length constraint of 0 (RFC 5280 section 6.1.4 (l))'))]))
    F.append(('two-anchors-constrained-first', leaf, lk, [inter], [nc, root], [([leaf, inter, nc], ANCHOR_EXT), ([leaf, inter, root], OK)]))
    return F

def normative(paths, gen):
    def ok(c): return Fraction(int(c.not_valid_before_utc.timestamp())) <= gen <= Fraction(int(c.not_valid_after_utc.timestamp()))
    if any(acceptable is None for _, (acceptable, _) in paths): return None
    return any(acceptable and all(ok(c) for c in p) for p, (acceptable, _) in paths)

def breaks_profile(certs):
    """True when two different certificates in the configuration share issuer and serial number (RFC 5280 section 4.1.2.2)."""
    seen = {}
    for c in certs:
        k = (c.issuer.public_bytes(), c.serial_number)
        if k in seen and der(seen[k]) != der(c): return True
        seen.setdefault(k, c)
    return False

def matches(diagnostics, expect):
    """Every OpenSSL run reported at least one error, every error is allowed, and each run shows a required one."""
    allowed, required = expect
    return bool(diagnostics) and all(errs and set(errs) <= allowed and set(errs) & required for errs in diagnostics)

def classify(label, form, inclusive, want, result, diagnostics, profile_broken, expect=None, signer_late=False):
    """Returns (class, note). result is token_bound's answer, or None when no token could be made. diagnostics are the
    OpenSSL errors of `openssl verify`, one list per instant the reference uses. expect is the refusal a case the text
    refuses must show, as (allowed errors, required errors). signer_late says the signer begins after genTime."""
    if result is None: return 'not evaluated', ''
    if label in OUTSIDE_PROFILE:
        return ('outside the profile', OUTSIDE) if profile_broken else ('NEW DIFFERENCE', 'listed as outside the profile, but no serial number is reused')
    got = result['state'] == 'established'
    step6 = result['state'] == 'failed' and result['reason'] == 'TIME_EVIDENCE_INVALID'
    why = result['detail'].get('why', '')
    if got and want: return 'agrees', 'accepted'
    if not got and not want:
        if step6 and why == 'signer not yet valid at genTime' and signer_late: return 'agrees', 'refused: signer not yet valid'
        if step6 and why == 'RFC 3161 verification' and expect and matches(diagnostics, expect):
            return 'agrees', 'refused, OpenSSL errors ' + ', '.join(str(e) for e in sorted({e for errs in diagnostics for e in errs}))
        return 'refused for another reason', f"{result['state']}:{result['reason']} {why} {diagnostics}"
    lim = classify_known(label, form, inclusive)
    if lim and want and not got and step6 and why == 'RFC 3161 verification' and matches(diagnostics, PREDICTS[lim]):
        return 'known limit', lim
    return 'NEW DIFFERENCE', f"{result['state']}:{result['reason']} {why} {diagnostics}"

def self_test():
    """The classifier must not let an unrelated refusal, an unrelated OpenSSL error or a false acceptance pass as a limit
    or as agreement."""
    refused = {'state': 'failed', 'reason': 'TIME_EVIDENCE_INVALID', 'detail': {'why': 'RFC 3161 verification'}}
    ok = {'state': 'established', 'reason': None, 'detail': {}}
    ctx = {'state': 'unresolved', 'reason': 'CONTEXT_INVALID', 'detail': {'why': 'x'}}
    cms = {'state': 'failed', 'reason': 'TIME_EVIDENCE_INVALID', 'detail': {'why': 'CMS signature'}}
    late = {'state': 'failed', 'reason': 'TIME_EVIDENCE_INVALID', 'detail': {'why': 'signer not yet valid at genTime'}}
    PSV, NCA = NEGATIVE['intermediate-name-constraint'], NEGATIVE['intermediate-non-ca']
    cases = [
        (('anchor-name-constraint', 'whole', True, True, refused, [[47]], False), 'known limit'),
        (('anchor-name-constraint', 'whole', True, True, ctx, [[47]], False), 'NEW DIFFERENCE'),
        (('anchor-name-constraint', 'whole', True, True, cms, [[47]], False), 'NEW DIFFERENCE'),
        (('anchor-name-constraint', 'whole', True, True, refused, [[7]], False), 'NEW DIFFERENCE'),
        (('anchor-name-constraint', 'whole', True, True, refused, [], False), 'NEW DIFFERENCE'),
        (('anchor-keyusage-no-certsign', 'whole', True, True, refused, [[32, 7]], False), 'NEW DIFFERENCE'),
        (('anchor-keyusage-no-certsign', 'whole', True, True, refused, [sorted(CA_SIGNING)], False), 'known limit'),
        (('intermediate-name-constraint', 'whole', True, False, ok, [], False, PSV), 'NEW DIFFERENCE'),
        (('intermediate-name-constraint', 'whole', True, False, refused, [[47]], False, PSV), 'agrees'),
        (('intermediate-name-constraint', 'whole', True, False, ctx, [], False, PSV), 'refused for another reason'),
        (('intermediate-name-constraint', 'whole', True, False, cms, [], False, PSV), 'refused for another reason'),
        (('intermediate-non-ca', 'whole', True, False, refused, [[10]], False, NCA), 'refused for another reason'),
        (('intermediate-non-ca', 'whole', True, False, refused, [sorted(CA_SIGNING) + [7]], False, NCA), 'refused for another reason'),
        (('leaf-starting-at-g-plus-1', 'fraction', True, False, late, [], False, (VALIDITY, VALIDITY), True), 'agrees'),
        (('leaf-starting-at-g-plus-1', 'fraction', True, False, late, [], False, (VALIDITY, VALIDITY), False), 'refused for another reason'),
        (('anchor-starting-at-g-plus-1', 'fraction', True, False, refused, [[NO_ANCHOR]], False, (VALIDITY | REMOVED, VALIDITY | REMOVED)), 'agrees'),
        (('anchor-starting-at-g-plus-1', 'whole', True, False, refused, [[NO_ANCHOR]], False, (VALIDITY, VALIDITY)), 'refused for another reason'),
        (('touching-path-boundaries', 'whole', True, True, refused, [[10]], False), 'NEW DIFFERENCE'),
        (('equal-names-reused-serial', 'whole', True, True, refused, [], False), 'NEW DIFFERENCE'),
        (('equal-names-reused-serial', 'whole', True, True, refused, [], True), 'outside the profile'),
        (('single-path', 'whole', True, True, ok, [], False), 'agrees'),
    ]
    SUBJ = frozenset({'CN = Root', 'CN = TSA'})
    FAIL47 = 'CN = Root\nerror 47 at 1 depth lookup: permitted subtree violation\nerror diag-leaf.pem: verification failed\n'
    parsed = [parse_verify(FAIL47, 2, SUBJ),
              parse_verify('CN = Root\nerror 47 at 1 depth lookup: permitted subtree violation\nsome other failure\nerror diag-leaf.pem: verification failed\n', 2, SUBJ),
              parse_verify('diag-leaf.pem: OK\n', 0, SUBJ), parse_verify('Could not open file\n', 1, SUBJ),
              parse_verify(FAIL47, 0, SUBJ),                                             # GPT round 14l: failure output with a successful exit
              parse_verify(FAIL47.replace('CN = Root\n', 'CN = Root\nmode = unrelated\n'), 2, SUBJ),   # GPT: an unrelated line shaped like a subject
              parse_verify('diag-leaf.pem: OK\n' + FAIL47, 2, SUBJ),                     # GPT: the OK line beside an error
              parse_verify('CN = Elsewhere\nerror 47 at 1 depth lookup: permitted subtree violation\nerror diag-leaf.pem: verification failed\n', 2, SUBJ),
              parse_verify(FAIL47 + 'error diag-leaf.pem: verification failed\n', 2, SUBJ),                  # run A9: the result line twice
              parse_verify(FAIL47.replace('diag-leaf.pem', 'unrelated.pem'), 2, SUBJ),                     # run A9: a result line for another file
              parse_verify('error diag-leaf.pem: verification failed\nCN = Root\nerror 47 at 1 depth lookup: permitted subtree violation\n', 2, SUBJ)]   # run A9: the result line first
    cases += [(('anchor-name-constraint', 'whole', True, True, refused, [parsed[0]], False), 'known limit'),
              (('anchor-name-constraint', 'whole', True, True, refused, [parsed[1]], False), 'NEW DIFFERENCE'),
              (('intermediate-unknown-critical', 'whole', True, False, refused, [parsed[3]], False, NEGATIVE['intermediate-unknown-critical']), 'refused for another reason')]
    cases += [(('anchor-name-constraint', 'whole', True, True, refused, [p], False), 'NEW DIFFERENCE') for p in parsed[4:11]]
    if parsed[2] != []: cases.append((('single-path', 'whole', True, True, ok, [], False), 'NEW DIFFERENCE'))
    bad = [(a[0], want) for a, want in cases if classify(*a)[0] != want]
    print(f'classifier self test: {len(cases) - len(bad)} of {len(cases)}', *bad)
    return not bad

def instants(inclusive, form):
    """The whole seconds at which the reference runs OpenSSL, and whether certificates beginning at g + 1 are removed."""
    if inclusive and form != 'whole': return [G + 1], True
    if not inclusive and form == 'whole': return [G, G - 1], False
    return [G], False

def parse_verify(text, returncode, subjects=frozenset(), target='diag-leaf.pem'):
    """The X509_V_ERR codes of `openssl verify` output. Every line before the last non-empty one must be a numbered error,
    the subject line of a certificate in this configuration (`CN = name` or `CN=name`), or empty. The last non-empty line
    must be the one result line for the certificate checked, `target: OK` with exit status 0 and no numbered error, or
    `error target: verification failed` with a nonzero exit and at least one numbered error. A result line anywhere else, a
    second one, one naming another file, or any other line adds UNRECOGNIZED (rounds 14l, GPT and run A9)."""
    lines = [l for l in text.splitlines() if l.strip()]
    ok, failed = f'{target}: OK', f'error {target}: verification failed'
    codes = []
    for line in lines[:-1]:
        m = re.match(r'^error (\d+) at \d+ depth lookup: ', line)
        if m: codes.append(int(m.group(1)))
        elif line not in subjects: codes.append(UNRECOGNIZED)   # includes a result line before the end
    last = lines[-1] if lines else ''
    numbered = [c for c in codes if c >= 0]
    if not ((returncode == 0 and last == ok and not numbered) or (returncode != 0 and last == failed and numbered)):
        codes.append(UNRECOGNIZED)
    return codes

def subject_lines(certs):
    """The subject lines `openssl verify` prints for these certificates: `CN = name` (OpenSSL 3.0) or `CN=name` (OpenSSL 4.1).
    Every certificate here has a common name only."""
    out = set()
    for c in certs:
        attrs = list(c.subject)
        assert len(attrs) == 1 and attrs[0].oid == NameOID.COMMON_NAME, 'configurations use a common name only'
        out.update({f'CN = {attrs[0].value}', f'CN={attrs[0].value}'})
    return frozenset(out)

def diagnose(d, leaf, others, anchors, inclusive, form):
    out = []
    ts, drop = instants(inclusive, form)
    begins = lambda c: int(c.not_valid_before_utc.timestamp()) == G + 1
    for t in ts:
        a = [c for c in anchors if not (drop and begins(c))]; u = [c for c in others if not (drop and begins(c))]
        if not a: out.append([NO_ANCHOR]); continue   # every anchor was removed, so OpenSSL has nothing to validate against
        open(os.path.join(d, 'diag-anchors.pem'), 'wb').write(b''.join(pem(c) for c in a))
        open(os.path.join(d, 'diag-untrusted.pem'), 'wb').write(b''.join(pem(c) for c in u))
        open(os.path.join(d, 'diag-leaf.pem'), 'wb').write(pem(leaf))
        cmd = ['openssl', 'verify', '-CAfile', 'diag-anchors.pem', '-no-CApath', '-attime', str(t), '-purpose', 'timestampsign',
               '-policy_check', '-policy', '2.5.29.32.0', '-partial_chain'] + (['-untrusted', 'diag-untrusted.pem'] if u else []) + ['diag-leaf.pem']
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=d)
        out.append(parse_verify(r.stdout + r.stderr, r.returncode, subject_lines([leaf] + list(others) + list(anchors))))
    return out

def token(d, leaf, lk, others, form, gen_bytes):
    open(os.path.join(d, 'leaf.pem'), 'wb').write(pem(leaf))
    open(os.path.join(d, 'leaf.key'), 'wb').write(lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    open(os.path.join(d, 'chain.pem'), 'wb').write(b''.join(pem(c) for c in others))
    open(os.path.join(d, form + '.der'), 'wb').write(P.tstinfo(DIGEST, gen_bytes, accuracy_der=P.der(0x30, P.i(1))))
    cmd = ['openssl', 'cms', '-sign', '-binary', '-nodetach', '-cades', '-outform', 'DER', '-econtent_type', '1.2.840.113549.1.9.16.1.4',
           '-md', 'sha256', '-in', form + '.der', '-signer', 'leaf.pem', '-inkey', 'leaf.key', '-out', form + '.tst']
    if others: cmd += ['-certfile', 'chain.pem']
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=d)
    if r.returncode: return None
    raw = open(os.path.join(d, form + '.tst'), 'rb').read()
    # Put the certificate set in the order given (leaf, then others), which the binding's DER order rule exempts,
    # so the order in which OpenSSL meets candidate issuers is the configuration's.
    outer = S.offsets(raw, 0, len(raw))[0]; ci = S.offsets(raw, outer[2], outer[3]); sd = S.offsets(raw, ci[1][2], ci[1][3])[0]
    body = b''.join(P.der(0xa0, b''.join(der(c) for c in [leaf] + others)) if f[0] == 0xa0 else raw[f[1]:f[3]] for f in S.offsets(raw, sd[2], sd[3]))
    raw = P.der(0x30, raw[ci[0][1]:ci[0][3]] + P.der(0xa0, P.der(0x30, body)))
    path = os.path.join(d, form + '-final.tst'); open(path, 'wb').write(raw); return path

def main():
    if not self_test(): sys.exit(2)
    # With a file argument, the reference's own step 6 OpenSSL runs are recorded there, one JSON line each, after a line
    # naming the case. This is research evidence only and does not change any result or count (round 14l). This suite creates
    # the file and writes the case lines itself, so those writes are guarded and counted here, with a digest of the lines and the
    # number of runs written before each, and the reference keeps its own record (round 14m, run A10). trace14.py then says
    # whether the trace is complete.
    trace = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else None
    created = True; marks = {'written': 0, 'not_written': 0, 'digest': hashlib.sha256(), 'positions': []}
    if trace:
        try: open(trace, 'w').close()
        except Exception: created = False
        os.environ['AAR_STEP6_TRACE'] = trace
    inclusive = S.openssl_notafter_inclusive()
    version = subprocess.run(['openssl', 'version'], capture_output=True, text=True).stdout.strip()
    counts = {'agrees': 0, 'known limit': 0, 'outside the profile': 0, 'refused for another reason': 0, 'not evaluated': 0, 'NEW DIFFERENCE': 0}
    refused_as_expected = 0
    known_seen = set(); known_expected = set()
    with tempfile.TemporaryDirectory() as td:
        for n, (label, leaf, lk, others, anchors, paths) in enumerate(configurations()):
            policy = {'policy_id': 'portability-' + label, 'version': '1', 'entries': [{
                'signer_certificate': base64.b64encode(der(leaf)).decode(), 'trust_anchors': [base64.b64encode(der(c)).decode() for c in anchors],
                'policy_oid': '1.2.3.4.1', 'floor_ns': NS, 'absent_accuracy_ns': NS, 'compromised_at': None}]}
            broken = breaks_profile([leaf] + others + anchors)
            for form, gen_bytes, frac in FORMS:
                d = os.path.join(td, f'{n:02d}-{form}'); os.mkdir(d)
                want = normative(paths, G + frac)
                if classify_known(label, form, inclusive): known_expected.add((label, form))
                tok = token(d, leaf, lk, others, form, gen_bytes)
                if trace:
                    try:
                        line = json.dumps({'case': label, 'form': form}) + '\n'
                        with open(trace, 'a') as f: f.write(line)
                        marks['written'] += 1; marks['digest'].update(line.encode()); marks['positions'].append(S.STEP6_TRACE['written'])
                    except Exception: marks['not_written'] += 1
                result = S.token_bound(tok, DIGEST, policy) if tok else None
                diags = diagnose(d, leaf, others, anchors, inclusive, form) if result and result['state'] != 'established' else []
                removal = inclusive and form != 'whole'
                if label in NEGATIVE: expect = NEGATIVE[label]
                else: expect = (VALIDITY | REMOVED, VALIDITY | REMOVED) if removal else (VALIDITY, VALIDITY)
                signer_late = Fraction(int(leaf.not_valid_before_utc.timestamp())) > G + frac
                cls, note = classify(label, form, inclusive, want, result, diags, broken, expect, signer_late)
                if cls == 'agrees' and note.startswith('refused'): refused_as_expected += 1
                if cls == 'known limit': known_seen.add((label, form))
                counts[cls] += 1
                got = None if result is None else result['state'] == 'established'
                print(f'{cls:26} {label:32} {form:14} normative {"none" if want is None else ("valid" if want else "invalid"):8} reference {"-" if got is None else ("valid" if got else "invalid"):8} {note}')
    for k in sorted(known_expected - known_seen): print('limit no longer seen:', *k)
    total = sum(counts.values())
    if trace:
        import trace14
        print(trace14.record(trace, 0, trace14.runs_of(S.STEP6_TRACE), dict(marks, digest=marks['digest'].hexdigest()), created))   # round 14n: commitments kept beside the trace
    print(f'{version}, notAfter second {"accepted" if inclusive else "refused"}')
    print(f'{total} portability cases: {counts["agrees"]} agree ({counts["agrees"] - refused_as_expected} accepted, {refused_as_expected} refused at the intended condition), '
          f'{counts["known limit"]} known limits, {counts["outside the profile"]} outside the profile, {counts["refused for another reason"]} refused for another reason, '
          f'{counts["not evaluated"]} not evaluated, {counts["NEW DIFFERENCE"]} new differences')
    sys.exit(1 if counts['NEW DIFFERENCE'] or counts['not evaluated'] or counts['refused for another reason'] else 0)

if __name__ == '__main__': main()
