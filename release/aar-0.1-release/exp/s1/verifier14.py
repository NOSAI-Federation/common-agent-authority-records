# Reference verifier for BINDING-0.1-draft-5 (round 14; earlier verifier13 for draft 3): verify(documents, context) returns the abstract result object of section 8.3.
# documents: {input_id: document text}. context: the abstract verifier context of section 7. Built on binding.py (Ed25519,
# JCS, strict JSON), s2v5.py (RFC 3161) and scenario9.py (evaluation rules). Round 13 step 2 (GPT round 13 sequence).
import sys, json, os, re, tempfile, calendar, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scenario10 as S9, s2v5, datetime
from binding import strict_load, verify_artifact, digest, BIND, Malformed
BINDING = BIND
MAX_BYTES, MAX_DEPTH, MAX_ASSERTIONS, MAX_EVIDENCE, MAX_PROOF_HEX = 1_048_576, 64, 256, 32, 131_072
PROOF = re.compile(r'([0-9a-f]{2})+')
def depth(v, d=1):
    # open objects and arrays only, the outer envelope at depth 1. Scalars add nothing (round 14 fix: they were counted).
    if isinstance(v, dict): return max([d] + [depth(x, d + 1) for x in v.values() if isinstance(x, (dict, list))])
    if isinstance(v, list): return max([d] + [depth(x, d + 1) for x in v if isinstance(x, (dict, list))])
    return d - 1
def bad_char(c):   # RFC 7493 section 2.1: no surrogates, no noncharacters (draft 5.1 section 3, builder A11)
    o = ord(c); return 0xd800 <= o <= 0xdfff or 0xfdd0 <= o <= 0xfdef or (o & 0xfffe) == 0xfffe
def lone_surrogate(v):
    if isinstance(v, str): return any(bad_char(c) for c in v)
    if isinstance(v, dict): return any(lone_surrogate(k) or lone_surrogate(x) for k, x in v.items())
    if isinstance(v, list): return any(lone_surrogate(x) for x in v)
    return False
EPOCH = datetime.datetime(1970, 1, 1)
MAX_NS = (datetime.datetime(9999, 12, 31, 23, 59, 59) - EPOCH).days * 86400 * 10**9 + (23 * 3600 + 59 * 60 + 59) * 10**9 + 999_999_999
def ns_time(ns):
    # minimal RFC 3339: no fraction when it is zero, no trailing zeros. Exact over years 0001 to 9999 (integers, never floats).
    s_, f_ = divmod(ns, 10**9)
    t = EPOCH + datetime.timedelta(seconds=s_)
    frac = ('%09d' % f_).rstrip('0')
    return '%04d-%02d-%02dT%02d:%02d:%02d' % (t.year, t.month, t.day, t.hour, t.minute, t.second) + ('.' + frac if frac else '') + 'Z'
def read_bytes(data):
    """section 3 stage 1 at the byte boundary (round 14h, run C C07): bytes that are not well-formed UTF-8 (RFC 3629: no
    overlong forms, no encoded surrogates, nothing above U+10FFFF, no truncated sequence) are MALFORMED_ARTIFACT, and so is
    a leading byte order mark. Well-formed bytes go on as text."""
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_BYTES or data[:3] == b'\xef\xbb\xbf': return 'failed:MALFORMED_ARTIFACT', None
    try: text = bytes(data).decode('utf-8', 'strict')
    except UnicodeDecodeError: return 'failed:MALFORMED_ARTIFACT', None
    return read(text)
def read(text):
    """section 3 stages 1 and 2: ('established', envelope) or (result string, None)."""
    if not isinstance(text, str) or len(text.encode('utf-8', 'surrogatepass')) > MAX_BYTES: return 'failed:MALFORMED_ARTIFACT', None
    try: env = strict_load(text)
    except Exception: return 'failed:MALFORMED_ARTIFACT', None
    if depth(env) > MAX_DEPTH or lone_surrogate(env): return 'failed:MALFORMED_ARTIFACT', None
    if not isinstance(env, dict) or set(env) != {'artifact', 'evidence'} or not isinstance(env['evidence'], list): return 'failed:MALFORMED_ARTIFACT', None
    art = env['artifact']
    if isinstance(art, dict) and set(art) == {'protected', 'signature'} and isinstance(art['protected'], dict):
        b = art['protected'].get('binding')
        if isinstance(b, str) and b and b != BIND: return 'unresolved:UNSUPPORTED_BINDING', None
    if len(env['evidence']) > MAX_EVIDENCE: return 'failed:MALFORMED_ARTIFACT', None
    try: verify_artifact(art)
    except Exception: return 'failed:MALFORMED_ARTIFACT', None
    c = art['protected']['content']
    if not S9.envelope_structure(c) or len(c['assertions']) > MAX_ASSERTIONS: return 'failed:MALFORMED_ARTIFACT', None
    if any(a.get('assertion_id') == '' for a in c['assertions']): return 'failed:MALFORMED_ARTIFACT', None   # identifiers are non-empty (builder A12)
    return 'established', env
def evidence_entry(entry, dhex, policy):
    """section 3 stage 3 and section 10: (state string, upper_ns or None, provenance or None)."""
    if not isinstance(entry, dict) or set(entry) != {'type', 'proof'} or not isinstance(entry['type'], str) or not entry['type'] \
       or not isinstance(entry['proof'], str) or len(entry['proof']) > MAX_PROOF_HEX or not PROOF.fullmatch(entry['proof']):
        return 'failed:TIME_EVIDENCE_INVALID', None, {}
    if entry['type'] != 'rfc3161': return 'unresolved:UNSUPPORTED_EVIDENCE_MECHANISM', None, {}
    with tempfile.NamedTemporaryFile(suffix='.tst', delete=False) as f: f.write(bytes.fromhex(entry['proof'])); path = f.name
    try: r = s2v5.token_bound(path, dhex, policy)
    finally: os.unlink(path)
    st = r['state'] + (':' + r['reason'] if r['reason'] else '')
    d = r['detail']
    prov = {}
    if 'policy_id' in d:   # an entry was selected (section 10.2)
        prov = {'policy_id': d['policy_id'], 'version': d['version'], 'entry': d['entry'], 'signer_certificate_sha256': d['signer'], 'policy_oid': d['policy']}
    if r['upper_ns'] is not None and r['upper_ns'] > MAX_NS: return 'failed:TIME_EVIDENCE_INVALID', None, prov   # bound beyond 9999-12-31T23:59:59.999999999Z
    return st, r['upper_ns'], prov
LISTS = ('party_records', 'key_bindings', 'observations', 'representation', 'representation_complete', 'authority_statements', 'action_authority_statements')
def context_shape_ok(c):
    """section 7.1 container shape: required fields present with their container types. Values are checked by the rules that use them."""
    if not isinstance(c, dict) or not isinstance(c.get('context_id'), str) or not isinstance(c.get('evaluation_time'), str): return False
    if any(not isinstance(c.get(k), list) for k in LISTS): return False
    tp = c.get('timestamp_policy')
    if not isinstance(tp, dict) or not isinstance(tp.get('policy_id'), str) or not isinstance(tp.get('version'), str) or not isinstance(tp.get('entries'), list): return False
    return 'verification_question' not in c or isinstance(c['verification_question'], dict)
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
def verify(documents, context):
    if not context_shape_ok(context):
        return {'binding': BINDING, 'context_id': None, 'timestamp_policy': None, 'inputs': {}, 'artifacts': {}, 'findings': [{'code': 'CONTEXT_SHAPE_INVALID', 'artifacts': [], 'inputs': []}]}
    tp = context.get('timestamp_policy') if isinstance(context, dict) else None
    out = {'binding': BINDING, 'context_id': context.get('context_id') if isinstance(context, dict) else None,
           'timestamp_policy': {'policy_id': tp.get('policy_id'), 'version': tp.get('version')} if isinstance(tp, dict) else None,
           'inputs': {}, 'artifacts': {}, 'findings': []}
    if len(documents) > S9.MAX_DOCUMENTS:
        out['findings'].append({'code': 'INPUT_LIMIT_EXCEEDED', 'artifacts': [], 'inputs': []}); return out
    envs, seen = {}, {}
    for iid in sorted(documents):
        st, env = read(documents[iid])
        out['inputs'][iid] = {'structure': st}
        if env is None: continue
        d = 'sha256:' + digest(env['artifact']).hex()
        out['inputs'][iid]['artifact'] = d
        seen.setdefault(d, []).append(iid); envs.setdefault(d, []).append((iid, env))
    # existence per artifact (section 10.4), from every input that presents it and from trusted observations
    obs = context.get('observations', [])
    def ok_obs(o): return isinstance(o, dict) and set(o) == {'artifact_digest', 'observed_at'} and isinstance(o['artifact_digest'], str) and bool(DIGEST.fullmatch(o['artifact_digest'])) and S9.ok_time(o['observed_at'])
    bad_obs = [o for o in obs if not ok_obs(o)]
    bad_all = any(not (isinstance(o, dict) and isinstance(o.get('artifact_digest'), str) and DIGEST.fullmatch(o['artifact_digest'])) for o in bad_obs)
    bad_digests = {o['artifact_digest'] for o in bad_obs if not bad_all}
    bounds, exist = {}, {}
    for d, items in envs.items():
        entries, ups = [], []
        for iid, env in items:
            for k, e in enumerate(env['evidence']):
                st, u, prov = evidence_entry(e, d[7:], tp)
                row = {'input': iid, 'index': k, 'type': e.get('type') if isinstance(e, dict) and isinstance(e.get('type'), str) else None, 'state': st, 'provenance': prov}
                entries.append(row)
                if u is not None: ups.append((u, {'input': iid, 'index': k}))
        for j, o in enumerate(obs):
            if ok_obs(o) and o['artifact_digest'] == d: ups.append((S9.utc(o['observed_at']), {'observation': j}))
        if bad_all or d in bad_digests:   # a defective observation of this digest might be the earliest bound (builder A10)
            exist[d] = ({'state': 'unresolved:CONTEXT_INVALID', 'upper_bound': None, 'sources': []}, entries); continue
        if ups:
            U = min(u for u, _ in ups)
            ex = {'state': 'established', 'upper_bound': ns_time(U), 'sources': [s for u, s in ups if u == U]}
            bounds[d] = [ns_time(U)]
        else:
            unr = [r['state'] for r in entries if r['state'].startswith('unresolved')]
            ex = {'state': unr[0] if unr else 'not_established', 'upper_bound': None, 'sources': []}
        exist[d] = (ex, entries)
    # evaluation rules, one evaluation per artifact under its first input id
    first = {d: items[0] for d, items in envs.items()}
    ctx = dict(context); ctx['existence_bounds'] = bounds; ctx['observations'] = []
    ctx.setdefault('representation', []); ctx.setdefault('representation_complete', [])
    ev = S9.evaluate({iid: env for d, (iid, env) in first.items()}, ctx) if first else {}
    name_to_d = {iid: d for d, (iid, _) in first.items()}
    for d, (iid, env) in first.items():
        r = ev[iid]; ex, entries = exist[d]
        art = {'inputs': seen[d], 'integrity': r['integrity'], 'attribution': r['attribution'], 'existence': ex, 'evidence': entries, 'assertions': {}}
        for aid, a in r['assertions'].items():
            row = {k: a[k] for k in ('assertion_structure', 'self_attestation')}
            row['kind'] = a['kind'] if isinstance(a['kind'], str) else None
            row['claimed_basis'] = a['claimed_basis'] if isinstance(a['claimed_basis'], str) else None
            for k in ('scope_extent', 'authority_resolution', 'action_authority_link', 'question_relevance', 'unknown_fields'):
                if k in a: row[k] = a[k]
            row['provenance'] = a['provenance']
            row['links'] = []
            for l in a['links']:
                lo = {'relation': l['relation'], 'assertion_id': l['assertion_id']}
                if 'target' in l: lo['target'] = l['target']
                for k in ('reference_resolution', 'attributed_link_claim', 'authority_match', 'relationship_support', 'recipient', 'provenance'):
                    if k in l: lo[k] = l[k]
                row['links'].append(lo)
            art['assertions'][aid] = row
        out['artifacts'][d] = art
    for d, n in sorted(seen.items()):
        if len(n) > 1: out['findings'].append({'code': 'DUPLICATE_ARTIFACT', 'artifacts': [d], 'inputs': n})
    return out
# ---- comparison, section 8.5
def _time_ns(t):
    """section 4 time to integer nanoseconds, or None when t is not a section 4 time."""
    import calendar
    m = re.fullmatch(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z', t, re.ASCII) if isinstance(t, str) else None
    if not m: return None
    try: datetime.datetime(*(int(x) for x in m.groups()[:6]))
    except ValueError: return None
    if not 1 <= int(m.group(1)) or int(m.group(6)) > 59: return None
    return calendar.timegm(tuple(int(x) for x in m.groups()[:6]) + (0, 0, 0)) * 10**9 + int((m.group(7) or '').ljust(9, '0'))
def _key(x): return json.dumps(x, sort_keys=True, ensure_ascii=False)
def compare(got, want, path='$'):
    """differences under section 8.5. Object members are order independent. existence.sources and findings are sets. upper_bound
    compares as a time. Every other list, provenance statements, rows and links included, is compared position by position,
    because 8.5 makes it ordered. Whether a result is well formed (sorted lists, minimal upper_bound) is result_form_problems,
    not this function (GPT round 14d, section 6)."""
    diffs = []
    def walk(a, b, p, key=None):
        if key == 'upper_bound' and isinstance(a, str) and isinstance(b, str) and _time_ns(a) is not None and _time_ns(b) is not None:
            if _time_ns(a) != _time_ns(b): diffs.append(f'{p}: {a!r}, expected {b!r}')
            return
        if key in ('sources', 'findings') and isinstance(a, list) and isinstance(b, list):
            ka, kb = sorted(map(_key, a)), sorted(map(_key, b))
            if ka != kb: diffs.append(f'{p}: set {ka}, expected {kb}')
            return
        if isinstance(a, dict) and isinstance(b, dict):
            for k in sorted(set(a) | set(b)):
                if k not in a: diffs.append(f'{p}.{k}: missing')
                elif k not in b: diffs.append(f'{p}.{k}: unexpected')
                else: walk(a[k], b[k], f'{p}.{k}', k)
        elif isinstance(a, list) and isinstance(b, list):
            if len(a) != len(b): diffs.append(f'{p}: {len(a)} items, expected {len(b)}')
            for i, (x, y) in enumerate(zip(a, b)): walk(x, y, f'{p}[{i}]')
        elif type(a) != type(b) or a != b: diffs.append(f'{p}: {a!r}, expected {b!r}')
    walk(got, want, path)
    return diffs
def result_problems(res):
    """every problem that makes a result malformed on its own (round 14h, run C C19): the result schema, then the form rules of
    result_form_problems. A result with any problem agrees with no result, itself included (8.5)."""
    import jsonschema
    sch = os.path.join(os.environ.get('AAR_SCHEMAS') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'schemas'), 'result.schema.json')
    errs = ['schema: ' + e.message[:160] for e in jsonschema.Draft202012Validator(json.load(open(sch))).iter_errors(res)]
    return errs + (result_form_problems(res) if isinstance(res, dict) else ['not an object'])
def agree(got, want):
    """8.5 agreement: both results well formed and no difference."""
    return not result_problems(got) and not result_problems(want) and not compare(got, want)
def result_form_problems(res):
    """section 8.3 and 8.5 form rules a single result must meet on its own: sorted inputs, unknown_fields and finding lists,
    ascending provenance positions, evidence ordered by input id then position, minimal upper_bound."""
    out = []
    def asc(xs, p, strict=True):
        if not isinstance(xs, list): return
        for i in range(1, len(xs)):
            if not (xs[i - 1] < xs[i] if strict else xs[i - 1] <= xs[i]): out.append(f'{p}: not in ascending order'); return
    for coll, items in [('findings', res.get('findings', []))] + [(f'{d}.existence.sources', a.get('existence', {}).get('sources', [])) for d, a in res.get('artifacts', {}).items()]:
        keys = [_key(x) for x in items] if isinstance(items, list) else []
        if len(keys) != len(set(keys)): out.append(f'{coll}: a member appears more than once')   # sets of unique members (round 14e)
    for i, f in enumerate(res.get('findings', [])):
        asc(f.get('artifacts'), f'findings[{i}].artifacts'); asc(f.get('inputs'), f'findings[{i}].inputs')
    for d, a in res.get('artifacts', {}).items():
        asc(a.get('inputs'), f'{d}.inputs')
        ev = a.get('evidence', [])
        keys = [(e.get('input'), e.get('index')) for e in ev if isinstance(e, dict)]
        if keys != sorted(keys): out.append(f'{d}.evidence: not ordered by input id, then position')
        ub = a.get('existence', {}).get('upper_bound')
        if ub is not None and (_time_ns(ub) is None or re.search(r'\.\d*0Z$|\.Z$', ub)): out.append(f'{d}.existence.upper_bound: not a minimal section 4 time')
        for aid, s_ in a.get('assertions', {}).items():
            asc(s_.get('unknown_fields'), f'{d}.{aid}.unknown_fields')
            provs = [(f'{d}.{aid}.provenance', s_.get('provenance', {}))] + [(f'{d}.{aid}.links[{j}].provenance', l.get('provenance', {})) for j, l in enumerate(s_.get('links', []))]
            for p, pv in provs:
                for prop, v in (pv or {}).items():
                    if isinstance(v, dict):
                        for lk in ('statements', 'rows', 'links'):
                            if lk in v: asc(v[lk], f'{p}.{prop}.{lk}')
    return out
