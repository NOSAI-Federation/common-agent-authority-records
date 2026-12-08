# S1 v10, round 14 (draft 5): standardized provenance objects (authority_resolution {source, statements}, action_authority_link
# {statements}, scope_extent {derived}, question_relevance {links}, recipient {basis, rows}), provenance always present on
# assertions and links, links not read from an assertion of an unsupported kind, declaration with optional declared_at and
# declared_effective_at (argentum-core mapping: revoked_at is a declared time, effective time unknown).
# S1 v9, round 13 (GPT round 12 and the second review of BINDING-0.1-draft-2.md, plus Claude's own reproduction).
#  1. One reference identity operation (same, different, undetermined) everywhere references are compared: combining action
#     statements, an authority_ref checked against its action's statement, authority_match and question_relevance.
#  2. relationship_support is one ordered table. Both ends' authority_resolution are inputs, so a target that contradicts the
#     context blocks the relationship whether or not the source names authority (second review H1).
#  3. authority_match separates an unavailable target (unresolved) from a present target that names no authority (not_applicable).
#  4. recipient: not_applicable when the target kind has no recipient field (declaration); a target that fails its structure
#     gives not_established; an identifier in two party records gives CONTEXT_CONFLICT; representation is evaluated over the
#     acknowledging artifact's possible signing interval with the attribution interval model.
#  5. self_attestation: an actor identifier in two party records is CONTEXT_CONFLICT, never BASIS_CONTRADICTED (own finding).
#  6. A field that the assertion's kind does not define is an unknown field: reported, never changing a result (own finding).
#  7. question_relevance follows links through assertions that name no authority, over any number of hops (own finding).
#  9. More than MAX_DOCUMENTS presented documents: nothing is evaluated or hashed, one INPUT_LIMIT_EXCEEDED finding (binding 14).
# 10. A document naming another binding is unresolved UNSUPPORTED_BINDING, never MALFORMED_ARTIFACT (own finding). The same
#     artifact in several inputs gives one DUPLICATE_ARTIFACT finding naming the inputs.
#  8. Every result is "state" or "state:REASON". Provenance (statements used, representation rows, links, derived scope) is
#     reported in a separate "provenance" object, never inside a state string.
import sys, json, hashlib, copy, calendar, time, re
sys.path.insert(0, '.')
exec(open('binding.py').read().split('R = {}')[0])
import mine
from scenario import KEYS
import datetime as _dt
from math import inf
RFC3339 = re.compile(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z', re.ASCII)
def utc(s):
    # integer nanoseconds. Calendar-checked (years 0001 to 9999), no leap second, fractions up to nine digits, never rounded.
    if s is None: return None
    m = RFC3339.fullmatch(s) if isinstance(s, str) else None
    if not m: raise ValueError('time form')
    Y, M, D, h, mi, sec = (int(x) for x in m.groups()[:6])
    _dt.datetime(Y, M, D, h, mi, sec)
    return calendar.timegm((Y, M, D, h, mi, sec, 0, 0, 0)) * 10**9 + int((m.group(7) or '').ljust(9, '0'))
def sign(party, content, key=None):
    sk, pub = KEYS[key or party]
    p = {'binding': BIND, 'alg': 'Ed25519', 'pub': pub, 'content': content}
    return {'protected': p, 'signature': sk.sign(signing_input(p)).hex()}
def ref(art): return 'sha256:' + digest(art).hex()
def nv(ns, v): return {'namespace': ns, 'value': v}
AUTH = {'authority_ref': nv('https://provider.example/grants', 'g-77'), 'authority_instance': nv('https://provider.example/grant-authorizations', 'g-77/auth-1')}
def record(issuer, rid, at, assertions): return {'record_form': 'revocation_record', 'record_id': rid, 'record_issuer': issuer, 'recorded_at': at, 'assertions': assertions}
KINDS = ('request', 'declaration', 'acknowledgement', 'application_report', 'notification')
REQUIRED = {'request': {'recipient', 'requested_at'}, 'declaration': set(),
            'acknowledgement': set(), 'application_report': {'outcome', 'authority_domain'}, 'notification': {'recipient'}}
OPTIONAL = {'request': {'scope', 'requested_effective_at'}, 'declaration': {'scope', 'declared_at', 'declared_effective_at'}, 'acknowledgement': {'received_at'},
            'application_report': {'scope', 'applied_at'}, 'notification': {'notified_at'}}
BASE = {'assertion_id', 'kind', 'actor', 'basis', 'actor_role', 'event_ref', 'related', 'authority_ref', 'action_ref', 'authority_instance'}
TIME_FIELDS = {'requested_at', 'requested_effective_at', 'declared_at', 'declared_effective_at', 'applied_at', 'received_at', 'notified_at'}
NEEDS_LINK = {'acknowledgement': 'answers', 'notification': 'notifies_about'}
NEEDS_AUTHORITY = {'request', 'declaration', 'application_report'}
HAS_SCOPE = {'request', 'declaration', 'application_report'}
HAS_RECIPIENT = {'request', 'notification'}
RELATIONS = {'answers': ({'acknowledgement'}, {'request', 'declaration', 'notification'}),
             'applies': ({'application_report'}, {'request', 'declaration'}),
             'notifies_about': ({'notification'}, {'request', 'declaration', 'application_report'})}
def _k(a): return a.get('kind') if isinstance(a, dict) and isinstance(a.get('kind'), str) else None
def defined(k): return BASE | REQUIRED.get(k, set()) | OPTIONAL.get(k, set())
def ok_time(s):
    if not isinstance(s, str): return False
    try: utc(s); return True
    except Exception: return False
def ok_nv(x): return isinstance(x, dict) and set(x) == {'namespace', 'value'} and all(isinstance(v, str) and v for v in x.values())
def ok_str(x): return isinstance(x, str) and x != ''
def S(x): return x.split(':', 1)[0]           # the state of a result string
def why(x): return x.split(':', 1)[1] if ':' in x else None
def envelope_structure(c):
    if not isinstance(c, dict) or set(c) != {'record_form', 'record_id', 'record_issuer', 'recorded_at', 'assertions'}: return False
    if c['record_form'] != 'revocation_record' or not ok_str(c['record_id']) or not ok_str(c['record_issuer']) or not ok_time(c['recorded_at']): return False
    return isinstance(c['assertions'], list) and all(isinstance(a, dict) for a in c['assertions'])
def ok_link(l):
    if not isinstance(l, dict) or not isinstance(l.get('relation'), str) or l['relation'] not in RELATIONS or not isinstance(l.get('assertion_id'), str) or not l['assertion_id']: return False
    if set(l) == {'relation', 'assertion_id'}: return True
    return set(l) == {'relation', 'target', 'assertion_id'} and isinstance(l['target'], str) and bool(re.fullmatch(r'sha256:[0-9a-f]{64}', l['target']))
def ok_scope(sc):
    if not isinstance(sc, dict) or sc.get('extent') not in ('total', 'partial', 'unknown'): return False
    if sc['extent'] == 'partial': return set(sc) == {'extent', 'items'} and isinstance(sc['items'], list) and len(sc['items']) > 0 and all(isinstance(i, str) and i for i in sc['items'])
    return set(sc) == {'extent'}
def kind_rules(a):
    """assertion_structure. Only fields the kind defines are checked. Any other field is unknown and changes nothing."""
    if not isinstance(a, dict): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    k = a.get('kind')
    if not isinstance(k, str): return 'failed:STRUCTURE_INVALID_FOR_KIND'   # round 14b: a missing kind is a missing required field (builder A3)
    if k not in REQUIRED: return 'unresolved:UNSUPPORTED_ASSERTION_KIND'   # nothing else is checked for an unsupported kind (builder A4)
    if not ok_str(a.get('actor')) or ('actor_role' in a and not isinstance(a['actor_role'], str)) or ('event_ref' in a and not ok_nv(a['event_ref'])): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    if not (REQUIRED[k] <= set(a)) or any(a[f] is None for f in REQUIRED[k]) or a.get('basis') not in ('self', 'observed', 'relayed', 'inferred', 'unknown'): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    for f in ('recipient', 'authority_domain'):
        if f in defined(k) and f in a and not ok_str(a[f]): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    for f in ('authority_ref', 'action_ref', 'authority_instance'):
        if f in a and not ok_nv(a[f]): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    if k in NEEDS_AUTHORITY and 'authority_ref' not in a and 'action_ref' not in a: return 'failed:STRUCTURE_INVALID_FOR_KIND'
    if 'authority_instance' in a and 'authority_ref' not in a: return 'failed:STRUCTURE_INVALID_FOR_KIND'
    rel = a.get('related', [])
    if not isinstance(rel, list) or not all(ok_link(l) for l in rel): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    if len({json.dumps(l, sort_keys=True) for l in rel}) != len(rel): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    if k in NEEDS_LINK and NEEDS_LINK[k] not in {l['relation'] for l in rel}: return 'failed:STRUCTURE_INVALID_FOR_KIND'
    if k in HAS_SCOPE and 'scope' in a and not ok_scope(a['scope']): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    if k == 'application_report':
        if a['outcome'] not in ('applied', 'partially_applied', 'refused', 'pending'): return 'failed:STRUCTURE_INVALID_FOR_KIND'
        if 'applied_at' in a and a['outcome'] not in ('applied', 'partially_applied'): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    for f in TIME_FIELDS & defined(k):
        if f in a and not ok_time(a[f]): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    return 'established'
# ---- reference identity (binding 7.3): one operation, three outcomes
def equiv_classes(ctx):
    st_ = ctx.get('authority_statements', [])
    if not isinstance(st_, list): return None, 'unresolved:CONTEXT_INVALID'
    out = {}
    for kind in ('same_authority', 'same_instance'):
        parent = {}
        def find(x):
            while parent.setdefault(x, x) != x: x = parent[x]
            return x
        for s_ in st_:
            if not isinstance(s_, dict) or len(s_) != 1 or next(iter(s_)) not in ('same_authority', 'same_instance'): return None, 'unresolved:CONTEXT_INVALID'
            refs = next(iter(s_.values()))
            if not isinstance(refs, list) or len(refs) < 2 or not all(ok_nv(r) for r in refs): return None, 'unresolved:CONTEXT_INVALID'
            if next(iter(s_)) != kind: continue
            keys = [json.dumps(r, sort_keys=True) for r in refs]
            for k_ in keys[1:]: parent[find(k_)] = find(keys[0])
        out[kind] = {k_: find(k_) for k_ in list(parent)}
        # draft 8 round 14e: two values of one namespace may share a class only when statements naming them together join them,
        # directly or through other values of that namespace. A class that holds them only through another namespace (fan-in such
        # as [a:1, b:7] and [a:2, b:7]) is a contradiction in the context, not an alias.
        conflicted = set()
        mine = [next(iter(x.values())) for x in st_ if next(iter(x)) == kind]
        for rep in set(out[kind].values()):
            members = [k_ for k_, r_ in out[kind].items() if r_ == rep]
            by_ns = {}
            for k_ in members: by_ns.setdefault(json.loads(k_)['namespace'], []).append(k_)
            for ns_, vals in by_ns.items():
                if len(vals) < 2: continue
                p2 = {v: v for v in vals}
                def f2(v):
                    while p2[v] != v: v = p2[v]
                    return v
                for refs in mine:
                    ks = [json.dumps(r, sort_keys=True) for r in refs if r['namespace'] == ns_]
                    ks = [k_ for k_ in ks if k_ in p2]
                    for k_ in ks[1:]: p2[f2(k_)] = f2(ks[0])
                if len({f2(v) for v in vals}) > 1: conflicted.add(rep)
        out[kind + ':conflicted'] = conflicted
    return out, None
def same_ref(x, y, kind, ctx):
    """'same', 'different', 'undetermined', or 'unresolved:CONTEXT_INVALID'."""
    if x == y: return 'same'   # equal references need no statements (builder A23)
    cls, err = equiv_classes(ctx)
    if err: return err
    kx, ky = json.dumps(x, sort_keys=True), json.dumps(y, sort_keys=True)
    c = cls[kind]
    rx, ry = c.get(kx, kx), c.get(ky, ky)   # class representative, the reference itself when no statement names it
    if rx in cls[kind + ':conflicted'] or ry in cls[kind + ':conflicted']: return 'unresolved:CONTEXT_CONFLICT'
    if rx == ry: return 'same'
    # binding 7.3 (draft 8, GPT F4): identity is a property of whole classes. Two distinct classes that both hold a reference in
    # one namespace are different, because that namespace gives each thing one value unless a statement joins its values.
    def spaces(k, r): return {json.loads(m)['namespace'] for m, rr in c.items() if rr == r} | {json.loads(k)['namespace']}
    return 'different' if spaces(kx, rx) & spaces(ky, ry) else 'undetermined'
def identity_result(r):
    """map a same_ref outcome to a result string for comparisons."""
    return {'same': 'established', 'different': 'failed:SUBJECT_OR_AUTHORITY_MISMATCH', 'undetermined': 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED'}.get(r, r)
# ---- authority resolution (binding 12.4)
def ok_statement(s_):
    return isinstance(s_, dict) and set(s_) <= {'action_ref', 'authority_ref', 'authority_instance'} and ok_nv(s_.get('action_ref')) \
        and ok_nv(s_.get('authority_ref')) and ('authority_instance' not in s_ or ok_nv(s_['authority_instance']))
def statements(ctx):
    st_ = ctx.get('action_authority_statements', [])
    if not isinstance(st_, list) or not all(ok_statement(x) for x in st_): return None
    return st_
def combine(stmts, ctx):
    """Combine the statements for one action. Every pair of authorities, then every pair of stated instances, under the identity
    operation: any pair different is CONTEXT_CONFLICT, otherwise any pair undetermined is AUTHORITY_EQUIVALENCE_UNRESOLVED."""
    outs = []
    for field, kind in (('authority_ref', 'same_authority'), ('authority_instance', 'same_instance')):
        vals = [s_[field] for s_ in stmts if field in s_]
        outs += [same_ref(vals[i], vals[j], kind, ctx) for i in range(len(vals)) for j in range(i + 1, len(vals))]
    # binding 7.3: authority and instance comparisons are ranked together (round 14f own check; before, an undetermined
    # authority pair returned before a different instance pair was seen)
    for o in ('unresolved:CONTEXT_INVALID', 'unresolved:CONTEXT_CONFLICT'):
        if o in outs: return (o, None, None)
    if 'different' in outs: return ('unresolved:CONTEXT_CONFLICT', None, None)
    if 'undetermined' in outs: return ('unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED', None, None)
    insts = [s_['authority_instance'] for s_ in stmts if 'authority_instance' in s_]
    return ('established', stmts[0]['authority_ref'], insts[0] if insts else None)
def resolve(a, ctx):
    """{'state', 'authority', 'instance', 'statements', 'source'}. authority_ref is taken as written. action_ref resolves only
    through action_authority_statements. With both, a statement that maps the action elsewhere is a mismatch, an undetermined
    one is AUTHORITY_EQUIVALENCE_UNRESOLVED, and a conflicting or invalid context stays unresolved."""
    R = lambda st, au=None, ins=None, used=(), src=None: {'state': st, 'authority': au, 'instance': ins, 'statements': list(used), 'source': src}
    # draft 8 round 14e: only well-formed authority fields count, so an end whose assertion_structure failed is resolved from the
    # fields it writes correctly, and a malformed field is read as absent. An instance without authority_ref is never read.
    a = {k_: a[k_] for k_ in ('authority_ref', 'authority_instance', 'action_ref') if k_ in a and ok_nv(a[k_])}
    if 'authority_ref' not in a: a.pop('authority_instance', None)
    if 'authority_ref' not in a and 'action_ref' not in a: return R('not_applicable')
    m = None; used = []
    if 'action_ref' in a:
        st_ = statements(ctx)
        if st_ is None: return R('unresolved:CONTEXT_INVALID')
        used = [i for i, x in enumerate(st_) if x['action_ref'] == a['action_ref']]
        if used:
            m = combine([st_[i] for i in used], ctx)
            if m[0] != 'established': return R(m[0], used=used)
    if 'authority_ref' in a:
        if m:
            r = identity_result(same_ref(m[1], a['authority_ref'], 'same_authority', ctx))
            if r != 'established': return R(r, used=used)
            if m[2] and a.get('authority_instance'):
                r = identity_result(same_ref(m[2], a['authority_instance'], 'same_instance', ctx))
                if r != 'established': return R(r, used=used)
            return R('established', a['authority_ref'], a.get('authority_instance') or m[2], used, 'written_and_statements')
        return R('established', a['authority_ref'], a.get('authority_instance'), (), 'written')
    if not m: return R('unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED')
    return R('established', m[1], m[2], used, 'statements')
def action_link(a, ctx):
    st_ = statements(ctx)
    if st_ is None: return 'unresolved:CONTEXT_INVALID', []
    used = [i for i, x in enumerate(st_) if x['action_ref'] == a['action_ref']]
    if not used: return 'unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED', []
    return combine([st_[i] for i in used], ctx)[0], used
def compare_resolved(ra, rt, ctx, instance_required):
    r = identity_result(same_ref(ra['authority'], rt['authority'], 'same_authority', ctx))
    if r != 'established': return r
    if ra['instance'] and rt['instance']: return identity_result(same_ref(ra['instance'], rt['instance'], 'same_instance', ctx))
    return 'unresolved:INSTANCE_UNRESOLVED' if instance_required else 'established'
def question(ctx):
    q = ctx.get('verification_question')
    return q if isinstance(q, dict) else None
def instance_required(ctx):
    q = question(ctx)
    return q is not None and q.get('instance_required') is True   # only the question's own boolean counts (round 14h B2)
def authority_match(a, t, link_state, ctx):
    """binding 13.3. link_state: 'failed', 'unavailable' or 'present'. Source first wherever both ends could decide."""
    ra = resolve(a, ctx)
    if ra['state'] == 'not_applicable': return 'not_applicable'
    if link_state == 'failed': return 'not_applicable'
    if link_state == 'unavailable': return 'unresolved:LINK_TARGET_UNAVAILABLE'
    rt = resolve(t, ctx)
    if rt['state'] == 'not_applicable': return 'not_applicable'
    for r in (ra, rt):
        if S(r['state']) == 'failed': return r['state']
    for r in (ra, rt):
        if S(r['state']) == 'unresolved': return r['state']
    return compare_resolved(ra, rt, ctx, instance_required(ctx))
CONFLICT = object()   # a marker no party_id string can equal (round 14h B2)
def party_of(ctx, ident):
    if not ok_party_records(ctx.get('party_records')): return None
    hits = [p['party_id'] for p in ctx['party_records'] if ident in p['identifiers']]   # 7.1: an identifier in no record is unknown, a party_id is not an identifier (round 14h B2)
    return hits[0] if len(hits) == 1 else (CONFLICT if hits else None)
# ---- representation (binding 7.1, 13.4): the attribution interval model applied to representation rows
def ok_rep(row, parties, complete=False):
    keys = {'principal', 'kinds', 'valid_from', 'valid_until'} | (set() if complete else {'representative'})
    if not isinstance(row, dict) or set(row) != keys: return False
    if not all(isinstance(row[f], str) for f in (('principal',) if complete else ('principal', 'representative'))): return False   # round 14h B2
    if row['principal'] not in parties or (not complete and row['representative'] not in parties): return False
    if not isinstance(row['kinds'], list) or not row['kinds'] or not all(isinstance(k, str) and k in KINDS for k in row['kinds']): return False
    for f in ('valid_from', 'valid_until'):
        if row[f] is not None and not ok_time(row[f]): return False
    return row['valid_from'] is None or row['valid_until'] is None or utc(row['valid_from']) < utc(row['valid_until'])
def recipient_by_representation(ctx, pi, pr, U):
    """('established', rows) when representation rows for (pi, pr, acknowledgement) cover W = (-inf, U]. ('failed', rows) when
    completeness rows for pr cover W and no representation row overlaps it. Otherwise unresolved."""
    parties = {p['party_id'] for p in ctx['party_records']}
    rep, comp = ctx.get('representation', []), ctx.get('representation_complete', [])
    if not isinstance(rep, list) or not isinstance(comp, list) or not all(ok_rep(r, parties) for r in rep) or not all(ok_rep(r, parties, True) for r in comp):
        return 'unresolved:CONTEXT_INVALID', []
    iv = lambda r: {'from': utc(r['valid_from']), 'until': utc(r['valid_until'])}
    auth = [(i, iv(r)) for i, r in enumerate(rep) if r['representative'] == pi and r['principal'] == pr and 'acknowledgement' in r['kinds']]
    cmp_ = [(i, iv(r)) for i, r in enumerate(comp) if r['principal'] == pr and 'acknowledgement' in r['kinds']]
    pts = mine.pieces([x for _, x in auth + cmp_], U)
    if auth and all(any(mine.holds(x, p) for _, x in auth) for p in pts): return 'established', [i for i, _ in auth]
    if cmp_ and all(any(mine.holds(x, p) for _, x in cmp_) for p in pts) and not any(mine.holds(x, p) for _, x in auth for p in pts):
        return 'failed:RECIPIENT_MISMATCH', [i for i, _ in cmp_]
    return 'unresolved:RECIPIENT_UNRESOLVED', []
def ok_binding(b):
    return isinstance(b, dict) and set(b) == {'key', 'party', 'valid_from', 'valid_until'} and isinstance(b['key'], str) and bool(re.fullmatch(r'[0-9a-f]{64}', b['key'])) \
        and ok_str(b['party']) and all(x is None or ok_time(x) for x in (b['valid_from'], b['valid_until'])) \
        and (b['valid_from'] is None or b['valid_until'] is None or utc(b['valid_from']) < utc(b['valid_until']))
def ok_party_records(pr):
    if not isinstance(pr, list): return False
    ids = [p.get('party_id') if isinstance(p, dict) else None for p in pr]
    return all(isinstance(p, dict) and set(p) == {'party_id', 'identifiers'} and ok_str(p['party_id']) and isinstance(p['identifiers'], list) and all(ok_str(i) for i in p['identifiers']) for p in pr) \
        and len(set(ids)) == len(ids)
def attribution(ctx, pub, issuer, U):
    """section 9.2 in its stated order: KEY_BINDING_UNAVAILABLE, CONTEXT_INVALID for this key, issuer identifier in two records,
    ISSUER_IDENTITY_UNRESOLVED, a binding conflict meeting W, established, failed, KEY_VALIDITY_UNRESOLVED."""
    kb = ctx['key_bindings']
    if not ok_party_records(ctx['party_records']): return 'unresolved:CONTEXT_INVALID'
    bad = [b for b in kb if not ok_binding(b)]
    if any(not (isinstance(b, dict) and isinstance(b.get('key'), str) and re.fullmatch(r'[0-9a-f]{64}', b['key'])) for b in bad): return 'unresolved:CONTEXT_INVALID'
    mine_rows = [b for b in kb if isinstance(b, dict) and b.get('key') == pub]
    if not mine_rows: return 'unresolved:KEY_BINDING_UNAVAILABLE'
    parties = {p['party_id'] for p in ctx['party_records']}
    if any(not ok_binding(b) or b['party'] not in parties for b in mine_rows): return 'unresolved:CONTEXT_INVALID'
    pi = party_of(ctx, issuer)
    if pi is CONFLICT: return 'unresolved:CONTEXT_CONFLICT'
    if pi is None: return 'unresolved:ISSUER_IDENTITY_UNRESOLVED'
    rows = [{'party': b['party'], 'from': utc(b['valid_from']), 'until': utc(b['valid_until'])} for b in mine_rows]
    pts = mine.pieces(rows, U)
    owners = [{r['party'] for r in rows if mine.holds(r, p)} for p in pts]
    if any(len(o) > 1 for o in owners): return 'unresolved:CONTEXT_CONFLICT'
    if all(o == {pi} for o in owners): return 'established'
    if all(o and pi not in o for o in owners): return 'failed:ATTRIBUTION_FAILED'
    return 'unresolved:KEY_VALIDITY_UNRESOLVED'
def first(parts, state):
    """the first part whose state is `state`, in the given order, or None."""
    return next((p for p in parts if S(p) == state), None)
MAX_DOCUMENTS = 256
def evaluate(envs, ctx):
    if len(envs) > MAX_DOCUMENTS: return {'_findings': [{'code': 'INPUT_LIMIT_EXCEEDED', 'presented': len(envs)}]}
    out, by_digest, U, seen = {}, {}, {}, {}
    for name, e in envs.items():
        art = e['artifact']; r = {}
        b_ = art.get('protected', {}).get('binding') if isinstance(art, dict) and isinstance(art.get('protected'), dict) else None
        if isinstance(b_, str) and b_ and b_ != BIND: out[name] = {'structure': 'unresolved:UNSUPPORTED_BINDING'}; continue
        try: res = verify_artifact(art)
        except Exception: out[name] = {'structure': 'failed:MALFORMED_ARTIFACT'}; continue
        c = art['protected']['content']
        if not envelope_structure(c): out[name] = {'structure': 'failed:MALFORMED_ARTIFACT'}; continue
        r['structure'] = 'established'; r['integrity'] = 'established' if res == 'ok' else 'failed:' + res
        d = ref(art)
        ub = [utc(o['observed_at']) for o in ctx['observations'] if o['artifact_digest'] == d] + [utc(x) for x in ctx.get('existence_bounds', {}).get(d, [])]
        U[name] = min(ub) if ub else inf
        if r['integrity'] == 'established':
            r['attribution'] = attribution(ctx, art['protected']['pub'], c['record_issuer'], U[name])
        else: r['attribution'] = 'not_established'
        r['assertions'] = {}
        for a in c['assertions']:
            st = kind_rules(a); sa = 'not_applicable'; prov = {}
            if a.get('basis') == 'self':
                if st != 'established': sa = 'not_established' if S(st) == 'failed' else st
                elif r['attribution'] == 'established':
                    pa, pi = party_of(ctx, a['actor']), party_of(ctx, c['record_issuer'])
                    if a['actor'] == c['record_issuer']: sa = 'established'
                    elif CONFLICT in (pa, pi): sa = 'unresolved:CONTEXT_CONFLICT'
                    elif pa and pi: sa = 'established' if pa == pi else 'failed:BASIS_CONTRADICTED'
                    else: sa = 'unresolved:ACTOR_IDENTITY_UNRESOLVED'
                elif S(r['attribution']) == 'unresolved': sa = r['attribution']
                else: sa = 'not_established'
            row = {'kind': _k(a), 'assertion_structure': st, 'claimed_basis': a.get('basis'), 'self_attestation': sa, 'links': [], 'provenance': prov}
            if _k(a) in REQUIRED:
                unk = sorted(set(a) - defined(a['kind']))
                if unk: row['unknown_fields'] = unk
            if st == 'established' and _k(a) in HAS_SCOPE:
                row['scope_extent'] = a['scope']['extent'] if 'scope' in a else 'unknown'
                if 'scope' not in a: prov['scope_extent'] = {'derived': True}
            if st == 'established' and ('authority_ref' in a or 'action_ref' in a):
                rv = resolve(a, ctx); row['authority_resolution'] = rv['state']
                if rv['state'] == 'established': prov['authority_resolution'] = {'source': rv['source'], 'statements': rv['statements']}
            if st == 'established' and 'action_ref' in a:
                row['action_authority_link'], used = action_link(a, ctx)
                if row['action_authority_link'] == 'established': prov['action_authority_link'] = {'statements': used}
            r['assertions'][a['assertion_id']] = row
        out[name] = r; seen.setdefault(d, []).append(name); by_digest.setdefault(d, (name, art))
    def source_claim(name, aid):
        r = out[name]; a = r['assertions'][aid]
        if r['integrity'] != 'established' or S(a['assertion_structure']) == 'failed' or S(r['attribution']) in ('not_established', 'failed'): return 'not_established'
        if S(r['attribution']) == 'unresolved': return r['attribution']
        # binding 13.2 (round 14g): an assertion of an unsupported kind is never a link source, its links are not read
        return 'established'
    for name, e in envs.items():
        if out.get(name, {}).get('structure') != 'established': continue
        art = e['artifact']; c = art['protected']['content']
        for a in c['assertions']:
            rel = a.get('related', [])
            if _k(a) not in REQUIRED or not isinstance(rel, list) or not all(ok_link(l) for l in rel) or len({json.dumps(l, sort_keys=True) for l in rel}) != len(rel): continue
            srow = out[name]['assertions'][a['assertion_id']]
            for l in rel:
                lr = {'relation': l['relation'], 'assertion_id': l['assertion_id'], 'scope': 'other_artifact' if 'target' in l else 'sibling', 'provenance': {}}
                if 'target' in l: lr['target'] = l['target']
                claim = source_claim(name, a['assertion_id']); lr['attributed_link_claim'] = claim
                src_kinds, dst_kinds = RELATIONS[l['relation']]
                t = tname = None
                if 'target' not in l and l['assertion_id'] == a['assertion_id']: link = 'failed'
                elif _k(a) not in src_kinds: link = 'failed'   # 13.1: a relation the source's kind may not use fails from the source alone, target or not (round 14h, implementer 3, V14-H34)
                elif 'target' in l and l['target'] not in by_digest: link = 'unavailable'
                else:
                    tname, tart = by_digest[l['target']] if 'target' in l else (name, art)
                    tt = [x for x in tart['protected']['content']['assertions'] if x['assertion_id'] == l['assertion_id']]
                    link = 'present' if tt and _k(a) in src_kinds and _k(tt[0]) in dst_kinds else 'failed'
                    t = tt[0] if tt else None
                lr['reference_resolution'] = {'failed': 'failed:LINK_MISMATCH', 'unavailable': 'unresolved:LINK_TARGET_UNAVAILABLE', 'present': 'established'}[link]
                lr['authority_match'] = authority_match(a, t, link, ctx)
                lr['_target'] = (tname, l['assertion_id']) if link == 'present' else None
                sa_ = srow['self_attestation']
                src_res = srow.get('authority_resolution', 'not_applicable')
                # relationship_support, binding 13.2 table, first matching row wins
                if link == 'failed': rs = 'not_established'
                elif link == 'unavailable': rs = 'unresolved:LINK_TARGET_UNAVAILABLE'
                else:
                    tr = out[tname]; trow = tr['assertions'][l['assertion_id']]
                    tgt_res = trow.get('authority_resolution', 'not_applicable')
                    if claim == 'not_established': rs = 'not_established'
                    elif tr['integrity'] != 'established' or S(trow['assertion_structure']) == 'failed' or S(tr['attribution']) in ('failed', 'not_established'): rs = 'not_established'
                    elif S(sa_) == 'failed': rs = 'not_established'
                    elif S(src_res) == 'failed' or S(tgt_res) == 'failed' or S(lr['authority_match']) == 'failed': rs = 'not_established'
                    else:
                        rs = first([claim, tr['attribution'], trow['assertion_structure'], sa_, src_res, tgt_res, lr['authority_match']], 'unresolved') or 'established'
                lr['relationship_support'] = rs
                if l['relation'] == 'answers':
                    # recipient, binding 13.4 table, first matching row wins
                    if link == 'failed': rc = 'not_established'
                    elif link == 'unavailable': rc = 'unresolved:RECIPIENT_UNRESOLVED'
                    elif _k(t) not in HAS_RECIPIENT: rc = 'not_applicable'
                    elif claim == 'not_established': rc = 'not_established'
                    elif a.get('basis') != 'self': rc = 'not_established'
                    elif S(sa_) == 'failed': rc = 'not_established'
                    elif S(claim) == 'unresolved' or S(sa_) == 'unresolved': rc = 'unresolved:RECIPIENT_UNRESOLVED'
                    elif out[tname]['integrity'] != 'established' or out[tname]['assertions'][l['assertion_id']]['assertion_structure'] != 'established': rc = 'not_established'
                    else:
                        pi, pr = party_of(ctx, c['record_issuer']), party_of(ctx, t.get('recipient'))
                        if CONFLICT in (pi, pr): rc = 'unresolved:CONTEXT_CONFLICT'
                        elif pi and pi == pr: rc = 'established'; lr['provenance'] = {'recipient': {'basis': 'issuer'}}
                        elif pi and pr:
                            rc, rows = recipient_by_representation(ctx, pi, pr, U[name])
                            if rows: lr['provenance'] = {'recipient': {'basis': 'representation' if rc == 'established' else 'representation_complete', 'rows': rows}}
                        else: rc = 'unresolved:RECIPIENT_UNRESOLVED'
                    lr['recipient'] = rc
                srow['links'].append(lr)
    q = question(ctx)
    if q is not None:   # question_relevance, binding 13.5 (an empty question is present, round 14h B2): subject matter only, never authenticity
        qend = {'state': 'established', 'authority': q.get('authority_ref'), 'instance': q.get('authority_instance')}
        q_ok = set(q) <= {'authority_ref', 'authority_instance', 'instance_required'} and ok_nv(q.get('authority_ref')) \
            and ('authority_instance' not in q or ok_nv(q['authority_instance'])) and isinstance(q.get('instance_required', False), bool) \
            and (not q.get('instance_required') or 'authority_instance' in q)   # exactly its listed keys (round 14f)
        memo = {}
        def relevance(name, aid, depth=0):
            key = (name, aid)
            if key in memo: return memo[key]
            row = out[name]['assertions'][aid]
            a = next(x for x in envs[name]['artifact']['protected']['content']['assertions'] if x['assertion_id'] == aid)
            if S(row['assertion_structure']) == 'failed': v = ('not_established', None)
            elif not q_ok: v = ('unresolved:CONTEXT_INVALID', None)
            elif S(row['assertion_structure']) == 'unresolved': v = (row['assertion_structure'], None)
            elif 'authority_resolution' in row:
                rv = resolve(a, ctx)
                v = (rv['state'] if rv['state'] != 'established' else compare_resolved(rv, qend, ctx, instance_required(ctx)), None)
            elif not row['links'] or depth > 8: v = ('unresolved:AUTHORITY_UNSTATED', None)
            else:
                via = []
                for i, lr in enumerate(row['links']):
                    if lr['reference_resolution'] == 'established': via.append((relevance(*lr['_target'], depth + 1)[0], i))
                    elif S(lr['reference_resolution']) == 'unresolved': via.append((lr['reference_resolution'], i))
                    else: via.append(('not_established', i))
                hit = [i for s_, i in via if s_ == 'established']
                if hit: v = ('established', {'links': hit})
                else: v = (first([s_ for s_, _ in via], 'unresolved') or first([s_ for s_, _ in via], 'failed') or 'not_established', None)
            memo[key] = v; return v
        for name in out:
            if name == '_findings' or out[name].get('structure') != 'established': continue
            for aid, row in out[name]['assertions'].items():
                if S(row['assertion_structure']) == 'failed': continue
                v, p = relevance(name, aid)
                row['question_relevance'] = v
                if p: row['provenance']['question_relevance'] = p
    for name in out:
        for row in out[name].get('assertions', {}).values():
            for lr in row['links']: lr.pop('_target', None)
    dups = [{'code': 'DUPLICATE_ARTIFACT', 'artifact': d, 'inputs': sorted(n)} for d, n in sorted(seen.items()) if len(n) > 1]
    if dups: out['_findings'] = dups
    return out
def flat(o):
    L = []
    for n, r in sorted(o.items()):
        if n == '_findings': L.append(f'findings={r}'); continue
        L.append(f"{n} structure={r.get('structure')} integrity={r.get('integrity')} attribution={r.get('attribution')}")
        for aid, a in r.get('assertions', {}).items():
            L.append(f"  {aid} {a['kind']} assertion_structure={a['assertion_structure']} claimed_basis={a['claimed_basis']} self_attestation={a['self_attestation']}"
                     + ''.join(f" {k}={a[k]!r}" for k in ('scope_extent', 'authority_resolution', 'action_authority_link', 'question_relevance', 'unknown_fields') if k in a)
                     + (f" provenance={json.dumps(a['provenance'], sort_keys=True)}" if a['provenance'] else ''))
            for l in a['links']:
                L.append(f"    {l['relation']}->{l['assertion_id']} ({l['scope']}) reference_resolution={l['reference_resolution']} attributed_link_claim={l['attributed_link_claim']}"
                         + f" authority_match={l['authority_match']} relationship_support={l['relationship_support']}" + (f" recipient={l['recipient']}" if 'recipient' in l else '')
                         + (f" provenance={json.dumps(l['provenance'], sort_keys=True)}" if l.get('provenance') else ''))
    return L
