# S1 v6, round 10 (GPT's attacks on scenario5): ASCII-only times, typed and non-null required fields, validated action
# statements (CONTEXT_INVALID), compatible statements merge, failed resolution never hidden by not_applicable, a contradicted
# self basis blocks relationship and recipient support, one malformed artifact never stops the others.
# S1 v5, round 9: RFC 3339 times with 1 to 9 fraction digits kept as integer nanoseconds; authority resolved before
# comparison (authority_ref, action_ref through action_authority_statements, or both); authority_match as its own link
# result so a mismatch never erases the attributed link claim; instance identity required only when the question needs it.
# S1 v4, round 8 schema fixes (GPT and Gemini, checked against C v7 and B v4): sibling links without target,
# applied_at optional, scope optional with derived unknown extent, non-empty partial items, authority fields in the
# revocation profile with action_ref as the indirect alternative, applies optional for unilateral reports.
# Earlier header follows.
# S1 v3 on the frozen candidate schema (SCHEMA-0.1-candidate.md). Changes after the Gemini and GPT third-leg review:
# envelope fields record_form, record_id, record_issuer, recorded_at; typed {namespace, value} references;
# recipient on requests and notifications; party_records as an array; valid_from/valid_until; observations by digest;
# separated tamper controls; links reported as reference_resolution, attributed_link_claim, relationship_support.
import sys, json, hashlib, copy, calendar, time, re
sys.path.insert(0, '.')
exec(open('binding.py').read().split('R = {}')[0])
import mine
from scenario import KEYS
import datetime as _dt
RFC3339 = re.compile(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z', re.ASCII)
def utc(s):
    # integer nanoseconds. Calendar-checked, no leap second, fractions up to nine digits, never rounded.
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
REQUIRED = {'request': {'recipient', 'requested_at'}, 'declaration': {'declared_effective_at'},
            'acknowledgement': set(), 'application_report': {'outcome', 'authority_domain'}, 'notification': {'recipient'}}
NEEDS_LINK = {'acknowledgement': 'answers', 'notification': 'notifies_about'}   # applies is optional: a provider may report a withdrawal nobody requested
NEEDS_AUTHORITY = {'request', 'declaration', 'application_report'}   # authority_ref, action_ref, or both (Argentum carries both)
HAS_SCOPE = {'request', 'declaration', 'application_report'}
RELATIONS = {'answers': ({'acknowledgement'}, {'request', 'declaration', 'notification'}),
             'applies': ({'application_report'}, {'request', 'declaration'}),
             'notifies_about': ({'notification'}, {'request', 'declaration', 'application_report'})}
TS = '%Y-%m-%dT%H:%M:%SZ'
def ok_time(s):
    if not isinstance(s, str): return False   # null is a value only in the context (an unbounded interval), never in a record
    try: utc(s); return True
    except Exception: return False
def ok_nv(x): return isinstance(x, dict) and set(x) == {'namespace', 'value'} and all(isinstance(v, str) and v for v in x.values())
def ok_str(x): return isinstance(x, str) and x != ''
def envelope_structure(c):
    if not isinstance(c, dict) or set(c) != {'record_form', 'record_id', 'record_issuer', 'recorded_at', 'assertions'}: return False
    if c['record_form'] != 'revocation_record' or not ok_str(c['record_id']) or not ok_str(c['record_issuer']) or not ok_time(c['recorded_at']): return False
    return isinstance(c['assertions'], list) and all(isinstance(a, dict) for a in c['assertions'])
def ok_link(l):
    # sibling: {relation, assertion_id}. other artifact: {relation, target, assertion_id}. Every revocation relation names an assertion.
    if not isinstance(l, dict) or l.get('relation') not in RELATIONS or not isinstance(l.get('assertion_id'), str) or not l['assertion_id']: return False
    if set(l) == {'relation', 'assertion_id'}: return True
    return set(l) == {'relation', 'target', 'assertion_id'} and isinstance(l['target'], str) and bool(re.fullmatch(r'sha256:[0-9a-f]{64}', l['target']))
def ok_scope(sc):
    if not isinstance(sc, dict) or sc.get('extent') not in ('total', 'partial', 'unknown'): return False
    if sc['extent'] == 'partial': return set(sc) == {'extent', 'items'} and isinstance(sc['items'], list) and len(sc['items']) > 0 and all(isinstance(i, str) and i for i in sc['items'])
    return set(sc) == {'extent'}
def kind_rules(a):
    if not isinstance(a, dict): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    k = a.get('kind')
    if not ok_str(a.get('actor')) or ('actor_role' in a and not ok_str(a['actor_role'])) or ('event_ref' in a and not ok_nv(a['event_ref'])): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    if k in REQUIRED and any(a[f] is None for f in REQUIRED[k] if f in a): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    for f in ('recipient', 'authority_domain'):
        if f in a and not ok_str(a[f]): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    if k not in REQUIRED: return 'unresolved:UNSUPPORTED_ASSERTION_KIND'
    if not (REQUIRED[k] <= set(a)) or a.get('basis') not in ('self', 'observed', 'relayed', 'inferred', 'unknown'): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    for f in ('authority_ref', 'action_ref', 'authority_instance'):
        if f in a and not ok_nv(a[f]): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    if k in NEEDS_AUTHORITY and 'authority_ref' not in a and 'action_ref' not in a: return 'failed:STRUCTURE_INVALID_FOR_KIND'   # one or both
    if 'authority_instance' in a and 'authority_ref' not in a: return 'failed:STRUCTURE_INVALID_FOR_KIND'
    rel = a.get('related', [])
    if not isinstance(rel, list) or not all(ok_link(l) for l in rel): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    if k in NEEDS_LINK and NEEDS_LINK[k] not in {l['relation'] for l in rel}: return 'failed:STRUCTURE_INVALID_FOR_KIND'
    if 'scope' in a and (k not in HAS_SCOPE or not ok_scope(a['scope'])): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    if k == 'application_report':
        if a['outcome'] not in ('applied', 'partially_applied', 'refused', 'pending'): return 'failed:STRUCTURE_INVALID_FOR_KIND'
        if 'applied_at' in a and a['outcome'] not in ('applied', 'partially_applied'): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    for f in ('requested_at', 'requested_effective_at', 'declared_effective_at', 'applied_at', 'received_at', 'notified_at'):
        if f in a and not ok_time(a[f]): return 'failed:STRUCTURE_INVALID_FOR_KIND'
    return 'established'
def ok_statement(s_):
    return isinstance(s_, dict) and set(s_) <= {'action_ref', 'authority_ref', 'authority_instance'} and ok_nv(s_.get('action_ref')) \
        and ok_nv(s_.get('authority_ref')) and ('authority_instance' not in s_ or ok_nv(s_['authority_instance']))
def resolve(a, ctx):
    """(state, authority_ref, authority_instance) for one assertion. authority_ref is taken as written. action_ref resolves
    only through ctx['action_authority_statements'] ({action_ref, authority_ref, authority_instance?}). Distinct mappings for
    one action are CONTEXT_CONFLICT. A written authority_ref that the action maps elsewhere is a mismatch."""
    if 'authority_ref' not in a and 'action_ref' not in a: return ('not_applicable', None, None)
    maps = []
    if 'action_ref' in a:
        st_ = ctx.get('action_authority_statements', [])
        if not isinstance(st_, list) or not all(ok_statement(x) for x in st_): return ('unresolved:CONTEXT_INVALID', None, None)
        hits = [x for x in st_ if x['action_ref'] == a['action_ref']]
        refs = {json.dumps(x['authority_ref'], sort_keys=True) for x in hits}
        insts = {json.dumps(x['authority_instance'], sort_keys=True) for x in hits if 'authority_instance' in x}
        if len(refs) > 1 or len(insts) > 1: return ('unresolved:CONTEXT_CONFLICT', None, None)
        if hits:   # compatible statements merge: one without an instance does not contradict one with it
            merged = {'authority_ref': hits[0]['authority_ref']}
            if insts: merged['authority_instance'] = json.loads(insts.pop())
            maps = [(None, merged)]
    if 'authority_ref' in a:
        if maps:
            s_ = maps[0][1]
            if s_['authority_ref'] != a['authority_ref'] or (s_.get('authority_instance') and a.get('authority_instance') and s_['authority_instance'] != a['authority_instance']):
                return ('failed:SUBJECT_OR_AUTHORITY_MISMATCH', None, None)
            return ('established', a['authority_ref'], a.get('authority_instance') or s_.get('authority_instance'))
        return ('established', a['authority_ref'], a.get('authority_instance'))
    if not maps: return ('unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED', None, None)
    s_ = maps[0][1]
    return ('established, by action authority statement', s_['authority_ref'], s_.get('authority_instance'))
def authority_match(a, t, ctx):
    ra, rt = resolve(a, ctx), resolve(t, ctx)
    for r in (ra, rt):   # a failure of either end is reported even when the other end has nothing to compare
        if r[0].startswith('failed'): return r[0]
    if 'not_applicable' in (ra[0], rt[0]): return 'not_applicable'
    for r in (ra, rt):
        if r[0].startswith('unresolved'): return r[0]
    if ra[1] != rt[1]: return 'failed:SUBJECT_OR_AUTHORITY_MISMATCH'
    if ra[2] and rt[2]: return 'established' if ra[2] == rt[2] else 'failed:SUBJECT_OR_AUTHORITY_MISMATCH'
    return 'unresolved:INSTANCE_UNRESOLVED' if ctx.get('instance_required') else 'established'
def party_of(ctx, ident):
    hits = [p['party_id'] for p in ctx['party_records'] if ident in p['identifiers'] or ident == p['party_id']]
    return hits[0] if len(hits) == 1 else ('CONFLICT' if hits else None)
def evaluate(envs, ctx):
    out, by_digest = {}, {}
    for name, e in envs.items():
        art = e['artifact']; r = {}
        try: res = verify_artifact(art)
        except Exception: out[name] = {'structure': 'failed:MALFORMED_ARTIFACT'}; continue   # any parse defect, never a crash of the whole run
        c = art['protected']['content']
        if not envelope_structure(c): out[name] = {'structure': 'failed:MALFORMED_ARTIFACT'}; continue
        r['structure'] = 'established'; r['integrity'] = 'established' if res == 'ok' else 'failed:' + res
        d = ref(art)
        if r['integrity'] == 'established':
            parties = {i: p['party_id'] for p in ctx['party_records'] for i in p['identifiers'] + [p['party_id']]}
            rows = [{'party': b['party'], 'from': utc(b['valid_from']), 'until': utc(b['valid_until'])} for b in ctx['key_bindings'] if b['key'] == art['protected']['pub']]
            ub = [utc(o['observed_at']) for o in ctx['observations'] if o['artifact_digest'] == d] + [utc(x) for x in ctx.get('existence_bounds', {}).get(d, [])]
            case = {'parties': parties, 'issuer': c['record_issuer'], 'artifact': d, 'bindings': rows, 'proofs': [],
                    'observation': {'trusted': True, 'artifact': d, 'upper': min(ub)} if ub else None}
            r['attribution'] = 'unresolved:CONTEXT_CONFLICT' if party_of(ctx, c['record_issuer']) == 'CONFLICT' else mine.attribution(case)
        else: r['attribution'] = 'not_established'
        r['assertions'] = {}
        for a in c['assertions']:
            st = kind_rules(a); sa = 'not_applicable'
            if a.get('basis') == 'self':
                if st != 'established': sa = 'not_established' if st.startswith('failed') else 'unresolved'
                elif r['attribution'] == 'established':
                    pa, pi = party_of(ctx, a['actor']), party_of(ctx, c['record_issuer'])
                    sa = 'established' if (a['actor'] == c['record_issuer'] or (pa and pa == pi)) else 'failed:BASIS_CONTRADICTED' if (pa and pi) else 'unresolved:ACTOR_IDENTITY_UNRESOLVED'
                elif r['attribution'].startswith('unresolved'): sa = 'unresolved'
                else: sa = 'not_established'
            row = {'kind': a.get('kind'), 'assertion_structure': st, 'claimed_basis': a.get('basis'), 'self_attestation': sa, 'links': []}
            if st == 'established' and a.get('kind') in HAS_SCOPE:
                row['scope_extent'] = a['scope']['extent'] if 'scope' in a else 'unknown (scope omitted)'
            if st == 'established' and 'action_ref' in a: row['authority_resolution'] = resolve(a, ctx)[0]
            r['assertions'][a['assertion_id']] = row
        out[name] = r; by_digest[d] = (name, art)
    def source_claim(name, aid):
        r = out[name]; a = r['assertions'][aid]
        if r['integrity'] != 'established' or a['assertion_structure'].startswith('failed') or r['attribution'] in ('not_established',) or r['attribution'].startswith('failed'): return 'not_established'
        if r['attribution'].startswith('unresolved') or a['assertion_structure'].startswith('unresolved'): return 'unresolved'
        return 'established'
    def target_support(tname, taid):
        r = out[tname]; a = r['assertions'][taid]
        if r['integrity'] != 'established' or a['assertion_structure'].startswith('failed'): return 'not_established'
        if r['attribution'].startswith('failed') or r['attribution'] == 'not_established': return 'not_established'
        if r['attribution'].startswith('unresolved') or a['assertion_structure'].startswith('unresolved'): return 'unresolved'
        return 'established'
    for name, e in envs.items():
        if out.get(name, {}).get('structure') != 'established': continue
        art = e['artifact']; c = art['protected']['content']
        for a in c['assertions']:
            rel = a.get('related', [])
            if not isinstance(rel, list) or not all(ok_link(l) for l in rel): continue   # malformed link entries give no semantic link
            for l in a.get('related', []):
                lr = {'relation': l['relation'], 'assertion_id': l['assertion_id'], 'scope': 'other_artifact' if 'target' in l else 'sibling'}
                claim = source_claim(name, a['assertion_id'])
                src_kinds, dst_kinds = RELATIONS[l['relation']]
                if 'target' not in l and l['assertion_id'] == a['assertion_id']:
                    lr.update(reference_resolution='failed:LINK_MISMATCH', attributed_link_claim=claim, relationship_support='not_established', why='self link')
                elif 'target' in l and l['target'] not in by_digest:
                    lr.update(reference_resolution='unresolved:LINK_TARGET_UNAVAILABLE', attributed_link_claim=claim, relationship_support='unresolved')
                else:
                    tname, tart = by_digest[l['target']] if 'target' in l else (name, art)
                    t = [x for x in tart['protected']['content']['assertions'] if x['assertion_id'] == l['assertion_id']]
                    if not t or a.get('kind') not in src_kinds or t[0].get('kind') not in dst_kinds:
                        lr.update(reference_resolution='failed:LINK_MISMATCH', attributed_link_claim=claim, relationship_support='not_established')
                    else:
                        sup = target_support(tname, l['assertion_id'])
                        am = authority_match(a, t[0], ctx); amc = 'not_established' if am.startswith('failed') else 'unresolved' if am.startswith('unresolved') else 'established'
                        sa_ = out[name]['assertions'][a['assertion_id']]['self_attestation']   # does the act belong to its claimed actor
                        bas = 'not_established' if sa_.startswith('failed') else 'unresolved' if sa_.startswith('unresolved') else 'established'
                        parts = (claim, sup, amc, bas)
                        lr.update(reference_resolution='established', attributed_link_claim=claim, authority_match=am,
                                  relationship_support='not_established' if 'not_established' in parts else 'unresolved' if 'unresolved' in parts else 'established')
                        if l['relation'] == 'answers':
                            if sa_.startswith('failed'): lr['recipient'] = 'not_established'   # BASIS_CONTRADICTED: not the claimed actor's acknowledgement
                            elif claim != 'established': lr['recipient'] = claim if claim == 'not_established' else 'unresolved:RECIPIENT_UNRESOLVED'
                            elif out[tname]['integrity'] != 'established': lr['recipient'] = 'not_established'   # the recipient field is not authentic
                            else:
                                pi, pr = party_of(ctx, c['record_issuer']), party_of(ctx, t[0].get('recipient'))
                                if pi and pi == pr: lr['recipient'] = 'established'
                                elif any(x['representative'] == pi and x['principal'] == pr and 'acknowledgement' in x['kinds'] for x in ctx['representation']): lr['recipient'] = 'established, by representative'
                                elif pr and pi and pr in ctx['representation_complete']: lr['recipient'] = 'failed:RECIPIENT_MISMATCH'
                                else: lr['recipient'] = 'unresolved:RECIPIENT_UNRESOLVED'
                out[name]['assertions'][a['assertion_id']]['links'].append(lr)
    return out
def flat(o):
    L = []
    for n, r in sorted(o.items()):
        L.append(f"{n} structure={r.get('structure')} integrity={r.get('integrity')} attribution={r.get('attribution')}")
        for aid, a in r.get('assertions', {}).items():
            L.append(f"  {aid} {a['kind']} assertion_structure={a['assertion_structure']} claimed_basis={a['claimed_basis']} self_attestation={a['self_attestation']}"
                     + (f" scope_extent={a['scope_extent']!r}" if 'scope_extent' in a else '') + (f" authority_resolution={a['authority_resolution']!r}" if 'authority_resolution' in a else ''))
            for l in a['links']:
                L.append(f"    {l['relation']}->{l['assertion_id']} ({l['scope']}) reference_resolution={l['reference_resolution']} attributed_link_claim={l['attributed_link_claim']}" + (f" authority_match={l['authority_match']}" if l.get('authority_match', 'not_applicable') != 'not_applicable' else '') + f" relationship_support={l['relationship_support']}" + (f" recipient={l['recipient']}" if 'recipient' in l else ''))
    return L
