"""agent-authority-record/jcs-ed25519/0.1 verifier (BINDING-0.1 draft 5).

evaluate(documents: dict[input_id -> str], context: dict) -> result object (section 8.3).
"""
import hashlib
import sys

import ed25519
import tsp
from context import Context, covers, overlap, overlaps_w, shape_invalid
from ijson import ParseError, parse_document
from util import (BINDING, contains_null, is_lower_hex, is_proof_hex, is_ref, jcs_bytes,
                  ns_to_time, parse_time)

MAX_DOCS = 256

EST = 'established'
NEST = 'not_established'
NA = 'not_applicable'

KIND_FIELDS = {
    'request': {'recipient', 'requested_at', 'scope', 'requested_effective_at'},
    'declaration': {'scope', 'declared_at', 'declared_effective_at'},
    'acknowledgement': {'received_at'},
    'application_report': {'outcome', 'authority_domain', 'scope', 'applied_at'},
    'notification': {'recipient', 'notified_at'},
}
BASE_FIELDS = {'assertion_id', 'kind', 'actor', 'basis', 'actor_role', 'event_ref', 'related',
               'authority_ref', 'authority_instance', 'action_ref'}
TIME_FIELDS = {'requested_at', 'requested_effective_at', 'declared_at', 'declared_effective_at',
               'received_at', 'applied_at', 'notified_at'}
BASES = {'self', 'observed', 'relayed', 'inferred', 'unknown'}
OUTCOMES = {'applied', 'partially_applied', 'refused', 'pending'}
REL_FROM = {'answers': 'acknowledgement', 'applies': 'application_report', 'notifies_about': 'notification'}
REL_TO = {'answers': {'request', 'declaration', 'notification'},
          'applies': {'request', 'declaration'},
          'notifies_about': {'request', 'declaration', 'application_report'}}
REQUIRED_LINK = {'acknowledgement': 'answers', 'notification': 'notifies_about'}
SIA = 'failed:STRUCTURE_INVALID_FOR_KIND'


def is_state(v, s):
    return v == s or v.startswith(s + ':')


def reason(v):
    return v.split(':', 1)[1] if ':' in v else None

# =================================================================== stage 2


def _stage2(env):
    """Return 'ok', 'unsupported' or 'malformed'."""
    if (isinstance(env, dict) and set(env.keys()) == {'artifact', 'evidence'}
            and isinstance(env['evidence'], list) and isinstance(env['artifact'], dict)
            and set(env['artifact'].keys()) == {'protected', 'signature'}
            and isinstance(env['artifact']['protected'], dict)):
        b = env['artifact']['protected'].get('binding')
        if isinstance(b, str) and b and b != BINDING:
            return 'unsupported'
    if not (isinstance(env, dict) and set(env.keys()) == {'artifact', 'evidence'}):
        return 'malformed'
    ev = env['evidence']
    if not isinstance(ev, list) or len(ev) > 32:
        return 'malformed'
    art = env['artifact']
    if not (isinstance(art, dict) and set(art.keys()) == {'protected', 'signature'}):
        return 'malformed'
    if not is_lower_hex(art['signature'], 128):
        return 'malformed'
    p = art['protected']
    if not (isinstance(p, dict) and set(p.keys()) == {'binding', 'alg', 'pub', 'content'}):
        return 'malformed'
    if p['binding'] != BINDING or p['alg'] != 'Ed25519' or not is_lower_hex(p['pub'], 64):
        return 'malformed'
    c = p['content']
    if not (isinstance(c, dict) and set(c.keys()) == {'record_form', 'record_id', 'record_issuer',
                                                      'recorded_at', 'assertions'}):
        return 'malformed'
    if c['record_form'] != 'revocation_record':
        return 'malformed'
    for k in ('record_id', 'record_issuer'):
        if not (isinstance(c[k], str) and c[k]):
            return 'malformed'
    if parse_time(c['recorded_at']) is None:
        return 'malformed'
    a = c['assertions']
    if not isinstance(a, list) or not a or len(a) > 256:
        return 'malformed'
    seen = set()
    for x in a:
        if not isinstance(x, dict):
            return 'malformed'
        aid = x.get('assertion_id')
        if not (isinstance(aid, str) and aid) or aid in seen:
            return 'malformed'
        seen.add(aid)
    return 'ok'

# =================================================================== assertion structure


def _scope_ok(s):
    if not isinstance(s, dict):
        return False
    ext = s.get('extent')
    if ext in ('total', 'unknown'):
        return set(s.keys()) == {'extent'}
    if ext == 'partial':
        items = s.get('items')
        return (set(s.keys()) == {'extent', 'items'} and isinstance(items, list) and items
                and all(isinstance(i, str) and i for i in items))
    return False


def _parse_links(rel):
    """Return list of link dicts or None when the related list is malformed."""
    if not isinstance(rel, list):
        return None
    out = []
    seen = set()
    for l in rel:
        if not isinstance(l, dict):
            return None
        ks = set(l.keys())
        if ks not in ({'relation', 'assertion_id'}, {'relation', 'target', 'assertion_id'}):
            return None
        if l['relation'] not in REL_FROM:
            return None
        if not (isinstance(l['assertion_id'], str) and l['assertion_id']):
            return None
        if 'target' in l:
            t = l['target']
            if not (isinstance(t, str) and t.startswith('sha256:') and is_lower_hex(t[7:], 64)):
                return None
        key = (l['relation'], l.get('target'), l['assertion_id'])
        if key in seen:
            return None
        seen.add(key)
        out.append(l)
    return out


def assertion_structure(a):
    """Return (state, supported, unknown_fields, links_or_None)."""
    kind = a.get('kind')
    if 'kind' not in a or not isinstance(kind, str):
        return SIA, False, [], None
    if kind not in KIND_FIELDS:
        return 'unresolved:UNSUPPORTED_ASSERTION_KIND', False, [], None
    defined = BASE_FIELDS | KIND_FIELDS[kind]
    unknown = sorted(k for k in a.keys() if k not in defined)
    links = _parse_links(a['related']) if 'related' in a else []
    ok = True
    if any(contains_null(v) for k, v in a.items() if k in defined):
        ok = False
    if links is None:
        ok = False
    if not (isinstance(a.get('actor'), str) and a['actor']):
        ok = False
    if a.get('basis') not in BASES or not isinstance(a.get('basis'), str):
        ok = False
    if 'actor_role' in a and not isinstance(a['actor_role'], str):
        ok = False
    if 'event_ref' in a and not is_ref(a['event_ref']):
        ok = False
    if 'authority_ref' in a and not is_ref(a['authority_ref']):
        ok = False
    if 'action_ref' in a and not is_ref(a['action_ref']):
        ok = False
    if 'authority_instance' in a and (not is_ref(a['authority_instance']) or 'authority_ref' not in a):
        ok = False
    has_auth = 'authority_ref' in a or 'action_ref' in a
    for f in TIME_FIELDS & KIND_FIELDS[kind]:
        if f in a and parse_time(a[f]) is None:
            ok = False
    if 'scope' in KIND_FIELDS[kind] and 'scope' in a and not _scope_ok(a['scope']):
        ok = False
    if 'recipient' in KIND_FIELDS[kind]:
        if not (isinstance(a.get('recipient'), str) and a['recipient']):
            ok = False
    if kind == 'request':
        if 'requested_at' not in a or not has_auth:
            ok = False
    elif kind == 'declaration':
        if not has_auth:
            ok = False
    elif kind == 'application_report':
        if not has_auth:
            ok = False
        if a.get('outcome') not in OUTCOMES or not isinstance(a.get('outcome'), str):
            ok = False
        if not (isinstance(a.get('authority_domain'), str) and a['authority_domain']):
            ok = False
        if 'applied_at' in a and a.get('outcome') not in ('applied', 'partially_applied'):
            ok = False
    req = REQUIRED_LINK.get(kind)
    if req and not (links and any(l['relation'] == req for l in links)):
        ok = False
    return (EST if ok else SIA), True, unknown, links

# =================================================================== evaluation


class Evaluator:
    def __init__(self, documents, context):
        self.docs = documents
        self.ctx = Context(context)
        self.raw_context = context

    # ------------------------------------------------------------- top level
    def run(self):
        if shape_invalid(self.raw_context):
            return {'binding': BINDING, 'context_id': None, 'timestamp_policy': None, 'inputs': {},
                    'artifacts': {}, 'findings': [{'code': 'CONTEXT_SHAPE_INVALID', 'artifacts': [], 'inputs': []}]}
        ctx = self.ctx
        res = {'binding': BINDING, 'context_id': ctx.context_id,
               'timestamp_policy': {'policy_id': ctx.policy_meta[0], 'version': ctx.policy_meta[1]},
               'inputs': {}, 'artifacts': {}, 'findings': []}
        if len(self.docs) > MAX_DOCS:
            res['findings'] = [{'code': 'INPUT_LIMIT_EXCEEDED', 'artifacts': [], 'inputs': []}]
            return res
        self.arts = {}      # digest -> dict
        for iid in sorted(self.docs):
            text = self.docs[iid]
            try:
                env = parse_document(text)
            except ParseError:
                res['inputs'][iid] = {'structure': 'failed:MALFORMED_ARTIFACT'}
                continue
            st = _stage2(env)
            if st == 'unsupported':
                res['inputs'][iid] = {'structure': 'unresolved:UNSUPPORTED_BINDING'}
                continue
            if st == 'malformed':
                res['inputs'][iid] = {'structure': 'failed:MALFORMED_ARTIFACT'}
                continue
            art = env['artifact']
            digest = 'sha256:' + hashlib.sha256(jcs_bytes(art)).hexdigest()
            res['inputs'][iid] = {'structure': EST, 'artifact': digest}
            a = self.arts.setdefault(digest, {'artifact': art, 'inputs': [], 'evidence': []})
            a['inputs'].append(iid)
            for i, e in enumerate(env['evidence']):
                a['evidence'].append((iid, i, e))
        for dg, a in self.arts.items():
            a['inputs'].sort()
            a['evidence'].sort(key=lambda x: (x[0], x[1]))
            if len(a['inputs']) > 1:
                res['findings'].append({'code': 'DUPLICATE_ARTIFACT', 'artifacts': [dg], 'inputs': list(a['inputs'])})
        # phase 1: integrity, existence, attribution
        for dg, a in self.arts.items():
            self._integrity(a)
            self._existence(dg, a)
            self._attribution(a)
        # phase 2: assertions
        for dg, a in self.arts.items():
            a['asr'] = {}
            for x in a['artifact']['protected']['content']['assertions']:
                a['asr'][x['assertion_id']] = self._assertion(a, x)
        # phase 3: links
        for dg, a in self.arts.items():
            for aid, r in a['asr'].items():
                r['link_results'] = [self._link(dg, a, r, l) for l in (r['links'] or [])]
        # phase 4: question relevance
        self._rel_memo = {}
        for dg, a in self.arts.items():
            for aid, r in a['asr'].items():
                if ctx.has_question and not is_state(r['structure'], 'failed'):
                    r['relevance'] = self._relevance(dg, aid, set())
        for dg, a in self.arts.items():
            res['artifacts'][dg] = self._render(dg, a)
        return res

    # ------------------------------------------------------------- integrity
    def _integrity(self, a):
        p = a['artifact']['protected']
        msg = BINDING.encode('ascii') + b'\x00' + jcs_bytes(p)
        r = ed25519.verify(bytes.fromhex(p['pub']), msg, bytes.fromhex(a['artifact']['signature']))
        a['integrity'] = EST if r is None else 'failed:' + r

    # ------------------------------------------------------------- existence
    def _existence(self, dg, a):
        ctx = self.ctx
        digest_bytes = bytes.fromhex(dg[7:])
        results = []
        bounds = []
        for iid, i, e in a['evidence']:
            etype = e.get('type') if isinstance(e, dict) and isinstance(e.get('type'), str) else None
            prov = {}
            bound = None
            if not (isinstance(e, dict) and set(e.keys()) == {'type', 'proof'}
                    and isinstance(e['type'], str) and isinstance(e['proof'], str)):
                state = 'failed:TIME_EVIDENCE_INVALID'
            elif not is_proof_hex(e['proof']):
                state = 'failed:TIME_EVIDENCE_INVALID'
            elif e['type'] != 'rfc3161':
                state = 'unresolved:UNSUPPORTED_EVIDENCE_MECHANISM'
            else:
                state, prov, bound = tsp.verify_token(bytes.fromhex(e['proof']), digest_bytes,
                                                      ctx.policy_valid, ctx.policy_entries, ctx.policy_meta)
            results.append({'input': iid, 'index': i, 'type': etype, 'state': state, 'provenance': prov})
            if bound is not None:
                bounds.append((bound, {'input': iid, 'index': i}))
        for dgo, t, pos in ctx.obs:
            if dgo == dg:
                bounds.append((t, {'observation': pos}))
        a['evidence_results'] = results
        if ctx.obs_invalid_all or dg in ctx.obs_invalid:
            a['existence'] = {'state': 'unresolved:CONTEXT_INVALID', 'upper_bound': None, 'sources': []}
            a['U'] = None
            return
        if bounds:
            U = min(b for b, _ in bounds)
            a['existence'] = {'state': EST, 'upper_bound': ns_to_time(U),
                              'sources': [s for b, s in bounds if b == U]}
            a['U'] = U
            return
        a['U'] = None
        for r in results:
            if is_state(r['state'], 'unresolved'):
                a['existence'] = {'state': r['state'], 'upper_bound': None, 'sources': []}
                return
        a['existence'] = {'state': NEST, 'upper_bound': None, 'sources': []}

    # ------------------------------------------------------------- attribution
    def _attribution(self, a):
        ctx = self.ctx
        p = a['artifact']['protected']
        issuer = p['content']['record_issuer']
        st, party = ctx.resolve(issuer)
        a['issuer_party'] = party if st == 'ok' else None
        if not is_state(a['integrity'], EST):
            a['attribution'] = NEST
            return
        key = p['pub']
        U = a['U']
        # draft 6 9.2 evaluation order
        if st == 'invalid':
            a['attribution'] = 'unresolved:CONTEXT_INVALID'
            return
        if ctx.keys_all_invalid:
            a['attribution'] = 'unresolved:CONTEXT_INVALID'
            return
        if key not in ctx.key_rows:
            a['attribution'] = 'unresolved:KEY_BINDING_UNAVAILABLE'
            return
        if key in ctx.key_invalid:
            a['attribution'] = 'unresolved:CONTEXT_INVALID'
            return
        bl = ctx.bindings.get(key, [])
        if st == 'conflict':
            a['attribution'] = 'unresolved:CONTEXT_CONFLICT'
            return
        if st == 'unknown':
            a['attribution'] = 'unresolved:ISSUER_IDENTITY_UNRESOLVED'
            return
        for i in range(len(bl)):
            for j in range(i + 1, len(bl)):
                if bl[i][0] != bl[j][0]:
                    ov = overlap(bl[i][1:], bl[j][1:])
                    if ov is not None and overlaps_w(ov[0], ov[1], U):
                        a['attribution'] = 'unresolved:CONTEXT_CONFLICT'
                        return
        mine = [(f, u) for pt, f, u in bl if pt == party]
        other = [(f, u) for pt, f, u in bl if pt != party]
        if covers(mine, U) and not any(overlaps_w(f, u, U) for f, u in other):
            a['attribution'] = EST
        elif covers(other, U) and not any(overlaps_w(f, u, U) for f, u in mine):
            a['attribution'] = 'failed:ATTRIBUTION_FAILED'
        else:
            a['attribution'] = 'unresolved:KEY_VALIDITY_UNRESOLVED'

    # ------------------------------------------------------------- assertions
    def _assertion(self, art, x):
        ctx = self.ctx
        state, supported, unknown, links = assertion_structure(x)
        r = {'raw': x, 'structure': state, 'supported': supported, 'unknown': unknown,
             'links': links if supported else None, 'prov': {}}
        r['kind'] = x.get('kind') if isinstance(x.get('kind'), str) else None
        r['basis'] = x.get('basis') if isinstance(x.get('basis'), str) else None
        if r['links'] is None:
            r['links'] = []
        # self_attestation (9.3)
        r['self_attestation'] = self._self_att(art, x, r)
        # scope
        if state == EST and r['kind'] in ('request', 'declaration', 'application_report'):
            if 'scope' in x:
                r['scope_extent'] = x['scope']['extent']
            else:
                r['scope_extent'] = 'unknown'
                r['prov']['scope_extent'] = {'derived': True}
        # authority resolution, computed internally whenever the fields are readable
        r['names_authority'] = ('authority_ref' in x and is_ref(x['authority_ref'])) or \
                               ('action_ref' in x and is_ref(x['action_ref']))
        r['auth'] = self._resolve_authority(x) if r['names_authority'] else None
        r['aal'] = self._action_link(x) if 'action_ref' in x and is_ref(x['action_ref']) else None
        return r

    def _self_att(self, art, x, r):
        ctx = self.ctx
        if x.get('basis') != 'self':
            return NA
        s = r['structure']
        if is_state(s, 'failed'):
            return NEST
        if is_state(s, 'unresolved'):
            return s
        at = art['attribution']
        if is_state(at, 'failed') or at == NEST:
            return NEST
        if is_state(at, 'unresolved'):
            return at
        actor = x['actor']
        issuer = art['artifact']['protected']['content']['record_issuer']
        if actor == issuer:
            return EST
        sa, pa = ctx.resolve(actor)
        si, pi = ctx.resolve(issuer)
        if sa == 'invalid' or si == 'invalid':
            return 'unresolved:CONTEXT_INVALID'
        if sa == 'conflict' or si == 'conflict':
            return 'unresolved:CONTEXT_CONFLICT'
        if sa == 'ok' and si == 'ok':
            return EST if pa == pi else 'failed:BASIS_CONTRADICTED'
        return 'unresolved:ACTOR_IDENTITY_UNRESOLVED'

    def _combine(self, action_ref):
        """Section 7.2 combination. Returns (state, auth, inst, positions)."""
        ctx = self.ctx
        if not ctx.actions_valid:
            return 'unresolved:CONTEXT_INVALID', None, None, []
        sts = [(pos, s) for pos, s in ctx.actions
               if s['action_ref']['namespace'] == action_ref['namespace'] and s['action_ref']['value'] == action_ref['value']]
        positions = [p for p, _ in sts]
        if not sts:
            return 'none', None, None, positions
        outs = []
        for i in range(len(sts)):
            for j in range(i + 1, len(sts)):
                outs.append(ctx.identity(sts[i][1]['authority_ref'], sts[j][1]['authority_ref'], 'authority'))
        insts = [s['authority_instance'] for _, s in sts if 'authority_instance' in s]
        for i in range(len(insts)):
            for j in range(i + 1, len(insts)):
                outs.append(ctx.identity(insts[i], insts[j], 'instance'))
        if 'invalid' in outs:
            return 'unresolved:CONTEXT_INVALID', None, None, positions
        if 'different' in outs:
            return 'unresolved:CONTEXT_CONFLICT', None, None, positions
        if 'undetermined' in outs:
            return 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED', None, None, positions
        return EST, sts[0][1]['authority_ref'], (insts[0] if insts else None), positions

    def _resolve_authority(self, x):
        """Section 12.4 authority_resolution: dict(state, auth, inst, prov)."""
        ctx = self.ctx
        has_ar = 'authority_ref' in x and is_ref(x['authority_ref'])
        has_act = 'action_ref' in x and is_ref(x['action_ref'])
        winst = x.get('authority_instance') if is_ref(x.get('authority_instance')) else None
        if has_ar and not has_act:
            return {'state': EST, 'auth': x['authority_ref'], 'inst': winst,
                    'prov': {'source': 'written', 'statements': []}}
        st, cauth, cinst, positions = self._combine(x['action_ref'])
        if st not in (EST, 'none'):
            return {'state': st}
        if not has_ar:
            if st == 'none':
                return {'state': 'unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED'}
            return {'state': EST, 'auth': cauth, 'inst': cinst,
                    'prov': {'source': 'statements', 'statements': positions}}
        if st == 'none':
            return {'state': EST, 'auth': x['authority_ref'], 'inst': winst,
                    'prov': {'source': 'written', 'statements': []}}
        idr = ctx.identity(cauth, x['authority_ref'], 'authority')
        if idr == 'same' and cinst is not None and winst is not None:
            idr = ctx.identity(cinst, winst, 'instance')
        if idr == 'different':
            return {'state': 'failed:SUBJECT_OR_AUTHORITY_MISMATCH'}
        if idr == 'undetermined':
            return {'state': 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED'}
        if idr == 'invalid':
            return {'state': 'unresolved:CONTEXT_INVALID'}
        return {'state': EST, 'auth': x['authority_ref'], 'inst': winst if winst is not None else cinst,
                'prov': {'source': 'written_and_statements', 'statements': positions}}

    def _action_link(self, x):
        st, _, _, positions = self._combine(x['action_ref'])
        if st == EST:
            return {'state': EST, 'prov': {'statements': positions}}
        if st == 'none':
            return {'state': 'unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED'}
        return {'state': st}

    # ------------------------------------------------------------- identity helpers
    def _id_result(self, r1, r2, kind):
        o = self.ctx.identity(r1, r2, kind)
        return {'same': EST, 'different': 'failed:SUBJECT_OR_AUTHORITY_MISMATCH',
                'undetermined': 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED',
                'invalid': 'unresolved:CONTEXT_INVALID'}[o]

    def _compare_ends(self, a1, i1, a2, i2):
        """13.3 steps 7 and 8."""
        r = self._id_result(a1, a2, 'authority')
        if r != EST:
            return r
        if i1 is not None and i2 is not None:
            return self._id_result(i1, i2, 'instance')
        if self.ctx.instance_required:
            return 'unresolved:INSTANCE_UNRESOLVED'
        return EST

    # ------------------------------------------------------------- links
    def _link(self, src_dg, src, r, l):
        ctx = self.ctx
        rel = l['relation']
        out = {'relation': rel, 'assertion_id': l['assertion_id'], 'prov': {}}
        if 'target' in l:
            out['target'] = l['target']
            tdg = l['target']
        else:
            tdg = src_dg
        tart = self.arts.get(tdg)
        tr = None
        # 1. reference_resolution
        if tart is None:
            rr = 'unresolved:LINK_TARGET_UNAVAILABLE'
        else:
            tr = tart['asr'].get(l['assertion_id'])
            if tr is None:
                rr = 'failed:LINK_MISMATCH'
            elif 'target' not in l and l['assertion_id'] == r['raw']['assertion_id']:
                rr = 'failed:LINK_MISMATCH'
            elif r['kind'] != REL_FROM[rel] or tr['kind'] not in REL_TO[rel]:
                rr = 'failed:LINK_MISMATCH'
            else:
                rr = EST
        out['reference_resolution'] = rr
        out['tr'] = tr
        out['tart'] = tart
        # 2. attributed_link_claim
        if (src['integrity'] != EST or is_state(r['structure'], 'failed')
                or is_state(src['attribution'], 'failed') or src['attribution'] == NEST):
            alc = NEST
        elif is_state(src['attribution'], 'unresolved'):
            alc = src['attribution']
        elif is_state(r['structure'], 'unresolved'):
            alc = r['structure']
        else:
            alc = EST
        out['attributed_link_claim'] = alc
        # 3. authority_match
        am = self._authority_match(r, rr, tr)
        out['authority_match'] = am
        # 4. relationship_support
        out['relationship_support'] = self._rel_support(src, r, rr, alc, tart, tr, am)
        # 5. recipient
        if rel == 'answers':
            out['recipient'], rprov = self._recipient(src, r, rr, alc, tart, tr)
            if rprov is not None:
                out['prov']['recipient'] = rprov
        return out

    def _end_res(self, rr_):
        """Resolution of one end as reported (absent -> not_applicable)."""
        if rr_ is None or rr_['auth'] is None:
            return NA
        return rr_['auth']['state']

    def _authority_match(self, r, rr, tr):
        if not r['names_authority']:
            return NA
        if is_state(rr, 'failed'):
            return NA
        if is_state(rr, 'unresolved'):
            return 'unresolved:LINK_TARGET_UNAVAILABLE'
        if not tr['names_authority']:
            return NA
        s, t = r['auth'], tr['auth']
        for e in (s, t):
            if is_state(e['state'], 'failed'):
                return e['state']
        for e in (s, t):
            if is_state(e['state'], 'unresolved'):
                return e['state']
        return self._compare_ends(s['auth'], s['inst'], t['auth'], t['inst'])

    def _reported_res(self, r):
        if r['structure'] != EST or r['auth'] is None:
            return NA
        return r['auth']['state']

    def _rel_support(self, src, r, rr, alc, tart, tr, am):
        if is_state(rr, 'failed'):
            return NEST
        if is_state(rr, 'unresolved'):
            return 'unresolved:LINK_TARGET_UNAVAILABLE'
        if alc == NEST:
            return NEST
        if (tart['integrity'] != EST or is_state(tr['structure'], 'failed')
                or is_state(tart['attribution'], 'failed') or tart['attribution'] == NEST):
            return NEST
        sa = r['self_attestation']
        if is_state(sa, 'failed'):
            return NEST
        sres, tres = self._reported_res(r), self._reported_res(tr)
        if is_state(sres, 'failed') or is_state(tres, 'failed') or is_state(am, 'failed'):
            return NEST
        for v in (alc, tart['attribution'], sa, sres, tres, am):
            if is_state(v, 'unresolved'):
                return v
        return EST

    def _recipient(self, src, r, rr, alc, tart, tr):
        ctx = self.ctx
        if is_state(rr, 'failed'):
            return NEST, None
        if is_state(rr, 'unresolved'):
            return 'unresolved:RECIPIENT_UNRESOLVED', None
        if 'recipient' not in KIND_FIELDS.get(tr['kind'], set()):
            return NA, None
        if alc == NEST:
            return NEST, None
        if r['basis'] != 'self':
            return NEST, None
        sa = r['self_attestation']
        if is_state(sa, 'failed'):
            return NEST, None
        if is_state(alc, 'unresolved') or is_state(sa, 'unresolved'):
            return 'unresolved:RECIPIENT_UNRESOLVED', None
        if tart['integrity'] != EST or tr['structure'] != EST:
            return NEST, None
        issuer = src['artifact']['protected']['content']['record_issuer']
        recip = tr['raw']['recipient']
        si, pi = ctx.resolve(issuer)
        sr, pr = ctx.resolve(recip)
        if si == 'invalid' or sr == 'invalid':
            return 'unresolved:CONTEXT_INVALID', None
        if si == 'conflict' or sr == 'conflict':
            return 'unresolved:CONTEXT_CONFLICT', None
        if si == 'ok' and sr == 'ok' and pi == pr:
            return EST, {'basis': 'issuer'}
        if not (si == 'ok' and sr == 'ok'):
            return 'unresolved:RECIPIENT_UNRESOLVED', None
        if not ctx.rep_valid:
            return 'unresolved:CONTEXT_INVALID', None
        U = src['U']
        rows = [row for row in ctx.rep_rows
                if row['rep'] == pi and row['principal'] == pr and 'acknowledgement' in row['kinds']]
        if covers([(row['f'], row['u']) for row in rows], U):
            return EST, {'basis': 'representation', 'rows': [row['pos'] for row in rows]}
        crow = [row for row in ctx.complete_rows if row['principal'] == pr and 'acknowledgement' in row['kinds']]
        if covers([(row['f'], row['u']) for row in crow], U) and \
                not any(overlaps_w(row['f'], row['u'], U) for row in rows):
            return 'failed:RECIPIENT_MISMATCH', {'basis': 'representation_complete', 'rows': [row['pos'] for row in crow]}
        return 'unresolved:RECIPIENT_UNRESOLVED', None

    # ------------------------------------------------------------- question relevance
    def _relevance(self, dg, aid, stack):
        key = (dg, aid)
        if key in self._rel_memo:
            return self._rel_memo[key]
        ctx = self.ctx
        r = self.arts[dg]['asr'][aid]
        if not ctx.question_valid:
            out = ('unresolved:CONTEXT_INVALID', None)
        elif is_state(r['structure'], 'unresolved'):
            out = (r['structure'], None)
        elif r['names_authority']:
            st = r['auth']['state']
            if st != EST:
                out = (st, None)
            else:
                q = ctx.question
                out = (self._compare_ends(r['auth']['auth'], r['auth']['inst'],
                                          q['authority_ref'], q.get('authority_instance')), None)
        else:
            lr = r.get('link_results', [])
            if not lr:
                out = ('unresolved:AUTHORITY_UNSTATED', None)
            else:
                contribs = []
                for l in lr:
                    rr = l['reference_resolution']
                    if is_state(rr, 'failed'):
                        c = NEST
                    elif is_state(rr, 'unresolved'):
                        c = 'unresolved:LINK_TARGET_UNAVAILABLE'
                    elif is_state(l['tr']['structure'], 'failed'):
                        c = NEST
                    else:
                        tdg = l.get('target', dg)
                        tk = (tdg, l['assertion_id'])
                        if tk in stack:
                            c = NEST   # cycle guard; kinds make cycles impossible
                        else:
                            c = self._relevance(tdg, l['assertion_id'], stack | {key})[0]
                    contribs.append(c)
                est = [i for i, c in enumerate(contribs) if c == EST]
                if est:
                    out = (EST, est)
                else:
                    out = None
                    for c in contribs:
                        if is_state(c, 'unresolved'):
                            out = (c, None)
                            break
                    if out is None:
                        for c in contribs:
                            if is_state(c, 'failed'):
                                out = (c, None)
                                break
                    if out is None:
                        out = (NEST, None)
        self._rel_memo[key] = out
        return out

    # ------------------------------------------------------------- rendering
    def _render(self, dg, a):
        ctx = self.ctx
        out = {'inputs': list(a['inputs']), 'integrity': a['integrity'], 'attribution': a['attribution'],
               'existence': a['existence'], 'evidence': a['evidence_results'], 'assertions': {}}
        for aid, r in a['asr'].items():
            x = r['raw']
            o = {'kind': r['kind'], 'assertion_structure': r['structure'], 'claimed_basis': r['basis'],
                 'self_attestation': r['self_attestation']}
            prov = dict(r['prov'])
            if 'scope_extent' in r:
                o['scope_extent'] = r['scope_extent']
            if r['structure'] == EST and ('authority_ref' in x or 'action_ref' in x):
                ar = r['auth']
                o['authority_resolution'] = ar['state']
                if ar['state'] == EST:
                    prov['authority_resolution'] = ar['prov']
            if r['structure'] == EST and 'action_ref' in x:
                o['action_authority_link'] = r['aal']['state']
                if r['aal']['state'] == EST:
                    prov['action_authority_link'] = r['aal']['prov']
            if ctx.has_question and not is_state(r['structure'], 'failed'):
                o['question_relevance'] = r['relevance'][0]
                if r['relevance'][0] == EST and r['relevance'][1] is not None:
                    prov['question_relevance'] = {'links': r['relevance'][1]}
            if r['supported'] and r['unknown']:
                o['unknown_fields'] = list(r['unknown'])
            o['provenance'] = prov
            links = []
            for l in r.get('link_results', []):
                lo = {'relation': l['relation']}
                if 'target' in l:
                    lo['target'] = l['target']
                lo['assertion_id'] = l['assertion_id']
                for k in ('reference_resolution', 'attributed_link_claim', 'authority_match',
                          'relationship_support'):
                    lo[k] = l[k]
                if 'recipient' in l:
                    lo['recipient'] = l['recipient']
                lo['provenance'] = l['prov']
                links.append(lo)
            o['links'] = links
            out['assertions'][aid] = o
        return out


def evaluate(documents, context):
    return Evaluator(documents, context).run()


if __name__ == '__main__':
    import json
    blind = json.load(open(sys.argv[1]))
    print(json.dumps(evaluate(blind['documents'], blind['context']), indent=1, sort_keys=True))
