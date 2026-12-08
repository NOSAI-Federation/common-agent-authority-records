"""Verifier context (section 7): validation, party resolution, intervals, reference identity."""
from util import is_lower_hex, is_ref, parse_time, ref_key
import tsp

KINDS = ('request', 'declaration', 'acknowledgement', 'application_report', 'notification')
NEG_INF = None   # valid_from None
POS_INF = None   # valid_until None


def _interval(row):
    """Return (ok, from_ns, until_ns)."""
    vf, vu = row.get('valid_from', 'MISSING'), row.get('valid_until', 'MISSING')
    if vf == 'MISSING' or vu == 'MISSING':
        return False, None, None
    f = None
    u = None
    if vf is not None:
        f = parse_time(vf)
        if f is None:
            return False, None, None
    if vu is not None:
        u = parse_time(vu)
        if u is None:
            return False, None, None
    if f is not None and u is not None and not (u > f):
        return False, None, None
    return True, f, u


def covers(intervals, U):
    """Do the combined half-open intervals [f, u) cover W = (-inf, U]? U None = whole line."""
    iv = sorted(intervals, key=lambda x: (-1 if x[0] is None else 0, x[0] or 0))
    starts = [x for x in iv if x[0] is None]
    if not starts:
        return False
    reach = 'NONE'
    for f, u in iv:
        if f is None:
            if u is None:
                return True
            reach = u if reach == 'NONE' else max(reach, u)
        else:
            if reach != 'NONE' and f <= reach:
                if u is None:
                    return True
                reach = max(reach, u)
    if reach == 'NONE':
        return False
    return U is not None and U < reach


def overlaps_w(f, u, U):
    """Does [f, u) intersect (-inf, U]?"""
    if U is None:
        return True
    return f is None or f <= U


def overlap(a, b):
    """Overlap of two half-open intervals, or None when empty."""
    f = a[0] if b[0] is None else (b[0] if a[0] is None else max(a[0], b[0]))
    if a[1] is None:
        u = b[1]
    elif b[1] is None:
        u = a[1]
    else:
        u = min(a[1], b[1])
    if f is not None and u is not None and not (f < u):
        return None
    return (f, u)


_LIST_FIELDS = ('party_records', 'key_bindings', 'observations', 'representation',
                'representation_complete', 'authority_statements', 'action_authority_statements')


def shape_invalid(c):
    """Draft 6 section 7.1: a missing required field or a wrong container type."""
    if not isinstance(c, dict):
        return True
    if not isinstance(c.get('context_id'), str) or not isinstance(c.get('evaluation_time'), str):
        return True
    for k in _LIST_FIELDS:
        if not isinstance(c.get(k), list):
            return True
    if 'verification_question' in c and not isinstance(c['verification_question'], dict):
        return True
    tp = c.get('timestamp_policy')
    if not (isinstance(tp, dict) and isinstance(tp.get('policy_id'), str)
            and isinstance(tp.get('version'), str) and isinstance(tp.get('entries'), list)):
        return True
    return False


class Context:
    def __init__(self, raw):
        self.raw = raw if isinstance(raw, dict) else {}
        c = self.raw
        self.context_id = c.get('context_id') if isinstance(c.get('context_id'), str) else None
        tp = c.get('timestamp_policy')
        self.policy_meta = (tp.get('policy_id') if isinstance(tp, dict) and isinstance(tp.get('policy_id'), str) else '',
                            tp.get('version') if isinstance(tp, dict) and isinstance(tp.get('version'), str) else '')
        self._parties()
        self._keys()
        self._observations()
        self._representation()
        self._statements()
        self._actions()
        self._question()
        self.policy_valid, self.policy_entries = tsp.check_policy(tp)

    # ---------------------------------------------------------------- parties
    def _parties(self):
        pr = self.raw.get('party_records')
        self.party_ok = isinstance(pr, list)
        self.party_ids = set()
        self.ident = {}
        if not self.party_ok:
            return
        for rec in pr:
            if not (isinstance(rec, dict) and set(rec.keys()) == {'party_id', 'identifiers'}
                    and isinstance(rec['party_id'], str) and rec['party_id']
                    and isinstance(rec['identifiers'], list)
                    and all(isinstance(i, str) and i for i in rec['identifiers'])):
                self.party_ok = False
                continue
            if rec['party_id'] in self.party_ids:
                self.party_ok = False
            self.party_ids.add(rec['party_id'])
            for i in set(rec['identifiers']):
                self.ident.setdefault(i, set()).add(rec['party_id'])

    def resolve(self, identifier):
        """('ok', party) | ('unknown', None) | ('conflict', None) | ('invalid', None)."""
        if not self.party_ok:
            return 'invalid', None
        ps = self.ident.get(identifier)
        if not ps:
            return 'unknown', None
        if len(ps) > 1:
            return 'conflict', None
        return 'ok', next(iter(ps))

    # ---------------------------------------------------------------- key bindings
    def _keys(self):
        """Draft 6 7.2 table and 9.2 order. keys_all_invalid: a row whose key is not
        readable (or a row that is not an object). key_rows: readable keys that have any
        row, valid or not. key_invalid: readable keys with at least one invalid row."""
        kb = self.raw.get('key_bindings')
        self.keys_all_invalid = not isinstance(kb, list)
        self.key_invalid = set()
        self.key_rows = set()
        self.bindings = {}
        if self.keys_all_invalid:
            return
        for row in kb:
            if not isinstance(row, dict):
                self.keys_all_invalid = True
                continue
            key = row.get('key')
            if not is_lower_hex(key, 64):
                self.keys_all_invalid = True
                continue
            self.key_rows.add(key)
            ok, f, u = _interval(row)
            party = row.get('party')
            if (set(row.keys()) != {'key', 'party', 'valid_from', 'valid_until'} or not ok
                    or not isinstance(party, str) or not self.party_ok or party not in self.party_ids):
                self.key_invalid.add(key)
                continue
            self.bindings.setdefault(key, []).append((party, f, u))

    # ---------------------------------------------------------------- observations
    def _observations(self):
        ob = self.raw.get('observations')
        self.obs = []
        self.obs_invalid_all = not isinstance(ob, list)
        self.obs_invalid = set()
        if self.obs_invalid_all:
            return
        for pos, row in enumerate(ob):
            dg = row.get('artifact_digest') if isinstance(row, dict) else None
            dg_ok = isinstance(dg, str) and dg.startswith('sha256:') and is_lower_hex(dg[7:], 64)
            t = parse_time(row.get('observed_at')) if isinstance(row, dict) else None
            if not dg_ok:
                self.obs_invalid_all = True
                continue
            if set(row.keys()) != {'artifact_digest', 'observed_at'} or t is None:
                self.obs_invalid.add(dg)
                continue
            self.obs.append((dg, t, pos))

    # ---------------------------------------------------------------- representation
    def _rows(self, name, with_rep):
        rows = self.raw.get(name)
        if not isinstance(rows, list):
            return False, []
        out = []
        ok_all = True
        want = {'representative', 'principal', 'kinds', 'valid_from', 'valid_until'} if with_rep else \
               {'principal', 'kinds', 'valid_from', 'valid_until'}
        for pos, r in enumerate(rows):
            if not isinstance(r, dict) or set(r.keys()) != want:
                ok_all = False
                continue
            ok, f, u = _interval(r)
            kinds = r.get('kinds')
            kinds_ok = isinstance(kinds, list) and kinds and all(isinstance(k, str) and k in KINDS for k in kinds)
            parties_ok = self.party_ok and isinstance(r.get('principal'), str) and r['principal'] in self.party_ids
            if with_rep:
                parties_ok = parties_ok and isinstance(r.get('representative'), str) and r['representative'] in self.party_ids
            if not (ok and kinds_ok and parties_ok):
                ok_all = False
                continue
            out.append({'pos': pos, 'rep': r.get('representative'), 'principal': r['principal'],
                        'kinds': kinds, 'f': f, 'u': u})
        return ok_all, out

    def _representation(self):
        ok1, self.rep_rows = self._rows('representation', True)
        ok2, self.complete_rows = self._rows('representation_complete', False)
        self.rep_valid = ok1 and ok2

    # ---------------------------------------------------------------- authority statements
    def _statements(self):
        st = self.raw.get('authority_statements')
        self.stmts_valid = isinstance(st, list)
        self.uf = {'same_authority': {}, 'same_instance': {}}
        if not self.stmts_valid:
            return
        for s in st:
            if not (isinstance(s, dict) and len(s) == 1):
                self.stmts_valid = False
                continue
            (k, refs), = s.items()
            if k not in self.uf or not isinstance(refs, list) or len(refs) < 2 or not all(is_ref(r) for r in refs):
                self.stmts_valid = False
                continue
            keys = [ref_key(r) for r in refs]
            for a in keys[1:]:
                self._union(self.uf[k], keys[0], a)

    def _find(self, parent, x):
        while parent.get(x, x) != x:
            parent[x] = parent.get(parent[x], parent[x])
            x = parent[x]
        return x

    def _union(self, parent, a, b):
        ra, rb = self._find(parent, a), self._find(parent, b)
        if ra != rb:
            parent[ra] = rb

    def identity(self, r1, r2, kind):
        """Section 7.3: 'same' | 'different' | 'undetermined' | 'invalid'."""
        k1, k2 = ref_key(r1), ref_key(r2)
        if k1 == k2:
            return 'same'
        if not self.stmts_valid:
            return 'invalid'
        parent = self.uf['same_authority' if kind == 'authority' else 'same_instance']
        if self._find(parent, k1) == self._find(parent, k2):
            return 'same'
        if k1[0] == k2[0]:
            return 'different'
        return 'undetermined'

    # ---------------------------------------------------------------- action statements
    def _actions(self):
        acts = self.raw.get('action_authority_statements')
        self.actions_valid = isinstance(acts, list)
        self.actions = []
        if not self.actions_valid:
            return
        for pos, a in enumerate(acts):
            if not isinstance(a, dict) or not is_ref(a.get('action_ref')) or not is_ref(a.get('authority_ref')):
                self.actions_valid = False
                continue
            if not set(a.keys()) <= {'action_ref', 'authority_ref', 'authority_instance'}:
                self.actions_valid = False
                continue
            if 'authority_instance' in a and not is_ref(a['authority_instance']):
                self.actions_valid = False
                continue
            self.actions.append((pos, a))

    # ---------------------------------------------------------------- question
    def _question(self):
        c = self.raw
        self.has_question = 'verification_question' in c
        q = c.get('verification_question')
        self.question = None
        self.question_valid = False
        self.instance_required = False
        if not self.has_question:
            return
        if isinstance(q, dict) and q.get('instance_required') is True:
            self.instance_required = True
        if not isinstance(q, dict):
            return
        if not set(q.keys()) <= {'authority_ref', 'authority_instance', 'instance_required'}:
            return
        if not is_ref(q.get('authority_ref')):
            return
        if 'authority_instance' in q and not is_ref(q['authority_instance']):
            return
        if 'instance_required' in q and not isinstance(q['instance_required'], bool):
            return
        if self.instance_required and 'authority_instance' not in q:
            return
        self.question_valid = True
        self.question = q
