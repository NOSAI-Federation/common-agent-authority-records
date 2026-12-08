# Tests of the section 8.5 comparator and the section 8.3 form check, independent of any verifier run (GPT round 14d, section 6).
# Each case states whether two results must agree, or whether one result must be reported as malformed. Exit status is the
# number of failing cases.
import copy, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verifier14 as V

D = 'sha256:' + 'ab' * 32
BASE = {'binding': V.BINDING, 'context_id': 'c', 'timestamp_policy': {'policy_id': 'p', 'version': '1'},
        'inputs': {'a': {'structure': 'established', 'artifact': D}, 'b': {'structure': 'established', 'artifact': D}},
        'artifacts': {D: {'inputs': ['a', 'b'], 'integrity': 'established', 'attribution': 'established',
                          'existence': {'state': 'established', 'upper_bound': '2026-12-05T11:00:00.5Z', 'sources': [{'input': 'a', 'index': 0}, {'observation': 0}]},
                          'evidence': [{'input': 'a', 'index': 0, 'type': 'rfc3161', 'state': 'established', 'provenance': {}},
                                       {'input': 'b', 'index': 0, 'type': 'rfc3161', 'state': 'established', 'provenance': {}}],
                          'assertions': {'k1': {'kind': 'acknowledgement', 'assertion_structure': 'established', 'claimed_basis': 'self',
                                                'self_attestation': 'established', 'unknown_fields': ['x', 'y'],
                                                'provenance': {'question_relevance': {'links': [0, 2]}, 'authority_resolution': {'source': 'statements', 'statements': [2, 10]}},
                                                'links': [{'relation': 'answers', 'assertion_id': 'r1', 'reference_resolution': 'established', 'provenance': {'recipient': {'basis': 'representation', 'rows': [0, 1]}}},
                                                          {'relation': 'answers', 'assertion_id': 'r2', 'reference_resolution': 'failed:LINK_MISMATCH', 'provenance': {}}]}}}},
        'findings': [{'code': 'DUPLICATE_ARTIFACT', 'artifacts': [D], 'inputs': ['a', 'b']}, {'code': 'X', 'artifacts': [], 'inputs': []}]}
K = ['artifacts', D]
A = K + ['assertions', 'k1']
def at(r, path):
    for p in path[:-1]: r = r[p]
    return r, path[-1]
def change(path, fn):
    r = copy.deepcopy(BASE); o, k = at(r, path); o[k] = fn(o[k]); return r
def drop(path):
    r = copy.deepcopy(BASE); o, k = at(r, path); del o[k]; return r
def add(path, key, val):
    r = copy.deepcopy(BASE); o, k = at(r, path + [None]); o[key] = val; return r
def reorder_dict(d):
    if isinstance(d, dict): return {k: reorder_dict(d[k]) for k in reversed(list(d))}
    if isinstance(d, list): return [reorder_dict(x) for x in d]
    return d
rev = lambda xs: list(reversed(xs))
CASES = [
    ('object member order does not matter', reorder_dict(BASE), True),
    ('link order matters', change(A + ['links'], rev), False),
    ('evidence order matters', change(K + ['evidence'], rev), False),
    ('provenance statements order matters', change(A + ['provenance', 'authority_resolution', 'statements'], rev), False),
    ('provenance rows order matters', change(A + ['links', 0, 'provenance', 'recipient', 'rows'], rev), False),
    ('provenance links order matters', change(A + ['provenance', 'question_relevance', 'links'], rev), False),
    ('artifact inputs order matters', change(K + ['inputs'], rev), False),
    ('unknown_fields order matters', change(A + ['unknown_fields'], rev), False),
    ('existence sources are a set', change(K + ['existence', 'sources'], rev), True),
    ('findings are a set', change(['findings'], rev), True),
    ('a finding inner list order matters', change(['findings', 0, 'inputs'], rev), False),
    ('upper_bound compares as a time', change(K + ['existence', 'upper_bound'], lambda _: '2026-12-05T11:00:00.500Z'), True),
    ('a different upper_bound differs', change(K + ['existence', 'upper_bound'], lambda _: '2026-12-05T11:00:00.6Z'), False),
    ('a missing key differs', drop(A + ['unknown_fields']), False),
    ('null differs from missing', change(K + ['existence', 'upper_bound'], lambda _: None), False),
    ('an unexpected key differs', add(A, 'extra', 'x'), False),
    ('an empty list differs from a missing key', change(A + ['unknown_fields'], lambda _: []), False),
    ('a string differs from the same text with a reason', change(K + ['integrity'], lambda _: 'established:X'), False),
    ('an integer position differs from its string form', change(A + ['provenance', 'question_relevance', 'links'], lambda _: [0, '2']), False),
]
FORM = [
    ('the base result is well formed', BASE, []),
    ('descending provenance positions are malformed', change(A + ['provenance', 'authority_resolution', 'statements'], rev), ['statements']),
    ('unsorted artifact inputs are malformed', change(K + ['inputs'], rev), ['inputs']),
    ('evidence out of order is malformed', change(K + ['evidence'], rev), ['evidence']),
    ('a trailing zero in upper_bound is malformed', change(K + ['existence', 'upper_bound'], lambda _: '2026-12-05T11:00:00.50Z'), ['upper_bound']),
    ('unsorted finding inputs are malformed', change(['findings', 0, 'inputs'], rev), ['findings[0].inputs']),
    ('a duplicated existence source is malformed', change(K + ['existence', 'sources'], lambda xs: xs + [xs[0]]), ['sources']),
    ('a duplicated finding is malformed', change(['findings'], lambda xs: xs + [xs[1]]), ['findings']),
]
fails = 0
for name, other, agree in CASES:
    d = V.compare(other, BASE)
    ok = (not d) == agree
    fails += not ok
    print(('PASS' if ok else 'FAIL'), '|', name, '|', 'agree' if not d else d[0])
for name, res, want in FORM:
    p = V.result_form_problems(res)
    ok = (not want and not p) or (want and p and all(any(w in x for x in p) for w in want))
    fails += not ok
    print(('PASS' if ok else 'FAIL'), '|', name, '|', p[0] if p else 'well formed')
# Round 14h (run C C19): malformed results agree with nothing, even with themselves, and the base result is well formed.
import json
REAL = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'corpus', 'v14', 'V14-L08.json')))['expected']
NOFIND = copy.deepcopy(REAL); del NOFIND['findings']
SELF = [('two empty results do not agree', {}, False), ('a corpus expected result agrees with itself', REAL, True),
        ('the same result without findings does not agree with itself', NOFIND, False)]
for name, res, want in SELF:
    ok = V.agree(res, copy.deepcopy(res)) == want
    fails += not ok
    print(('PASS' if ok else 'FAIL'), '|', name, '|', V.result_problems(res)[:1] or 'well formed')
print(f'{len(CASES) + len(FORM) + len(SELF) - fails} PASS of {len(CASES) + len(FORM) + len(SELF)} comparator and form cases')
sys.exit(fails)
