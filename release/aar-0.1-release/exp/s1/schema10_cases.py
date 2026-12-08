# Round 8 to 13 schema cases on scenario10. Round 13 changes to earlier expectations are marked R13-CHANGED.
import sys, json, copy; sys.path.insert(0, '.')
from scenario10 import *
from run10 import ctx, envs, ARTS
REQ = lambda **kw: dict(dict(AUTH, assertion_id='r1', kind='request', actor='customer:c-1', basis='self', recipient='provider:p-1',
                             scope={'extent': 'total'}, requested_at='2026-12-05T10:00:00Z'), **kw)
def one(issuer_party, issuer_id, assertions, rid='rec-x'):
    return sign(issuer_party, record(issuer_id, rid, '2026-12-05T10:10:00Z', assertions))
def run(name, arts, c=None, want=None):
    out = evaluate(envs(arts), c or ctx(arts))
    L = flat(out); txt = '\n'.join(L).replace(' authority_match=not_applicable', '')
    ok = all(w in txt for w in (want or []))
    print(('PASS' if ok else 'FAIL'), name); [print('   ', x) for x in L]
    if not ok: print('    missing:', [w for w in want if w not in txt])
    return ok
res = []
# SC1 bank portal bundle: observed customer request plus the bank's own acknowledgement and report, linked as siblings
b1 = one('bank', 'bank:w-1', [REQ(basis='observed', recipient='bank:w-1'),
     dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='bank:w-1', basis='self', related=[{'relation': 'answers', 'assertion_id': 'r1'}]),
     dict(AUTH, assertion_id='ap1', kind='application_report', actor='bank:w-1', basis='self', outcome='applied', authority_domain='https://bank.example',
          related=[{'relation': 'applies', 'assertion_id': 'r1'}])])
res.append(run('SC1 sibling links in one bank artifact', {'b1': b1}, want=['answers->r1 (sibling) reference_resolution=established', 'recipient=established', 'applies->r1 (sibling) reference_resolution=established']))
# SC2 self link
b2 = one('bank', 'bank:w-1', [dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='bank:w-1', basis='self', related=[{'relation': 'answers', 'assertion_id': 'k1'}])])
res.append(run('SC2 self link fails the link, not the artifact', {'b2': b2}, want=['answers->k1 (sibling) reference_resolution=failed:LINK_MISMATCH', 'integrity=established']))
# SC3 applied without applied_at
b3 = one('provider', 'provider:p-1', [dict(AUTH, assertion_id='ap1', kind='application_report', actor='provider:p-1', basis='self', outcome='applied', authority_domain='https://provider.example')])
res.append(run('SC3 applied report without applied_at, and with no applies link (unilateral)', {'b3': b3}, want=["ap1 application_report assertion_structure=established", "scope_extent='unknown'", '"scope_extent": {"derived": true}']))
# SC4 partial scope
b4a = one('customer', 'customer:c-1', [REQ(scope={'extent': 'partial', 'items': []})])
b4b = one('customer', 'customer:c-1', [REQ(scope={'extent': 'partial', 'items': ['payments:send']})])
b4c = one('customer', 'customer:c-1', [REQ(scope={'extent': 'total', 'items': ['payments:send']})])
res.append(run('SC4a partial scope with empty items', {'x': b4a}, want=['r1 request assertion_structure=failed:STRUCTURE_INVALID_FOR_KIND']))
res.append(run('SC4b partial scope with items', {'x': b4b}, want=["assertion_structure=established", "scope_extent='partial'"]))
res.append(run('SC4c total scope with items', {'x': b4c}, want=['assertion_structure=failed:STRUCTURE_INVALID_FOR_KIND']))
# SC5 scope omitted
r5 = REQ(); del r5['scope']
res.append(run('SC5 scope omitted is derived unknown, artifact untouched', {'x': one('customer', 'customer:c-1', [r5])}, want=["assertion_structure=established", "scope_extent='unknown'", '"scope_extent": {"derived": true}']))
# SC7 action_ref, the Argentum indirect authority case
r7 = {k: v for k, v in REQ().items() if k not in ('authority_ref', 'authority_instance')}; r7['action_ref'] = nv('https://argentum.example/actions', 'act-5')
x7 = one('customer', 'customer:c-1', [r7])
res.append(run('SC7a action_ref without an authority statement', {'x': x7}, want=["authority_resolution='unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED'"]))
c7 = dict(ctx({'x': x7}), action_authority_statements=[{'action_ref': nv('https://argentum.example/actions', 'act-5'), 'authority_ref': AUTH['authority_ref']}])
res.append(run('SC7b action_ref with an authority statement in the context', {'x': x7}, c7, want=["authority_resolution='established'", '"source": "statements"']))
res.append(run('SC8 both authority_ref and action_ref allowed (Argentum carries both), no statement', {'x': one('customer', 'customer:c-1', [dict(REQ(), action_ref=nv('https://argentum.example/actions', 'act-5'))])}, want=["assertion_structure=established", "authority_resolution='established'"]))
# SC9 malformed link targets never crash
for bad in ('sha512:' + '0' * 64, '0' * 64, 'sha256:' + 'A' * 64, 'sha256:' + '0' * 63):
    x = one('provider', 'provider:p-1', [dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', related=[{'relation': 'answers', 'target': bad, 'assertion_id': 'r1'}])])
    res.append(run(f'SC9 malformed target {bad[:10]}..', {'x': x}, want=['k1 acknowledgement assertion_structure=failed:STRUCTURE_INVALID_FOR_KIND']))
# SC10 acknowledgement without authority fields
x10 = one('provider', 'provider:p-1', [dict(assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', related=[{'relation': 'answers', 'target': ref(ARTS['a1']), 'assertion_id': 'r1'}])])
res.append(run('SC10 acknowledgement without authority fields still links', {'a1': ARTS['a1'], 'x': x10}, want=['answers->r1 (other_artifact) reference_resolution=established', 'recipient=established']))

# ---- round 9: authority resolved before comparison (GPT and Gemini counterexamples)
ACT = nv('https://argentum.example/actions', 'a-1'); G77 = AUTH['authority_ref']; G99 = nv('https://provider.example/grants', 'g-99')
INST = AUTH['authority_instance']
def areq(**kw):
    r = {k: v for k, v in REQ().items() if k not in ('authority_ref', 'authority_instance')}; r.update(kw); return r
def ack_for(req_art, **auth):
    return one('provider', 'provider:p-1', [dict(auth, assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self',
               related=[{'relation': 'answers', 'target': ref(req_art), 'assertion_id': 'r1'}])], rid='rec-ack')
def with_stmts(arts, stmts, **extra): c = ctx(arts); c['action_authority_statements'] = stmts; c.update(extra); return c
q = one('customer', 'customer:c-1', [areq(action_ref=ACT)]); k = ack_for(q, authority_ref=G77, authority_instance=INST); A2 = {'q': q, 'k': k}
res.append(run('A1 GPT case: action maps to a different grant', A2, with_stmts(A2, [{'action_ref': ACT, 'authority_ref': G99}]),
               want=['attributed_link_claim=established authority_match=failed:SUBJECT_OR_AUTHORITY_MISMATCH relationship_support=not_established', 'recipient=established']))
res.append(run('A2 GPT case: action not resolvable', A2, with_stmts(A2, []),
               want=['authority_match=unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED relationship_support=unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED']))
res.append(run('A3 action maps to the same grant and instance', A2, with_stmts(A2, [{'action_ref': ACT, 'authority_ref': G77, 'authority_instance': INST}]),
               want=['authority_match=established relationship_support=established']))
res.append(run('A4 two statements map one action to different grants', A2, with_stmts(A2, [{'action_ref': ACT, 'authority_ref': G77}, {'action_ref': ACT, 'authority_ref': G99}]),
               want=['authority_match=unresolved:CONTEXT_CONFLICT relationship_support=unresolved:CONTEXT_CONFLICT']))
res.append(run('A5 same grant, instance unknown, question needs the instance', A2, with_stmts(A2, [{'action_ref': ACT, 'authority_ref': G77}], verification_question={'authority_ref': G77, 'authority_instance': INST, 'instance_required': True}),   # round 14h: only the question carries instance_required
               want=['authority_match=unresolved:INSTANCE_UNRESOLVED']))
res.append(run('A6 same grant, instance unknown, question does not need it', A2, with_stmts(A2, [{'action_ref': ACT, 'authority_ref': G77}]),
               want=['authority_match=established relationship_support=established']))
q2 = one('customer', 'customer:c-1', [areq(action_ref=nv('https://argentum.example/actions', 'a-2'))]); k2 = ack_for(q2, authority_ref=G77); A3 = {'q': q2, 'k': k2}
res.append(run('A7 Gemini case: two different actions under the same grant match', A3,
               with_stmts(A3, [{'action_ref': ACT, 'authority_ref': G77}, {'action_ref': nv('https://argentum.example/actions', 'a-2'), 'authority_ref': G77}]),
               want=['authority_match=established relationship_support=established']))
q3 = one('customer', 'customer:c-1', [dict(REQ(), action_ref=ACT)]); A4 = {'x': q3}
res.append(run('A8 both fields, the action maps elsewhere: the record contradicts the context', A4, with_stmts(A4, [{'action_ref': ACT, 'authority_ref': G99}]),
               want=["authority_resolution='failed:SUBJECT_OR_AUTHORITY_MISMATCH'"]))
k4 = ack_for(ARTS['a1']); A5 = {'a1': ARTS['a1'], 'k': k4}
res.append(run('A9 acknowledgement without authority: no comparison, link stands on the rest', A5, ctx(A5),
               want=['reference_resolution=established attributed_link_claim=established relationship_support=established']))
res.append(run('A10 the same records without action statements in the default field name are not resolved',
               A2, dict(ctx(A2), authority_statements=[{'action_ref': ACT, 'authority_ref': G77}]),
               want=['authority_match=unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED']))
# ---- round 9: times
r9 = REQ(requested_at='2026-12-05T10:00:00.123456789Z')
res.append(run('T-a nine fraction digits accepted', {'x': one('customer', 'customer:c-1', [r9])}, want=['r1 request assertion_structure=established']))
for bad in ('2026-02-31T10:00:00Z', '2026-12-05T10:00:60Z', '2026-12-05T10:00:00.1234567890Z', '2026-12-05T10:00:00+00:00'):
    res.append(run(f'T-b rejected time {bad}', {'x': one('customer', 'customer:c-1', [REQ(requested_at=bad)])}, want=['assertion_structure=failed:STRUCTURE_INVALID_FOR_KIND']))
print('utc ns exact:', utc('2026-12-05T10:00:00.000000001Z') - utc('2026-12-05T10:00:00Z') == 1)
res.append(utc('2026-12-05T10:00:00.000000001Z') - utc('2026-12-05T10:00:00Z') == 1)

# ---- round 10: GPT's attacks on scenario5, each as a case with the result I hold to be right
def safe(name, fn, want):
    try: got = fn()
    except Exception as x: got = f'THREW {type(x).__name__}'
    ok = got == want; print(('PASS' if ok else 'FAIL'), name, '->', got); return ok
res.append(run('R10-A required requested_at null', {'x': one('customer', 'customer:c-1', [REQ(requested_at=None)])}, want=['assertion_structure=failed:STRUCTURE_INVALID_FOR_KIND']))
res.append(safe('R10-B Arabic-Indic digits in an RFC 3339 time', lambda: ok_time('٢٠٢٦-12-05T10:00:00Z'), False))
res.append(run('R10-C actor null', {'x': one('customer', 'customer:c-1', [REQ(actor=None)])}, want=['assertion_structure=failed:STRUCTURE_INVALID_FOR_KIND']))
r_ = REQ(); del r_['actor']
res.append(run('R10-D actor missing: no exception', {'x': one('customer', 'customer:c-1', [r_])}, want=['assertion_structure=failed:STRUCTURE_INVALID_FOR_KIND']))
res.append(run('R10-E recorded_at null', {'x': sign('customer', record('customer:c-1', 'r', None, [REQ()]))}, want=['structure=failed:MALFORMED_ARTIFACT']))
res.append(run('R10-F record_id null', {'x': sign('customer', record('customer:c-1', None, '2026-12-05T10:00:00Z', [REQ()]))}, want=['structure=failed:MALFORMED_ARTIFACT']))
res.append(safe('R10-G both refs, no statement: authority_ref as written (by design)', lambda: resolve(dict(action_ref=ACT, authority_ref=G77), {})['state'], 'established'))
# R10-H revised in round 12: authority_match is pairwise, so an end without authority makes it not_applicable, and the failed
# resolution is reported on its own assertion (R12-H1b checks both on signed records).
res.append(safe('R10-H (round 12 rule) pairwise result with an end without authority', lambda: authority_match(dict(action_ref=ACT, authority_ref=G77), {}, 'present', {'action_authority_statements': [{'action_ref': ACT, 'authority_ref': G99}]}), 'not_applicable'))
res.append(safe('R10-I statement with a null grant', lambda: authority_match({'action_ref': ACT}, {'action_ref': ACT}, 'present', {'action_authority_statements': [{'action_ref': ACT, 'authority_ref': None}]}), 'unresolved:CONTEXT_INVALID'))
res.append(safe('R10-J compatible statements merge (one without instance, one with)', lambda: resolve({'action_ref': ACT}, {'action_authority_statements': [{'action_ref': ACT, 'authority_ref': G77}, {'action_ref': ACT, 'authority_ref': G77, 'authority_instance': INST}]}),
                {'state': 'established', 'authority': G77, 'instance': INST, 'statements': [0, 1], 'source': 'statements'}))
res.append(safe('R10-J2 two different instances still conflict', lambda: resolve({'action_ref': ACT}, {'action_authority_statements': [{'action_ref': ACT, 'authority_ref': G77, 'authority_instance': INST}, {'action_ref': ACT, 'authority_ref': G77, 'authority_instance': nv('https://provider.example/grant-authorizations', 'g-77/auth-2')}]})['state'], 'unresolved:CONTEXT_CONFLICT'))
k_ = one('provider', 'provider:p-1', [dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='bank:w-1', basis='self', related=[{'relation': 'answers', 'target': ref(ARTS['a1']), 'assertion_id': 'r1'}])], rid='kc')
res.append(run('R10-K contradicted self basis: claim stands, relationship and recipient do not', {'a1': ARTS['a1'], 'k': k_},
               want=['self_attestation=failed:BASIS_CONTRADICTED', 'attributed_link_claim=established authority_match=established relationship_support=not_established recipient=not_established']))
rq_ = areq(action_ref=nv('actions', 'a')); rq_a = one('customer', 'customer:c-1', [rq_]); ak_ = one('provider', 'provider:p-1', [dict(assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', action_ref=nv('actions', 'a'), related=[{'relation': 'answers', 'target': ref(rq_a), 'assertion_id': 'r1'}])], rid='ka')
S_ = {'rq': rq_a, 'ack': ak_}
res.append(run('R10-S GPT signed records with a null grant in the statement', S_, with_stmts(S_, [{'action_ref': nv('actions', 'a'), 'authority_ref': None}]),
               want=['authority_match=unresolved:CONTEXT_INVALID relationship_support=unresolved:CONTEXT_INVALID']))
bad_ = copy.deepcopy(ARTS['a1']); bad_['protected']['content']['assertions'] = [None]
res.append(run('R10-R malformed artifact beside valid ones: the others are still evaluated', {'bad': bad_, 'a1': ARTS['a1']},
               want=['bad structure=failed:MALFORMED_ARTIFACT', 'a1 structure=established integrity=established attribution=established']))

# ---- round 11: GPT's qualifications on G and J
xg = one('customer', 'customer:c-1', [dict(REQ(), action_ref=ACT)]); XG = {'x': xg}
res.append(run('R11-G both fields, no statement: authority as written, action link not established', XG, ctx(XG),
               want=["authority_resolution='established'", "action_authority_link='unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED'"]))
res.append(run('R11-G2 both fields, consistent statement: action link established, statement named', XG, with_stmts(XG, [{'action_ref': ACT, 'authority_ref': G77}]),
               want=["action_authority_link='established'", '"action_authority_link": {"statements": [0]}']))
xj = one('customer', 'customer:c-1', [areq(action_ref=ACT)]); XJ = {'x': xj}
res.append(run('R11-J merged statements name both sources', XJ, with_stmts(XJ, [{'action_ref': ACT, 'authority_ref': G77}, {'action_ref': nv('a', 'other'), 'authority_ref': G99}, {'action_ref': ACT, 'authority_ref': G77, 'authority_instance': INST}]),
               want=["authority_resolution='established'", '"action_authority_link": {"statements": [0, 2]}', '"source": "statements", "statements": [0, 2]']))

# ---- round 12: GPT's binding review
def ackx(target_art, aid='r1', basis='self', actor='provider:p-1', **auth):
    return one('provider', 'provider:p-1', [dict(auth, assertion_id='k1', kind='acknowledgement', actor=actor, basis=basis,
               related=[{'relation': 'answers', 'target': ref(target_art), 'assertion_id': aid}])], rid='r12ack')
qu = one('customer', 'customer:c-1', [areq(action_ref=ACT)]); k0 = ackx(qu); H1 = {'q': qu, 'k': k0}
res.append(run('R12-H1a unresolved end beside an end without authority: link not_applicable, end reported on its assertion', H1, ctx(H1),
               want=["authority_resolution='unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED'", 'reference_resolution=established attributed_link_claim=established relationship_support=unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED']))   # R13-CHANGED: both ends' resolutions feed relationship_support
qf = one('customer', 'customer:c-1', [dict(REQ(), action_ref=ACT)]); kf = ackx(qf); H1b = {'q': qf, 'k': kf}
res.append(run('R12-H1b failed end beside an end without authority: failure stays on its assertion', H1b, with_stmts(H1b, [{'action_ref': ACT, 'authority_ref': G99}]),
               want=["authority_resolution='failed:SUBJECT_OR_AUTHORITY_MISMATCH'", 'relationship_support=not_established']))   # R13-CHANGED: second review H1
BANK = nv('https://bank.example/consents', 'c-9')
qb = one('customer', 'customer:c-1', [areq(authority_ref=G77)]); kb = ackx(qb, authority_ref=BANK); H3 = {'q': qb, 'k': kb}
res.append(run('R12-H3a different namespaces, no statement: unresolved, never a mismatch', H3, ctx(H3), want=['authority_match=unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED relationship_support=unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED']))
res.append(run('R12-H3b same_authority statement: established', H3, dict(ctx(H3), authority_statements=[{'same_authority': [G77, BANK]}]), want=['authority_match=established relationship_support=established']))
res.append(run('R12-H3c transitive statements', H3, dict(ctx(H3), authority_statements=[{'same_authority': [G77, nv('x', '1')]}, {'same_authority': [nv('x', '1'), BANK]}]), want=['authority_match=established']))
kd = ackx(qb, authority_ref=G99); H3d = {'q': qb, 'k': kd}
res.append(run('R12-H3d same namespace, different value: mismatch', H3d, ctx(H3d), want=['authority_match=failed:SUBJECT_OR_AUTHORITY_MISMATCH relationship_support=not_established']))
res.append(run('R12-H3e malformed authority statement', H3, dict(ctx(H3), authority_statements=[{'same_authority': [G77]}]), want=['authority_match=unresolved:CONTEXT_INVALID']))
qi = one('customer', 'customer:c-1', [areq(authority_ref=G77, authority_instance=INST)]); BI = nv('https://bank.example/consent-auths', 'c-9/1'); ki = ackx(qi, authority_ref=G77, authority_instance=BI); H3f = {'q': qi, 'k': ki}
res.append(run('R12-H3f instances in different namespaces: unresolved, then same_instance establishes', H3f, ctx(H3f), want=['authority_match=unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED']))
res.append(run('R12-H3g same_instance statement', H3f, dict(ctx(H3f), authority_statements=[{'same_instance': [INST, BI]}]), want=['authority_match=established']))
Q = lambda arts, **q: dict(ctx(arts), verification_question=dict({'authority_ref': G77}, **q))
A0 = {'a1': ARTS['a1'], 'k': ackx(ARTS['a1'])}
res.append(run('R12-H2a question: request names the asked authority, acknowledgement inherits through its link', A0, Q(A0),
               want=["r1 request assertion_structure=established", "question_relevance='established'", '"question_relevance": {"links": [0]}']))
res.append(run('R12-H2b question asks another grant', A0, dict(ctx(A0), verification_question={'authority_ref': G99}), want=["question_relevance='failed:SUBJECT_OR_AUTHORITY_MISMATCH'"]))
A1 = {'k': ackx(ARTS['a1'])}
res.append(run('R12-H2c acknowledgement without authority, target unavailable: unresolved, never a mismatch (Gemini rule)', A1, Q(A1),
               want=["question_relevance='unresolved:LINK_TARGET_UNAVAILABLE'"]))
res.append(run('R12-H2d question needs an instance and names it, record carries the same instance', A0, Q(A0, authority_instance=INST, instance_required=True),
               want=["r1 request assertion_structure=established", "question_relevance='established'", '"question_relevance": {"links": [0]}']))
res.append(run('R12-H2f question needs an instance but names none: the question is invalid', A0, dict(ctx(A0), verification_question={'authority_ref': G77, 'instance_required': True}),
               want=["question_relevance='unresolved:CONTEXT_INVALID'"]))
A2q = {'q': one('customer', 'customer:c-1', [areq(authority_ref=G77)])}
res.append(run('R12-H2e record names the grant but no instance, question needs one', A2q, dict(ctx(A2q), verification_question={'authority_ref': G77, 'authority_instance': INST, 'instance_required': True}),
               want=["question_relevance='unresolved:INSTANCE_UNRESOLVED'"]))
ko = ackx(ARTS['a1'], basis='observed'); A4b = {'a1': ARTS['a1'], 'k': ko}
res.append(run('R12-H4a observed acknowledgement: a report, not the recipient\'s own', A4b, ctx(A4b), want=['recipient=not_established']))
ku = ackx(ARTS['a1'], actor='someone:unknown'); A4c = {'a1': ARTS['a1'], 'k': ku}
res.append(run('R12-H4b self basis with an unknown actor: recipient unresolved', A4c, ctx(A4c), want=['self_attestation=unresolved:ACTOR_IDENTITY_UNRESOLVED', 'recipient=unresolved:RECIPIENT_UNRESOLVED']))
res.append(run('R12-H4c target unavailable: recipient unresolved', {'k': ackx(ARTS['a1'])}, ctx({'k': ackx(ARTS['a1'])}), want=['LINK_TARGET_UNAVAILABLE', 'recipient=unresolved:RECIPIENT_UNRESOLVED']))
dup = one('provider', 'provider:p-1', [dict(assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', related=[{'relation': 'answers', 'target': ref(ARTS['a1']), 'assertion_id': 'r1'}] * 2)], rid='dup')
res.append(run('R12-H10 the same link twice', {'a1': ARTS['a1'], 'd': dup}, ctx({'a1': ARTS['a1'], 'd': dup}), want=['k1 acknowledgement assertion_structure=failed:STRUCTURE_INVALID_FOR_KIND']))

# own finding in round 12: relevance through a link must follow the exact target digest, not the first assertion with that id
other = one('customer', 'customer:c-1', [areq(authority_ref=G99)], rid='other-r1')
kq = ackx(other); AQ = {'a1': ARTS['a1'], 'other': other, 'k': kq}
res.append(run('R12-Q two artifacts share assertion id r1, the acknowledgement links to the one about another grant', AQ, Q(AQ),
               want=["k1 acknowledgement assertion_structure=established claimed_basis=self self_attestation=established question_relevance='failed:SUBJECT_OR_AUTHORITY_MISMATCH'"]))
exec(open('schema10_r13.py').read())
print(f'{sum(res)}/{len(res)} schema cases pass')
