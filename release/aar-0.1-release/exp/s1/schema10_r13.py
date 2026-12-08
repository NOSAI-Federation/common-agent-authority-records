# ---- round 13: GPT round 12 (R12-H*, M*), the second review (2R-*), and Claude's own reproduction (OWN-*). Run from schema9_cases.py.
GX = nv('https://other.example/grants', 'G-77')
def ack2(target_art, aid='r1', **kw):
    return one('provider', 'provider:p-1', [dict(kw, assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self',
               related=[{'relation': 'answers', 'target': ref(target_art), 'assertion_id': aid}])], rid='r13ack')
# 2R-H1: a target that contradicts the context blocks the relationship whether or not the source names authority
qc = one('customer', 'customer:c-1', [dict(REQ(), action_ref=ACT)])
for lab, k_ in (('source names no authority', ack2(qc)), ('source repeats the written grant', ack2(qc, **AUTH))):
    X = {'q': qc, 'k': k_}
    res.append(run(f'R13-2R-H1 target contradicts the context, {lab}', X, with_stmts(X, [{'action_ref': ACT, 'authority_ref': G99}]),
                   want=['answers->r1 (other_artifact) reference_resolution=established attributed_link_claim=established', 'relationship_support=not_established recipient=established']))
# 2R-R1: an acknowledgement answering a declaration, which has no recipient field
dcl = one('customer', 'customer:c-1', [dict(AUTH, assertion_id='d1', kind='declaration', actor='customer:c-1', basis='self', declared_effective_at='2026-12-05T10:00:00Z')])
X = {'d': dcl, 'k': ack2(dcl, 'd1')}
res.append(run('R13-2R-R1 answers a declaration: recipient not_applicable', X, ctx(X), want=['relationship_support=established recipient=not_applicable']))
# 2R-R2: target request fails its structure
r3 = REQ(); del r3['recipient']; q3 = one('customer', 'customer:c-1', [r3]); X = {'q': q3, 'k': ack2(q3)}
res.append(run('R13-2R-R2 target request without recipient: relationship and recipient not_established', X, ctx(X),
               want=['relationship_support=not_established recipient=not_established']))
# 2R-R4: the recipient's identifier is in two party records
q4 = one('customer', 'customer:c-1', [REQ(recipient='bank:w-1')]); X = {'q': q4, 'k': ack2(q4)}; c4 = ctx(X)
c4['party_records'] = c4['party_records'] + [{'party_id': 'dup', 'identifiers': ['bank:w-1']}]
res.append(run('R13-2R-R4 recipient identifier in two party records: CONTEXT_CONFLICT', X, c4, want=['recipient=unresolved:CONTEXT_CONFLICT']))
# OWN-1: the actor's identifier is in two party records, the issuer's is not
k5 = one('provider', 'provider:p-1', [dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='provider:alt', basis='self', related=[{'relation': 'answers', 'target': ref(ARTS['a1']), 'assertion_id': 'r1'}])], rid='k5')
X = {'a1': ARTS['a1'], 'k': k5}; c5 = ctx(X)
c5['party_records'] = c5['party_records'] + [{'party_id': 'p1', 'identifiers': ['provider:alt']}, {'party_id': 'p2', 'identifiers': ['provider:alt']}]
res.append(run('R13-OWN-1 actor identifier in two party records: CONTEXT_CONFLICT, never BASIS_CONTRADICTED', X, c5,
               want=['self_attestation=unresolved:CONTEXT_CONFLICT', 'relationship_support=unresolved:CONTEXT_CONFLICT recipient=unresolved:RECIPIENT_UNRESOLVED']))
# R12-H5 and 2R-A: one reference identity operation in 12.4
both = dict(action_ref=ACT, authority_ref=G77)
res.append(safe('R13-H5a both fields, action maps to another namespace, no statement', lambda: resolve(both, {'action_authority_statements': [{'action_ref': ACT, 'authority_ref': GX}]})['state'], 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED'))
res.append(safe('R13-H5b same, joined by a same_authority statement', lambda: resolve(both, {'action_authority_statements': [{'action_ref': ACT, 'authority_ref': GX}], 'authority_statements': [{'same_authority': [G77, GX]}]})['state'], 'established'))
res.append(safe('R13-H5c same namespace, other grant: still a mismatch', lambda: resolve(both, {'action_authority_statements': [{'action_ref': ACT, 'authority_ref': G99}]})['state'], 'failed:SUBJECT_OR_AUTHORITY_MISMATCH'))
res.append(safe('R13-H5d both fields, conflicting statements: CONTEXT_CONFLICT, never failed', lambda: resolve(both, {'action_authority_statements': [{'action_ref': ACT, 'authority_ref': G77}, {'action_ref': ACT, 'authority_ref': G99}]})['state'], 'unresolved:CONTEXT_CONFLICT'))
res.append(safe('R13-H5e both fields, invalid statement: CONTEXT_INVALID', lambda: resolve(both, {'action_authority_statements': [{'action_ref': ACT}]})['state'], 'unresolved:CONTEXT_INVALID'))
res.append(safe('R13-H5f two statements, unjoined namespaces: undetermined, not a conflict', lambda: resolve({'action_ref': ACT}, {'action_authority_statements': [{'action_ref': ACT, 'authority_ref': G77}, {'action_ref': ACT, 'authority_ref': GX}]})['state'], 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED'))
res.append(safe('R13-H5g two statements joined by same_authority combine', lambda: resolve({'action_ref': ACT}, {'action_authority_statements': [{'action_ref': ACT, 'authority_ref': G77}, {'action_ref': ACT, 'authority_ref': GX}], 'authority_statements': [{'same_authority': [GX, G77]}]})['state'], 'established'))
res.append(safe('R13-H5h instance in the statement and the record, other namespace: undetermined', lambda: resolve(dict(both, authority_instance=INST), {'action_authority_statements': [{'action_ref': ACT, 'authority_ref': G77, 'authority_instance': nv('https://bank.example/consent-auths', 'c-9/1')}]})['state'], 'unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED'))
# OWN-2: a field the kind does not define is unknown: reported, never changing a result
for lab, extra in (('scope', {'scope': {'extent': 'bogus'}}), ('recipient', {'recipient': ''}), ('applied_at', {'applied_at': 'not a time'})):
    x8 = one('provider', 'provider:p-1', [dict(AUTH, **extra, assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', related=[{'relation': 'answers', 'target': ref(ARTS['a1']), 'assertion_id': 'r1'}])], rid='x8')
    X = {'a1': ARTS['a1'], 'x': x8}
    res.append(run(f'R13-OWN-2 undefined {lab} on an acknowledgement', X, ctx(X), want=['k1 acknowledgement assertion_structure=established', f"unknown_fields=['{lab}']", 'recipient=established']))
# OWN-3: question_relevance through two links
n2 = one('customer', 'customer:c-1', [dict(assertion_id='n1', kind='notification', actor='customer:c-1', basis='self', recipient='bank:w-1', related=[{'relation': 'notifies_about', 'target': ref(ARTS['a1']), 'assertion_id': 'r1'}])], rid='n')
kb2 = one('bank', 'bank:w-1', [dict(assertion_id='k2', kind='acknowledgement', actor='bank:w-1', basis='self', related=[{'relation': 'answers', 'target': ref(n2), 'assertion_id': 'n1'}])], rid='kb')
X = {'a1': ARTS['a1'], 'n': n2, 'kb': kb2}
res.append(run('R13-OWN-3 relevance through an acknowledgement, a notification without authority and the request', X, Q(X),
               want=["k2 acknowledgement assertion_structure=established claimed_basis=self self_attestation=established question_relevance='established' provenance={\"question_relevance\": {\"links\": [0]}}"]))
# R12-H3, M3: representation over the acknowledging artifact's possible signing interval (observed at 2026-12-05T11:00:00Z)
kag = one('bank-agent', 'bank:agent-9', [dict(assertion_id='k2', kind='acknowledgement', actor='bank:agent-9', basis='self', related=[{'relation': 'answers', 'target': ref(n2), 'assertion_id': 'n1'}])], rid='kag')
X = {'a1': ARTS['a1'], 'n': n2, 'k': kag}
def rep(f, u, kinds=('acknowledgement',), r='bank-agent', p='bank'): return {'representative': r, 'principal': p, 'kinds': list(kinds), 'valid_from': f, 'valid_until': u}
def cmp_(f, u, p='bank', kinds=('acknowledgement',)): return {'principal': p, 'kinds': list(kinds), 'valid_from': f, 'valid_until': u}
res.append(run('R13-H3a representative over all time', X, ctx(X, rep=[rep(None, None)]), want=['recipient=established provenance={"recipient": {"basis": "representation", "rows": [0]}}']))
res.append(run('R13-H3b representative until after the bound', X, ctx(X, rep=[rep(None, '2026-12-06T00:00:00Z')]), want=['recipient=established']))
res.append(run('R13-H3c representative only from 2027: no lower bound on signing, unresolved', X, ctx(X, rep=[rep('2027-01-01T00:00:00Z', None)]), want=['recipient=unresolved:RECIPIENT_UNRESOLVED']))
res.append(run('R13-H3d representative ended before the bound', X, ctx(X, rep=[rep(None, '2026-12-05T10:30:00Z')]), want=['recipient=unresolved:RECIPIENT_UNRESOLVED']))
res.append(run('R13-H3e two rows that together cover W', X, ctx(X, rep=[rep('2026-01-01T00:00:00Z', None), rep(None, '2026-01-01T00:00:00Z')]), want=['recipient=established provenance={"recipient": {"basis": "representation", "rows": [0, 1]}}']))
res.append(run('R13-H3f complete list, no authorization: mismatch', X, ctx(X, complete=[cmp_(None, None)]), want=['recipient=failed:RECIPIENT_MISMATCH provenance={"recipient": {"basis": "representation_complete", "rows": [0]}}']))
res.append(run('R13-H3g complete list but an authorization overlaps W: unresolved', X, ctx(X, rep=[rep('2026-06-01T00:00:00Z', None)], complete=[cmp_(None, None)]), want=['recipient=unresolved:RECIPIENT_UNRESOLVED']))
res.append(run('R13-H3h completeness covers only part of W', X, ctx(X, complete=[cmp_('2026-01-01T00:00:00Z', None)]), want=['recipient=unresolved:RECIPIENT_UNRESOLVED']))
res.append(run('R13-H3i authorization for another kind only', X, ctx(X, rep=[rep(None, None, kinds=('notification',))], complete=[cmp_(None, None)]), want=['recipient=failed:RECIPIENT_MISMATCH']))
res.append(run('R13-H3j representation row naming an unknown party: CONTEXT_INVALID', X, ctx(X, rep=[rep(None, None, r='nobody')]), want=['recipient=unresolved:CONTEXT_INVALID']))
res.append(run('R13-H3k row with valid_until before valid_from: CONTEXT_INVALID', X, ctx(X, rep=[rep('2026-12-05T00:00:00Z', '2026-01-01T00:00:00Z')]), want=['recipient=unresolved:CONTEXT_INVALID']))
# R12-H1: an unavailable target is not a target without authority
res.append(run('R13-H1a source names authority, target unavailable', {'k': ack2(ARTS['a1'], **AUTH)}, ctx({'k': ack2(ARTS['a1'], **AUTH)}), want=['authority_match=unresolved:LINK_TARGET_UNAVAILABLE relationship_support=unresolved:LINK_TARGET_UNAVAILABLE']))
res.append(safe('R13-H1b source names no authority, target unavailable', lambda: authority_match({}, None, 'unavailable', {}), 'not_applicable'))
res.append(safe('R13-H1c source names authority, link failed', lambda: authority_match(dict(AUTH), None, 'failed', {}), 'not_applicable'))
# 2R-T: source before target when both ends are unresolved for different reasons
qt = one('customer', 'customer:c-1', [areq(action_ref=nv('a', 'conflicted'))])
kt = ack2(qt, action_ref=nv('a', 'unmapped')); X = {'q': qt, 'k': kt}
res.append(run('R13-2R-T both ends unresolved: the source reason', X, with_stmts(X, [{'action_ref': nv('a', 'conflicted'), 'authority_ref': G77}, {'action_ref': nv('a', 'conflicted'), 'authority_ref': G99}]),
               want=['authority_match=unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED relationship_support=unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED']))
# 2R-Q: relevance through a link to a target that fails its structure
X = {'q': q3, 'k': ack2(q3)}
res.append(run('R13-2R-Q relevance through a malformed target: not_established', X, Q(X), want=["k1 acknowledgement assertion_structure=established claimed_basis=self self_attestation=established question_relevance='not_established'"]))
# R12-H2: relevance is existential, and links are taken in order among results of the same state
qa = one('customer', 'customer:c-1', [areq(authority_ref=G77)], rid='qa'); qb2 = one('customer', 'customer:c-1', [areq(authority_ref=G99)], rid='qb')
k2l = one('provider', 'provider:p-1', [dict(assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', related=[
      {'relation': 'answers', 'target': ref(qb2), 'assertion_id': 'r1'}, {'relation': 'answers', 'target': ref(qa), 'assertion_id': 'r1'}])], rid='k2l')
X = {'qa': qa, 'qb': qb2, 'k': k2l}
res.append(run('R13-H2a acknowledgement answers requests about two grants: concerns the asked one', X, Q(X), want=["question_relevance='established' provenance={\"question_relevance\": {\"links\": [1]}}"]))
qn = one('customer', 'customer:c-1', [areq(action_ref=nv('a', 'unmapped'))], rid='qn')
for order, wantr in ((['missing', 'qn'], 'LINK_TARGET_UNAVAILABLE'), (['qn', 'missing'], 'AUTHORITY_VIA_ACTION_UNRESOLVED')):
    links = [{'relation': 'answers', 'target': ('sha256:' + '1' * 64) if o == 'missing' else ref(qn), 'assertion_id': 'r1'} for o in order]
    ko2 = one('provider', 'provider:p-1', [dict(assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', related=links)], rid='ko' + order[0])
    X = {'qn': qn, 'k': ko2}
    res.append(run(f'R13-2R-O two unresolved links, first in related order is {order[0]}', X, Q(X), want=[f"question_relevance='unresolved:{wantr}'"]))
# M7: presented document limit, checked before any hashing
many = {f'x{k}': ARTS['a1'] for k in range(257)}
res.append(safe('R13-M7a 257 presented documents: one finding, nothing evaluated', lambda: evaluate(envs(many), ctx({'a1': ARTS['a1']})), {'_findings': [{'code': 'INPUT_LIMIT_EXCEEDED', 'presented': 257}]}))
res.append(safe('R13-M7b 256 presented documents are evaluated', lambda: len([k for k in evaluate(envs({f'x{k}': ARTS['a1'] for k in range(256)}), ctx({'a1': ARTS['a1']})) if not k.startswith('_')]), 256))
# OWN-6: another binding is unsupported, not malformed. Duplicate inputs are reported once.
other_b = copy.deepcopy(ARTS['a1']); other_b['protected']['binding'] = 'agent-authority-record/jcs-ed25519/0.2'
res.append(run('R13-OWN-6a document naming another binding', {'x': other_b, 'a1': ARTS['a1']}, want=['x structure=unresolved:UNSUPPORTED_BINDING', 'a1 structure=established']))
bad_alg = copy.deepcopy(ARTS['a1']); bad_alg['protected']['alg'] = 'ES256'
res.append(run('R13-OWN-6b this binding with another algorithm is malformed', {'x': bad_alg}, want=['x structure=failed:MALFORMED_ARTIFACT']))
res.append(run('R13-OWN-6c the same artifact in two inputs: one finding, evaluated once per input', {'p': ARTS['a1'], 'q': ARTS['a1']}, want=["findings=[{'code': 'DUPLICATE_ARTIFACT'", "'inputs': ['p', 'q']", 'p structure=established', 'q structure=established']))
# OWN-7: question_relevance of an assertion whose kind is unsupported, and a link to it
xk = one('customer', 'customer:c-1', [dict(AUTH, assertion_id='z1', kind='suspension', actor='customer:c-1', basis='self')])
res.append(run('R13-OWN-7 unsupported kind: relevance is that result', {'x': xk}, Q({'x': xk}), want=["z1 suspension assertion_structure=unresolved:UNSUPPORTED_ASSERTION_KIND", "question_relevance='unresolved:UNSUPPORTED_ASSERTION_KIND'"]))
# representation list invalid while a valid row would cover W: the invalid list decides (binding 13.4 row order)
X = {'a1': ARTS['a1'], 'n': n2, 'k': kag}
res.append(run('R13-H3l a valid covering row beside an invalid one: CONTEXT_INVALID', X, ctx(X, rep=[rep(None, None), rep(None, None, r='nobody')]), want=['recipient=unresolved:CONTEXT_INVALID']))
