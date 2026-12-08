import sys, json, copy; sys.path.insert(0, '.')
from scenario10 import *
T0 = '2026-12-05T11:00:00Z'
def build(ap_outcome='applied', ap_extra=None):
    a1 = sign('customer', record('customer:c-1', 'rec-c1-0001', '2026-12-05T10:00:00Z', [dict(AUTH, assertion_id='r1', kind='request', actor='customer:c-1', basis='self',
         recipient='provider:p-1', scope={'extent': 'total'}, requested_at='2026-12-05T10:00:00Z', requested_effective_at='2026-12-05T10:00:00Z',
         event_ref=nv('https://customer-app.example/withdrawals', 'wd-0001'))]))
    ap = dict(AUTH, assertion_id='ap1', kind='application_report', actor='provider:p-1', basis='self', outcome=ap_outcome, applied_at='2026-12-05T10:00:05Z',
              scope={'extent': 'total'}, authority_domain='https://provider.example', related=[{'relation': 'applies', 'target': ref(a1), 'assertion_id': 'r1'}])
    if ap_extra: ap.update(ap_extra)
    a2 = sign('provider', record('provider:p-1', 'rec-p1-0001', '2026-12-05T10:00:05Z', [
         dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', received_at='2026-12-05T10:00:01Z',
              related=[{'relation': 'answers', 'target': ref(a1), 'assertion_id': 'r1'}]), ap]))
    a3 = sign('customer', record('customer:c-1', 'rec-c1-0002', '2026-12-05T10:05:00Z', [dict(AUTH, assertion_id='n1', kind='notification', actor='customer:c-1', basis='self',
         recipient='bank:w-1', notified_at='2026-12-05T10:05:00Z', related=[{'relation': 'notifies_about', 'target': ref(a1), 'assertion_id': 'r1'},
                                                                            {'relation': 'notifies_about', 'target': ref(a2), 'assertion_id': 'ap1'}])]))
    a4 = sign('bank', record('bank:w-1', 'rec-w1-0001', '2026-12-05T10:06:00Z', [dict(AUTH, assertion_id='k2', kind='acknowledgement', actor='bank:w-1', basis='self',
         related=[{'relation': 'answers', 'target': ref(a3), 'assertion_id': 'n1'}])]))
    return {'a1': a1, 'a2': a2, 'a3': a3, 'a4': a4}
ARTS = build()
def envs(arts): return {k: {'artifact': v, 'evidence': []} for k, v in arts.items()}
POL = {'verification_question': 'was authority instance g-77/auth-1 withdrawn, and who acknowledged it', 'algorithm_policy': 'ed25519-strict/0.1',
       'correlation_policy': 'revocation-relations/0.1', 'timestamp_policy': 'none/0.1'}
def ctx(arts, bindings=None, observed=True, rep=None, complete=None, records=None):
    return dict(POL, evaluation_time='2026-12-06T00:00:00Z',
        party_records=records or [{'party_id': 'customer', 'identifiers': ['customer:c-1']}, {'party_id': 'provider', 'identifiers': ['provider:p-1']},
                                  {'party_id': 'bank', 'identifiers': ['bank:w-1']}, {'party_id': 'bank-agent', 'identifiers': ['bank:agent-9']}],
        key_bindings=bindings or [{'key': KEYS[p][1], 'party': p, 'valid_from': None, 'valid_until': None} for p in ('customer', 'provider', 'bank', 'bank-agent')],
        representation=rep or [], representation_complete=complete or [],
        observations=[{'artifact_digest': ref(v), 'observed_at': T0} for k, v in arts.items() if observed is True or k in observed])
def tam(art, f): x = copy.deepcopy(art); f(x['protected']['content']); return x
C = {}
C['S1v10-00 baseline'] = (envs(ARTS), ctx(ARTS))
t1 = tam(ARTS['a2'], lambda c: c['assertions'][1].update(applied_at='2026-12-05T10:00:06Z'))
C['S1v10-TC1 applied_at moved one second, not re-signed'] = (envs(dict(ARTS, a2=t1)), ctx(dict(ARTS, a2=t1)))
B2 = build(ap_outcome='refused')   # whole chain rebuilt so every reference points at the re-signed provider record
C['S1v10-TC2 refused with applied_at, re-signed'] = (envs(B2), ctx(B2))
t3 = tam(ARTS['a2'], lambda c: c['assertions'][1].update(outcome='refused'))
C['S1v10-TC3 refused with applied_at, not re-signed'] = (envs(dict(ARTS, a2=t3)), ctx(dict(ARTS, a2=t3)))
retired = [dict(b, valid_until='2026-12-05T12:00:00Z') if b['party'] == 'customer' else b for b in ctx(ARTS)['key_bindings']]
C['S1v10-G1 customer key retired, request not time-bounded'] = (envs(ARTS), ctx(ARTS, bindings=retired, observed={'a2', 'a3', 'a4'}))
# G2: the provider signs over a request whose signature is broken
bad_a1 = tam(ARTS['a1'], lambda c: c['assertions'][0].update(requested_effective_at='2026-12-05T11:00:00Z'))
a2b = sign('provider', record('provider:p-1', 'rec-p1-0001', '2026-12-05T10:00:05Z', [dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self',
      related=[{'relation': 'answers', 'target': ref(bad_a1), 'assertion_id': 'r1'}])]))
C['S1v10-G2 provider acknowledges a request whose signature fails'] = (envs({'a1': bad_a1, 'a2': a2b}), ctx({'a1': bad_a1, 'a2': a2b}))
a2m = sign('provider', record('provider:p-1', 'rec-p1-0001', '2026-12-05T10:00:05Z', [dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self',
      related=[{'relation': 'answers', 'target': ref(ARTS['a1']), 'assertion_id': 'r9'}])]))
C['S1v10-M1 link names an assertion absent from a presented artifact'] = (envs({'a1': ARTS['a1'], 'a2': a2m}), ctx({'a1': ARTS['a1'], 'a2': a2m}))
C['S1v10-M2 link target artifact not presented'] = (envs({k: v for k, v in ARTS.items() if k != 'a1'}), ctx(ARTS))
conf = ctx(ARTS)['party_records'] + [{'party_id': 'impostor', 'identifiers': ['provider:p-1']}]
C['S1v10-P1 one identifier in two party records'] = (envs(ARTS), ctx(ARTS, records=conf))
R = {k: flat(evaluate(e, c)) for k, (e, c) in C.items()}
json.dump(R, open('results10.json', 'w'), indent=1); json.dump(envs(ARTS), open('envelopes10.json', 'w'), indent=1); json.dump(ctx(ARTS), open('context10.json', 'w'), indent=1)
for k, v in R.items(): print('##', k); print('\n'.join(v))
