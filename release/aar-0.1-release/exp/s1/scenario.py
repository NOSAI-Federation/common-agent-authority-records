# Scenario S1: a customer withdraws an AI agent's authority at the provider and tells the bank.
# Four signed artifacts under agent-authority-record/jcs-ed25519/0.1, a verifier context,
# expected results, and negative cases that each break one thing. Test keys only.
import sys, json, hashlib, copy
sys.path.insert(0, '.')
src = open('binding.py').read().split('R = {}')[0]   # reuse jcs, strict_verify, signing_input, digest
exec(src)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
import mine
def keypair(seed):
    sk = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed).digest())
    return sk, sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
KEYS = {p: keypair(('s1-' + p).encode()) for p in ('customer', 'provider', 'bank', 'bank-agent', 'attacker')}
def sign(party, content, key=None):
    sk, pub = KEYS[key or party]
    p = {'binding': BIND, 'alg': 'Ed25519', 'pub': pub, 'content': content}
    return {'protected': p, 'signature': sk.sign(signing_input(p)).hex()}
def ref(art): return 'sha256:' + digest(art).hex()
AUTH = {'authority_ref': 'provider.example:grant/g-77', 'authority_instance': 'provider.example:grant/g-77#auth-1'}
# 1 customer's own signed withdrawal request to the provider
a1 = sign('customer', {'issuer': 'customer:c-1', 'assertions': [dict(AUTH, assertion_id='r1', kind='request', actor='customer:c-1', basis='self',
     recipient='provider:p-1', scope={'extent': 'total'}, requested_at='2026-12-05T10:00:00Z', requested_effective_at='2026-12-05T10:00:00Z',
     event_ref={'namespace': 'customer-app', 'value': 'wd-0001'})]})
# 2 provider acknowledges and reports applying it
a2 = sign('provider', {'issuer': 'provider:p-1', 'assertions': [
     dict(AUTH, assertion_id='k1', kind='acknowledgement', actor='provider:p-1', basis='self', related=[{'relation': 'answers', 'target': ref(a1), 'assertion_id': 'r1'}]),
     dict(AUTH, assertion_id='ap1', kind='application_report', actor='provider:p-1', basis='self', outcome='applied', applied_at='2026-12-05T10:00:05Z',
          scope={'extent': 'total'}, related=[{'relation': 'applies', 'target': ref(a1), 'assertion_id': 'r1'}])]})
# 3 customer notifies the bank
a3 = sign('customer', {'issuer': 'customer:c-1', 'assertions': [dict(AUTH, assertion_id='n1', kind='notification', actor='customer:c-1', basis='self',
     notified_party='bank:w-1', related=[{'relation': 'notifies_about', 'target': ref(a1), 'assertion_id': 'r1'},
                                          {'relation': 'notifies_about', 'target': ref(a2), 'assertion_id': 'ap1'}])]})
# 4 bank acknowledges the notification
a4 = sign('bank', {'issuer': 'bank:w-1', 'assertions': [dict(AUTH, assertion_id='k2', kind='acknowledgement', actor='bank:w-1', basis='self',
     related=[{'relation': 'answers', 'target': ref(a3), 'assertion_id': 'n1'}])]})
ARTS = {'a1': a1, 'a2': a2, 'a3': a3, 'a4': a4}
CONTEXT = {
  'evaluation_time': '2026-12-06T00:00:00Z',
  'parties': {'customer:c-1': 'customer', 'provider:p-1': 'provider', 'bank:w-1': 'bank', 'bank:agent-9': 'bank-agent'},
  'key_bindings': [{'key': KEYS[p][1], 'party': p, 'from': None, 'until': None} for p in ('customer', 'provider', 'bank', 'bank-agent')],
  'representation': [], 'representation_complete': [],
  'observed_at': {name: 1 for name in ARTS},   # trusted observation that the verifier held each artifact (tick 1)
}
RELATIONS = {'answers': ({'acknowledgement'}, {'request', 'declaration', 'notification'}),
             'applies': ({'application_report'}, {'request', 'declaration'}),
             'notifies_about': ({'notification'}, {'request', 'declaration', 'application_report'})}
def evaluate(arts, ctx):
    out = {}; by_digest = {}
    for name, art in arts.items():
        r = {}
        try: res = verify_artifact(art)
        except Malformed as e: out[name] = {'structure': 'failed:MALFORMED_ARTIFACT'}; continue
        r['structure'] = 'established'
        r['integrity'] = 'established' if res == 'ok' else 'failed:' + res
        c = art['protected']['content']
        if r['integrity'] == 'established':
            rows = [dict(party=b['party'], **{'from': b['from'], 'until': b['until']}) for b in ctx['key_bindings'] if b['key'] == art['protected']['pub']]
            case = {'parties': ctx['parties'], 'issuer': c['issuer'], 'artifact': name, 'bindings': rows, 'proofs': [],
                    'observation': {'trusted': True, 'artifact': name, 'upper': ctx['observed_at'].get(name)} if name in ctx['observed_at'] else None}
            r['attribution'] = mine.attribution(case)
        else: r['attribution'] = 'not_established'
        r['assertions'] = {}
        for a in c['assertions']:
            sa = 'not_applicable'
            if a['basis'] == 'self':
                if r['attribution'] == 'established':
                    sa = 'established' if ctx['parties'].get(a['actor']) == ctx['parties'].get(c['issuer']) else 'failed:BASIS_CONTRADICTED'
                elif r['attribution'].startswith('unresolved'): sa = 'unresolved'
                else: sa = 'not_established'
            r['assertions'][a['assertion_id']] = {'kind': a['kind'], 'claimed_basis': a['basis'], 'self_attestation': sa, 'links': []}
        out[name] = r; by_digest[ref(art)] = (name, art)
    for name, art in arts.items():
        if name not in out or out[name].get('structure') != 'established': continue
        issuer_party = ctx['parties'].get(art['protected']['content']['issuer'])
        for a in art['protected']['content']['assertions']:
            for l in a.get('related', []):
                lr = {'relation': l['relation'], 'target': l['target'][:15] + '…', 'assertion_id': l['assertion_id']}
                src_kinds, dst_kinds = RELATIONS[l['relation']]
                if out[name]['integrity'] != 'established': lr['result'] = 'not_established'   # a link inside an unverified artifact is unverified
                elif l['target'] not in by_digest: lr['result'] = 'unresolved:LINK_TARGET_UNAVAILABLE'
                else:
                    tname, tart = by_digest[l['target']]
                    t = [x for x in tart['protected']['content']['assertions'] if x['assertion_id'] == l['assertion_id']]
                    if not t: lr['result'] = 'failed:LINK_MISMATCH'
                    elif a['kind'] not in src_kinds or t[0]['kind'] not in dst_kinds: lr['result'] = 'failed:LINK_MISMATCH'
                    elif t[0].get('authority_instance') != a.get('authority_instance'): lr['result'] = 'failed:SUBJECT_OR_AUTHORITY_MISMATCH'
                    else:
                        lr['result'] = 'established'
                        if l['relation'] == 'answers':   # recipient check on acknowledgements
                            named = t[0].get('recipient') or t[0].get('notified_party')
                            if out[name]['attribution'] != 'established':
                                lr['recipient'] = 'unresolved:RECIPIENT_UNRESOLVED' if out[name]['attribution'].startswith('unresolved') else 'not_established'
                            elif issuer_party == ctx['parties'].get(named): lr['recipient'] = 'established'
                            elif any(x['rep'] == issuer_party and x['for'] == ctx['parties'].get(named) for x in ctx['representation']):
                                lr['recipient'] = 'established, by representative'
                            elif ctx['parties'].get(named) in ctx['representation_complete']: lr['recipient'] = 'failed:RECIPIENT_MISMATCH'
                            else: lr['recipient'] = 'unresolved:RECIPIENT_UNRESOLVED'
                out[name]['assertions'][a['assertion_id']]['links'].append(lr)
    return out
def flat(o):   # compact result lines for comparison
    lines = []
    for n, r in sorted(o.items()):
        lines.append(f"{n} structure={r.get('structure')} integrity={r.get('integrity')} attribution={r.get('attribution')}")
        for aid, a in r.get('assertions', {}).items():
            lines.append(f"  {aid} {a['kind']} claimed_basis={a['claimed_basis']} self_attestation={a['self_attestation']}")
            for l in a['links']: lines.append(f"    {l['relation']}->{l['assertion_id']} {l['result']}" + (f" recipient={l['recipient']}" if 'recipient' in l else ''))
    return lines
