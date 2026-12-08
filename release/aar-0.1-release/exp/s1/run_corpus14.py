# Runs corpus/v14 against verifier14 and compares under BINDING-0.1-draft-5 section 8.5. Then:
#  - registry check: every result string uses a registered code with its fixed state and a code a 0.1 verifier may produce
#    (Appendix D), which JSON Schema cannot express;
#  - requirement coverage from reqs14.py (gate 9), with the stated reason for every requirement without a vector;
#  - unit checks for requirements that no vector can reach.
# Usage: python3 run_corpus14.py [corpus dir] [--verifier module]. Exit status 1 on any disagreement.
import sys, os, json, re, importlib
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
args = [a for a in sys.argv[1:] if not a.startswith('--')]
D = args[0] if args else os.path.join(HERE, 'corpus', 'v14')
V = importlib.import_module(sys.argv[sys.argv.index('--verifier') + 1] if '--verifier' in sys.argv else 'verifier14')
from reqs14 import REQS, UNTESTED
# With AAR_STEP6_TRACE set, the reference adds its step 6 OpenSSL runs to that file. Only the lines this run adds are checked.
TRACE = os.environ.get('AAR_STEP6_TRACE')
try: TRACE_START = os.path.getsize(TRACE) if TRACE and os.path.exists(TRACE) else 0
except OSError: TRACE_START = 0
REG = {  # code: (state, produced by a 0.1 verifier)
 'MALFORMED_ARTIFACT': ('failed', True), 'UNSUPPORTED_BINDING': ('unresolved', True), 'PROHIBITED_ALGORITHM': ('failed', False), 'UNSUPPORTED_ASSERTION_KIND': ('unresolved', True),
 'STRUCTURE_INVALID_FOR_KIND': ('failed', True), 'INVALID_VERIFICATION_KEY': ('failed', True), 'INVALID_SIGNATURE': ('failed', True), 'ATTRIBUTION_FAILED': ('failed', True),
 'KEY_BINDING_UNAVAILABLE': ('unresolved', True), 'ISSUER_IDENTITY_UNRESOLVED': ('unresolved', True), 'KEY_VALIDITY_UNRESOLVED': ('unresolved', True), 'BASIS_CONTRADICTED': ('failed', True),
 'ACTOR_IDENTITY_UNRESOLVED': ('unresolved', True), 'TIME_EVIDENCE_UNBOUND': ('failed', True), 'TIME_EVIDENCE_INVALID': ('failed', True), 'UNSUPPORTED_EVIDENCE_MECHANISM': ('unresolved', True),
 'TIME_EVIDENCE_TRUST_UNAVAILABLE': ('unresolved', True), 'WITHDRAWAL_STATUS_UNRESOLVED': ('unresolved', False), 'OUT_OF_FAMILY_ASSERTION': ('failed', False), 'LINK_MISMATCH': ('failed', True),
 'LINK_TARGET_UNAVAILABLE': ('unresolved', True), 'RECIPIENT_MISMATCH': ('failed', True), 'RECIPIENT_UNRESOLVED': ('unresolved', True), 'SUBJECT_OR_AUTHORITY_MISMATCH': ('failed', True),
 'NAMESPACE_MISMATCH': ('failed', False), 'CONTEXT_CONFLICT': ('unresolved', True), 'CONTEXT_INVALID': ('unresolved', True), 'VERIFIER_RESOURCE_LIMIT': ('unresolved', False),   # reserved for a report outside the result (section 14, round 14j A6)
 'TIME_ACCURACY_UNAVAILABLE': ('unresolved', True), 'AUTHORITY_VIA_ACTION_UNRESOLVED': ('unresolved', True), 'AUTHORITY_EQUIVALENCE_UNRESOLVED': ('unresolved', True),
 'AUTHORITY_UNSTATED': ('unresolved', True), 'INSTANCE_UNRESOLVED': ('unresolved', True)}
FINDINGS_01 = {'DUPLICATE_ARTIFACT', 'INPUT_LIMIT_EXCEEDED', 'CONTEXT_SHAPE_INVALID'}
RESULT_KEYS = {'structure', 'integrity', 'attribution', 'state', 'assertion_structure', 'self_attestation', 'authority_resolution', 'action_authority_link', 'question_relevance',
               'reference_resolution', 'attributed_link_claim', 'authority_match', 'relationship_support', 'recipient'}
def registry_problems(res):
    out = []
    def walk(v, path):
        if isinstance(v, dict):
            for k, x in v.items():
                if k in RESULT_KEYS and isinstance(x, str):
                    st, _, code = x.partition(':')
                    if st in ('failed', 'unresolved'):
                        if code not in REG: out.append(f'{path}.{k}: unregistered code {x}')
                        elif REG[code][0] != st: out.append(f'{path}.{k}: {code} has state {REG[code][0]}, reported {st}')
                        elif not REG[code][1]: out.append(f'{path}.{k}: {code} is not produced by 0.1 verifiers')
                    elif code or st not in ('established', 'not_established', 'not_applicable'): out.append(f'{path}.{k}: bad result {x}')
                elif k != 'provenance': walk(x, f'{path}.{k}')
        elif isinstance(v, list):
            for i, x in enumerate(v): walk(x, f'{path}[{i}]')
    walk(res, '$')
    for f in res.get('findings', []):
        if f.get('code') not in FINDINGS_01: out.append(f"findings: {f.get('code')} is not a 0.1 finding")
    return out
ok = n = regbad = 0; cover = {}
for f in sorted(os.listdir(D)):
    if not f.endswith('.json'): continue
    v = json.load(open(os.path.join(D, f))); n += 1
    got = V.verify(v['documents'], v['context'])
    diffs = V.compare(got, v['expected']) if 'expected' in v else []
    probs = registry_problems(got) + ['form: ' + x for x in V.result_problems(got)]; regbad += bool(probs)   # schema and form (round 14h, run A3)
    ok += not diffs and not probs
    print(('PASS' if not diffs and not probs else 'FAIL'), v['vector'], v['description'])
    for d in (diffs + probs)[:8]: print('     ', d)
    for r in v['requirements']: cover.setdefault(r, []).append(v['vector'])
print(f'{ok}/{n} vectors agree and pass the registry and form checks')
if TRACE:   # research evidence only, never part of a result (round 14m)
    import s2v5, trace14
    print(trace14.record(TRACE, TRACE_START, trace14.runs_of(s2v5.STEP6_TRACE)))   # round 14n: commitments kept beside the trace
# unit checks for requirements no vector reaches
unit = []
unit.append(('R10-12', V.ns_time(V.MAX_NS) == '9999-12-31T23:59:59.999999999Z' and V.ns_time(-62135596800 * 10**9) == '0001-01-01T00:00:00Z'))
print('unit checks:', ', '.join(f"{r} {'ok' if good else 'FAILED'}" for r, good in unit))
missing = [r for r in REQS if r not in cover]
print(f'requirements with vectors: {len(REQS) - len(missing)}/{len(REQS)}')
for r in missing: print(f'  {r} no vector: {UNTESTED.get(r, "NO REASON GIVEN")}')
unexplained = [r for r in missing if r not in UNTESTED]
sys.exit(0 if ok == n and all(g for _, g in unit) and not unexplained else 1)
