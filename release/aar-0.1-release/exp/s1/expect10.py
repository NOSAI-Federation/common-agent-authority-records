import json
import re
def norm(x):   # v9 prints authority_match on every link and provenance last; v8 additions as before
    x = re.sub(r" provenance=.*$", '', x)
    x = re.sub(r" scope_extent='[^']*'| authority_match=\S+| authority_resolution='established'", '', x.replace(' (other_artifact)', '').replace(' (sibling)', ''))
    return re.sub(r"((LINK_MISMATCH|LINK_TARGET_UNAVAILABLE).*?) recipient=\S+$", r"\1", x)
R = {k: [norm(x) for x in v] for k, v in json.load(open('results10.json')).items()}
E = {
 'S1v10-00 baseline': ['a2 structure=established integrity=established attribution=established',
   '    answers->r1 reference_resolution=established attributed_link_claim=established relationship_support=established recipient=established',
   '    notifies_about->ap1 reference_resolution=established attributed_link_claim=established relationship_support=established'],
 'S1v10-TC1 applied_at moved one second, not re-signed': ['a2 structure=established integrity=failed:INVALID_SIGNATURE attribution=not_established',
   '  ap1 application_report assertion_structure=established claimed_basis=self self_attestation=not_established'],
 'S1v10-TC2 refused with applied_at, re-signed': ['a2 structure=established integrity=established attribution=established',
   '  ap1 application_report assertion_structure=failed:STRUCTURE_INVALID_FOR_KIND claimed_basis=self self_attestation=not_established',
   '    notifies_about->ap1 reference_resolution=established attributed_link_claim=established relationship_support=not_established',
   '    answers->r1 reference_resolution=established attributed_link_claim=established relationship_support=established recipient=established'],
 'S1v10-TC3 refused with applied_at, not re-signed': ['a2 structure=established integrity=failed:INVALID_SIGNATURE attribution=not_established',
   '  ap1 application_report assertion_structure=failed:STRUCTURE_INVALID_FOR_KIND claimed_basis=self self_attestation=not_established'],
 'S1v10-G1 customer key retired, request not time-bounded': ['a1 structure=established integrity=established attribution=unresolved:KEY_VALIDITY_UNRESOLVED',
   '    answers->r1 reference_resolution=established attributed_link_claim=established relationship_support=unresolved:KEY_VALIDITY_UNRESOLVED recipient=established',
   '    applies->r1 reference_resolution=established attributed_link_claim=established relationship_support=unresolved:KEY_VALIDITY_UNRESOLVED'],
 'S1v10-G2 provider acknowledges a request whose signature fails': ['a1 structure=established integrity=failed:INVALID_SIGNATURE attribution=not_established',
   '    answers->r1 reference_resolution=established attributed_link_claim=established relationship_support=not_established recipient=not_established'],
 'S1v10-M1 link names an assertion absent from a presented artifact': ['    answers->r9 reference_resolution=failed:LINK_MISMATCH attributed_link_claim=established relationship_support=not_established'],
 'S1v10-M2 link target artifact not presented': ['    answers->r1 reference_resolution=unresolved:LINK_TARGET_UNAVAILABLE attributed_link_claim=established relationship_support=unresolved:LINK_TARGET_UNAVAILABLE'],
 'S1v10-P1 one identifier in two party records': ['a2 structure=established integrity=established attribution=unresolved:CONTEXT_CONFLICT',
   'a1 structure=established integrity=established attribution=established'],
}
ok = tot = 0
for case, lines in E.items():
    for l in lines:
        tot += 1; hit = l in R[case]; ok += hit
        if not hit: print('MISSING', case, '|', l)
print(f'{ok}/{tot} expected lines present across {len(E)} cases')
