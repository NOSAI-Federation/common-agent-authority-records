# Readiness of CAAR-0.1-research-candidate-1

Release r16, SHA-256 83485364047218fe23cd5fbd73251058f0983136052adf9101be832ea4ec0003.

| item | status | evidence |
| --- | --- | --- |
| specification | ready for outside review | BINDING-0.1-draft-10.md in the release |
| record format and verification contract | ready for outside review | sections 3 to 8 and 16 of the specification, schemas |
| vectors | 398, rebuilt byte for byte without the test keys, on Linux by the author and on macOS by A11, a separate model session working to the author's review order | release README, evidence DISPOSITION.md section 2 |
| reproduction of the exact release | done on macOS by A11 | evidence A11/ |
| separately written verifiers | two, both AI model sessions coordinated by the author and isolated by instruction, not by an enforced clean room. Differences classified | evidence DISPOSITION.md sections 1 and 3 |
| reference limits | stated | CAPABILITY.md in the release |
| Corrections since the freeze | Documented. None changes the specification or existing corpus expectations. E13 corrects a reference verifier discrepancy demonstrated outside the frozen corpus. | `ERRATA.md`, `corrections/issue-1/` |
| public evidence and reproducible comparisons | results, comparisons, capability statements, the macOS review report | caar-0.1-evidence-r14o-public.zip |
| evidence kept internal | session logs, launch scripts, the opaque identifier map, the Go verifier's executable (hash published) | author's record, unchanged |
| confirmation by another organization | not established. This release asks for it | |
| conformance under the lab's rules | not established | |
| production use | not intended | |
