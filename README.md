# Common Agent Authority Records

**CAAR-0.1-research-candidate-1**

A proposed common format and verification contract for signed records of agent authority, starting with revocation.

Different systems hold different evidence about an agent's authority. A customer may withdraw permission in one system, an agent provider may acknowledge it, and another service may report applying it. This binding defines how such records are encoded, what a verifier is given and what results it reports, so that separately developed verifiers can evaluate the same evidence and compare their results.

The first binding, `agent-authority-record/jcs-ed25519/0.1`, covers five kinds of revocation assertion: request, declaration, acknowledgement, application report and notification. It separates what a record claims, who can be attributed as its issuer, by when the signed artifact can be shown to have existed, and how it relates to other records. None of these results establishes that a revocation was enforced or that the underlying event happened.

This is a research candidate for outside review, written by Tymofii Pidlisnyi with AI assistance. It is published in the author's own GitHub account while the NOSAI Federation considers hosting it ([NOSAI-Federation discussion #12](https://github.com/orgs/NOSAI-Federation/discussions/12)). If the federation agrees, this repository moves to its organization. It is not a decision of the federation, an adopted specification of the Agent Authority Conformance lab, a standard or a production verifier. The binding identifier above is signed inside every record, so it keeps its name.

## The release

`aar-0.1-release-draft10-r16.zip`, attached to the release CAAR-0.1-research-candidate-1, SHA-256 `83485364047218fe23cd5fbd73251058f0983136052adf9101be832ea4ec0003`. It contains:

- the binding specification, `BINDING-0.1-draft-10.md`
- a Python reference verifier and the scripts that check it
- 398 test vectors with full expected results and the key results each case is about
- JSON Schemas for documents, verifier contexts, results, vectors and blind inputs
- requirement traceability and the reference's capability statement

All 398 vectors rebuild byte for byte without the private keys of the test certificates.

The release is frozen and its bytes do not change. Corrections and evidence found after the freeze are in ERRATA.md, READINESS.md and the evidence archive. ERRATA.md E10 explains why files inside the release still call it internal.

`release/` holds the same files unpacked, so they can be read here without downloading. `release/VERIFY.md` shows how to check them against the zip. The zip is the authoritative copy.

## Reproduce the results

Python 3.10 or later, the packages in `exp/s1/requirements.txt` and the OpenSSL command line 3.0 or later. After the packages are installed, the run needs no network access.

    unzip aar-0.1-release-draft10-r16.zip
    cd aar-0.1-release/exp/s1
    ./run_all.sh

It prints one line per suite and `ALL SUITES PASS` with exit status 0. The release README covers rebuilding the vectors and what each suite checks.

## Evaluation

The author ran the complete release on Linux. A separate AI model session ran the exact release on macOS, rebuilt both vector sets byte for byte, and reconstructed the full expected results of the 41 newest vectors by reviewing the specification and the inputs.

Two more verifiers were written from the specification by separate AI model sessions, without the reference code. Both worked on the author's machine and were told to read only their own folder and the material given to them. That isolation was by instruction, not an enforced clean room. The session sandbox limited where they could write, and in the Go verifier's round 14o runs it also blocked network access, but it did not stop them from reading other files. The Go verifier was frozen before the 41 newest vectors existed, then run unchanged on blind inputs:

| inputs | full results agree |
| --- | --- |
| 357 it had already evaluated | 357 of 357 |
| 41 it had never seen | 40 of 41 |
| all | 397 of 398 |

The one difference is a certificate name written in two different ASN.1 string encodings. The Go verifier compares names by bytes, a limit its own capability statement discloses. The Python verifier, run by the author on the 41 new vectors, agrees on 38. Its three differences are classified in the evidence.

The author coordinated all of this. It shows that the results reproduce and that separately written verifiers agree under the stated conditions. It does not show independent organizational authorship or confirmation under the lab's criteria. That confirmation is what this release asks for.

## Known limits

The reference verifier has documented limits in certificate path validation. Research vector `exp/r15/limits/L15-01.json` is a token the specification and both other verifiers accept and the reference refuses, because OpenSSL builds its path through an expired issuer certificate. It is kept as research instead of being given a wrong expected result in the corpus.

Agreement on the vectors does not establish general conformance to RFC 3161 or RFC 5280. `exp/s1/CAPABILITY.md` lists the reference's other limits. OpenTimestamps evidence, further timestamp signature algorithms and event correlation are outside 0.1.

## Evidence

`caar-0.1-evidence-r14o-public.zip`, also attached to the release, holds the evaluation results, the Go verifier's source and capability statement, the comparisons, the macOS review and the classification of every difference, with a manifest. Anyone can rerun the comparison from it.

Some evidence stays in the author's internal record: session logs, launch scripts, the opaque identifier map, and the Go verifier's executable, which was left out because it contains the build machine's local paths. Its SHA-256 is published, but a reader cannot check the executable itself. The internal record is kept unchanged.

## Relationship to the lab proposal

Appendix E of the specification compares this binding with the proposal in Agent-Authority-Conformance/aps-conformance-suite#271. Its 33 entries separate inherited requirements, clarifications, additions, new restrictions, relaxations, changed outcomes, deferrals and entries with no change. The binding is offered there for discussion.

## License

The author's original material is licensed under Apache-2.0 (LICENSE). Third-party material keeps its own terms, listed in NOTICE.md.

## Outside review

If you maintain an agent authorization, identity, security or audit implementation, evaluate the specification or run your verifier against the vectors. Reports of disagreement help most. Please include the vector identifier, your result object and the rule you think decides the expected result. Open an issue here or comment on #271.
