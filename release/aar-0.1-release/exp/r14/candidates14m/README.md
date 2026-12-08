# Candidate vectors for trust anchors and trusted signers, round 14m

GPT's round 14m review asked to prepare corpus vectors for a trust anchor that is not self-signed and for an explicitly trusted CA-issued signer, with validity and timestamping key usage controls. Corpus v14 stays pinned, so these 22 vectors (C15-01 to C15-22) are candidates for the next corpus revision and are not run by run_all.sh.

| vector | case | intended |
| --- | --- | --- |
| C15-01 | anchor is an intermediate CA that is not self-signed, token holds only the signer | valid |
| C15-02 | the same, with the intermediate and its root also in the token | valid |
| C15-03 | that anchor ended an hour before genTime | invalid |
| C15-04 | that anchor begins an hour after genTime | invalid |
| C15-05 | that anchor ends at 06:00:00 and genTime is 06:00:00 | valid |
| C15-06 | the same anchor, genTime 06:00:00.5 | invalid |
| C15-07 | a CA-issued signer listed as its own anchor, nothing else given | valid |
| C15-08 | the same, with its issuer and root in the token | valid |
| C15-09 | a CA-issued signer as its own anchor, ended an hour before genTime | invalid |
| C15-10 | the same, begins an hour after genTime | invalid |
| C15-11 | the same, with serverAuth instead of timeStamping | invalid |
| C15-12 | the same, with timeStamping not marked critical | invalid |
| C15-13 | anchor not self-signed, signer under it with serverAuth | invalid |
| C15-14 | a CA-issued signer as its own anchor, critical timeStamping and serverAuth, so not timestamping only | invalid |
| C15-15 | the same, with no extended key usage | invalid |
| C15-16 | the same, valid, ending at 06:00:00, genTime 06:00:00 | valid |
| C15-17 | the same signer, genTime 06:00:00.5 | invalid |
| C15-18 | the same, beginning at 06:00:00, genTime 06:00:00 | valid |
| C15-19 | the same, beginning at 06:00:01, genTime 06:00:00.5 | invalid |
| C15-20 | anchor not self-signed, signer under it with timeStamping not critical | invalid |
| C15-21 | anchor not self-signed, listed with an unrelated root that expired before genTime | valid |
| C15-22 | anchor not self-signed beginning at 06:00:00, genTime 06:00:00 | valid |

C15-14 to C15-22 are the further controls run A10 named: timestamping as one purpose among others, no extended key usage, both validity endpoints of a signer that is its own anchor, a non-critical purpose under an intermediate anchor, an unused expired anchor beside the one that ends the path, and the first second of an intermediate anchor.

Each key result was written from step 6 before the reference ran, and build_candidates14m.py stops when the reference disagrees. check_candidates14m.py then runs each vector through the reference and through implementer 1, which validates paths in its own code without OpenSSL. conditions14m.py records each OpenSSL run of the reference's step 6 and the error it gives, to show that every refusal happens at the intended condition: an expired or not yet valid certificate for the validity cases, an unsuitable purpose for the key usage cases.

Results recorded here:
- Linux, OpenSSL 3.0.13: all 22 agree with their stated result in the reference and in implementer 1, full results included (check-linux.txt), and every refusal is at its intended condition (conditions-linux.txt, trace-linux.jsonl).
- macOS, OpenSSL 4.1.0, cryptography 51.0.1: all 22 agree in both verifiers, full results included, with every refusal at its intended condition (check-macos.txt, conditions-macos.txt). OpenSSL 4.1 accepts the notAfter second, so the reference checks a whole-second genTime in one run at that second and a fractional one in one run at the next second. For C15-19 that next second is the signer's first, so the reference refuses it with its own check that the signer begins after genTime, before any OpenSSL run, which is the intended condition.

Each key result is stated before the reference runs, but the full expected result in each vector is the reference's output, so agreement on the full result shows that two implementations agree, not that the full result is right.

What these vectors are not. They are not yet corpus vectors. Their keys were made in a temporary folder and deleted, so rebuilding gives other bytes. A corpus revision would make them on the persistent PKI of pki14.py, add them to the inventory, and run them through implementer 3, whose code is not in this workspace. Implementer 1 is an earlier implementation, so its agreement here is evidence, not a conformance result.

Usage, from this folder inside the research archive's copy of a release tree: `python3 check_candidates14m.py vectors ../cleanroom-runs/impl` and `python3 conditions14m.py vectors trace.jsonl`. Both import from exp/s1 of the same tree.
