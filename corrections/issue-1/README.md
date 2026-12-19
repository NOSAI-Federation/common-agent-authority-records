# Issue 1: an evidence entry whose `type` is the empty string

Resolution chosen in issue 1: the binding is unchanged and the reference verifier is corrected.

Section 3 stage 3 requires `type` to be a string. The empty string is one, so an entry `{"type": "", "proof": "abcd"}` passes the entry check, and section 10 gives `unresolved:UNSUPPORTED_EVIDENCE_MECHANISM` for any type other than `rfc3161`. The r16 reference, `exp/s1/verifier14.py` line 59, also refuses an empty `type` and reports `failed:TIME_EVIDENCE_INVALID`.

## Files

| file | what it is |
| --- | --- |
| `verifier14.patch` | the correction: `or not entry['type']` removed from line 59 of `exp/s1/verifier14.py`. Nothing else changes |
| `V16-I01.json` | the vector, in the format of section 16.1: `V14-A01` with the one evidence entry added. The signed artifact and the context are those of `V14-A01`. The identifier is a placeholder that fits `vector.schema.json`; renumber it as the next corpus needs |
| `check.py` | applies the correction to a temporary copy and runs the checks below |

## Why the release folder is not edited

`release/VERIFY.md` says `release/aar-0.1-release/` is the r16 zip unpacked and can be compared with it by `diff -r`. Editing `verifier14.py` in place would break that comparison. So the correction is a patch against the r16 file (SHA-256 `b61e7ecf...952401e1`, which `check.py` verifies before it does anything) for the next revision. If you would rather have the edit made in the release tree, or in another place, say so and I will redo the pull request that way.

`ERRATA.md` is not changed either: its first paragraph says the entries change no expected result, and this one changes a result of the reference.

## Check

    pip install -r release/aar-0.1-release/exp/s1/requirements.txt
    python3 corrections/issue-1/check.py

Output on Linux, Python 3.11.18, OpenSSL 3.0.22, cryptography from `requirements.txt`:

    0. the vector passes schemas/vector.schema.json
    1. r16 reference, unchanged: failed:TIME_EVIDENCE_INVALID | not_established
    2. corrected reference: unresolved:UNSUPPORTED_EVIDENCE_MECHANISM | unresolved:UNSUPPORTED_EVIDENCE_MECHANISM | vector agrees
    3. corpus v15 on the corrected reference: 398/398 vectors agree and pass the registry and form checks
    PASS

Step 3 runs the unchanged `run_corpus14.py` on `corpus/v15`, so the correction changes no existing expected result.

## Key results, from the text

Written before the corrected reference ran; `check.py --write` stops if the output disagrees.

| path | value | rule |
| --- | --- | --- |
| `@a1.integrity` | `established` | evidence is outside the signature (5.4) |
| `@a1.evidence.0.state` | `unresolved:UNSUPPORTED_EVIDENCE_MECHANISM` | section 3 stage 3, section 10, R10-01 |
| `@a1.existence.state` | `unresolved:UNSUPPORTED_EVIDENCE_MECHANISM` | no bound is established, so the first unresolved entry decides (10.4, R10-15) |

## Not checked

- macOS and OpenSSL 4. The changed line involves no cryptography, but I did not run it there.
- Implementer 3's verifier. I have its source, not the executable; `impl-r3/verify.go` lines 120 to 125 require only that `type` is a string, so it should agree. Implementer 1's verifier was run for the issue and agrees.
- The other derived files of a corpus (`INVENTORY`, `coverage`, `TRACEABILITY`) are not regenerated, because the vector is not placed in a corpus here.
