# Corpora v14 and v15 for agent-authority-record/jcs-ed25519/0.1 (BINDING-0.1-draft-10)

357 vectors in `v14/`, pinned by `../INVENTORY.json`, one JSON file each, format of section 16.1. Internal, not published. Corpus v14 is unchanged since round 14h, and every earlier record of it (implementer runs, blind returns, mutation campaigns) refers to it.

398 vectors in `v15/` (round 14n), pinned by `../INVENTORY-v15.json`, with `coverage15.json` and `TRACEABILITY-v15.md` at the release root. It holds the 357 v14 vectors byte-identical and 41 new ones built by `../build_corpus15.py`, which states each key result from the text before the reference runs and stops on any disagreement:
- `V15-T01` to `T22`: trust anchors that are not self-signed and CA-issued signers listed as their own anchor, with validity and timestamping key usage controls, the round 14m candidates C15-01 to C15-22 made again on a persistent PKI (`pki/v15`).
- `V15-P01` to `P15`: the 15 structural probes of round 14m that a token reaches. `P04`, `P05`, `P07` and `P10` also state that the refused token names no policy entry, which lines 140, 146 and 170 of the RFC 3161 check decide (round 14m, run A10). The three probes not reached stay research.
- `V15-X01` to `X04`: trust configuration controls GPT's round 14n review asked for that v14 lacks. X01, an embedded issuer and root never extend the configured trust. X02, a fractional genTime half a second before an anchor that is not self-signed begins. X03, a name the signer writes as UTF8String and its issuer as PrintableString, matched under RFC 5280 section 7.1. X04, an anchor's own extended key usage, which step 6 does not process.

Coverage check of each control GPT requested in round 14n, before adding vectors:
- fractional genTime before an intermediate anchor becomes valid: new, X02.
- embedded issuer and root without a configured trusted path: new, X01. V14-TP21 tests a signer that is not given at all, a different case.
- an explicitly trusted signer whose issuer is unavailable: V15-T07. Whose issuer is expired and embedded: the reference refuses what the text accepts, so it is research vector `../../r15/limits/L15-01.json` and a known limit in CAPABILITY.md, not a corpus vector.
- certificate policy constraints: V14-D16 and D17 (requireExplicitPolicy under an intermediate) already exercise them under the step 6 policy inputs. No vector added.
- equivalent names in different encodings: new, X03, for path building. The tsa and issuerSerial comparisons stay by DER bytes, as section 10.1 says, and V14-H63 to H65 and H85 test those.
- trust anchor extensions: X04 for an extension OpenSSL ignores. The three OpenSSL enforces on an anchor (name constraints, path length, key usage) refuse tokens the text accepts, so they stay known limits tested by portability14.py, and no vector can hold them while the reference disagrees.

## What a vector holds
- `documents`: input id to the exact document text. Stage 1 parsing is tested on these bytes, so do not re-serialize them.
- `context`: the verifier context of section 7, including a timestamp policy with base64 DER certificates. Some vectors carry deliberately invalid contexts to test CONTEXT_INVALID and CONTEXT_SHAPE_INVALID.
- `expected`: the whole result object of section 8.3.
- `key_results`: paths into the result (grammar in section 16.1) with the values the case is about, written from its intent before the output existed. The build stops if the output disagrees with any.
- `requirements`: requirement identifiers of Appendix F. `coverage14.json` maps each requirement to its vectors. `TRACEABILITY.md` at the root lists, per requirement, each vector, the outcome its key results check, and whether implementer 1 and implementer 3 agree.

## Three schema contracts (section 16.1)
- `vector.schema.json` and `blind.schema.json` check that a test case is packaged correctly. They accept deliberately invalid contexts.
- `context.schema.json` is an authoring lint for an operator's context. It is stricter than the verifier: it refuses an extra top-level field the verifier ignores, and defects the verifier reports as results. Do not use it as a gate before evaluation.
- `result.schema.json` checks the shape of a result. Order and minimal form are checked by `result_form_problems` in verifier14.py, and `result_problems` applies the schema and those rules together before any comparison.

## Status of the expected results
Produced by the reference verifier (verifier14.py) and checked against the key results. All 357 were reproduced from fresh extractions on Linux (OpenSSL 3.0.13) and macOS (OpenSSL 4.1.0). Implementer 1 agrees on 310 of the 338 it ran. Implementer 3 agrees on all 315 of its first results, and its preserved binary, run by the author, on 37 of the 42 later vectors, 352 of 357 in all. Implementer 2's submission was never received (Appendix G of the draft). That is internal evidence, not confirmation under the lab's authorship criteria.

## Timestamp material
- `V14-T*`: real tokens from freetsa.org, verified at their genTime, so they do not expire. Certificates in `../tsa/`, tokens in `../tsa2/`.
- `V14-TP*`, `B*`, `D*`: a synthetic test PKI in `pki/`. Its tokens are cached in `pki/tokens-z/`, so rebuilding the corpus needs no private key. The test keys are not in the release package. Any new token needs them, and they stay with the author.
- `external/`: the Ed25519 sets ed25519-speccheck (commit 65519336) and C2SP CCTV (commit b88c4b20), pinned by file hash, with their licenses.

## Status of corpus v15
Its expected results are the reference's output on Linux (OpenSSL 3.0.13), checked against the key results, and the 41 new vectors were rebuilt byte-identical without any private key. Implementer 1's code, run by the author, agrees with 38 of the 41 new vectors. It differs on V15-P04 and P10, the two tsa probes where it also differed in round 14m, and on V15-X03, where it compares the two encodings of the issuer name by bytes. Implementer 3 has not run corpus v15: its blind run is the first independent track of round 14n. A macOS reproduction is the job of run A11.

## Running
Requirements: Python 3.10 or later with every package in `exp/s1/requirements.txt` at or above the version listed there (cryptography, jsonschema, PyNaCl, asn1crypto, pyasn1), and the OpenSSL command line, 3.0 or later. `requirements-tested.txt` pins the exact versions the author ran. `run_all.sh` checks all of this before it runs anything. Offline.

    cd exp/s1
    ./run_all.sh                     # every suite, one summary line each, exit 1 on any failure
    python3 test_compare14.py        # the section 8.5 comparator and the section 8.3 form check, alone
    python3 run_corpus14.py          # corpus: section 8.5 comparison, registry and form checks, requirement coverage
    python3 validate_schemas14.py    # schemas against the corpus
    python3 build_corpus14.py        # rebuild the vectors (rewrites corpus/v14, needs no private key)
    python3 build_corpus15.py        # rebuild corpus v15 (copies v14, rewrites the 41 new vectors, needs no private key)
    python3 run_corpus14.py corpus/v15   # corpus v15, the same checks
    python3 inventory15.py           # corpus v15 against its pinned inventory
    python3 compare_cleanroom14.py <results dir>   # compare another implementation's results with corpus v14
