# Surviving checks of the RFC 3161 check, round 14m

GPT's round 14m review asked to examine the 27 checks of s2v5.py that no corpus input fires and the 22 that some input fires but whose removal alone changes no suite result, and to tell redundant validation from requirements that nothing tests. Line numbers are those of s2v5.py in releases r12 to r14, which are the same for every check (round 14m moved its only addition to the end of the file for that reason).

Result. No surviving check was found to change a result's state and reason on its own, on the inputs tested. Every one is either code that 0.1 verification never calls, preceded by a check that refuses the same inputs first, or followed by another refusal with the same state and reason. That is not the same as changing nothing. Run A10 found, and the probes now check, that three checks change the full section 8.3 result when removed: without line 140, 146 or 170 a refused token still fails with TIME_EVIDENCE_INVALID, but its evidence then names the policy entry it was matched to, five fields the result should not carry, because OpenSSL refuses the token only after the entry is chosen. Five of the 22 reached checks are followed only by a generic exception handler, which is the weakest kind of cover and is named below. None of this is a proof for inputs not tested. The classes below describe the behaviour on the inputs examined, and do not show that any surviving check is redundant for every input (round 14n).

## The 22 checks that fire but survive (trace_survivors.py)

Each was replaced by a marker in a copy of exp/s1, every other refusal recorded its line, and the mutation suites ran. For every call where the marker was passed, the record shows what decided next. Records are in line*.json. For corpus inputs the full result is unchanged without each of these checks, because the mutation run compares full corpus results and they survive it. For inputs of the negative controls, only the state and reason those controls check is shown. Run A10 found that the first version of trace_survivors.py copied exp/s1 without the schemas, so in a release layout the corpus suite failed early and the script still exited 0. It now points the schema checks at the release's schemas/ folder, as mutate14.py does, and stops when any suite fails or misses its summary. The author's records were made with the schema path set by hand, and the fixed script, rerun on all 22 lines, gives records identical to them (rerun/).

Another named check refuses next with the same state and reason, 13 lines:
- DER reading: 57 (truncated) then 67, 59 (high tag number) then 67, 61 (indefinite length) then 66, 67 (value past its container) then 64.
- TSTInfo extensions: 131 then 57, 134 (critical FALSE written) then 135, 135 (unrecognized critical extension) then 136.
- Whole-token DER rules: 188 (BOOLEAN) then 89, 192 (non-minimal INTEGER) then 85 or 308, 198 (GeneralizedTime form) then 108.
- CMS structure: 217 (ContentInfo outer) then 57, 238 (eContent) then 187, 243 (SignerInfo fields) then 247.

A refusal that token_bound returns later, the CMS signature check, 4 lines: 189 (NULL with content), 220 (not signedData), 253 (SignerInfo digest algorithm not listed), 291 (repeated signed attribute type).

Only the generic exception handler, which turns an unexpected Python error into TIME_EVIDENCE_INVALID or CONTEXT_INVALID, 5 lines: 94 (empty OID, then an IndexError), 268 (embedded certificate not DER, then a cryptography parse error), 371 (certificate base64, then a base64 library error), 398 and 411 (policy keys and compromised_at, then a TypeError, KeyError or AttributeError). The result is correct, but only because the handler maps every unexpected error to the right code. The suites check states and reason codes, not the detail text, so they would not notice if one of these checks were lost. This is an implementation assurance gap, not a missing requirement: the requirements (R10-02, R10-13, R10-22) are tested and their outcomes stay right. Pinning the specific detail of these five in the negative controls would close it.

## The 27 checks that no corpus input fires

Eight are in code that 0.1 verification never calls. pss_hashes parses RSA-PSS parameters for a later profile, and step 2 refuses RSA-PSS before it could run. Only the negative controls call it directly (neg_s2v5_r13.py). Its own checks 331, 338, 344, 346 and 351, and the three checks of alg_hash, which only pss_hashes calls (321, 323, 325), are not reached by any input. Round 14l counted 321, 323 and 325 among the structural checks. They belong here.

Two are not rules of the binding: 525 is the sanity check of the OpenSSL notAfter probe, and 400 refuses a policy whose entries are not a list, which section 7.1 refuses first as a shape defect.

The other 17 were probed (probe_unreached14m.py). For each, one token is built whose only intended defect is the structural rule that check states. A TSTInfo edit is signed again, so its CMS signature holds. An edit outside the signed bytes keeps the signature bytes, though a strict CMS reader may refuse the altered envelope. Each token runs with the check and without it, and both runs are compared by state and reason and as full results under section 8.5. Output in probe-run.txt and probe-results.json.

- Not reached by the supplied probes, 3 lines. The whole-token DER rules that precede them refused those inputs first: 89 (DER boolean) after 188, 108 (genTime form) after 198, 111 (genTime calendar) after 204. That no token can reach them is not established, only that these probes did not (wording corrected in round 14n). They are still reached when a function is called directly, as the negative controls do.
- Another named check refuses next, 7 lines: 84 (empty integer in Accuracy) then 126, 142 (TSTInfo fields) then 108, 148 (hash algorithm) then 94, 228 (digestAlgorithms entry) then 64, 230 (digestAlgorithms OID) then 94, 247 (signed attributes required) then 249, 249 (signature fields) then 64.
- A refusal token_bound returns later, 5 lines: 219, 222, 224 and 236 (CMS structure) are caught by the CMS signature check, and 170 (tsa holding two GeneralNames) by the rule that tsa names the signer.
- Only OpenSSL at step 6, 2 lines: 140 (TSTInfo with an outer tag other than SEQUENCE) and 146 (messageImprint with a third element). Without these checks the reference's own code would accept the token up to step 6 and choose a policy entry, and only OpenSSL's parse would refuse it. The state and reason stay, but the full result changes: the evidence names the entry. An implementation that does not use OpenSSL needs its own check here.
- S15-170 inserts two names, neither naming the signer, so the tsa naming rule also refuses it. Its companion S15-170b puts the signer's subject first, as a directoryName, so only the rule of one GeneralName is broken. Without line 170, S15-170b reaches step 6, OpenSSL refuses it, and the full result changes in the same way as for 140 and 146.

## Which warrant portable vectors

The 17 probe tokens and the companion S15-170b are written as candidate vectors S15-084 to S15-249 in vectors/, each refused at step 1 or 2 with TIME_EVIDENCE_INVALID, and checked by check_candidates14m.py against the reference and implementer 1. Implementer 1 agrees on 16 of 18, and the reference refuses all 18 (check-linux.txt, and check-macos.txt from the author's macOS run). It accepts S15-170 and S15-170b. Its edition does not check the tsa field, which shows already on V14-H63 and H65, where it accepts a tsa that does not name the signer (R10-34, recorded per vector in TRACEABILITY.md). So S15-170b shows that implementer 1 accepts a tsa of two GeneralNames, but not whether that comes from the structural rule or from not reading the field at all.

Recommended for the next corpus revision, in this order:
1. S15-140, S15-146 and S15-170b, with their full expected results, because only OpenSSL refuses them in the reference without these checks, and the checks decide the provenance of the result. A vector is the only test an implementation without OpenSSL would meet.
2. S15-170, because it already separates two implementations.
3. The other 11 reachable probes (84, 142, 148, 219, 222, 224, 228, 230, 236, 247, 249), because each pins a structural rule of step 1 or 2 that no vector states alone, at the cost of 11 vectors.
4. The 3 unreachable probes (89, 108, 111) are not needed as vectors: the whole-token rules that refuse their inputs first (188, 198 and 204) are fired by corpus inputs, as the fired record of the mutation run shows.

Separately, the five reached checks covered only by the generic handler should get negative controls that pin the detail text of the check itself, not of the exception that follows it, in neg_s2v5.py, which is part of the release suite and not of the corpus.

## Files

- trace_survivors.py and line*.json: the 22 reached survivors. rerun/: the same records from the fixed script.
- probe_unreached14m.py, probe-run.txt, probe-results.json: the 17 probed checks and the companion of line 170.
- vectors/: the 18 probe tokens as candidate vectors. Their keys were made in a temporary folder and deleted.

## Round 14n

GPT's round 14n review accepted the classes for the inputs examined and asked to keep them qualified that way, which the two edits above do. Its decisions are applied in release r16:
- The 15 reachable probes are corpus vectors V15-P01 to P15, made again on a persistent signer (corpus/pki/v15). V15-P05, P07 and P10 (lines 140, 146 and 170 with the signer named first) state as key results both the refusal and that the evidence names no policy entry, because without the check the full result would name one. V15-P04 (line 170, no name of the signer) states the same, and its description says why its check does not decide it. The three probes not reached stay research.
- The five checks followed only by the generic handler (94, 268, 371, 398, 411) raise a stable diagnostic identifier, and exp/s1/test_r15.py calls each with an input that breaks only its rule, requires its identifier, and requires that a copy without that check no longer raises it. The identifier is internal and no result depends on it.
