# Traceability, BINDING-0.1-draft-10 to corpus v15 (round 14n)

Three measures are kept apart (round 14j). Requirement mapping: 131 of 138 requirements have a vector. Exercised outcomes: 404 distinct pairs of a requirement and an outcome its vectors check, listed under each requirement below. Implementation coverage: the mutation runs over the reference, in the research archive. None of them alone shows that every branch, combination or outcome of a requirement is exercised.

131 of 138 requirements have at least one vector. The expected results of all 398 vectors are the reference's output on Linux (OpenSSL 3.0.13) in release r16, checked against key results stated before the reference ran. The 357 carried over from v14 were also reproduced on macOS (OpenSSL 4.1.0) in earlier rounds, and a macOS reproduction of r16 is the job of run A11. The last column says whether each implementer's latest output agrees under section 8.5. Implementer 1's latest outputs include runs of its code made by the author on vectors written after its submission. Implementer 3's results on vectors after its edition come from its preserved binary run by the author and are marked on each row.

A requirement listed with vectors is mapped. The outcomes column is what those vectors exercise, which can be less than every outcome the requirement allows.

## R3-01 (3)
stage 1: a document that is not I-JSON (duplicate key, JSON number, lone surrogate) is MALFORMED_ARTIFACT

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S02 | duplicate key, beside a valid document | inputs.x.structure = "failed:MALFORMED_ARTIFACT"<br>@a1.integrity = "established" | implementer 1 agrees<br>implementer 3 agrees |
| S03 | JSON number token | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S04 | lone surrogate in a string | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |

## R3-02 (3)
stage 1: more than 1,048,576 bytes of UTF-8 is MALFORMED_ARTIFACT, exactly that many is accepted

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S07 | document of exactly 1,048,576 bytes | inputs.x.structure = "established" | implementer 1 agrees<br>implementer 3 agrees |
| S08 | document of 1,048,577 bytes | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |

## R3-03 (3)
stage 1: nesting deeper than 64 open objects and arrays, envelope at depth 1, is MALFORMED_ARTIFACT, exactly 64 is accepted

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S05 | nesting of exactly 64 objects and arrays (unknown field) | inputs.x.structure = "established"<br>@x.assertions.r1.unknown_fields = ["note"]<br>@x.assertions.r1.assertion_structure = "established" | implementer 1 agrees<br>implementer 3 agrees |
| S06 | nesting of 65 | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |

## R3-04 (3)
stage 2: envelope, artifact and protected shaped, binding a non-empty string other than this binding: unresolved UNSUPPORTED_BINDING

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D03 | another binding with an extra envelope key: not the shape stage 2 sets aside | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| D04 | another binding with evidence that is not a list | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S09 | document naming another binding, signature in another format | inputs.x.structure = "unresolved:UNSUPPORTED_BINDING" | implementer 1 agrees<br>implementer 3 agrees |

## R3-05 (3)
stage 2: more than 256 assertions or more than 32 evidence entries is MALFORMED_ARTIFACT

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S14 | thirty-three evidence entries | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S15 | 257 assertions | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |

## R3-06 (3)
a failed document never stops the evaluation of other documents

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S02 | duplicate key, beside a valid document | inputs.x.structure = "failed:MALFORMED_ARTIFACT"<br>@a1.integrity = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R3-07 (3)
stage 3: each evidence entry is evaluated alone and affects only existence

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G16 | an evidence entry with a null type: the entry fails, the document stands | inputs.x.structure = "established"<br>@x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.type = null | implementer 1 agrees<br>implementer 3 agrees |
| T08 | an unsupported evidence type beside a valid token | @a2.evidence.0.state = "unresolved:UNSUPPORTED_EVIDENCE_MECHANISM"<br>@a2.existence.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| T09 | proof in uppercase hex | inputs.a2.structure = "established"<br>@a2.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| T10 | empty proof | inputs.a2.structure = "established"<br>@a2.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| T11 | odd-length proof | inputs.a2.structure = "established"<br>@a2.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R3-08 (3)
an unknown key in the envelope, artifact, protected content or record content is MALFORMED_ARTIFACT

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D03 | another binding with an extra envelope key: not the shape stage 2 sets aside | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S17 | protected content with an extra key | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S18 | envelope with an extra key | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S19 | record content with an extra key | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |

## R3-09 (3)
a field the assertion kind does not define is included in the digest, listed in unknown_fields, and never interpreted

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| B12 | a null nested inside a defined field fails assertion_structure | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| D01 | unknown fields U+E000 and U+1F600: signed over RFC 8785 order (UTF-16 code units), reported in code point order | @x.integrity = "established"<br>@x.assertions.r1.unknown_fields = ["", "😀"] | implementer 1 agrees<br>implementer 3 agrees |
| H67 | a supported kind that fails its structure still reports its unknown fields | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND"<br>@x.assertions.r1.unknown_fields = ["note"] | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| P05 | fields the acknowledgement kind does not define, with values invalid for kinds that do | @k.assertions.k1.assertion_structure = "established"<br>@k.assertions.k1.unknown_fields = ["recipient", "scope"]<br>@k.assertions.k1.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |
| P15 | a null inside an unknown field | @x.assertions.r1.assertion_structure = "established"<br>@x.assertions.r1.unknown_fields = ["note"] | implementer 1 agrees<br>implementer 3 agrees |
| S05 | nesting of exactly 64 objects and arrays (unknown field) | inputs.x.structure = "established"<br>@x.assertions.r1.unknown_fields = ["note"]<br>@x.assertions.r1.assertion_structure = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R4-01 (4)
binary values are lowercase hex only: uppercase, a trailing newline or a wrong length fails

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S10 | uppercase hex signature | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S11 | trailing newline in the public key | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S12 | signature one byte short | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| T09 | proof in uppercase hex | inputs.a2.structure = "established"<br>@a2.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| T10 | empty proof | inputs.a2.structure = "established"<br>@a2.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| T11 | odd-length proof | inputs.a2.structure = "established"<br>@a2.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R4-02 (4)
times: RFC 3339 UTC, uppercase T and Z, 1 to 9 fraction digits, real calendar dates, seconds 00 to 59, years 0001 to 9999

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S24 | lowercase z in recorded_at | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S25 | lowercase t in requested_at | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| S26 | requested_at with 31 February | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| S27 | requested_at with second 60 | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| S28 | requested_at with ten fraction digits | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| S29 | requested_at with nine fraction digits | @x.assertions.r1.assertion_structure = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R4-03 (4)
times are compared as integer nanoseconds, exact over the whole range

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D27 | observed in 2200, key retired in 2300: nanosecond counts past 2262 overflow 64 bits | @a1.attribution = "established"<br>@a1.existence.upper_bound = "2200-01-01T00:00:00Z" | implementer 1 agrees<br>implementer 3 agrees |

## R4-04 (4)
typed references have exactly namespace and value, both non-empty strings

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| P10 | basis outside the allowed values | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P11 | empty actor | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P12 | malformed event_ref | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P13 | required recipient null | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |

## R5-01 (5.1)
protected content has exactly binding, alg, pub, content. alg other than Ed25519 is MALFORMED_ARTIFACT

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S16 | this binding with another algorithm | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S17 | protected content with an extra key | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |

## R5-02 (5.1)
assertions is a non-empty list of objects with unique string assertion_id values

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S21 | empty assertions list | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S22 | an assertion without assertion_id | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S23 | two assertions with one assertion_id | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |

## R5-03 (5.2)
the signature covers the binding name, one 0x00 byte and the RFC 8785 canonical protected content

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D01 | unknown fields U+E000 and U+1F600: signed over RFC 8785 order (UTF-16 code units), reported in code point order | @x.integrity = "established"<br>@x.assertions.r1.unknown_fields = ["", "😀"] | implementer 1 agrees<br>implementer 3 agrees |
| D02 | record_id with slash, <, >, &, U+001F, backspace, form feed, U+1F600, U+2028, quote and backslash: RFC 8785 escaping | @x.integrity = "established" | implementer 1 agrees<br>implementer 3 agrees |
| I01 | content changed after signing | @a2.integrity = "failed:INVALID_SIGNATURE"<br>@a2.attribution = "not_established"<br>@a2.assertions.k1.links.0.attributed_link_claim = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| I11 | signature without the binding name and 0x00 prefix | @x.integrity = "failed:INVALID_SIGNATURE" | implementer 1 agrees<br>implementer 3 agrees |
| S01 | four linked records, all observed, all valid | @a1.integrity = "established"<br>@a2.assertions.k1.links.0.relationship_support = "established"<br>@a2.assertions.k1.links.0.recipient = "established"<br>@a2.assertions.k1.links.0.provenance = {"recipient": {"basis": "issuer"}}<br>@a4.assertions.k2.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R5-04 (5.3)
the artifact digest is SHA-256 over the canonical signed artifact, signature included

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| I10 | the malleated copy is another artifact: the digest covers the signature | inputs.x.artifact = "sha256:b783377b95956027a842fc6496449d6455d190c0bd4efaf1719a5091879...<br>@a1.integrity = "established" | implementer 1 agrees<br>implementer 3 agrees |
| S01 | four linked records, all observed, all valid | @a1.integrity = "established"<br>@a2.assertions.k1.links.0.relationship_support = "established"<br>@a2.assertions.k1.links.0.recipient = "established"<br>@a2.assertions.k1.links.0.provenance = {"recipient": {"basis": "issuer"}}<br>@a4.assertions.k2.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R5-05 (5.4)
the evidence layer is outside the signature: adding evidence does not change the digest

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| I02 | evidence added later: same digest, one artifact | inputs.p.artifact = "sha256:4c68a2c052b7a7165441d72dd70cca5cbb234bef49cb963a04a7a3eed58...<br>inputs.q.artifact = "sha256:4c68a2c052b7a7165441d72dd70cca5cbb234bef49cb963a04a7a3eed58...<br>@p.evidence.0.input = "q" | implementer 1 agrees<br>implementer 3 agrees |

## R5-06 (5.4)
the same artifact in several documents is one artifact, evidence from all counts, one DUPLICATE_ARTIFACT finding

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H81 | the same artifact in two documents written with different member order and whitespace: one artifact, a duplicate | findings = [{"code": "DUPLICATE_ARTIFACT", "artifacts": ["sha256:4c68a2c052b7a...<br>@p.inputs = ["p", "q"] | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| I02 | evidence added later: same digest, one artifact | inputs.p.artifact = "sha256:4c68a2c052b7a7165441d72dd70cca5cbb234bef49cb963a04a7a3eed58...<br>inputs.q.artifact = "sha256:4c68a2c052b7a7165441d72dd70cca5cbb234bef49cb963a04a7a3eed58...<br>@p.evidence.0.input = "q" | implementer 1 agrees<br>implementer 3 agrees |
| S13 | the same artifact in two documents | findings = [{"code": "DUPLICATE_ARTIFACT", "artifacts": ["sha256:4c68a2c052b7a...<br>@p.inputs = ["p", "q"] | implementer 1 agrees<br>implementer 3 agrees |
| T14 | the same artifact in two documents, the token in one | @q.existence.state = "established"<br>findings.0.code = "DUPLICATE_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |

## R6-01 (6)
a non-canonical public key encoding is INVALID_VERIFICATION_KEY

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| I07 | public key with a non-canonical encoding (y + p) | @x.integrity = "failed:INVALID_VERIFICATION_KEY" | implementer 1 agrees<br>implementer 3 agrees |

## R6-02 (6)
the identity point or a key outside the prime-order subgroup is INVALID_VERIFICATION_KEY

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| I04 | public key is the identity point | @x.integrity = "failed:INVALID_VERIFICATION_KEY" | implementer 1 agrees<br>implementer 3 agrees |
| I05 | mixed-order key, honest signature with k a multiple of 8 (passes without the subgroup check) | @x.integrity = "failed:INVALID_VERIFICATION_KEY" | implementer 1 agrees<br>implementer 3 agrees |

## R6-03 (6)
a non-canonical R is INVALID_SIGNATURE

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| I08 | R with a non-canonical encoding | @x.integrity = "failed:INVALID_SIGNATURE" | implementer 1 agrees<br>implementer 3 agrees |

## R6-04 (6)
S not less than L is INVALID_SIGNATURE

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| I09 | S + L, not reduced | @x.integrity = "failed:INVALID_SIGNATURE" | implementer 1 agrees<br>implementer 3 agrees |

## R6-05 (6)
the equation is checked without the cofactor: an R with a small-order component fails

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| I06 | prime-order key, R with an order-8 component (passes only the cofactored equation) | @x.integrity = "failed:INVALID_SIGNATURE" | implementer 1 agrees<br>implementer 3 agrees |

## R7-01 (7.2)
a key binding or representation row naming a party absent from the party records is CONTEXT_INVALID

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A12 | a key binding naming a party absent from the party records | @a1.attribution = "unresolved:CONTEXT_INVALID"<br>@a2.attribution = "established" | implementer 1 agrees<br>implementer 3 agrees |
| L18 | representation row naming an unknown party | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| L19 | completeness row with an unknown kind | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| L20 | a valid covering row beside an invalid one | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R7-02 (7.2)
an interval whose end is not after its start, or a malformed reference or statement, is CONTEXT_INVALID

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A21 | a key binding that ends before it starts: only its key is affected | @a1.attribution = "unresolved:CONTEXT_INVALID"<br>@a2.attribution = "established" | implementer 1 agrees<br>implementer 3 agrees |
| H32 | a request whose authority_ref is a plain string, otherwise valid | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| H37 | an authority statement with an unknown key makes an unequal comparison CONTEXT_INVALID | @a1.assertions.r1.question_relevance = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H41 | a representation row whose valid_from is not a real date | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H47 | a representation row whose kinds is an empty list | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H52 | a representation row whose principal is a list | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H68 | an action statement whose authority_instance is null | @q.assertions.r1.authority_resolution = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| L18 | representation row naming an unknown party | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| L19 | completeness row with an unknown kind | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| L20 | a valid covering row beside an invalid one | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| U15 | malformed authority statement | @k.assertions.k1.links.0.authority_match = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R7-03 (7.2)
one identifier in two party records is CONTEXT_CONFLICT for results that need it

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A05 | issuer identifier in two party records | @a2.attribution = "unresolved:CONTEXT_CONFLICT" | implementer 1 agrees<br>implementer 3 agrees |
| A06 | actor identifier in two party records | @k.assertions.k1.self_attestation = "unresolved:CONTEXT_CONFLICT"<br>@k.assertions.k1.links.0.recipient = "unresolved:RECIPIENT_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| L07 | recipient identifier in two party records | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_CONFLICT" | implementer 1 agrees<br>implementer 3 agrees |

## R7-04 (7.2)
two bindings of one key to distinct parties over overlapping intervals is CONTEXT_CONFLICT where the overlap meets W

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A13 | the key bound to two parties over intervals that overlap W | @a1.attribution = "unresolved:CONTEXT_CONFLICT" | implementer 1 agrees<br>implementer 3 agrees |
| A14 | overlapping bindings entirely after U do not touch W | @a1.attribution = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R7-05 (7.2)
action statements for one action combine under the complete comparison and precedence rules of section 7.3

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H13 | undetermined authorities and different instances for one action: the instance conflict decides | @q.assertions.r1.authority_resolution = "unresolved:CONTEXT_CONFLICT" | implementer 1 agrees<br>implementer 3 agrees |
| U07 | two statements map the action to different grants | @q.assertions.r1.authority_resolution = "unresolved:CONTEXT_CONFLICT" | implementer 1 agrees<br>implementer 3 agrees |
| U08 | two statements in unjoined namespaces: undetermined, not a conflict | @q.assertions.r1.authority_resolution = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| U09 | a statement without instance combines with one with instance | @q.assertions.r1.authority_resolution = "established"<br>@q.assertions.r1.provenance.authority_resolution = {"source": "statements", "statements": [0, 1]} | implementer 1 agrees<br>implementer 3 agrees |

## R7-06 (7.2)
a context defect affects only results that depend on the defective facts

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A12 | a key binding naming a party absent from the party records | @a1.attribution = "unresolved:CONTEXT_INVALID"<br>@a2.attribution = "established" | implementer 1 agrees<br>implementer 3 agrees |
| A14 | overlapping bindings entirely after U do not touch W | @a1.attribution = "established" | implementer 1 agrees<br>implementer 3 agrees |
| A21 | a key binding that ends before it starts: only its key is affected | @a1.attribution = "unresolved:CONTEXT_INVALID"<br>@a2.attribution = "established" | implementer 1 agrees<br>implementer 3 agrees |
| B04 | a key binding row that is a string affects every attribution | @a1.attribution = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| B13 | rfc3161 entry whose proof is not hex under an invalid policy: the entry check comes first | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| D12 | an invalid timestamp policy and an artifact with no evidence | @a1.existence.state = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| D13 | an invalid policy withholds the bound, so a retired key leaves attribution open | @x.existence.state = "unresolved:CONTEXT_INVALID"<br>@x.attribution = "unresolved:KEY_VALIDITY_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| E02 | a malformed observation of another artifact | @a1.existence.state = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R7-07 (7.3)
identity: equal, or joined by statements of the right kind into one consistent class, is same, transitively. A comparison of unequal references involving a contradictory class is CONTEXT_CONFLICT (7.3)

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D06 | an operator statement may join two values of one namespace | @a1.assertions.r1.question_relevance = "established" | implementer 1 agrees<br>implementer 3 agrees |
| U06 | both fields, another namespace joined by same_authority | @q.assertions.r1.authority_resolution = "established"<br>@q.assertions.r1.provenance.authority_resolution = {"source": "written_and_statements", "statements": [0]} | implementer 1 agrees<br>implementer 3 agrees |
| U12 | equal values in two namespaces, with a same_authority statement | @k.assertions.k1.links.0.authority_match = "established" | implementer 1 agrees<br>implementer 3 agrees |
| U13 | statements combine transitively | @k.assertions.k1.links.0.authority_match = "established" | implementer 1 agrees<br>implementer 3 agrees |
| U17 | instances joined by a same_instance statement | @k.assertions.k1.links.0.authority_match = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R7-08 (7.3)
identity: two distinct classes that share a namespace are different, so equal namespaces with different values and no statement are different

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| U04 | both fields, the action maps to another grant | @q.assertions.r1.authority_resolution = "failed:SUBJECT_OR_AUTHORITY_MISMATCH" | implementer 1 agrees<br>implementer 3 agrees |
| U14 | link ends name different grants in one namespace | @k.assertions.k1.links.0.authority_match = "failed:SUBJECT_OR_AUTHORITY_MISMATCH"<br>@k.assertions.k1.links.0.relationship_support = "not_established" | implementer 1 agrees<br>implementer 3 agrees |

## R7-09 (7.3)
identity: different namespaces, no statement is undetermined, including equal values

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| U05 | both fields, the action maps to another namespace without a statement | @q.assertions.r1.authority_resolution = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| U08 | two statements in unjoined namespaces: undetermined, not a conflict | @q.assertions.r1.authority_resolution = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| U10 | link ends in different namespaces, no statement | @k.assertions.k1.links.0.authority_match = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED"<br>@k.assertions.k1.links.0.relationship_support = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| U11 | equal values in two namespaces, no statement | @k.assertions.k1.links.0.authority_match = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |

## R7-10 (7.3)
a same_authority statement never makes two instances the same

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| U16 | instances in different namespaces, a same_authority statement does not join them | @k.assertions.k1.links.0.authority_match = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |

## R7-11 (7.2)
a question with instance_required that names no instance is CONTEXT_INVALID

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| Q04 | a question that needs an instance and names none | @a1.assertions.r1.question_relevance = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R8-01 (8.1)
every property result is "state" or "state:REASON", failed and unresolved always carry a registered reason. The other members of the result object have the shapes of 8.3

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S01 | four linked records, all observed, all valid | @a1.integrity = "established"<br>@a2.assertions.k1.links.0.relationship_support = "established"<br>@a2.assertions.k1.links.0.recipient = "established"<br>@a2.assertions.k1.links.0.provenance = {"recipient": {"basis": "issuer"}}<br>@a4.assertions.k2.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R8-02 (8.3)
documents are keyed by input id, artifacts by digest with their inputs, evidence identified by input and position

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S01 | four linked records, all observed, all valid | @a1.integrity = "established"<br>@a2.assertions.k1.links.0.relationship_support = "established"<br>@a2.assertions.k1.links.0.recipient = "established"<br>@a2.assertions.k1.links.0.provenance = {"recipient": {"basis": "issuer"}}<br>@a4.assertions.k2.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R8-03 (8.3)
provenance has the shapes of section 8.3 and names only, and all, the items used

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D10 | a representation row disjoint from W is still named in provenance | @k.assertions.k1.links.0.recipient = "established"<br>@k.assertions.k1.links.0.provenance = {"recipient": {"basis": "representation", "rows": [0, 1]}} | implementer 1 agrees<br>implementer 3 agrees |
| H73 | a failure after the policy entry is selected keeps the provenance of that entry, even when the token structure raises while it is read (round 14h B2 item 19) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.provenance.entry = 0 | not run by implementer 1<br>implementer 3 differs (its preserved binary on a later vector, run by the author) |
| P04 | scope omitted is reported as derived unknown | @x.assertions.r1.scope_extent = "unknown"<br>@x.assertions.r1.provenance.scope_extent = {"derived": true} | implementer 1 agrees<br>implementer 3 agrees |
| T01 | freetsa token, no accuracy in the token, policy assumes 60 s | @a2.existence = {"state": "established", "upper_bound": "2026-12-05T23:30:11Z", "so...<br>@a2.evidence.0.provenance.entry = 0<br>@a2.evidence.0.provenance.policy_id = "freetsa-1.2.3.4.1" | implementer 1 agrees<br>implementer 3 agrees |
| U02 | action_ref resolved by a statement | @q.assertions.r1.authority_resolution = "established"<br>@q.assertions.r1.provenance = {"authority_resolution": {"source": "statements", "statements": [0]... | implementer 1 agrees<br>implementer 3 agrees |

## R8-04 (8.4)
keys are present, null, empty or omitted exactly as the table of section 8.4 says

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| P14 | assertion without kind: kind reported as null | @x.assertions.r1.kind = null<br>@x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND"<br>@x.assertions.r1.self_attestation = "not_established"<br>@x.assertions.r1.links = [] | implementer 1 agrees<br>implementer 3 agrees |
| S01 | four linked records, all observed, all valid | @a1.integrity = "established"<br>@a2.assertions.k1.links.0.relationship_support = "established"<br>@a2.assertions.k1.links.0.recipient = "established"<br>@a2.assertions.k1.links.0.provenance = {"recipient": {"basis": "issuer"}}<br>@a4.assertions.k2.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R8-05 (8.5)
collections are ordered or compared as sets exactly as the table of section 8.5 says

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S01 | four linked records, all observed, all valid | @a1.integrity = "established"<br>@a2.assertions.k1.links.0.relationship_support = "established"<br>@a2.assertions.k1.links.0.recipient = "established"<br>@a2.assertions.k1.links.0.provenance = {"recipient": {"basis": "issuer"}}<br>@a4.assertions.k2.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |
| T15 | one token twice: both entries are sources of the bound | @a2.existence.sources = [{"input": "a2", "index": 0}, {"input": "a2", "index": 1}] | implementer 1 agrees<br>implementer 3 agrees |

## R8-06 (8.3)
upper_bound is minimal RFC 3339: no zero fraction, no trailing zeros

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| T01 | freetsa token, no accuracy in the token, policy assumes 60 s | @a2.existence = {"state": "established", "upper_bound": "2026-12-05T23:30:11Z", "so...<br>@a2.evidence.0.provenance.entry = 0<br>@a2.evidence.0.provenance.policy_id = "freetsa-1.2.3.4.1" | implementer 1 agrees<br>implementer 3 agrees |
| TP05 | accuracy millis and micros: bound includes 1.5 ms | @x.evidence.0.state = "established"<br>@x.existence.upper_bound = "2026-12-06T02:04:46.0015Z" | implementer 1 agrees<br>implementer 3 agrees |

## R9-01 (9.1)
W is (-inf, U], U the earliest established existence bound. Times inside the artifact are never used

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H50 | a party whose party_id is the string CONFLICT is an ordinary party | @a1.attribution = "established" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| T12 | provider key retired after the token bound: attribution through time evidence | @a2.attribution = "established" | implementer 1 agrees<br>implementer 3 agrees |
| T13 | the same retired key without time evidence | @a2.attribution = "unresolved:KEY_VALIDITY_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |

## R9-02 (9.2)
established when the issuer intervals cover W and no distinct party binding overlaps it

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S01 | four linked records, all observed, all valid | @a1.integrity = "established"<br>@a2.assertions.k1.links.0.relationship_support = "established"<br>@a2.assertions.k1.links.0.recipient = "established"<br>@a2.assertions.k1.links.0.provenance = {"recipient": {"basis": "issuer"}}<br>@a4.assertions.k2.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R9-03 (9.2)
failed ATTRIBUTION_FAILED when distinct parties cover W and no issuer binding overlaps it

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A04 | the key is bound to another party for all time | @a2.attribution = "failed:ATTRIBUTION_FAILED" | implementer 1 agrees<br>implementer 3 agrees |
| A11 | two distinct non-issuer parties together cover all time | @a2.attribution = "failed:ATTRIBUTION_FAILED" | implementer 1 agrees<br>implementer 3 agrees |

## R9-04 (9.2)
unresolved attribution reasons are chosen in the order of section 9.2, ending with KEY_VALIDITY_UNRESOLVED

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A01 | issuer key retired, artifact not time-bounded | @a1.attribution = "unresolved:KEY_VALIDITY_UNRESOLVED"<br>@a1.assertions.r1.self_attestation = "unresolved:KEY_VALIDITY_UNRESOLVED"<br>@a1.existence = {"state": "not_established", "upper_bound": null, "sources": []} | implementer 1 agrees<br>implementer 3 agrees |
| A05 | issuer identifier in two party records | @a2.attribution = "unresolved:CONTEXT_CONFLICT" | implementer 1 agrees<br>implementer 3 agrees |
| A15 | issuer identifier in no party record | @x.attribution = "unresolved:ISSUER_IDENTITY_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| I03 | public key replaced by an unbound key and the record signed again | @x.integrity = "established"<br>@x.attribution = "unresolved:KEY_BINDING_UNAVAILABLE"<br>@x.assertions.r1.self_attestation = "unresolved:KEY_BINDING_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |

## R9-05 (9.2)
a finite valid_until needs U strictly before it. A finite valid_from alone cannot cover W. Adjacent intervals combine

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A01 | issuer key retired, artifact not time-bounded | @a1.attribution = "unresolved:KEY_VALIDITY_UNRESOLVED"<br>@a1.assertions.r1.self_attestation = "unresolved:KEY_VALIDITY_UNRESOLVED"<br>@a1.existence = {"state": "not_established", "upper_bound": null, "sources": []} | implementer 1 agrees<br>implementer 3 agrees |
| A02 | issuer key retired after the observed bound | @a1.attribution = "established"<br>@a1.existence = {"state": "established", "upper_bound": "2026-12-05T11:00:00Z", "so... | implementer 1 agrees<br>implementer 3 agrees |
| A03 | retired exactly at the observed bound: valid_until must be strictly after U | @a1.attribution = "unresolved:KEY_VALIDITY_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| A08 | two adjacent intervals for the issuer cover all time | @a1.attribution = "established" | implementer 1 agrees<br>implementer 3 agrees |
| A09 | issuer intervals with a gap | @a1.attribution = "unresolved:KEY_VALIDITY_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| A10 | a finite valid_from alone cannot cover the unbounded past | @a1.attribution = "unresolved:KEY_VALIDITY_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| D13 | an invalid policy withholds the bound, so a retired key leaves attribution open | @x.existence.state = "unresolved:CONTEXT_INVALID"<br>@x.attribution = "unresolved:KEY_VALIDITY_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| D27 | observed in 2200, key retired in 2300: nanosecond counts past 2262 overflow 64 bits | @a1.attribution = "established"<br>@a1.existence.upper_bound = "2200-01-01T00:00:00Z" | implementer 1 agrees<br>implementer 3 agrees |

## R9-06 (9.3)
self_attestation follows the six rows of section 9.3. not_applicable whenever basis is not exactly self

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A06 | actor identifier in two party records | @k.assertions.k1.self_attestation = "unresolved:CONTEXT_CONFLICT"<br>@k.assertions.k1.links.0.recipient = "unresolved:RECIPIENT_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| A07 | self basis, actor is a different party | @k.assertions.k1.self_attestation = "failed:BASIS_CONTRADICTED"<br>@k.assertions.k1.links.0.attributed_link_claim = "established"<br>@k.assertions.k1.links.0.relationship_support = "not_established"<br>@k.assertions.k1.links.0.recipient = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| A17 | observed basis is reported, never checked | @x.assertions.r1.claimed_basis = "observed"<br>@x.assertions.r1.self_attestation = "not_applicable" | implementer 1 agrees<br>implementer 3 agrees |
| A18 | basis unknown | @x.assertions.r1.assertion_structure = "established"<br>@x.assertions.r1.self_attestation = "not_applicable" | implementer 1 agrees<br>implementer 3 agrees |
| G21 | self_attestation: failed assertion_structure decides before unresolved attribution | @x.attribution = "unresolved:KEY_VALIDITY_UNRESOLVED"<br>@x.assertions.r1.self_attestation = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| G22 | self_attestation of an unsupported kind with basis self | @x.assertions.r1.self_attestation = "unresolved:UNSUPPORTED_ASSERTION_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| G23 | self_attestation: integrity failed decides before the actor equals the issuer | @x.integrity = "failed:INVALID_SIGNATURE"<br>@x.assertions.k1.self_attestation = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| G24 | self_attestation: unresolved attribution decides before the actor in two records | @x.attribution = "unresolved:KEY_BINDING_UNAVAILABLE"<br>@x.assertions.r1.self_attestation = "unresolved:KEY_BINDING_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |
| I03 | public key replaced by an unbound key and the record signed again | @x.integrity = "established"<br>@x.attribution = "unresolved:KEY_BINDING_UNAVAILABLE"<br>@x.assertions.r1.self_attestation = "unresolved:KEY_BINDING_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |

## R10-01 (10)
evidence of a type other than rfc3161, in an entry that passed section 3 stage 3, is unresolved UNSUPPORTED_EVIDENCE_MECHANISM

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| T08 | an unsupported evidence type beside a valid token | @a2.evidence.0.state = "unresolved:UNSUPPORTED_EVIDENCE_MECHANISM"<br>@a2.existence.state = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R10-02 (10.1)
step 1: the whole token is DER (definite minimal lengths, primitive strings, minimal integers, DER booleans, empty NULL, valid object identifiers, SET OF order, nothing after the ContentInfo), TSTInfo included, except the order of the certificate set and of the revocation information set

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D20 | outermost ContentInfo with an indefinite length | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| D21 | outermost length written with a superfluous leading zero byte | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| D22 | accuracy seconds as a non-minimal INTEGER (00 01) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| D23 | TSTInfo ordering TRUE written as FF | @x.evidence.0.state = "established"<br>@x.existence.upper_bound = "2026-12-06T02:04:45Z" | implementer 1 agrees<br>implementer 3 agrees |
| D24 | TSTInfo ordering TRUE written as 01, a BER boolean | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| D25 | TSTInfo accuracy whose length runs past the end of TSTInfo | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| D26 | signed attributes out of DER order, signed over exactly those bytes | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees |
| G01 | one byte after the ContentInfo | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| G02 | eContent as a constructed OCTET STRING (BER) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| G03 | an unsigned attribute in DER | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| G04 | an unsigned attribute with a non-minimal length | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| G06 | SignerInfo digest algorithm with a NULL parameter that has content | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| G26 | ESSCertIDv2 writes id-sha256 with NULL parameters, which is not its DEFAULT value, signed again | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| H01 | ESSCertIDv2 writes its DEFAULT value, id-sha256 without parameters, signed again | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees |
| H04 | the signing certificate attribute twice in the signed attributes, signed again | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees |
| H05 | signing time attribute written with a +0000 offset instead of Z, signed again | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees |
| H14 | an unrecognized unsigned attribute holding a BIT STRING whose one unused bit is set | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H15 | TSTInfo writes ordering FALSE, its DEFAULT value, signed | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H16 | genTime with a +0000 offset instead of Z, signed | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H17 | an unrecognized unsigned attribute holding a constructed PrintableString | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees |
| H18 | an unrecognized unsigned attribute holding an empty OBJECT IDENTIFIER | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H29 | an unrecognized unsigned attribute holding a NULL with content | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H30 | TSTInfo with its nonce after its extensions, out of the ASN.1 order, signed | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H43 | accuracy millis written as a non-minimal INTEGER under its implicit tag, signed | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H57 | no candidate signer, and accuracy millis as a non-minimal implicit INTEGER: invalid at step 1 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H66 | signing time attribute on 31 February, signed: not a real calendar time | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| TP09 | policy OID 2.48 (bytes 81 00), only 2.49.0 accepted | @x.evidence.0.state = "unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |
| TP10 | policy OID 2.48 accepted | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| V15 P01 | Accuracy millis [0] with no content: invalid at step 1 or 2 (round 14m probe S15-084, s2v5.py line 84). | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P02 | TSTInfo without its serialNumber: invalid at step 1 or 2 (round 14m probe S15-142, s2v5.py line 142). | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P03 | messageImprint hash algorithm that begins with NULL: invalid at step 1 or 2 (round 14m probe S15-148, s2v5.py line 148). | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P04 | tsa [0] holding two GeneralNames, neither naming the signer: invalid at step 1 or 2 (round 14m probe S15-170, s2v5.py line 170). Without the check, the rule that tsa names the signer still refuses it before entry selection, so it names no entry either way. P10 is the case where the check decides that. | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.provenance = {} | implementer 1 differs (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P05 | TSTInfo written with outer tag [0] instead of SEQUENCE: invalid at step 1 or 2 (round 14m probe S15-140, s2v5.py line 140). The refused token names no policy entry: run A10 showed that without the check OpenSSL refuses it only after the entry is chosen. | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.provenance = {} | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P06 | ContentInfo with a third element: invalid at step 1 or 2 (round 14m probe S15-219, s2v5.py line 219). | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P07 | messageImprint with a third element: invalid at step 1 or 2 (round 14m probe S15-146, s2v5.py line 146). The refused token names no policy entry: run A10 showed that without the check OpenSSL refuses it only after the entry is chosen. | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.provenance = {} | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P08 | SignedData wrapper [0] holding two elements: invalid at step 1 or 2 (round 14m probe S15-222, s2v5.py line 222). | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P09 | digestAlgorithms written as SEQUENCE instead of SET: invalid at step 1 or 2 (round 14m probe S15-224, s2v5.py line 224). | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P10 | tsa [0] holding two GeneralNames, the first the signer's subject as a directoryName (the companion of P04): invalid at step 1 or 2 (round 14m probe S15-170b, s2v5.py line 170). The refused token names no policy entry: run A10 showed that without the check OpenSSL refuses it only after the entry is chosen. | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.provenance = {} | implementer 1 differs (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P11 | digestAlgorithms entry that is an OBJECT IDENTIFIER, not a SEQUENCE: invalid at step 1 or 2 (round 14m probe S15-228, s2v5.py line 228). | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P12 | digestAlgorithms entry that begins with NULL: invalid at step 1 or 2 (round 14m probe S15-230, s2v5.py line 230). | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P13 | encapContentInfo with a third element: invalid at step 1 or 2 (round 14m probe S15-236, s2v5.py line 236). | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P14 | SignerInfo without signed attributes, with unsigned attributes so it keeps six fields: invalid at step 1 or 2 (round 14m probe S15-247, s2v5.py line 247). | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P15 | SignerInfo signature algorithm written as a bare OBJECT IDENTIFIER: invalid at step 1 or 2 (round 14m probe S15-249, s2v5.py line 249). | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |

## R10-03 (10.1)
step 2: SignedData version 3, one SignerInfo with signed attributes, version matching its identifier, digest listed

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G25 | SignerInfo version 3 with a subject key identifier | @x.evidence.0.state = "established"<br>@x.existence.upper_bound = "2026-12-06T02:04:45Z" | implementer 1 agrees<br>implementer 3 agrees |
| H21 | the SignerInfo digest algorithm (SHA-256) is not listed in digestAlgorithms, which lists SHA-384 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H23 | two identical SignerInfos | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H24 | a SignerInfo without signed attributes | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H25 | ContentInfo type id-data instead of id-signedData | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H60 | no candidate signer, and unsigned attributes present but empty: invalid at step 1 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 differs (its preserved binary on a later vector, run by the author) |
| H71 | a digestAlgorithms entry with INTEGER parameters | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H72 | a digestAlgorithms entry with NULL parameters lists a SignerInfo digest written with absent ones: membership is by object identifier | @x.evidence.0.state = "established" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H80 | the same token with the policy certificate that carries the extension: established | @x.evidence.0.state = "established" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H82 | no candidate signer, and SignedData writes crls [1] before certificates [0]: invalid at step 2, before signer discovery | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H83 | no candidate signer, and a SignerInfo field after the signature that is not unsigned attributes: invalid at step 2 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H84 | no candidate signer, and the SignerInfo digest algorithm holds the SHA-256 identifier bytes as an OCTET STRING: invalid at step 2 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| TP28 | SignedData version 1 (unsigned field) instead of 3 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R10-04 (10.1)
step 2: digests SHA-2 only with absent or NULL parameters, signature RSA PKCS #1 v1.5 or ECDSA, a named hash equal to the digest. RSA-PSS and Ed25519 refused

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G06 | SignerInfo digest algorithm with a NULL parameter that has content | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H22 | the SignerInfo digest algorithm has INTEGER parameters | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H71 | a digestAlgorithms entry with INTEGER parameters | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| TP11 | ECDSA P-256 signer with SHA-256 | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| TP12 | ECDSA written as ecdsa-with-SHA384 beside a SHA-256 digest | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| TP13 | RSA written as sha512WithRSAEncryption beside a SHA-256 digest | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| TP14 | RSA-PSS signer: outside the 0.1 profile | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| TP15 | SHA-1 SignerInfo digest | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R10-05 (10.1)
step 3: no candidate certificate for the signer is TIME_EVIDENCE_TRUST_UNAVAILABLE, a failing signature is INVALID

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H56 | no candidate signer, and a message-digest attribute with two values: invalid at step 1, not trust unavailable | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H57 | no candidate signer, and accuracy millis as a non-minimal implicit INTEGER: invalid at step 1 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H58 | no candidate signer, and an ECDSA signature value with a byte after the ECDSA-Sig-Value: invalid at step 1 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H60 | no candidate signer, and unsigned attributes present but empty: invalid at step 1 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 differs (its preserved binary on a later vector, run by the author) |
| T07 | one byte of the token signature changed | @a2.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| TP20 | signer certificate not embedded, found through the policy | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| TP21 | signer certificate not embedded and not in the policy | @x.evidence.0.state = "unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |

## R10-06 (10.1)
step 4: TSTInfo version 1, a 32-byte SHA-256 imprint (else INVALID) equal to the digest (else UNBOUND), no critical extension

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| B08 | token over another artifact with a critical extension: read completely before the imprint | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| B09 | TSTInfo extension with critical FALSE encoded: DEFAULT value written | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| B14 | SHA-256 imprint of 31 bytes is not a SHA-256 value | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees |
| T02 | the same token presented for another artifact | @a1.evidence.0.state = "failed:TIME_EVIDENCE_UNBOUND"<br>@a1.existence.state = "not_established"<br>@a1.evidence.0.provenance = {} | implementer 1 agrees<br>implementer 3 agrees |
| TP06 | critical TSTInfo extension | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| TP07 | non-critical TSTInfo extension | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| TP08 | TSTInfo version 2 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R10-07 (10.1)
step 5: entry chosen by signer certificate digest and policy OID. None is TRUST_UNAVAILABLE, differing duplicates CONTEXT_CONFLICT, identical count once

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| B11 | two compromised entries whose times are written differently are identical: compromise, not conflict | @x.evidence.0.state = "unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |
| H61 | two entries for one signer and policy whose anchor lists differ only by a repeated anchor are identical | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| T01 | freetsa token, no accuracy in the token, policy assumes 60 s | @a2.existence = {"state": "established", "upper_bound": "2026-12-05T23:30:11Z", "so...<br>@a2.evidence.0.provenance.entry = 0<br>@a2.evidence.0.provenance.policy_id = "freetsa-1.2.3.4.1" | implementer 1 agrees<br>implementer 3 agrees |
| T03 | signer not accepted, its certificate embedded | @a2.evidence.0.state = "unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE"<br>@a2.existence.state = "unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |
| TP01 | RSA signer, accuracy 1 s, floor 1 s | @x.evidence.0.state = "established"<br>@x.existence.upper_bound = "2026-12-06T02:04:45Z" | implementer 1 agrees<br>implementer 3 agrees |
| TP09 | policy OID 2.48 (bytes 81 00), only 2.49.0 accepted | @x.evidence.0.state = "unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |
| TP10 | policy OID 2.48 accepted | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| TP22 | two entries for one signer and policy with different floors | @x.evidence.0.state = "unresolved:CONTEXT_CONFLICT" | implementer 1 agrees<br>implementer 3 agrees |
| TP23 | two identical entries count once | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| TP24 | embedded signer is not the policy signer | @x.evidence.0.state = "unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |
| TP29 | two entries that differ only in anchor order are identical | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R10-08 (10.1)
step 6: one path to an entry anchor valid at the exact genTime instant, fraction and both validity endpoints included, no platform store, signer validity and critical timestamping-only EKU even when it is an anchor

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H74 | genTime 04:00:00.5 is half a second after the signer certificate ends at 04:00:00: invalid at genTime, though the same whole second is valid | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H75 | genTime 04:00:00 is the last second of the signer certificate: valid | @x.evidence.0.state = "established" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H76 | genTime 03:59:59.5 is inside the signer certificate validity: valid | @x.evidence.0.state = "established" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H77 | genTime 03:00:00 is the first second of the signer certificate: valid | @x.evidence.0.state = "established" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H78 | genTime 02:59:59.5 is half a second before the signer certificate begins: invalid at genTime | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H86 | genTime 05:00:00.5 between two intermediate certificates of one name and key, one ending at 05:00:00 and one beginning at 05:00:01: no path is valid at genTime, though one is at each neighbouring second | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H87 | the same token family at 05:00:00, the last second of the first intermediate: valid through it | @x.evidence.0.state = "established" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H88 | the same token family at 05:00:01.5, inside the second intermediate: valid through it | @x.evidence.0.state = "established" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H89 | the same token family at 05:00:00.9999999995, a fraction finer than a nanosecond: still before the second intermediate begins, so no path is valid, although the upper bound rounds up to 05:00:01 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| TP01 | RSA signer, accuracy 1 s, floor 1 s | @x.evidence.0.state = "established"<br>@x.existence.upper_bound = "2026-12-06T02:04:45Z" | implementer 1 agrees<br>implementer 3 agrees |
| TP16 | extended key usage not critical | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| TP17 | self-signed timestamping signer as its own anchor | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| TP18 | self-signed anchor with serverAuth instead of timeStamping | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| TP19 | genTime before the signer certificate was valid | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| V15 T01 | the trust anchor is an intermediate CA that is not self-signed, and the token holds only the signer: valid (round 14m C15-01) | @x.evidence.0.state = "established" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T02 | the same anchor with the intermediate and the root also in the token: the path ends at the listed intermediate, valid (round 14m C15-02) | @x.evidence.0.state = "established" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T05 | the anchor that is not self-signed ends at 06:00:00 and genTime is 06:00:00, its last second: valid (round 14m C15-05) | @x.evidence.0.state = "established" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T06 | the same anchor and genTime 06:00:00.5, half a second after it ends: invalid (round 14m C15-06) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T07 | a signer issued by a CA is listed as its own trust anchor and nothing else is given: valid (round 14m C15-07) | @x.evidence.0.state = "established" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T08 | the same signer listed as its own anchor with its issuer and root in the token: valid (round 14m C15-08) | @x.evidence.0.state = "established" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T09 | a CA-issued signer listed as its own anchor ended an hour before genTime: invalid (round 14m C15-09) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T10 | a CA-issued signer listed as its own anchor begins an hour after genTime: invalid (round 14m C15-10) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T11 | a CA-issued signer listed as its own anchor has serverAuth instead of timeStamping: invalid (round 14m C15-11) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T12 | a CA-issued signer listed as its own anchor has timeStamping not marked critical: invalid (round 14m C15-12) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T13 | an anchor that is not self-signed and a signer under it with serverAuth instead of timeStamping: invalid (round 14m C15-13) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T14 | a CA-issued signer listed as its own anchor with critical timeStamping and serverAuth, so not timestamping only: invalid (round 14m C15-14) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T15 | a CA-issued signer listed as its own anchor with no extended key usage: invalid (round 14m C15-15) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T16 | a CA-issued signer listed as its own anchor ends at 06:00:00 and genTime is 06:00:00, its last second: valid (round 14m C15-16) | @x.evidence.0.state = "established" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T17 | the same signer and genTime 06:00:00.5, half a second after it ends: invalid (round 14m C15-17) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T18 | a CA-issued signer listed as its own anchor begins at 06:00:00 and genTime is 06:00:00, its first second: valid (round 14m C15-18) | @x.evidence.0.state = "established" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T19 | a CA-issued signer listed as its own anchor begins at 06:00:01 and genTime is 06:00:00.5: invalid (round 14m C15-19) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T20 | an anchor that is not self-signed and a signer under it with timeStamping not marked critical: invalid (round 14m C15-20) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 X01 | the token embeds the signer, its issuer and that issuer's root, and the entry lists only an unrelated root: embedded certificates never extend the configured trust, no path, invalid | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 X02 | an anchor that is not self-signed begins at 06:00:01 and genTime is 06:00:00.5, half a second before it: invalid | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 X03 | the signer names its issuer as UTF8String and the issuer's subject is the same name as PrintableString: RFC 5280 section 7.1 matches the two encodings, so the path to the root is valid | @x.evidence.0.state = "established" | implementer 1 differs (its code run by the author)<br>implementer 3: pending its blind run |
| V15 X04 | an anchor that is not self-signed carries an extended key usage naming only serverAuth: step 6 does not process an anchor's extensions, so this changes nothing, valid | @x.evidence.0.state = "established" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |

## R10-09 (10.1)
step 7: an entry with compromised_at gives TRUST_UNAVAILABLE, the time is never compared

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| T04 | entry marks the authority compromised, the time is not compared | @a2.evidence.0.state = "unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |

## R10-10 (10.1)
step 8: U = genTime + max(floor, accuracy). No accuracy and no absent_accuracy is TIME_ACCURACY_UNAVAILABLE

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| T01 | freetsa token, no accuracy in the token, policy assumes 60 s | @a2.existence = {"state": "established", "upper_bound": "2026-12-05T23:30:11Z", "so...<br>@a2.evidence.0.provenance.entry = 0<br>@a2.evidence.0.provenance.policy_id = "freetsa-1.2.3.4.1" | implementer 1 agrees<br>implementer 3 agrees |
| T05 | no accuracy in the token or the policy | @a2.evidence.0.state = "unresolved:TIME_ACCURACY_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |
| T06 | floor wider than the assumed accuracy | @a2.existence.upper_bound = "2026-12-05T23:31:11Z" | implementer 1 agrees<br>implementer 3 agrees |
| TP01 | RSA signer, accuracy 1 s, floor 1 s | @x.evidence.0.state = "established"<br>@x.existence.upper_bound = "2026-12-06T02:04:45Z" | implementer 1 agrees<br>implementer 3 agrees |
| TP03 | accuracy 90 s widens a 60 s floor | @x.evidence.0.state = "established"<br>@x.existence.upper_bound = "2026-12-06T02:06:14Z" | implementer 1 agrees<br>implementer 3 agrees |

## R10-11 (10.1)
step 8: accuracy domain (seconds 0 to 2^31-1, millis and micros 1 to 999, order). Empty Accuracy is zero

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H43 | accuracy millis written as a non-minimal INTEGER under its implicit tag, signed | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| TP02 | empty Accuracy sequence: zero, the floor applies | @x.evidence.0.state = "established"<br>@x.existence.upper_bound = "2026-12-06T02:04:49Z" | implementer 1 agrees<br>implementer 3 agrees |
| TP04 | accuracy millis 0 is outside the domain | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| TP05 | accuracy millis and micros: bound includes 1.5 ms | @x.evidence.0.state = "established"<br>@x.existence.upper_bound = "2026-12-06T02:04:46.0015Z" | implementer 1 agrees<br>implementer 3 agrees |
| TP34 | accuracy millis 0: refused while reading TSTInfo, no entry named | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.provenance = {} | implementer 1 agrees<br>implementer 3 agrees |

## R10-12 (10.1)
step 8: a bound beyond 9999-12-31T23:59:59.999999999Z is TIME_EVIDENCE_INVALID

No vector: tested outside the vector format: no token with a genTime near year 9999 can pass path validation with test certificates, so test_bound14.py runs twelve independently computed cases (GPT round 14h) through the reference's own genTime and step 8 functions and its range rule

## R10-13 (10.2)
policy shape: exact keys, strict base64 DER certificates, non-empty anchors, integers 0 to 2^53-1, else CONTEXT_INVALID

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H26 | the signer certificate in non-canonical base64 (padding bits set) | @x.evidence.0.state = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H27 | a trust anchor whose base64 holds one byte after the certificate | @x.evidence.0.state = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H28 | an empty policy_id | @x.evidence.0.state = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H61 | two entries for one signer and policy whose anchor lists differ only by a repeated anchor are identical | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H62 | an entry whose policy_oid is 1.40, not a valid OID because the second arc under 1 is below 40 | @x.evidence.0.state = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| TP25 | policy floor of 2^53 nanoseconds | @x.evidence.0.state = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| TP26 | policy certificate base64 with a line break | @x.evidence.0.state = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| TP27 | policy entry with no trust anchors | @x.evidence.0.state = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| TP30 | a valid entry for the signer beside an invalid entry for another signer | @x.evidence.0.state = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R10-14 (10.3)
a trusted observation bounds exactly the digest it names

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A02 | issuer key retired after the observed bound | @a1.attribution = "established"<br>@a1.existence = {"state": "established", "upper_bound": "2026-12-05T11:00:00Z", "so... | implementer 1 agrees<br>implementer 3 agrees |
| A16 | a trusted observation of another artifact bounds nothing here | @a1.attribution = "unresolved:KEY_VALIDITY_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| S01 | four linked records, all observed, all valid | @a1.integrity = "established"<br>@a2.assertions.k1.links.0.relationship_support = "established"<br>@a2.assertions.k1.links.0.recipient = "established"<br>@a2.assertions.k1.links.0.provenance = {"recipient": {"basis": "issuer"}}<br>@a4.assertions.k2.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |
| T16 | a trusted observation earlier than the token wins | @a2.existence.upper_bound = "2026-12-05T11:00:00Z"<br>@a2.existence.sources = [{"observation": 0}] | implementer 1 agrees<br>implementer 3 agrees |

## R10-15 (10.4)
existence: earliest bound with every source giving it, else the first unresolved entry, else not_established. A failed entry never fails existence

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A02 | issuer key retired after the observed bound | @a1.attribution = "established"<br>@a1.existence = {"state": "established", "upper_bound": "2026-12-05T11:00:00Z", "so... | implementer 1 agrees<br>implementer 3 agrees |
| T01 | freetsa token, no accuracy in the token, policy assumes 60 s | @a2.existence = {"state": "established", "upper_bound": "2026-12-05T23:30:11Z", "so...<br>@a2.evidence.0.provenance.entry = 0<br>@a2.evidence.0.provenance.policy_id = "freetsa-1.2.3.4.1" | implementer 1 agrees<br>implementer 3 agrees |
| T03 | signer not accepted, its certificate embedded | @a2.evidence.0.state = "unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE"<br>@a2.existence.state = "unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |
| T08 | an unsupported evidence type beside a valid token | @a2.evidence.0.state = "unresolved:UNSUPPORTED_EVIDENCE_MECHANISM"<br>@a2.existence.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| T12 | provider key retired after the token bound: attribution through time evidence | @a2.attribution = "established" | implementer 1 agrees<br>implementer 3 agrees |
| T14 | the same artifact in two documents, the token in one | @q.existence.state = "established"<br>findings.0.code = "DUPLICATE_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| T15 | one token twice: both entries are sources of the bound | @a2.existence.sources = [{"input": "a2", "index": 0}, {"input": "a2", "index": 1}] | implementer 1 agrees<br>implementer 3 agrees |
| T16 | a trusted observation earlier than the token wins | @a2.existence.upper_bound = "2026-12-05T11:00:00Z"<br>@a2.existence.sources = [{"observation": 0}] | implementer 1 agrees<br>implementer 3 agrees |

## R11-01 (11)
record content has exactly record_form (revocation_record), record_id, record_issuer, recorded_at, assertions

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S19 | record content with an extra key | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S20 | record_form other than revocation_record | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S24 | lowercase z in recorded_at | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |

## R12-01 (12.1)
assertion base: actor non-empty, basis one of five values, optional actor_role and event_ref well formed

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A18 | basis unknown | @x.assertions.r1.assertion_structure = "established"<br>@x.assertions.r1.self_attestation = "not_applicable" | implementer 1 agrees<br>implementer 3 agrees |
| P10 | basis outside the allowed values | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P11 | empty actor | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P12 | malformed event_ref | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P13 | required recipient null | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |

## R12-02 (12.2)
kind table: required fields present and not null, authority on request, declaration and report, required links

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D11 | declaration with no times and no scope | @x.assertions.d1.assertion_structure = "established"<br>@x.assertions.d1.scope_extent = "unknown"<br>@x.assertions.d1.provenance = {"scope_extent": {"derived": true}, "authority_resolution": {"sourc... | implementer 1 agrees<br>implementer 3 agrees |
| H31 | a request whose recipient is a list, otherwise valid | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| H34 | an acknowledgement whose only link is notifies_about, without the answers link it needs | @x.assertions.k1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 differs<br>implementer 3 agrees |
| P08 | request naming no authority | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P09 | declaration with a declared time and no effective time (argentum-core revoked_at mapping) | @x.assertions.d1.assertion_structure = "established"<br>@x.assertions.d1.authority_resolution = "unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| P10 | basis outside the allowed values | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P11 | empty actor | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P12 | malformed event_ref | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P13 | required recipient null | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| S25 | lowercase t in requested_at | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |

## R12-03 (12.2)
outcome values, applied_at only with applied or partially_applied

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H35 | an application report with outcome done, outside the four values | @x.assertions.ap1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P01 | refused outcome with applied_at | @x.assertions.ap1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P02 | application report pending | @x.assertions.ap1.assertion_structure = "established" | implementer 1 agrees<br>implementer 3 agrees |
| P03 | application report partially_applied | @x.assertions.ap1.assertion_structure = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R12-04 (12.2)
an unknown kind is unresolved UNSUPPORTED_ASSERTION_KIND, its links are not read and unknown_fields is omitted

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G22 | self_attestation of an unsupported kind with basis self | @x.assertions.r1.self_attestation = "unresolved:UNSUPPORTED_ASSERTION_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P06 | unsupported assertion kind: no links read, no unknown_fields | @x.assertions.z1.assertion_structure = "unresolved:UNSUPPORTED_ASSERTION_KIND"<br>@x.assertions.z1.question_relevance = "unresolved:UNSUPPORTED_ASSERTION_KIND"<br>@x.assertions.z1.links = [] | implementer 1 agrees<br>implementer 3 agrees |

## R12-05 (12.3)
scope forms, omitted scope reported as unknown with derived provenance

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D11 | declaration with no times and no scope | @x.assertions.d1.assertion_structure = "established"<br>@x.assertions.d1.scope_extent = "unknown"<br>@x.assertions.d1.provenance = {"scope_extent": {"derived": true}, "authority_resolution": {"sourc... | implementer 1 agrees<br>implementer 3 agrees |
| H36 | a request whose scope extent is everything, outside the three values | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P02 | application report pending | @x.assertions.ap1.assertion_structure = "established" | implementer 1 agrees<br>implementer 3 agrees |
| P03 | application report partially_applied | @x.assertions.ap1.assertion_structure = "established" | implementer 1 agrees<br>implementer 3 agrees |
| P04 | scope omitted is reported as derived unknown | @x.assertions.r1.scope_extent = "unknown"<br>@x.assertions.r1.provenance.scope_extent = {"derived": true} | implementer 1 agrees<br>implementer 3 agrees |

## R12-06 (12.4)
authority_instance only with authority_ref

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H33 | a request with authority_instance and action_ref but no authority_ref | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| P07 | authority_instance without authority_ref | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |

## R12-07 (12.4)
authority_resolution steps 1 to 4, including both fields against statements under the identity operation

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D08 | an instance resolved through an action statement answers a question that needs one | @q.assertions.r1.question_relevance = "established"<br>@q.assertions.r1.authority_resolution = "established" | implementer 1 agrees<br>implementer 3 agrees |
| H32 | a request whose authority_ref is a plain string, otherwise valid | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| H42 | both fields: undetermined authorities and different instances. The instances are compared only after the authorities are the same | @q.assertions.r1.authority_resolution = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| H68 | an action statement whose authority_instance is null | @q.assertions.r1.authority_resolution = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| U01 | action_ref without a statement | @q.assertions.r1.authority_resolution = "unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED"<br>@q.assertions.r1.action_authority_link = "unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| U02 | action_ref resolved by a statement | @q.assertions.r1.authority_resolution = "established"<br>@q.assertions.r1.provenance = {"authority_resolution": {"source": "statements", "statements": [0]... | implementer 1 agrees<br>implementer 3 agrees |
| U03 | both fields, no statement: written authority, action link not established | @q.assertions.r1.authority_resolution = "established"<br>@q.assertions.r1.action_authority_link = "unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED"<br>@q.assertions.r1.provenance.authority_resolution = {"source": "written", "statements": []} | implementer 1 agrees<br>implementer 3 agrees |
| U04 | both fields, the action maps to another grant | @q.assertions.r1.authority_resolution = "failed:SUBJECT_OR_AUTHORITY_MISMATCH" | implementer 1 agrees<br>implementer 3 agrees |
| U05 | both fields, the action maps to another namespace without a statement | @q.assertions.r1.authority_resolution = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| U06 | both fields, another namespace joined by same_authority | @q.assertions.r1.authority_resolution = "established"<br>@q.assertions.r1.provenance.authority_resolution = {"source": "written_and_statements", "statements": [0]} | implementer 1 agrees<br>implementer 3 agrees |

## R12-08 (12.4)
action_authority_link: established only through statements, never from authority_ref as written

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| U01 | action_ref without a statement | @q.assertions.r1.authority_resolution = "unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED"<br>@q.assertions.r1.action_authority_link = "unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| U02 | action_ref resolved by a statement | @q.assertions.r1.authority_resolution = "established"<br>@q.assertions.r1.provenance = {"authority_resolution": {"source": "statements", "statements": [0]... | implementer 1 agrees<br>implementer 3 agrees |
| U03 | both fields, no statement: written authority, action link not established | @q.assertions.r1.authority_resolution = "established"<br>@q.assertions.r1.action_authority_link = "unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED"<br>@q.assertions.r1.provenance.authority_resolution = {"source": "written", "statements": []} | implementer 1 agrees<br>implementer 3 agrees |

## R13-01 (13.1)
link forms, the same link twice, an extra key: STRUCTURE_INVALID_FOR_KIND and no links read

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H11 | one valid link and one with an unknown relation: the assertion fails and no link is read | @k.assertions.k1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND"<br>@k.assertions.k1.links = [] | implementer 1 agrees<br>implementer 3 agrees |
| H51 | a link whose relation is a list: the assertion fails and the other document is still evaluated | @k.assertions.k1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND"<br>@a1.assertions.r1.assertion_structure = "established" | implementer 1 differs<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| L24 | the same link twice | @k.assertions.k1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND"<br>@k.assertions.k1.links = [] | implementer 1 agrees<br>implementer 3 agrees |
| L25 | a link with an extra key | @k.assertions.k1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| L29 | a link to another artifact without assertion_id | @k.assertions.k1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |

## R13-02 (13.1)
relations allowed only between the kinds of the table

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H11 | one valid link and one with an unknown relation: the assertion fails and no link is read | @k.assertions.k1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND"<br>@k.assertions.k1.links = [] | implementer 1 agrees<br>implementer 3 agrees |
| H34 | an acknowledgement whose only link is notifies_about, without the answers link it needs | @x.assertions.k1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 differs<br>implementer 3 agrees |
| H48 | a relation the source kind may not use, to a target that is not presented: LINK_MISMATCH from the source alone | @k.assertions.k1.links.0.reference_resolution = "unresolved:LINK_TARGET_UNAVAILABLE"<br>@k.assertions.k1.links.1.reference_resolution = "failed:LINK_MISMATCH" | implementer 1 differs<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| L26 | an applies link from an acknowledgement | @k.assertions.k1.links.0.reference_resolution = "established"<br>@k.assertions.k1.links.1.reference_resolution = "failed:LINK_MISMATCH" | implementer 1 agrees<br>implementer 3 agrees |

## R13-03 (13.2)
reference_resolution: established, LINK_TARGET_UNAVAILABLE, LINK_MISMATCH including a self link

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D09 | an acknowledgement answering an assertion of an unsupported kind | @k.assertions.k1.links.0.reference_resolution = "failed:LINK_MISMATCH"<br>@f.assertions.r1.assertion_structure = "unresolved:UNSUPPORTED_ASSERTION_KIND"<br>@f.assertions.r1.links = [] | implementer 1 agrees<br>implementer 3 agrees |
| H48 | a relation the source kind may not use, to a target that is not presented: LINK_MISMATCH from the source alone | @k.assertions.k1.links.0.reference_resolution = "unresolved:LINK_TARGET_UNAVAILABLE"<br>@k.assertions.k1.links.1.reference_resolution = "failed:LINK_MISMATCH" | implementer 1 differs<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| L01 | link names an assertion absent from its target | @k.assertions.k1.links.0.reference_resolution = "failed:LINK_MISMATCH"<br>@k.assertions.k1.links.0.authority_match = "not_applicable"<br>@k.assertions.k1.links.0.recipient = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| L02 | link target not presented | @k.assertions.k1.links.0.reference_resolution = "unresolved:LINK_TARGET_UNAVAILABLE"<br>@k.assertions.k1.links.0.authority_match = "unresolved:LINK_TARGET_UNAVAILABLE"<br>@k.assertions.k1.links.0.relationship_support = "unresolved:LINK_TARGET_UNAVAILABLE"<br>@k.assertions.k1.links.0.recipient = "unresolved:RECIPIENT_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| L22 | sibling link inside one artifact | @b.assertions.k1.links.0.reference_resolution = "established"<br>@b.assertions.k1.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |
| L23 | a sibling link to its own assertion | @b.assertions.k1.links.0.reference_resolution = "failed:LINK_MISMATCH" | implementer 1 agrees<br>implementer 3 agrees |
| L26 | an applies link from an acknowledgement | @k.assertions.k1.links.0.reference_resolution = "established"<br>@k.assertions.k1.links.1.reference_resolution = "failed:LINK_MISMATCH" | implementer 1 agrees<br>implementer 3 agrees |
| S01 | four linked records, all observed, all valid | @a1.integrity = "established"<br>@a2.assertions.k1.links.0.relationship_support = "established"<br>@a2.assertions.k1.links.0.recipient = "established"<br>@a2.assertions.k1.links.0.provenance = {"recipient": {"basis": "issuer"}}<br>@a4.assertions.k2.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R13-04 (13.2)
attributed_link_claim from the source alone

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A07 | self basis, actor is a different party | @k.assertions.k1.self_attestation = "failed:BASIS_CONTRADICTED"<br>@k.assertions.k1.links.0.attributed_link_claim = "established"<br>@k.assertions.k1.links.0.relationship_support = "not_established"<br>@k.assertions.k1.links.0.recipient = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| I01 | content changed after signing | @a2.integrity = "failed:INVALID_SIGNATURE"<br>@a2.attribution = "not_established"<br>@a2.assertions.k1.links.0.attributed_link_claim = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| L27 | a malformed report still has its link read, and cannot support it | @x.assertions.ap1.links.0.attributed_link_claim = "not_established"<br>@x.assertions.ap1.links.0.relationship_support = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| L28 | link from a record whose key is retired and not time-bounded | @a2.assertions.k1.links.0.attributed_link_claim = "unresolved:KEY_VALIDITY_UNRESOLVED"<br>@a2.assertions.k1.links.0.relationship_support = "unresolved:KEY_VALIDITY_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |

## R13-05 (13.2)
relationship_support table, first matching row, both ends authority_resolution as inputs

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A07 | self basis, actor is a different party | @k.assertions.k1.self_attestation = "failed:BASIS_CONTRADICTED"<br>@k.assertions.k1.links.0.attributed_link_claim = "established"<br>@k.assertions.k1.links.0.relationship_support = "not_established"<br>@k.assertions.k1.links.0.recipient = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| L02 | link target not presented | @k.assertions.k1.links.0.reference_resolution = "unresolved:LINK_TARGET_UNAVAILABLE"<br>@k.assertions.k1.links.0.authority_match = "unresolved:LINK_TARGET_UNAVAILABLE"<br>@k.assertions.k1.links.0.relationship_support = "unresolved:LINK_TARGET_UNAVAILABLE"<br>@k.assertions.k1.links.0.recipient = "unresolved:RECIPIENT_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| L04 | target request without recipient | @k.assertions.k1.links.0.relationship_support = "not_established"<br>@k.assertions.k1.links.0.recipient = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| L27 | a malformed report still has its link read, and cannot support it | @x.assertions.ap1.links.0.attributed_link_claim = "not_established"<br>@x.assertions.ap1.links.0.relationship_support = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| L28 | link from a record whose key is retired and not time-bounded | @a2.assertions.k1.links.0.attributed_link_claim = "unresolved:KEY_VALIDITY_UNRESOLVED"<br>@a2.assertions.k1.links.0.relationship_support = "unresolved:KEY_VALIDITY_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| Q06 | relevance through a target with an invalid signature: the bytes are fixed by the digest | @q.integrity = "failed:INVALID_SIGNATURE"<br>@k.assertions.k1.question_relevance = "established"<br>@k.assertions.k1.links.0.relationship_support = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| S01 | four linked records, all observed, all valid | @a1.integrity = "established"<br>@a2.assertions.k1.links.0.relationship_support = "established"<br>@a2.assertions.k1.links.0.recipient = "established"<br>@a2.assertions.k1.links.0.provenance = {"recipient": {"basis": "issuer"}}<br>@a4.assertions.k2.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |
| U10 | link ends in different namespaces, no statement | @k.assertions.k1.links.0.authority_match = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED"<br>@k.assertions.k1.links.0.relationship_support = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| U14 | link ends name different grants in one namespace | @k.assertions.k1.links.0.authority_match = "failed:SUBJECT_OR_AUTHORITY_MISMATCH"<br>@k.assertions.k1.links.0.relationship_support = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| U18 | target contradicts the context, source names no authority | @k.assertions.k1.links.0.authority_match = "not_applicable"<br>@k.assertions.k1.links.0.relationship_support = "not_established"<br>@k.assertions.k1.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R13-06 (13.3)
authority_match steps 1 to 8, source before target

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G17 | a failed target is resolved from its well-formed action_ref through a statement | @q.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND"<br>@k.assertions.k1.links.0.authority_match = "established"<br>@k.assertions.k1.links.0.relationship_support = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| G18 | a failed target with a malformed instance: the instance is read as absent | @k.assertions.k1.links.0.authority_match = "established" | implementer 1 agrees<br>implementer 3 agrees |
| L01 | link names an assertion absent from its target | @k.assertions.k1.links.0.reference_resolution = "failed:LINK_MISMATCH"<br>@k.assertions.k1.links.0.authority_match = "not_applicable"<br>@k.assertions.k1.links.0.recipient = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| L02 | link target not presented | @k.assertions.k1.links.0.reference_resolution = "unresolved:LINK_TARGET_UNAVAILABLE"<br>@k.assertions.k1.links.0.authority_match = "unresolved:LINK_TARGET_UNAVAILABLE"<br>@k.assertions.k1.links.0.relationship_support = "unresolved:LINK_TARGET_UNAVAILABLE"<br>@k.assertions.k1.links.0.recipient = "unresolved:RECIPIENT_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| U10 | link ends in different namespaces, no statement | @k.assertions.k1.links.0.authority_match = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED"<br>@k.assertions.k1.links.0.relationship_support = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| U11 | equal values in two namespaces, no statement | @k.assertions.k1.links.0.authority_match = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| U12 | equal values in two namespaces, with a same_authority statement | @k.assertions.k1.links.0.authority_match = "established" | implementer 1 agrees<br>implementer 3 agrees |
| U14 | link ends name different grants in one namespace | @k.assertions.k1.links.0.authority_match = "failed:SUBJECT_OR_AUTHORITY_MISMATCH"<br>@k.assertions.k1.links.0.relationship_support = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| U15 | malformed authority statement | @k.assertions.k1.links.0.authority_match = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| U16 | instances in different namespaces, a same_authority statement does not join them | @k.assertions.k1.links.0.authority_match = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| U17 | instances joined by a same_instance statement | @k.assertions.k1.links.0.authority_match = "established" | implementer 1 agrees<br>implementer 3 agrees |
| U18 | target contradicts the context, source names no authority | @k.assertions.k1.links.0.authority_match = "not_applicable"<br>@k.assertions.k1.links.0.relationship_support = "not_established"<br>@k.assertions.k1.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |
| U19 | same grant, no instance, the question needs one | @k.assertions.k1.links.0.authority_match = "unresolved:INSTANCE_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| U20 | both ends unresolved for different reasons: the source reason | @k.assertions.k1.links.0.authority_match = "unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |

## R13-07 (13.4)
recipient table rows 1 to 10 (link, target kind, claim, basis, self_attestation, target soundness, party conflict, same party)

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A06 | actor identifier in two party records | @k.assertions.k1.self_attestation = "unresolved:CONTEXT_CONFLICT"<br>@k.assertions.k1.links.0.recipient = "unresolved:RECIPIENT_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| A07 | self basis, actor is a different party | @k.assertions.k1.self_attestation = "failed:BASIS_CONTRADICTED"<br>@k.assertions.k1.links.0.attributed_link_claim = "established"<br>@k.assertions.k1.links.0.relationship_support = "not_established"<br>@k.assertions.k1.links.0.recipient = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| L01 | link names an assertion absent from its target | @k.assertions.k1.links.0.reference_resolution = "failed:LINK_MISMATCH"<br>@k.assertions.k1.links.0.authority_match = "not_applicable"<br>@k.assertions.k1.links.0.recipient = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| L02 | link target not presented | @k.assertions.k1.links.0.reference_resolution = "unresolved:LINK_TARGET_UNAVAILABLE"<br>@k.assertions.k1.links.0.authority_match = "unresolved:LINK_TARGET_UNAVAILABLE"<br>@k.assertions.k1.links.0.relationship_support = "unresolved:LINK_TARGET_UNAVAILABLE"<br>@k.assertions.k1.links.0.recipient = "unresolved:RECIPIENT_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| L03 | acknowledgement of a declaration | @k.assertions.k1.links.0.recipient = "not_applicable"<br>@k.assertions.k1.links.0.relationship_support = "established" | implementer 1 agrees<br>implementer 3 agrees |
| L04 | target request without recipient | @k.assertions.k1.links.0.relationship_support = "not_established"<br>@k.assertions.k1.links.0.recipient = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| L05 | acknowledgement with basis observed: a report, not the recipient's own | @k.assertions.k1.links.0.recipient = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| L06 | acknowledgement with basis relayed: a report, not the recipient's own | @k.assertions.k1.links.0.recipient = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| L07 | recipient identifier in two party records | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_CONFLICT" | implementer 1 agrees<br>implementer 3 agrees |
| L22 | sibling link inside one artifact | @b.assertions.k1.links.0.reference_resolution = "established"<br>@b.assertions.k1.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |
| S01 | four linked records, all observed, all valid | @a1.integrity = "established"<br>@a2.assertions.k1.links.0.relationship_support = "established"<br>@a2.assertions.k1.links.0.recipient = "established"<br>@a2.assertions.k1.links.0.provenance = {"recipient": {"basis": "issuer"}}<br>@a4.assertions.k2.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R13-08 (13.4)
recipient by representation over the source W, rows of the issuer party, recipient party and kind acknowledgement

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D10 | a representation row disjoint from W is still named in provenance | @k.assertions.k1.links.0.recipient = "established"<br>@k.assertions.k1.links.0.provenance = {"recipient": {"basis": "representation", "rows": [0, 1]}} | implementer 1 agrees<br>implementer 3 agrees |
| L08 | representative for all time | @k.assertions.k1.links.0.recipient = "established"<br>@k.assertions.k1.links.0.provenance = {"recipient": {"basis": "representation", "rows": [0]}} | implementer 1 agrees<br>implementer 3 agrees |
| L09 | representative until after the bound | @k.assertions.k1.links.0.recipient = "established" | implementer 1 agrees<br>implementer 3 agrees |
| L10 | adjacent representation intervals together cover W | @k.assertions.k1.links.0.recipient = "established"<br>@k.assertions.k1.links.0.provenance = {"recipient": {"basis": "representation", "rows": [0, 1]}} | implementer 1 agrees<br>implementer 3 agrees |
| L11 | representative only from 2027 | @k.assertions.k1.links.0.recipient = "unresolved:RECIPIENT_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| L12 | representative ended before the bound | @k.assertions.k1.links.0.recipient = "unresolved:RECIPIENT_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| L13 | complete list without the acknowledging party | @k.assertions.k1.links.0.recipient = "failed:RECIPIENT_MISMATCH"<br>@k.assertions.k1.links.0.provenance = {"recipient": {"basis": "representation_complete", "rows": [0]}} | implementer 1 agrees<br>implementer 3 agrees |
| L14 | complete list, an authorization for another kind only | @k.assertions.k1.links.0.recipient = "failed:RECIPIENT_MISMATCH" | implementer 1 agrees<br>implementer 3 agrees |
| L15 | complete list, an authorization overlapping part of W | @k.assertions.k1.links.0.recipient = "unresolved:RECIPIENT_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| L16 | completeness covers only part of W | @k.assertions.k1.links.0.recipient = "unresolved:RECIPIENT_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| L17 | the recipient has another representative: no effect on the issuer | @k.assertions.k1.links.0.recipient = "failed:RECIPIENT_MISMATCH" | implementer 1 agrees<br>implementer 3 agrees |
| L18 | representation row naming an unknown party | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| L19 | completeness row with an unknown kind | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| L20 | a valid covering row beside an invalid one | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| L21 | the context says nothing about the acknowledging party | @k.assertions.k1.links.0.recipient = "unresolved:RECIPIENT_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |

## R13-09 (13.4)
RECIPIENT_MISMATCH only with completeness covering W and no such representation row overlapping W

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| L13 | complete list without the acknowledging party | @k.assertions.k1.links.0.recipient = "failed:RECIPIENT_MISMATCH"<br>@k.assertions.k1.links.0.provenance = {"recipient": {"basis": "representation_complete", "rows": [0]}} | implementer 1 agrees<br>implementer 3 agrees |
| L14 | complete list, an authorization for another kind only | @k.assertions.k1.links.0.recipient = "failed:RECIPIENT_MISMATCH" | implementer 1 agrees<br>implementer 3 agrees |
| L15 | complete list, an authorization overlapping part of W | @k.assertions.k1.links.0.recipient = "unresolved:RECIPIENT_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| L16 | completeness covers only part of W | @k.assertions.k1.links.0.recipient = "unresolved:RECIPIENT_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| L17 | the recipient has another representative: no effect on the issuer | @k.assertions.k1.links.0.recipient = "failed:RECIPIENT_MISMATCH" | implementer 1 agrees<br>implementer 3 agrees |
| L19 | completeness row with an unknown kind | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R13-10 (13.4)
an invalid representation or completeness list gives CONTEXT_INVALID once the representation rows are reached

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H40 | a representation row with an extra key | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H41 | a representation row whose valid_from is not a real date | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H47 | a representation row whose kinds is an empty list | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H52 | a representation row whose principal is a list | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| L18 | representation row naming an unknown party | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| L19 | completeness row with an unknown kind | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| L20 | a valid covering row beside an invalid one | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R13-11 (13.5)
relevance of an assertion naming authority: its resolution, else comparison with the question

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D05 | classes are compared whole: a reference joined into one namespace differs from another value there | @a1.assertions.r1.question_relevance = "failed:SUBJECT_OR_AUTHORITY_MISMATCH" | implementer 1 differs<br>implementer 3 agrees |
| D08 | an instance resolved through an action statement answers a question that needs one | @q.assertions.r1.question_relevance = "established"<br>@q.assertions.r1.authority_resolution = "established" | implementer 1 agrees<br>implementer 3 agrees |
| H55 | an empty verification question is present and invalid | @a1.assertions.r1.question_relevance = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| P06 | unsupported assertion kind: no links read, no unknown_fields | @x.assertions.z1.assertion_structure = "unresolved:UNSUPPORTED_ASSERTION_KIND"<br>@x.assertions.z1.question_relevance = "unresolved:UNSUPPORTED_ASSERTION_KIND"<br>@x.assertions.z1.links = [] | implementer 1 agrees<br>implementer 3 agrees |
| Q02 | the question asks another grant | @a1.assertions.r1.question_relevance = "failed:SUBJECT_OR_AUTHORITY_MISMATCH"<br>@k.assertions.k1.question_relevance = "failed:SUBJECT_OR_AUTHORITY_MISMATCH" | implementer 1 agrees<br>implementer 3 agrees |

## R13-12 (13.5)
relevance through links, over as many hops as the kinds allow, existential, unresolved before failed, link order

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| Q01 | relevance through two links | @k.assertions.k2.question_relevance = "established"<br>@k.assertions.k2.provenance.question_relevance = {"links": [0]}<br>@n.assertions.n1.question_relevance = "established" | implementer 1 agrees<br>implementer 3 agrees |
| Q02 | the question asks another grant | @a1.assertions.r1.question_relevance = "failed:SUBJECT_OR_AUTHORITY_MISMATCH"<br>@k.assertions.k1.question_relevance = "failed:SUBJECT_OR_AUTHORITY_MISMATCH" | implementer 1 agrees<br>implementer 3 agrees |
| Q03 | acknowledgement without authority, target unavailable | @k.assertions.k1.question_relevance = "unresolved:LINK_TARGET_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |
| Q05 | acknowledgement answers requests about two grants: concerns the asked one | @k.assertions.k1.question_relevance = "established"<br>@k.assertions.k1.provenance.question_relevance = {"links": [1]} | implementer 1 agrees<br>implementer 3 agrees |
| Q07 | relevance through a malformed target | @k.assertions.k1.question_relevance = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| Q08 | two unresolved links, first in related order is missing | @k.assertions.k1.question_relevance = "unresolved:LINK_TARGET_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |
| Q09 | two unresolved links, first in related order is qn | @k.assertions.k1.question_relevance = "unresolved:AUTHORITY_VIA_ACTION_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |

## R13-13 (13.5)
relevance does not require an authentic target, only a well-formed one

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| Q06 | relevance through a target with an invalid signature: the bytes are fixed by the digest | @q.integrity = "failed:INVALID_SIGNATURE"<br>@k.assertions.k1.question_relevance = "established"<br>@k.assertions.k1.links.0.relationship_support = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| Q07 | relevance through a malformed target | @k.assertions.k1.question_relevance = "not_established" | implementer 1 agrees<br>implementer 3 agrees |

## R14-01 (14)
more than 256 documents: one INPUT_LIMIT_EXCEEDED finding, empty inputs and artifacts, nothing hashed

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| M01 | more documents than the limit | findings = [{"code": "INPUT_LIMIT_EXCEEDED", "artifacts": [], "inputs": []}]<br>artifacts = {}<br>inputs = {} | implementer 1 agrees<br>implementer 3 agrees |
| M02 | exactly 256 documents are evaluated | @x000.integrity = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R14-02 (14)
a verifier that stops on a budget produces no result object, a result object is always a completed evaluation, and VERIFIER_RESOURCE_LIMIT never appears in one

No vector: a budget stop produces no result object, so no vector can show it, and the result schema does not allow VERIFIER_RESOURCE_LIMIT (section 14). The reference verifier, verifier14.py, has no processing budget, so it never reports VERIFIER_RESOURCE_LIMIT. Implementer 3 documents a DER depth budget of 128. In its round 14j update a budget stop writes VERIFIER_RESOURCE_LIMIT to its error output and produces no result object

## R3-10 (3)
stage 1: a noncharacter (U+FDD0 to U+FDEF, U+xFFFE, U+xFFFF) in any string or member name is MALFORMED_ARTIFACT, as I-JSON requires

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S30 | a noncharacter U+FFFE in a string | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |
| S32 | a noncharacter U+FDD0 in a member name | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |

## R5-07 (5.1)
an empty assertion_id is MALFORMED_ARTIFACT, because identifiers are non-empty

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| S31 | an empty assertion_id | inputs.x.structure = "failed:MALFORMED_ARTIFACT" | implementer 1 agrees<br>implementer 3 agrees |

## R7-12 (7.2)
invalid party records (shape, empty identifier, duplicate party_id) make attribution CONTEXT_INVALID, and through it every result that needs attribution

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A19 | party records with a duplicate party_id | @a1.attribution = "unresolved:CONTEXT_INVALID"<br>@a1.assertions.r1.self_attestation = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| B06 | signature fails and party records are invalid: attribution not_established | @a2.integrity = "failed:INVALID_SIGNATURE"<br>@a2.attribution = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| G19 | a party record with an empty party_id | @a1.attribution = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R7-13 (7.2)
a key binding row that is malformed makes attribution CONTEXT_INVALID for its key, or for every key when its own key is unreadable

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A20 | a key binding whose key is not hex: every attribution is affected | @a1.attribution = "unresolved:CONTEXT_INVALID"<br>@a2.attribution = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| A21 | a key binding that ends before it starts: only its key is affected | @a1.attribution = "unresolved:CONTEXT_INVALID"<br>@a2.attribution = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R7-14 (7.1)
a context missing a required field or with a wrong container type: one CONTEXT_SHAPE_INVALID finding and no other result

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| B01 | context shape invalid and more documents than the limit: only the shape finding | findings = [{"code": "CONTEXT_SHAPE_INVALID", "artifacts": [], "inputs": []}] | implementer 1 agrees<br>implementer 3 agrees |
| B05 | a verification_question that is not an object is a shape defect | findings.0.code = "CONTEXT_SHAPE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| C01 | a context without observations | findings = [{"code": "CONTEXT_SHAPE_INVALID", "artifacts": [], "inputs": []}]<br>inputs = {} | implementer 1 agrees<br>implementer 3 agrees |
| C02 | a timestamp policy whose entries is not a list | findings.0.code = "CONTEXT_SHAPE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R7-15 (7.3)
equal references are same without consulting statements, even when the statements are malformed

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| U21 | equal references with a malformed authority statement | @k.assertions.k1.links.0.authority_match = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R9-07 (9.2)
unresolved reasons in order: KEY_BINDING_UNAVAILABLE, CONTEXT_INVALID for the key, issuer in two records, ISSUER_IDENTITY_UNRESOLVED, binding conflict in W

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| A22 | no binding for the key and an unknown issuer: the binding reason comes first | @x.attribution = "unresolved:KEY_BINDING_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |
| A23 | issuer in two party records and a binding naming an absent party for its key: CONTEXT_INVALID comes first | @a2.attribution = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H49 | a party_id equal to the issuer identifier, which no record lists as an identifier: the identifier is unknown | @a1.attribution = "unresolved:ISSUER_IDENTITY_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |

## R7-16 (7.1)
the context shape is checked before anything else, the document limit included

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| B01 | context shape invalid and more documents than the limit: only the shape finding | findings = [{"code": "CONTEXT_SHAPE_INVALID", "artifacts": [], "inputs": []}] | implementer 1 agrees<br>implementer 3 agrees |

## R7-17 (7.1)
extra top-level context fields and an evaluation_time that is not a section 4 time change no result

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| B02 | evaluation_time that is not a time changes nothing | @a1.attribution = "established" | implementer 1 agrees<br>implementer 3 agrees |
| B03 | an extra top-level context field changes nothing | @a1.attribution = "established"<br>findings = [] | implementer 1 agrees<br>implementer 3 agrees |
| H53 | instance_required at the top level of the context is not a field of the binding and changes nothing | @k.assertions.k1.links.0.authority_match = "established" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |

## R7-18 (7.2)
a list row of the wrong type is a value defect of that list, read as the 7.2 table says

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| B04 | a key binding row that is a string affects every attribution | @a1.attribution = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R8-07 (8.2)
when integrity is not established, attribution is not_established, whatever the context says

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| B06 | signature fails and party records are invalid: attribution not_established | @a2.integrity = "failed:INVALID_SIGNATURE"<br>@a2.attribution = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| G23 | self_attestation: integrity failed decides before the actor equals the issuer | @x.integrity = "failed:INVALID_SIGNATURE"<br>@x.assertions.k1.self_attestation = "not_established" | implementer 1 agrees<br>implementer 3 agrees |

## R10-22 (10.2)
the timestamp policy is checked before any token is read: an invalid policy makes every rfc3161 entry that passed section 3 stage 3 CONTEXT_INVALID, tokens that are not DER included

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| B07 | invalid policy and a token that is not DER: the policy is checked first | @x.evidence.0.state = "unresolved:CONTEXT_INVALID"<br>@x.evidence.0.provenance = {} | implementer 1 agrees<br>implementer 3 agrees |
| B13 | rfc3161 entry whose proof is not hex under an invalid policy: the entry check comes first | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| D12 | an invalid timestamp policy and an artifact with no evidence | @a1.existence.state = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| D13 | an invalid policy withholds the bound, so a retired key leaves attribution open | @x.existence.state = "unresolved:CONTEXT_INVALID"<br>@x.attribution = "unresolved:KEY_VALIDITY_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |

## R10-23 (10.2)
entries are identical when compromised_at denotes the same time, compared as integer nanoseconds

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| B11 | two compromised entries whose times are written differently are identical: compromise, not conflict | @x.evidence.0.state = "unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |

## R5-08 (5.2)
canonical JSON is RFC 8785: member names sorted by UTF-16 code units, strings escaped as RFC 8785 says

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D01 | unknown fields U+E000 and U+1F600: signed over RFC 8785 order (UTF-16 code units), reported in code point order | @x.integrity = "established"<br>@x.assertions.r1.unknown_fields = ["", "😀"] | implementer 1 agrees<br>implementer 3 agrees |
| D02 | record_id with slash, <, >, &, U+001F, backspace, form feed, U+1F600, U+2028, quote and backslash: RFC 8785 escaping | @x.integrity = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R7-19 (7.3)
identity is a property of consistent classes: a statement may join values of one namespace, and a class differs from every distinct class sharing a namespace with it. Equal references are same before classes are formed. Otherwise a contradictory class gives CONTEXT_CONFLICT and a malformed statement CONTEXT_INVALID, ranked as 7.3 states

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D05 | classes are compared whole: a reference joined into one namespace differs from another value there | @a1.assertions.r1.question_relevance = "failed:SUBJECT_OR_AUTHORITY_MISMATCH" | implementer 1 differs<br>implementer 3 agrees |
| D06 | an operator statement may join two values of one namespace | @a1.assertions.r1.question_relevance = "established" | implementer 1 agrees<br>implementer 3 agrees |
| G12 | aliases joined within their namespace through a chain | @a1.assertions.r1.question_relevance = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R10-24 (10.1)
step 1: the order of the embedded certificate set and of the revocation information set is not checked. Every other SET OF, the signed and unsigned attributes included, is in DER order

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D18 | signer and root certificates embedded in one order | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| D19 | the same two certificates in the other order | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| H44 | two unsigned attributes out of DER order under their implicit SET OF tag | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees |
| H70 | two CRLs in the revocation information set in descending order: not checked, so the token stands | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |

## R10-25 (10.1)
step 6: RFC 5280 path validation with any-policy as the initial policy set, explicit policy not required by the verifier, name and policy constraints processed

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D14 | signer under an intermediate whose name constraints it meets | @x.evidence.0.state = "established" | implementer 1 differs<br>implementer 3 agrees |
| D15 | signer under an intermediate whose name constraints it breaks | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| D16 | intermediate requires an explicit policy and the signer has none | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| D17 | intermediate requires an explicit policy and the chain carries one | @x.evidence.0.state = "established" | implementer 1 differs<br>implementer 3 agrees |
| H86 | genTime 05:00:00.5 between two intermediate certificates of one name and key, one ending at 05:00:00 and one beginning at 05:00:01: no path is valid at genTime, though one is at each neighbouring second | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H87 | the same token family at 05:00:00, the last second of the first intermediate: valid through it | @x.evidence.0.state = "established" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H88 | the same token family at 05:00:01.5, inside the second intermediate: valid through it | @x.evidence.0.state = "established" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H89 | the same token family at 05:00:00.9999999995, a fraction finer than a nanosecond: still before the second intermediate begins, so no path is valid, although the upper bound rounds up to 05:00:01 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| V15 X03 | the signer names its issuer as UTF8String and the issuer's subject is the same name as PrintableString: RFC 5280 section 7.1 matches the two encodings, so the path to the root is valid | @x.evidence.0.state = "established" | implementer 1 differs (its code run by the author)<br>implementer 3: pending its blind run |
| V15 X04 | an anchor that is not self-signed carries an extended key usage naming only serverAuth: step 6 does not process an anchor's extensions, so this changes nothing, valid | @x.evidence.0.state = "established" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |

## R10-26 (10.1)
step 3: when several matching certificates verify, the signer is the one the signing certificate attribute names

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G09 | renewed certificate with the same key: the signing certificate attribute names the renewed one, the policy pins it | @x.evidence.0.state = "established" | implementer 1 differs<br>implementer 3 agrees |
| G10 | renewed certificate with the same key: the attribute names the old one, the policy pins the renewed one | @x.evidence.0.state = "unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE" | implementer 1 agrees<br>implementer 3 agrees |

## R13-14 (13.2)
a link to an assertion of an unsupported kind fails reference_resolution with LINK_MISMATCH

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D09 | an acknowledgement answering an assertion of an unsupported kind | @k.assertions.k1.links.0.reference_resolution = "failed:LINK_MISMATCH"<br>@f.assertions.r1.assertion_structure = "unresolved:UNSUPPORTED_ASSERTION_KIND"<br>@f.assertions.r1.links = [] | implementer 1 agrees<br>implementer 3 agrees |

## R13-15 (13.3)
step 8 compares the resolved instances, so an instance resolved through action statements counts

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| D08 | an instance resolved through an action statement answers a question that needs one | @q.assertions.r1.question_relevance = "established"<br>@q.assertions.r1.authority_resolution = "established" | implementer 1 agrees<br>implementer 3 agrees |
| H53 | instance_required at the top level of the context is not a field of the binding and changes nothing | @k.assertions.k1.links.0.authority_match = "established" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H54 | instance_required written as the string false: the question is invalid and instance identity is not required | @k.assertions.k1.links.0.authority_match = "established"<br>@q.assertions.r1.question_relevance = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |

## R7-20 (7.3)
per class and namespace, the references of that namespace must be connected by edges between references one statement names together, otherwise comparisons of unequal references involving the class are CONTEXT_CONFLICT

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G11 | two values of one namespace joined only through another namespace: a contradiction | @a1.assertions.r1.question_relevance = "unresolved:CONTEXT_CONFLICT" | implementer 1 differs<br>implementer 3 agrees |
| G12 | aliases joined within their namespace through a chain | @a1.assertions.r1.question_relevance = "established" | implementer 1 agrees<br>implementer 3 agrees |
| H06 | one statement naming two values of a namespace and a value of another joins them as aliases | @a1.assertions.r1.question_relevance = "established" | implementer 1 agrees<br>implementer 3 agrees |
| H07 | a ladder joins the second namespace only through the first: a contradiction in that namespace | @a1.assertions.r1.question_relevance = "unresolved:CONTEXT_CONFLICT" | implementer 1 differs<br>implementer 3 agrees |
| H39 | two action statements whose authorities sit in a contradictory class | @q.assertions.r1.authority_resolution = "unresolved:CONTEXT_CONFLICT" | implementer 1 differs<br>implementer 3 agrees |

## R7-21 (7.3)
a malformed statement of either kind makes every unequal comparison CONTEXT_INVALID, and a statement repeating one reference is well formed

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G13 | a malformed same_instance statement reaches authority comparisons too | @a1.assertions.r1.question_relevance = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| G14 | a statement naming one reference twice is well formed and joins nothing | @a1.assertions.r1.question_relevance = "unresolved:AUTHORITY_EQUIVALENCE_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees |
| H37 | an authority statement with an unknown key makes an unequal comparison CONTEXT_INVALID | @a1.assertions.r1.question_relevance = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H38 | two action statements combined while an authority statement is malformed: CONTEXT_INVALID, not a conflict | @q.assertions.r1.authority_resolution = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R7-22 (7.2)
party_id and identifiers are non-empty, and one record may list an identifier more than once

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G20 | one party record listing the same identifier twice | @a1.attribution = "established" | implementer 1 agrees<br>implementer 3 agrees |
| H50 | a party whose party_id is the string CONFLICT is an ordinary party | @a1.attribution = "established" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |

## R10-27 (10.1)
step 1: every embedded certificate, used or not, is a DER X.509 certificate

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G05 | an unused embedded certificate that is not DER (BOOLEAN 01) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R10-28 (10.1)
step 1: an ECDSA signature value is a DER ECDSA-Sig-Value with nothing after it

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G07 | ECDSA signature value with r written with an extra leading zero | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H58 | no candidate signer, and an ECDSA signature value with a byte after the ECDSA-Sig-Value: invalid at step 1 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |

## R10-29 (10.1)
step 6: a present issuerSerial in the signing certificate attribute must name the signer

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G08 | signing certificate attribute with a matching hash and a wrong issuerSerial, signed again | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H03 | signing certificate attribute naming the root first and the signer second, signed again | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H59 | a signing certificate attribute whose certs list is empty, signed: no first identifier names the signer | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 differs (its preserved binary on a later vector, run by the author) |
| H73 | a failure after the policy entry is selected keeps the provenance of that entry, even when the token structure raises while it is read (round 14h B2 item 19) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.provenance.entry = 0 | not run by implementer 1<br>implementer 3 differs (its preserved binary on a later vector, run by the author) |
| H85 | issuerSerial names the right issuer and serial and adds a dNSName: RFC 5035 5.4.1.1 allows only the directoryName, signed | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | not run by implementer 1<br>implementer 3 differs (its preserved binary on a later vector, run by the author) |

## R10-30 (10.2)
among identical policy entries, provenance names the lowest position

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G15 | identical entries count once and provenance names the lowest position | @x.evidence.0.state = "established"<br>@x.evidence.0.provenance.entry = 1 | implementer 1 agrees<br>implementer 3 agrees |

## R13-16 (8.2)
an end whose assertion_structure failed is resolved by 12.4 from its well-formed authority fields, a malformed one read as absent

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G17 | a failed target is resolved from its well-formed action_ref through a statement | @q.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND"<br>@k.assertions.k1.links.0.authority_match = "established"<br>@k.assertions.k1.links.0.relationship_support = "not_established" | implementer 1 agrees<br>implementer 3 agrees |
| G18 | a failed target with a malformed instance: the instance is read as absent | @k.assertions.k1.links.0.authority_match = "established" | implementer 1 agrees<br>implementer 3 agrees |
| H12 | a failed target with a malformed authority_ref: its instance is not read beside action_ref | @k.assertions.k1.links.0.authority_match = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R7-23 (7.1)
every context row and the verification question have exactly their listed keys, and instance_required is a boolean

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H08 | a verification question with an extra key | @a1.assertions.r1.question_relevance = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H09 | instance_required that is not a boolean | @a1.assertions.r1.question_relevance = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H10 | an observation with an extra key | @a1.existence.state = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H40 | a representation row with an extra key | @k.assertions.k1.links.0.recipient = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H54 | instance_required written as the string false: the question is invalid and instance identity is not required | @k.assertions.k1.links.0.authority_match = "established"<br>@q.assertions.r1.question_relevance = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H55 | an empty verification question is present and invalid | @a1.assertions.r1.question_relevance = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |

## R7-24 (7.3)
in one comparison CONTEXT_INVALID precedes CONTEXT_CONFLICT, and the authority and instance comparisons of one action are ranked together

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H13 | undetermined authorities and different instances for one action: the instance conflict decides | @q.assertions.r1.authority_resolution = "unresolved:CONTEXT_CONFLICT" | implementer 1 agrees<br>implementer 3 agrees |
| H38 | two action statements combined while an authority statement is malformed: CONTEXT_INVALID, not a conflict | @q.assertions.r1.authority_resolution = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H39 | two action statements whose authorities sit in a contradictory class | @q.assertions.r1.authority_resolution = "unresolved:CONTEXT_CONFLICT" | implementer 1 differs<br>implementer 3 agrees |

## R7-25 (7.1)
a party_id is not an identifier: an identifier that no record lists is unknown, even when it equals a party_id

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H49 | a party_id equal to the issuer identifier, which no record lists as an identifier: the identifier is unknown | @a1.attribution = "unresolved:ISSUER_IDENTITY_UNRESOLVED" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |

## R10-31 (10.1)
ESSCertIDv2 uses SHA-256, SHA-384 or SHA-512 with absent or NULL parameters, and omits id-sha256 without parameters, its DEFAULT value

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| G26 | ESSCertIDv2 writes id-sha256 with NULL parameters, which is not its DEFAULT value, signed again | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| H01 | ESSCertIDv2 writes its DEFAULT value, id-sha256 without parameters, signed again | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees |
| H02 | ESSCertIDv2 with SHA-1, outside the three allowed hashes, signed again | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees |

## R10-32 (10.1)
step 1: every tag number in every class is in the low-tag-number form, 0 to 30, a restriction of this profile

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H19 | an unrecognized unsigned attribute holding a tag number above 30 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees |
| H69 | an unrecognized unsigned attribute holding a context-specific tag number above 30 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 differs (its preserved binary on a later vector, run by the author) |

## R10-33 (10.1)
step 1: content-type, message-digest and signing-time (RFC 5652 section 11) and SigningCertificate and SigningCertificateV2 (RFC 5035 section 5.4) each have exactly one value, failing before any signer is sought

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H45 | a message-digest attribute with two identical values, signed | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H46 | a signing certificate attribute with two identical values, signed | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees |
| H56 | no candidate signer, and a message-digest attribute with two values: invalid at step 1, not trust unavailable | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |

## R10-34 (10.1)
step 4: a present tsa names the signer, a directoryName equal to its subject or a GeneralName equal to one of its subject alternative names, by DER bytes

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H63 | tsa names the root, not the signer: invalid at step 4 | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H64 | tsa names the signer by its subject | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H65 | tsa is a DNS name the signer certificate does not carry | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| V15 P04 | tsa [0] holding two GeneralNames, neither naming the signer: invalid at step 1 or 2 (round 14m probe S15-170, s2v5.py line 170). Without the check, the rule that tsa names the signer still refuses it before entry selection, so it names no entry either way. P10 is the case where the check decides that. | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.provenance = {} | implementer 1 differs (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P10 | tsa [0] holding two GeneralNames, the first the signer's subject as a directoryName (the companion of P04): invalid at step 1 or 2 (round 14m probe S15-170b, s2v5.py line 170). The refused token names no policy entry: run A10 showed that without the check OpenSSL refuses it only after the entry is chosen. | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.provenance = {} | implementer 1 differs (its code run by the author)<br>implementer 3: pending its blind run |

## R3-11 (3)
stage 1 at the byte boundary: bytes that are not well-formed UTF-8 (RFC 3629), or that begin with a byte order mark, are MALFORMED_ARTIFACT

No vector: vectors carry documents as text, so they cannot hold bytes that are not UTF-8 (section 16.1). test_utf8_14.py feeds eleven byte cases to the reference byte entry point, run by run_all.sh

## R3-12 (3)
the digest is computed from the same parsed value that is evaluated, so documents differing only in formatting give one artifact

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H81 | the same artifact in two documents written with different member order and whitespace: one artifact, a duplicate | findings = [{"code": "DUPLICATE_ARTIFACT", "artifacts": ["sha256:4c68a2c052b7a...<br>@p.inputs = ["p", "q"] | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |

## R3-13 (3)
producer: a producer does not rely on a verifier reading an unknown field

No vector: a producer obligation: no verifier result depends on it

## R10-35 (10.1)
step 1: a signed attribute type appears at most once in the signed attributes

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H04 | the signing certificate attribute twice in the signed attributes, signed again | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 differs<br>implementer 3 agrees |

## R10-36 (10.1)
step 3: a SignerInfo naming a subject key identifier matches only a certificate whose subjectKeyIdentifier extension holds that value, never a value computed from the key

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| H79 | SignerInfo names the key by identifier and the policy certificate for that key has no subject key identifier extension: no candidate, even though the identifier is the SHA-1 of its key | @x.evidence.0.state = "unresolved:TIME_EVIDENCE_TRUST_UNAVAILABLE" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| H80 | the same token with the policy certificate that carries the extension: established | @x.evidence.0.state = "established" | not run by implementer 1<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |

## R11-02 (11)
producer: record_id is unique among the records of one record_issuer

No vector: a producer obligation: a verifier sees one evaluation and cannot check uniqueness across a producer's records

## R16-01 (16)
process: an implementation publishes its capability limits and the checks of any adapter it uses

No vector: process evidence, not a verifier behavior: exp/s1/CAPABILITY.md for the reference, the capability document of implementer 3 in the research archive

## R16-02 (16.1)
process: expected and key results are withheld from an implementer until its first run is preserved with hashes

No vector: process evidence, not a verifier behavior: the opaque identifier maps and the hashed first return of implementer 3 in the research archive

## R10-16 (10.2)
one invalid entry or header makes the whole timestamp policy invalid: every rfc3161 entry that passed section 3 stage 3 is CONTEXT_INVALID

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| TP30 | a valid entry for the signer beside an invalid entry for another signer | @x.evidence.0.state = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R10-17 (10.1)
step 6: the trust anchor a path ends at must be valid at genTime. An expired anchor that ends no path changes nothing

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| B10 | a valid anchor ends the path beside an anchor expired at genTime | @x.evidence.0.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| TP31 | trust anchor expired at genTime, signer certificate still valid | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| V15 T03 | the anchor that is not self-signed ended an hour before genTime, the signer is valid: invalid (round 14m C15-03) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T04 | the anchor that is not self-signed begins an hour after genTime: invalid (round 14m C15-04) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T05 | the anchor that is not self-signed ends at 06:00:00 and genTime is 06:00:00, its last second: valid (round 14m C15-05) | @x.evidence.0.state = "established" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T06 | the same anchor and genTime 06:00:00.5, half a second after it ends: invalid (round 14m C15-06) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T09 | a CA-issued signer listed as its own anchor ended an hour before genTime: invalid (round 14m C15-09) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T10 | a CA-issued signer listed as its own anchor begins an hour after genTime: invalid (round 14m C15-10) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T16 | a CA-issued signer listed as its own anchor ends at 06:00:00 and genTime is 06:00:00, its last second: valid (round 14m C15-16) | @x.evidence.0.state = "established" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T17 | the same signer and genTime 06:00:00.5, half a second after it ends: invalid (round 14m C15-17) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T18 | a CA-issued signer listed as its own anchor begins at 06:00:00 and genTime is 06:00:00, its first second: valid (round 14m C15-18) | @x.evidence.0.state = "established" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T19 | a CA-issued signer listed as its own anchor begins at 06:00:01 and genTime is 06:00:00.5: invalid (round 14m C15-19) | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T21 | an anchor that is not self-signed, listed with an unrelated root that expired a day before genTime and ends no path: valid (round 14m C15-21) | @x.evidence.0.state = "established" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 T22 | an anchor that is not self-signed begins at 06:00:00 and genTime is 06:00:00, its first second: valid (round 14m C15-22) | @x.evidence.0.state = "established" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 X02 | an anchor that is not self-signed begins at 06:00:01 and genTime is 06:00:00.5, half a second before it: invalid | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |

## R10-18 (10.1)
step 6: a token without a signing certificate attribute (ESSCertID or ESSCertIDv2) is TIME_EVIDENCE_INVALID

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| TP32 | token without a signing certificate attribute | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R10-19 (10.1)
step 4 reads TSTInfo completely, genTime form, accuracy encoding and extensions included, before the imprint is compared and before entry selection, so these failures name no entry

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| B08 | token over another artifact with a critical extension: read completely before the imprint | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| B15 | TSTInfo extension with an extra field | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H16 | genTime with a +0000 offset instead of Z, signed | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H20 | a TSTInfo extension that is not a SEQUENCE, signed | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H30 | TSTInfo with its nonce after its extensions, out of the ASN.1 order, signed | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| TP33 | genTime 31 February: refused while reading TSTInfo, no entry named | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| TP34 | accuracy millis 0: refused while reading TSTInfo, no entry named | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.provenance = {} | implementer 1 agrees<br>implementer 3 agrees |
| V15 P04 | tsa [0] holding two GeneralNames, neither naming the signer: invalid at step 1 or 2 (round 14m probe S15-170, s2v5.py line 170). Without the check, the rule that tsa names the signer still refuses it before entry selection, so it names no entry either way. P10 is the case where the check decides that. | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.provenance = {} | implementer 1 differs (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P05 | TSTInfo written with outer tag [0] instead of SEQUENCE: invalid at step 1 or 2 (round 14m probe S15-140, s2v5.py line 140). The refused token names no policy entry: run A10 showed that without the check OpenSSL refuses it only after the entry is chosen. | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.provenance = {} | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P07 | messageImprint with a third element: invalid at step 1 or 2 (round 14m probe S15-146, s2v5.py line 146). The refused token names no policy entry: run A10 showed that without the check OpenSSL refuses it only after the entry is chosen. | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.provenance = {} | implementer 1 agrees (its code run by the author)<br>implementer 3: pending its blind run |
| V15 P10 | tsa [0] holding two GeneralNames, the first the signer's subject as a directoryName (the companion of P04): invalid at step 1 or 2 (round 14m probe S15-170b, s2v5.py line 170). The refused token names no policy entry: run A10 showed that without the check OpenSSL refuses it only after the entry is chosen. | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.provenance = {} | implementer 1 differs (its code run by the author)<br>implementer 3: pending its blind run |

## R10-20 (3)
stage 3: entry shape and proof encoding are checked for every entry before its type

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| B13 | rfc3161 entry whose proof is not hex under an invalid policy: the entry check comes first | @x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| G16 | an evidence entry with a null type: the entry fails, the document stands | inputs.x.structure = "established"<br>@x.evidence.0.state = "failed:TIME_EVIDENCE_INVALID"<br>@x.evidence.0.type = null | implementer 1 agrees<br>implementer 3 agrees |
| T17 | an unsupported evidence type with a proof in uppercase hex: encoding first | @a2.evidence.0.state = "failed:TIME_EVIDENCE_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R10-21 (10.3)
a malformed observation makes existence of the digest it names CONTEXT_INVALID, of every digest when its digest is unreadable

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| E01 | a malformed observation of this artifact beside a valid one | @a1.existence.state = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| E02 | a malformed observation of another artifact | @a1.existence.state = "established" | implementer 1 agrees<br>implementer 3 agrees |
| E03 | an observation whose digest is unreadable affects every artifact | @a1.existence.state = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |
| H10 | an observation with an extra key | @a1.existence.state = "unresolved:CONTEXT_INVALID" | implementer 1 agrees<br>implementer 3 agrees |

## R12-10 (12.1)
a missing kind, or one that is not a string, is failed STRUCTURE_INVALID_FOR_KIND. Only a string kind outside the five is unsupported

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| P14 | assertion without kind: kind reported as null | @x.assertions.r1.kind = null<br>@x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND"<br>@x.assertions.r1.self_attestation = "not_established"<br>@x.assertions.r1.links = [] | implementer 1 agrees<br>implementer 3 agrees |
| P17 | kind that is an object, not a string | @x.assertions.r1.kind = null<br>@x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |

## R12-11 (12.1)
actor_role may be any string, empty included

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| P16 | empty actor_role | @x.assertions.r1.assertion_structure = "established" | implementer 1 agrees<br>implementer 3 agrees |

## R12-12 (3)
a null inside an unknown field is allowed and receives no interpretation, though it is part of the signed content. A null in a field the kind defines fails assertion_structure

| vector | scenario | outcome checked | evidence |
| --- | --- | --- | --- |
| B12 | a null nested inside a defined field fails assertion_structure | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |
| H67 | a supported kind that fails its structure still reports its unknown fields | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND"<br>@x.assertions.r1.unknown_fields = ["note"] | implementer 1 agrees<br>implementer 3 agrees (its preserved binary on a later vector, run by the author) |
| P15 | a null inside an unknown field | @x.assertions.r1.assertion_structure = "established"<br>@x.assertions.r1.unknown_fields = ["note"] | implementer 1 agrees<br>implementer 3 agrees |
| P18 | a null in an optional field the kind defines | @x.assertions.r1.assertion_structure = "failed:STRUCTURE_INVALID_FOR_KIND" | implementer 1 agrees<br>implementer 3 agrees |

