# agent-authority-record/jcs-ed25519/0.1

Internal draft 10, 2026-12-06. Draft 9 plus the decisions on two round 14f reviews: an exact connectivity rule for identity classes, the X.690 baseline with a named scope for rules that need a type definition, the signing certificate attribute checked on its first identifier, closed keys for every context row, and Appendix E rows 7, 17, 18 and 30 corrected (Appendix G). Revised in rounds 14g to 14j. The fifth revision, round 14j, defines results for completed evaluations only and adds a supplementary portability suite for step 6. The sixth revision, round 14k, states that not processing a trust anchor's extensions is a choice of this binding that RFC 5280 permits, corrects the change types of Appendix E, and fixes the reference so that a path may end at a trust anchor that is not self-signed. The seventh revision, round 14l, discloses in Appendix E row 14 that authority_match is computed for an assertion whose structure failed, and makes the reference require OpenSSL's exit status as well as its message. Round 14m changes no rule. Its package counts trace entries that could not be written and reports whether a trace is complete, and adds candidate vectors and an analysis of the surviving RFC 3161 checks, both outside the corpus. The eighth revision, round 14n, changes no rule either. It adds corpus v15 (398 vectors, corpus v14 unchanged inside it), keeps the writers' trace commitments beside each trace, gives the five checks the generic handler follows a stable diagnostic identifier with direct tests, and records one more known limit of the reference (Appendix G).

## 1. Scope

This binding defines three things: the wire format of an agent authority record (sections 3 to 6 and 11 to 12), the abstract verifier context a verifier is given (section 7), and the abstract result a verifier reports (section 8). Implementations choose their own programming interfaces. The abstract models exist so that two verifiers can be compared on the same corpus vector. It covers one record form, the revocation record, through its profile.

A valid signature establishes that the corresponding key signed the record. Attribution additionally depends on the verifier's evidence about who controlled that key. Time evidence establishes an upper bound on when the signed artifact existed. Neither establishes that its claims are true, that a withdrawal was enforced, or that a message was received.

Normative in 0.1: the wire format, Ed25519 signatures, RFC 3161 time evidence signed with RSA or ECDSA, trusted observations, attribution, the revocation profile, links and question relevance. Experimental and outside 0.1 (Appendix A): OpenTimestamps evidence, inherited existence, renewal of time evidence, event correlation, further timestamp signature algorithms. Not covered: registration in logs, independent support for event times.

## 2. Terms

- **artifact**: a signed record, layers 1 and 2 below.
- **artifact digest**: SHA-256 over the canonical artifact, section 5.3.
- **document**: one presented input, which is one envelope, layer 4. A vector names each document with an input id.
- **issuer**: the party named in `record_issuer`. **actor**: the party an assertion says acted.
- **verifier context**: facts the verifier's operator supplies, which no artifact can supply or extend, section 7.
- **possible signing interval W** of an artifact: section 9.1.
- "must" and "must not" are requirements on verifiers and producers.

## 3. Reading a document

A verifier reads each document in three stages.

1. Parse the whole document under I-JSON (RFC 7493) with these restrictions: the bytes are well-formed UTF-8 (RFC 3629) with no byte order mark, no JSON number tokens, no duplicate keys, no lone surrogates, no noncharacters (U+FDD0 to U+FDEF, U+xFFFE, U+xFFFF) in strings or member names, at most 1,048,576 bytes of UTF-8, nesting at most 64 levels, counting open objects and arrays with the envelope at depth 1 (strings and other values add no level). Any failure is fatal for that document, because parsers disagree about what a malformed document contains.
2. If the envelope is an object with exactly `artifact` and `evidence`, `evidence` is a list, `artifact` is an object with exactly `protected` and `signature`, `protected` is an object, and `protected.binding` is a non-empty string other than this binding's name, the document is `unresolved` with UNSUPPORTED_BINDING and is not read further. The form of `signature` and the other protected keys are not checked first, because another binding may define them differently. Otherwise check the envelope, the artifact and the protected content against sections 4, 5 and 11, including encodings, with at most 256 assertions and 32 evidence entries. Any failure gives `structure` failed with MALFORMED_ARTIFACT for that document and never stops the evaluation of other documents. Stage 2 reads an assertion only as far as section 5.1 says (an object with a unique non-empty string assertion_id). Everything else inside an assertion, encodings included, is assertion_structure (section 12).
3. Check each evidence entry alone. An entry that is not an object with exactly `type` and `proof`, both strings, or whose proof breaks the encoding of section 4, is failed TIME_EVIDENCE_INVALID, whatever its type. Otherwise a type other than `rfc3161` is unresolved UNSUPPORTED_EVIDENCE_MECHANISM. A malformed entry, an unknown type or a failing proof affects only what that entry contributes to `existence`.

A verifier must compute every digest from the same parsed value it evaluates.

Unknown fields. The envelope, the signed artifact, the protected content and the record content have exactly the keys this binding lists, and any other key is MALFORMED_ARTIFACT. Inside an assertion, a field that its kind does not define (section 12) is unknown. An unknown field is included in the signing input and the artifact digest and is listed in the assertion's `unknown_fields` result. The verifier does not interpret its value when it evaluates the assertion's profile or anything that depends on it, including when the field carries the name of a field another kind defines or holds a null. Producers must not rely on an unknown assertion field being read.

## 4. Encodings

- **Binary values** are lowercase hex, characters `0-9a-f` only, no prefix, whitespace or trailing newline. A key is exactly 64 characters, a signature exactly 128, an evidence proof a non-empty even number of characters up to 131,072. Uppercase is refused because common decoders accept it as the same bytes, which would give two digests for one artifact. A portable JSON Schema uses exact `minLength` and `maxLength` for fixed fields, `^([0-9a-f]{2})+$` for proofs, and `"not": {"pattern": "[^0-9a-f]"}` on all of them, since Python's `$` accepts a trailing newline and Go's engine has no lookahead.
- **Times** are RFC 3339 strings in UTC: `YYYY-MM-DDTHH:MM:SS`, an optional fraction of 1 to 9 ASCII digits, uppercase `T`, final uppercase `Z`. Digits are ASCII only. Years are 0001 to 9999 in the proleptic Gregorian calendar, the date must exist, and the seconds field must be 00 to 59. Refusing a leap second is a deliberate restriction of this profile on RFC 3339. Times are compared as integer nanoseconds without rounding, never as strings. The range 0001 to 9999 exceeds a signed 64-bit count of nanoseconds since 1970, so implementations keep seconds and nanoseconds apart or use wider integers.
- **Identifiers** are opaque non-empty strings. Nothing requires a natural person's name.
- **Typed references** are `{"namespace", "value"}`, both non-empty strings and no other keys. The namespace names one identifier space including the class of thing identified, so grants, sessions and tokens do not share a namespace unless the native scheme guarantees distinct values. Within one namespace, different values name different things unless an operator statement joins them as aliases. Whether two references name the same thing is decided by section 7.3.
- **Null** never appears as the value of a field this binding defines. In the envelope, the signed artifact, the protected content and the record content (stage 2 of section 3) such a null is MALFORMED_ARTIFACT. Inside an assertion it fails assertion_structure. Inside an evidence entry it makes that entry fail stage 3 alone, with TIME_EVIDENCE_INVALID. This holds at any depth: a null nested inside a defined field's value fails too. A null anywhere inside an unknown assertion field is allowed and receives no interpretation by this profile (section 3). It is still part of the signed content, so replacing a value with null changes the digest and breaks the signature like any other change.

## 5. Layers

### 5.1 Protected content (layer 1)
`{"binding", "alg", "pub", "content"}`, exactly these keys. `binding` is `agent-authority-record/jcs-ed25519/0.1`. `alg` is `Ed25519`, and any other value under this binding is MALFORMED_ARTIFACT. `pub` is the 32-byte public key in hex. `content` follows the record form's profile and holds a non-empty `assertions` list whose members are objects with unique non-empty string `assertion_id` values.

### 5.2 Signed artifact (layer 2)
`{"protected", "signature"}`, exactly these keys. `signature` is 64 bytes in hex over the signing input: the ASCII binding name, one 0x00 byte, then the RFC 8785 canonical JSON of `protected` in UTF-8. RFC 8785 sorts member names by their UTF-16 code units, which differs from sorting by code points or UTF-8 bytes when names hold characters above U+FFFF (U+1F600 sorts before U+E000), and escapes strings as RFC 8785 section 3.2.2.2 says (U+001F as `\u001f`, backspace as `\b`, `/`, `<`, `>`, `&` and U+2028 unescaped). A general JSON serializer with sorted keys does not produce this form.

### 5.3 Artifact digest (layer 3)
The 32 raw bytes of SHA-256 over the RFC 8785 canonical JSON of the whole signed artifact, signature included. In links and results it is written `sha256:` plus 64 lowercase hex characters. Every `sha256:` reference in this binding means this digest and never a digest of content alone.

### 5.4 Evidence envelope (layer 4)
`{"artifact", "evidence"}`, exactly these keys. `evidence` is a list, possibly empty, of `{"type", "proof"}`. The signature does not cover this layer. Entries can be added, removed or replaced, each is verified alone, and the envelope says nothing about completeness. The same artifact presented in several documents is one artifact, evidence from every document that presents it counts, and the verifier reports one DUPLICATE_ARTIFACT finding naming those documents.

## 6. Signatures

A verifier accepts a signature only when all five conditions hold.

1. `pub` decodes canonically under RFC 8032 section 5.1.7.
2. `pub` is not the identity point and lies in the prime-order subgroup.
3. The signature's R decodes canonically.
4. S is less than L.
5. [S]B equals R + [k]pub as group elements, checked without the cofactor, with k computed over the R and pub bytes as written.

Condition 1 or 2 failing gives `integrity` failed with INVALID_VERIFICATION_KEY. Conditions 3 to 5 failing give INVALID_SIGNATURE. Common libraries differ on these edge cases, so conformance is shown through vectors, not by naming a library (section 16).

## 7. Verifier context

The operator configures the context. A presented document can never supply or extend it. Every result names the context and the timestamp policy it was computed under.

### 7.1 Shape
The abstract context is one JSON object. Fields not marked optional are required. A context missing a required field, or with a field of the wrong container type (an object where the table says object, a list where it says list, a string context_id and evaluation_time, a timestamp policy with string policy_id and version and a list of entries), is outside this binding: the verifier reports one finding CONTEXT_SHAPE_INVALID (proposed), null context_id and timestamp_policy, empty inputs and artifacts, and evaluates nothing. The shape is checked before anything else, the document limit of section 14 included, so this is then the only finding. A present verification_question that is not an object is a shape defect. Every other defect is a value defect, handled by section 7.2. That includes a row inside a list that has the wrong type. A top-level field this table does not define is ignored. evaluation_time is carried in the context for the operator and read by no rule of 0.1, so a value that is not a section 4 time changes no result. The context is an abstract object, so the character rules of section 3 stage 1 apply to documents, not to it. party_id and identifiers are non-empty strings. A party_id names a record and is not an identifier: an identifier that no record lists is unknown, even when it equals a party_id. One record may list an identifier more than once, which changes nothing. Every row of every list, the timestamp policy and its entries, and the verification question have exactly the keys their tables list, optional ones aside. Another key, or instance_required that is not a boolean, is a value defect of that row or question (7.2). context_id may be any string, the empty one included. Lists may be empty. Times follow section 4. References follow section 4. Integers are 0 to 2^53-1, so that every JSON reader keeps them exact. An interval is the pair `valid_from`, `valid_until`, each a time or null, which includes its start and excludes its end. null means explicitly unbounded on that side.

| field | shape | meaning |
| --- | --- | --- |
| context_id | string | names this context in results |
| evaluation_time | time | when the policy is applied. Never evidence that anything existed |
| verification_question | object, optional | `{authority_ref, authority_instance (optional), instance_required (boolean, default false)}`. A question with instance_required must name an instance |
| party_records | list of `{party_id, identifiers}` | identifiers in different records name different parties. An identifier in no record is unknown |
| key_bindings | list of `{key, party, valid_from, valid_until}` | key in hex, party a party_id, over the interval |
| observations | list of `{artifact_digest, observed_at}` | trusted observations that the verifier held those exact bytes by that time |
| representation | list of `{representative, principal, kinds, valid_from, valid_until}` | proposed shape. The representative party may issue assertions of the listed kinds on the principal party's behalf over the interval |
| representation_complete | list of `{principal, kinds, valid_from, valid_until}` | proposed shape. Over the interval, the representation list is complete for that principal and those kinds |
| authority_statements | list of `{"same_authority": [refs]}` or `{"same_instance": [refs]}` | each list of two or more references names one authority, or one authority instance |
| action_authority_statements | list of `{action_ref, authority_ref, authority_instance (optional)}` | proposed. The authority an action was taken under |
| timestamp_policy | `{policy_id, version, entries}` | section 10.2 |

0.1 has no algorithm or correlation policy. The binding fixes its algorithms (sections 6 and 10.1), and correlation is experimental (Appendix A.4). Proposed narrowing.

### 7.2 Validation
The context is validated before use. A context that breaks its own rules is CONTEXT_INVALID: a key binding, representation row or representation_complete row naming a party absent from the party records, a malformed reference, statement or interval, an interval whose end is not after its start, a representation or representation_complete row whose kinds is not a non-empty list of the five kinds of section 12.2, a question that needs an instance without naming one, a timestamp entry that breaks section 10.2. A context that contradicts itself on a fact a result needs is CONTEXT_CONFLICT: one identifier in two party records, two bindings of one key to distinct parties over overlapping intervals, action statements for one action whose authorities or instances are different under section 7.3, timestamp entries for one signer and policy with different settings. Both are `unresolved` and affect only results that depend on the defective facts, as this table says. When the context says nothing about a question, the result is `unresolved`, never `failed`.

| defective fact | results it makes CONTEXT_INVALID |
| --- | --- |
| party_records (a record without exactly party_id and identifiers, an empty identifier, a repeated party_id) | every attribution, and through it what depends on attribution |
| a key binding row (malformed key, party absent from the records, bad time, end not after start) | attribution of artifacts signed with that row's key. A row that is not an object, or whose key is not 64 lowercase hex characters, affects every attribution, because it could be a row for any key |
| an observation (malformed digest or time) | existence of the digest it names, because it might be the earliest bound. An unreadable digest affects every existence |
| representation or representation_complete (same rules for both lists) | recipient, from the row of section 13.4 that reads them |
| authority_statements | every comparison of two references that are not equal (7.3) |
| action_authority_statements | authority_resolution and action_authority_link of every assertion with action_ref |
| verification_question | question_relevance of every assertion |
| timestamp policy (header or any entry) | every rfc3161 evidence entry, checked before any token is read (10.2) |

A party record or timestamp policy entry that is not an object makes party_records or the policy invalid as the rows above say. The table lists everything a value defect reaches. In particular, an existence result that is CONTEXT_INVALID gives no bound, so the signing interval of 9.1 is computed without it and attribution is not affected through it. The integrity gate of 8.2 applies first: an artifact whose integrity is not established has attribution not_established whatever the context says.

Action statements for one action combine as section 7.3 says: every pair of their authorities and every pair of the instances they state is compared, the comparisons are ranked together in the order 7.3 gives, a pair that is different makes the combination CONTEXT_CONFLICT, and AUTHORITY_EQUIVALENCE_UNRESOLVED (proposed) is the result when an undetermined pair is the highest. Otherwise they combine, and a statement without an instance does not contradict one with an instance.

### 7.3 Reference identity
One operation decides whether two typed references name the same thing, wherever this binding compares references: combining action statements (7.2), checking an authority_ref against its action's statements (12.4), authority_match (13.3) and question_relevance (13.5). It has three ordinary outcomes, same, different and undetermined, defined below, and two context error outcomes, CONTEXT_CONFLICT for a contradictory class and CONTEXT_INVALID for a malformed statement, whose conditions and precedence follow the table.
Statements of the right kind (same_authority for authorities, same_instance for instances) join references into classes, transitively. A reference no statement names is a class of its own. Identity is decided between the two classes, never between the two literal references alone, so the outcome does not depend on which member of a class a record happens to carry.
- **same**: the references are equal, or they are in one consistent class.
- **different**: their classes are distinct and both contain a reference in one namespace. Within one namespace, different values name different things unless a statement joins them (section 4), so a value the statements did not join to the other class names something else. A statement may join two values of one namespace, for a native scheme with aliases, and that only merges the classes.
- **undetermined**: their classes are distinct and share no namespace, because two systems may name one authority differently.

| class of x | class of y | outcome |
| --- | --- | --- |
| {a:1} | {a:1} | same |
| {a:1} | {a:2} | different |
| {a:1} | {b:1} | undetermined, equal values in different namespaces |
| {a:1, b:7} | {b:9} | different, both classes hold a value in b |
| {a:1, b:7} | {c:9} | undetermined |
| {a:1, a:2}, x = a:1 | the same class, y = a:2 | same, one class |

Once literal equality and the validity of the statements have been decided, an implementation may represent a consistent class by any of its members internally, and its choice must not change any result. Provenance never names a chosen representative. For a contradictory class there is no representative: equal references are still same, because equality is decided before classes, and every other comparison is CONTEXT_CONFLICT.

Consistency of a class. For each namespace with more than one reference in a class, take those references as the nodes of a graph, and join two of them by an edge when one statement names both, whatever else that statement names. The class is consistent when, for every such namespace, the graph is connected. Otherwise it is contradictory. So `[a:1, a:2, b:7]` makes a consistent class, while `[a:1, b:7]` and `[a:2, b:7]` together make a contradictory one, because a:1 and a:2 are joined only through b:7. Every namespace of the class is checked: `[a:1, a:2]`, `[a:1, b:1]` and `[a:2, b:2]` leave b:1 and b:2 joined only through a, which is contradictory too. An alias inside a namespace is a claim about that namespace, and joining through another system is how an operator's mistake looks. Every comparison of unequal references involving a contradictory class is unresolved CONTEXT_CONFLICT. A contradictory class affects only comparisons in which one of the two references belongs to it, so c:1 against c:2 stays different when another class is contradictory. That result says the statements break the namespace assumption of section 4. It does not establish that the native identifiers name different authorities.

Identity results are relative to the namespaces and statements the operator configured. different does not establish that two native identifiers name different authorities apart from those assumptions. An operator who leaves out an alias the native scheme has gets different where the scheme would say same, as with any missing fact in the context. Adding statements may change a result, which is a change of context.

Authority and instance equivalence are separate. A same_authority statement never makes two instances the same. Equal references are same without consulting any statement. A malformed statement of either kind makes every other comparison `unresolved` with CONTEXT_INVALID, because a statement whose shape is broken could have been of either kind and could have joined them. A statement that names one reference more than once is well formed, and the repetition joins nothing. In one comparison, CONTEXT_INVALID takes precedence over CONTEXT_CONFLICT. When combining action statements, the comparisons of authorities and of instances are ranked together, in this order: CONTEXT_INVALID, then CONTEXT_CONFLICT, then different (which makes the combination CONTEXT_CONFLICT), then undetermined. So an undetermined pair of authorities with a different pair of instances is CONTEXT_CONFLICT. In results, same is `established`, different is `failed` with SUBJECT_OR_AUTHORITY_MISMATCH and undetermined is `unresolved` with AUTHORITY_EQUIVALENCE_UNRESOLVED.

## 8. Results

### 8.1 States
| state | meaning |
| --- | --- |
| established | supported under the declared policy and context |
| not_established | the presented evidence is not enough to support it |
| failed | a presented proof or an applicable check failed |
| unresolved | evaluation could not finish because a dependency, a supported mechanism or a needed fact was unavailable |
| not_applicable | the question does not apply |

Every property result is a string, `state` or `state:REASON`. The other members of the result object (positions, booleans, nulls, lists and provenance) have the shapes of section 8.3. `failed` and `unresolved` always carry a reason from Appendix D. A result that is unresolved because a result it depends on is unresolved carries that result's reason unless the rule names another. `established`, `not_established` and `not_applicable` carry no reason. Explanations of how a result was reached are provenance, kept apart from the state (8.3).

### 8.2 Properties
| property | applies to | question |
| --- | --- | --- |
| structure | document | does it pass stages 1 and 2 of section 3 |
| assertion_structure | assertion | does it meet its profile's rules for its kind and outcome |
| integrity | artifact | does the signature pass section 6 |
| attribution | artifact | does the context bind the key to the issuer over every possible signing time, section 9 |
| self_attestation | assertion | when the issuer claims to be the actor, is the actor the attributed issuer, section 9.3 |
| existence | artifact | did the artifact exist by a time shown by independent evidence, section 10 |
| authority_resolution | assertion | which authority the assertion names, section 12.4 |
| action_authority_link | assertion | whether its action is shown to have been taken under an authority, section 12.4 |
| question_relevance | assertion | does it concern the verification question's authority, section 13.5 |
| registration, event_time | artifact, assertion | no mechanism in 0.1, so never established |

Link results are in section 13.

`structure` gates every other property. `integrity` gates `attribution`: when integrity is not established, attribution is not_established. Attribution gates `self_attestation`. A failed `assertion_structure` prevents that assertion from establishing relationship_support or recipient on any link from or to it, and leaves `integrity`, `attribution` and the other assertions alone. The state and reason of those link results come from the ordered rules of sections 13.2 and 13.4. authority_match still compares what the two ends name: an end whose assertion_structure failed is resolved by section 12.4 like any other, from its well-formed authority fields. A malformed authority field is read as absent, and so is an authority_instance whose authority_ref is absent or malformed. This resolution is internal to authority_match. It is not reported as that assertion's authority_resolution, which 8.4 omits for a failed assertion. `existence` depends only on `structure`, because time evidence commits to the artifact digest whether or not the signature is valid. An unknown assertion kind is `unresolved` with UNSUPPORTED_ASSERTION_KIND. Output names the basis field `claimed_basis`, so that a reported basis is never read as checked.

### 8.3 Result object
The abstract result is one JSON object:

```
{ "binding": "agent-authority-record/jcs-ed25519/0.1",
  "context_id": ..., "timestamp_policy": { "policy_id", "version" },
  "inputs": { "<input id>": { "structure", "artifact": "sha256:<digest>" } },
  "artifacts": { "sha256:<digest>": {
      "inputs": [ "<input id>", ... ], "integrity", "attribution",
      "existence": { "state", "upper_bound", "sources": [ ... ] },
      "evidence": [ { "input", "index", "type", "state", "provenance" } ],
      "assertions": { "<assertion_id>": {
          "kind", "assertion_structure", "claimed_basis", "self_attestation", "scope_extent",
          "authority_resolution", "action_authority_link", "question_relevance", "unknown_fields", "provenance",
          "links": [ { "relation", "target", "assertion_id", "reference_resolution", "attributed_link_claim",
                       "authority_match", "relationship_support", "recipient", "provenance" } ] } } } },
  "findings": [ { "code", "artifacts", "inputs" } ] }
```

Documents are keyed by input id, which the vector assigns, whatever their structure. Artifacts are keyed by digest and list the inputs that presented them. An evidence entry is identified by the input that carried it and its position in that input's evidence list, so the same artifact in several documents keeps every entry distinct. `links` follows the order of the assertion's `related` list. `upper_bound` is written in minimal form: no fraction when it is zero, and no trailing zeros in a fraction.

`provenance` names what a result was computed from. On assertions and links it is an object keyed by property name, `{}` when nothing is named. Positions are zero-based integers into the named list. Each value has exactly this shape:

| property | provenance value | when |
| --- | --- | --- |
| scope_extent | `{"derived": true}` | scope was omitted |
| authority_resolution | `{"source": "written" or "statements" or "written_and_statements", "statements": [positions in action_authority_statements]}` | the result is established |
| action_authority_link | `{"statements": [positions]}` | the result is established |
| question_relevance | `{"links": [positions in this assertion's links]}` | established through links |
| recipient (on a link) | `{"basis": "issuer"}`, or `{"basis": "representation" or "representation_complete", "rows": [positions]}` | established, or failed RECIPIENT_MISMATCH |

`statements` lists every action statement for the action, in list order, and is `[]` when source is written. `rows` lists every row with the matching representative, principal and kind, in list order, whether or not a smaller set would have sufficed. For representation_complete, whose rows have no representative, it lists every row with the matching principal and kind. `links` lists every link whose contribution is established. authority_statements used by the identity operation are not named, because the context_id identifies them.

An evidence entry's `provenance` is one flat object: `{"policy_id", "version", "entry", "signer_certificate_sha256", "policy_oid"}` when a policy entry was selected (entry is its position, signer_certificate_sha256 is 64 lowercase hex characters), otherwise `{}`. An existence source is `{"input": id, "index": position}` for an evidence entry or `{"observation": position}` for a context observation. A finding is `{"code", "artifacts": [digests], "inputs": [input ids]}`, with empty lists where nothing applies. `kind` and `claimed_basis` repeat the assertion's values when they are strings, otherwise null.

### 8.4 Present, null, empty, omitted
Every key of section 8.3 is present unless this table says it may be omitted. Values are never null except where the table says so.

| key | rule |
| --- | --- |
| binding, context_id, timestamp_policy, inputs, artifacts, findings | always present. timestamp_policy is `{policy_id, version}` of the context's policy. context_id and timestamp_policy are null only with the CONTEXT_SHAPE_INVALID finding (7.1). inputs and artifacts are `{}` and findings `[]` when empty |
| inputs[*].structure | always present |
| inputs[*].artifact | present when structure is established, otherwise omitted |
| artifacts[*]: inputs, integrity, attribution, existence, evidence, assertions | always present. evidence is `[]` when the artifact has no entries |
| existence: state, upper_bound, sources | always present. upper_bound is null and sources `[]` unless state is established |
| evidence[*]: input, index, type, state, provenance | always present. type is null when the entry has no string type. provenance is `{}` when no policy entry was selected |
| assertion: kind, claimed_basis | always present, null when not a string |
| assertion: assertion_structure, self_attestation, links, provenance | always present. links is `[]` when the `related` list is absent or malformed or the kind is unsupported. provenance is `{}` when nothing is named |
| scope_extent | present when assertion_structure is established and the kind defines scope |
| authority_resolution | present when assertion_structure is established and the assertion has authority_ref or action_ref |
| action_authority_link | present when assertion_structure is established and the assertion has action_ref |
| question_relevance | present when the context has a verification question and assertion_structure is not failed |
| unknown_fields | present when the kind is supported and the assertion has at least one field its kind does not define |
| link: relation, assertion_id, reference_resolution, attributed_link_claim, authority_match, relationship_support, provenance | always present. provenance is `{}` when nothing is named |
| link: target | present when the link names another artifact |
| link: recipient | present when the relation is `answers` |

`not_applicable` is reported for self_attestation when the basis is not exactly `self`, for authority_match under section 13.3, and for recipient when the target kind has no recipient field.

### 8.5 Comparing results
Two verifiers agree on a vector when their results have the same keys (section 8.4) and the same values, with collections compared as this table says. Result strings, positions and digests compare as exact strings or integers. upper_bound values compare as times in integer nanoseconds. The result object contains no free text.

| collection | comparison |
| --- | --- |
| members of any object | order independent |
| links | ordered, in `related` order |
| evidence | ordered by input id, then position |
| artifacts[*].inputs, unknown_fields | ordered, sorted |
| existence.sources, findings | sets of unique members |
| statements, rows and links inside provenance | ordered, ascending positions |
| artifacts and inputs inside a finding | ordered, sorted |

Input ids, field names and digests sort by Unicode code point. Comparison assumes both results are well formed under section 8.3, which is checked on each result alone: lists in the order this table names, positions ascending, upper_bound in minimal form. A result that is not well formed does not agree with any result, and comparison never repairs its order. A set with a repeated member is not well formed, because a repeated source or finding misstates what was found.

## 9. Attribution

### 9.1 Possible signing interval
W = (-∞, U]. U is the earliest of the artifact's established existence bounds (section 10) and trusted observations of its digest. Times written inside the artifact are the issuer's claims and are never used. 0.1 has no mechanism for a lower end. With no established existence bound, the possible signing interval covers the entire time line. Attribution can be established only when the issuer's combined accepted key binding intervals cover that entire interval and no distinct party's accepted binding overlaps it.

### 9.2 Rule
Resolve the issuer to a party through the party records first. Then combine the issuer's key binding intervals, and separately those of known distinct parties.
- established: the issuer's combined intervals cover W and no distinct party's binding overlaps it.
- failed, ATTRIBUTION_FAILED: distinct parties' combined intervals cover W and no issuer binding overlaps it.
- unresolved otherwise.

Evaluation order, first matching: party records invalid (CONTEXT_INVALID), a key binding row with an unreadable key (CONTEXT_INVALID), no binding row for the key, valid or not (KEY_BINDING_UNAVAILABLE), a binding row for the key that is invalid (CONTEXT_INVALID), the issuer identifier in two party records (CONTEXT_CONFLICT), the issuer identifier in no record (ISSUER_IDENTITY_UNRESOLVED), bindings of the key to two distinct parties overlapping inside W (CONTEXT_CONFLICT), established, failed, KEY_VALIDITY_UNRESOLVED.

Consequences. An explicitly unbounded binding needs no time evidence. A binding with `valid_until` needs U strictly before it. A finite `valid_from` alone cannot cover the unbounded past. After a compromise, `valid_until` must be the earliest time from which the key is no longer accepted, which accounts for when compromise is suspected to have begun (the RFC 5280 invalidity date), not when it was discovered.

The same interval model decides representation in section 13.4, over the acknowledging artifact's W.

Example. An organization's key binding starts on 2026-03-01 with no end, and its record carries a token with genTime 2026-06-01. W is everything up to 2026-06-01 plus the accuracy. The token shows the record existed by then, not that it was signed after 2026-03-01, and 0.1 has no evidence of a lower end. The binding does not cover W, so attribution is unresolved KEY_VALIDITY_UNRESOLVED even though the token falls inside the binding. A certificate check that only asks whether the signing time was inside the validity period would accept it, because it trusts a signing time this binding does not have. An operator who accepts the key for all earlier time states valid_from null.

Attribution is not authorization. A valid signature from an organization does not show standing to withdraw the authority.

### 9.3 self_attestation
When the basis is not exactly `self` (including missing or not a string), self_attestation is not_applicable. For basis `self`, first matching row:
1. assertion_structure failed: not_established. assertion_structure unresolved: that result.
2. attribution failed or not_established: not_established. attribution unresolved: that result.
3. the actor equals the issuer identifier: established.
4. the actor's or the issuer's identifier is in two party records: unresolved CONTEXT_CONFLICT.
5. both are in the party records: established when they are the same party, failed BASIS_CONTRADICTED when different.
6. otherwise: unresolved ACTOR_IDENTITY_UNRESOLVED.


## 10. Time evidence and existence

Normative evidence in 0.1 is RFC 3161 tokens (type `rfc3161`) and trusted observations from the context. Any other type, in an entry that passed the entry check of section 3 stage 3, is `unresolved` with UNSUPPORTED_EVIDENCE_MECHANISM, including `opentimestamps`, which is experimental (Appendix A.2).

### 10.1 RFC 3161
A verifier must validate a TimeStampToken according to RFC 3161 as updated by RFC 5816, including the applicable CMS (RFC 5652) and certificate path validation (RFC 5280) requirements. This section adds restrictions, trust assumptions and result mappings for this binding. The proof is the bare TimeStampToken, so checks that need the request or the TimeStampResp (nonce, request matching, PKIStatus) cannot be made and are not required. Steps run in order and the first failing step decides.

0. **Policy.** The timestamp policy is checked first (10.2). An invalid policy gives unresolved CONTEXT_INVALID with no entry named, and no step below runs. This result makes no determination about the token's validity: the operator corrects the policy, and the token is evaluated again. This section starts only for an entry that passed the entry check of section 3 stage 3, so an rfc3161 entry whose proof is not lowercase hex stays TIME_EVIDENCE_INVALID under any policy.
1. **Encoding.** The token is exactly one ContentInfo, with nothing after it, and DER as X.690 (02/2021) sections 10 and 11 define it applies to the whole of it, TSTInfo as RFC 3161 requires and the signed attributes as RFC 5652 requires included, with two exceptions: the order of the certificate set and the order of the revocation information set (crls) are not checked, because both are outside the signature and signers commonly write them in chain order. Any failure is TIME_EVIDENCE_INVALID. Some DER rules can be checked only by a verifier that knows the type of a value, so their scope is stated here, and two verifiers agree on which tokens are well formed:
   - Everywhere in the token, for every tag class: tag numbers in the low-tag-number form, 0 to 30 (a restriction of this profile, since no type it reads uses a larger one, while X.690 permits larger numbers), and definite lengths in minimal form. For every value with a universal tag, the further rules that need no type definition: primitive encoding of string types, minimal integers, booleans 00 or FF, NULL with no content, valid object identifiers including multi-byte first subidentifiers, BIT STRING unused bits from 0 to 7 and set to zero, UTCTime and GeneralizedTime in their DER forms (Z, seconds present, no trailing zeros in a fraction) and denoting a real calendar time (UTCTime years 50 to 99 are 1950 to 1999, RFC 5280 section 4.1.2.5.1), and the elements of a universal SET in ascending order of their encodings. A universal SET is read as a SET OF, a restriction of this profile, since no type it reads uses SET.
   - The rules that need a type definition (omitting a DEFAULT value, named bit lists), for the types this profile reads: TSTInfo and its Accuracy and extensions, the signed attributes and the signing certificate attribute (ESSCertIDv2.hashAlgorithm is omitted when it is id-sha256 without parameters, its DEFAULT value, while id-sha256 with NULL parameters is a different value and stays), and each embedded certificate, which must be a DER X.509 certificate (RFC 5280 section 4.1) whether or not a path uses it. The contents of an extension value are decoded only where path validation processes that extension. An implicitly tagged field of a type this profile reads gets the rules of its underlying type: the signed and unsigned attributes ([0] and [1] IMPLICIT SET OF) are in SET OF order, a version 3 signer identifier ([0] IMPLICIT OCTET STRING) is primitive, and accuracy millis and micros ([0] and [1] IMPLICIT INTEGER) are minimal integers. Inside a certificate the re-encoding rule covers its implicit fields. For values of types this profile does not read, such as an unrecognized attribute, only the rules of the first item apply, so a passing token does not show that those values are in their type-dependent DER form.
   - In the signed attributes, an attribute type appears at most once. RFC 5035 forbids repeating the signing certificate attribute and RFC 5652 section 11 the content-type, message-digest and signing-time attributes, and this profile extends the rule to every type, because a second copy of an attribute could carry a value one verifier reads and another ignores. The content-type, message-digest and signing-time attributes each have exactly one value (RFC 5652 section 11), and so do the signing certificate attributes, SigningCertificate and SigningCertificateV2 (RFC 5035 sections 5.4.2 and 5.4.1). These counts are inherited. That a wrong count fails at this step, before any signer is sought, is this profile's decision. Unsigned attributes, when present, are not empty (RFC 5652 section 5.3). An ECDSA signature value is a DER ECDSA-Sig-Value with nothing after it. A token refused at this step names no policy entry in its provenance, because no entry is chosen before step 5. The allowed ESSCertIDv2 hashes and the first identifier are checked at step 6, after the entry is chosen.

   Strict DER on the parts CMS lets be BER is a restriction of this profile, and the two order exceptions relax the "DER TimeStampToken" #271 posted. The profile therefore accepts the encodings this step describes, which is narrower than every valid RFC 3161 token. Its interoperability evidence covers the authorities and certificate configurations in the corpus.

2. **Structure and algorithms.** ContentInfo id-signedData, SignedData version 3, encapContentInfo of type id-ct-TSTInfo with the content present, exactly one SignerInfo with signed attributes, SignerInfo version 1 with issuerAndSerialNumber or 3 with subjectKeyIdentifier, the SignerInfo digest algorithm listed in digestAlgorithms, membership decided by object identifier alone, and absent or NULL parameters for the SignerInfo digest algorithm and every SHA-2 entry (RFC 5754 section 2). As a restriction of this binding beyond RFC 5754, every other digestAlgorithms entry must also have absent or NULL parameters. Digest algorithm SHA-256, SHA-384 or SHA-512, with absent or NULL parameters (RFC 5754 section 2). Signature algorithm rsaEncryption (PKCS #1 v1.5 with the digest algorithm), sha256, sha384 or sha512WithRSAEncryption, or ecdsa-with-SHA256, SHA384 or SHA512, and a signature algorithm that names a hash must name the digest algorithm's hash. RSA parameters absent or NULL, ECDSA parameters absent. Anything else is TIME_EVIDENCE_INVALID. The signature algorithm field is not covered by the signature, so it is validated, never trusted. RSA-PSS and Ed25519 are outside 0.1 (Appendix A.5, proposed narrowing).
3. **Signer.** Find the certificates whose identifier matches the SignerInfo among the certificates embedded in the token and the signer certificates of the policy entries. A version 3 identifier matches a certificate whose SubjectKeyIdentifier extension holds the same octets, and a certificate without that extension never matches. A key identifier is never computed from the key. None matching gives unresolved TIME_EVIDENCE_TRUST_UNAVAILABLE. The signer is the matching certificate whose key verifies the CMS signature, including the content-type and message-digest attributes. If none verifies, TIME_EVIDENCE_INVALID. If several verify, as when a renewed certificate keeps the key and its key identifier, the signer is the one whose hash equals the certHash of the first certificate identifier of the signing certificate attribute (ESSCertIDv2 when present, otherwise ESSCertID), and if it names none of them, TIME_EVIDENCE_INVALID. This choice compares certHash alone. issuerSerial is checked in step 6. A certificate the verifier supplies is only a candidate for finding the signer.
4. **TSTInfo.** Once the signer is found and the CMS signature verifies, the verifier evaluates every TSTInfo requirement of this profile, extensions included, before comparing the imprint and before choosing a policy entry. A TSTInfo that fails these requirements supplies no accepted time evidence whatever artifact its imprint names, so it is TIME_EVIDENCE_INVALID, names no entry, and is never reported as UNBOUND. Reading checks, all TIME_EVIDENCE_INVALID: version 1, a tsa field, when present, that names the signer (RFC 3161 section 2.4.2), decided by DER bytes as a restriction of this profile: a directoryName equal to the signer certificate's subject, or another GeneralName equal to one in its subject alternative names, genTime with the form and calendar rules of step 8, an accuracy field when present with the encoding and domain of step 8 (its absence is settled at step 8 against the chosen entry), and every extension a sequence of an object identifier, an optional critical flag and an octet string, none of them critical, since 0.1 recognizes none. The octet string's content is not read. Then messageImprint must use SHA-256 with absent or NULL parameters and a hashedMessage of exactly 32 bytes, else TIME_EVIDENCE_INVALID, because a value of another length is not a SHA-256 digest: RFC 3161 section 2.4.1 requires the imprint's length to match its hash algorithm, and section 2.4.2 requires the token's imprint to equal the request's. A well-formed imprint unequal to the artifact digest is TIME_EVIDENCE_UNBOUND.
5. **Policy entry.** Choose the entry of section 10.2 by (SHA-256 of the signer's DER certificate, TSTInfo policy OID). No entry gives unresolved TIME_EVIDENCE_TRUST_UNAVAILABLE. Entries for that pair with different settings give unresolved CONTEXT_CONFLICT. Identical entries count once.
6. **Path and attributes.** Validate the path from the signer to one of the entry's trust anchors at the exact genTime instant, fraction included. A validity period includes both its notBefore and its notAfter instants (RFC 5280 section 4.1.2.5), and one path must be valid at that instant, not one path at each neighbouring second. Some libraries refuse the notAfter instant (V14-H75), and V14-H86 tests the single path, under RFC 5280 section 6.1, using only the anchors and certificates the entry and the token supply (no platform trust store). The inputs of RFC 5280 section 6.1.1 are user-initial-policy-set any-policy, and initial-policy-mapping-inhibit, initial-explicit-policy and initial-any-policy-inhibit all false, so policy processing runs and a certificate in the path that requires an explicit policy is honored. Name constraints in the path are processed. The trust anchor is not part of the prospective certification path (RFC 5280 section 6.1), and RFC 5280 section 6.2 lets an implementation process or ignore the other information a trust anchor certificate carries. This binding does not process the trust anchor's extensions as path constraints, and checks its validity as below. A verifier uses a path validation implementation that does this, and states it (section 16). Check the signer certificate's validity at genTime and its extended key usage (critical, timestamping only) even when the signer certificate is itself one of the trust anchors. The trust anchor the path ends at must also be valid at genTime, which RFC 5280 does not require but common implementations do. An anchor of the entry that ends no path is not checked, so an operator who lists an old and a new root keeps the new one after the old one expires. The signed attributes must contain ESSCertID or ESSCertIDv2 whose first certificate identifier names the signer, and both must when both are present (RFC 5035 section 3). A signing certificate attribute whose certs list is empty has no first identifier, so it fails here, at step 6, and its provenance names the selected entry (V14-H59, H73). A certificate identifier names the signer when its certHash is the signer certificate's hash and, when it carries the optional issuerSerial, that issuerSerial holds the signer's serial number and, as its issuer, exactly one GeneralName, a directoryName equal by DER bytes to the signer certificate's issuer (RFC 5035 section 5.4.1.1 allows only the directoryName for a public key certificate). ESSCertIDv2 uses SHA-256, SHA-384 or SHA-512 with absent or NULL parameters, ESSCertID uses SHA-1. A failure is TIME_EVIDENCE_INVALID. ESSCertID with SHA-1 is acceptable because the signer is pinned in step 5. This binding does not obtain or evaluate CRL or OCSP information. Acceptance of the configured timestamp authority and its certificate path therefore depends on the operator's trust policy.
7. **Compromise.** An entry with a non-null compromised_at gives unresolved TIME_EVIDENCE_TRUST_UNAVAILABLE for every token, because genTime from a compromised key proves nothing alone. The compromised_at field records an explicit compromise determination and causes the verifier to withhold time bounds from that authority. It does not establish certificate revocation status.
8. **Bound.** U = genTime + max(f, a), in integer nanoseconds.
   - genTime must be a real calendar time with seconds 00 to 59 and no trailing zeros in its fraction. It converts to integer nanoseconds exactly, and a fraction finer than one nanosecond rounds up to the next nanosecond, since U is an upper bound. The number of fraction digits says nothing about the authority's clock, because DER removes trailing zeros. A whole-second genTime may be an exact second.
   - f is the entry's floor, the smallest uncertainty the verifier accepts from that authority under that policy. An operator who knows an authority truncates to whole seconds without stating it in the token's accuracy sets f to at least one second.
   - a is the token's accuracy when the token has an accuracy field, otherwise the entry's absent_accuracy. With neither, unresolved TIME_ACCURACY_UNAVAILABLE (proposed). Accuracy is a non-negative uncertainty around genTime (RFC 3161 section 2.4.2): seconds 0 to 2^31-1, millis 1 to 999 when present, micros 1 to 999 when present, components in that order, a missing component counting zero. An empty Accuracy sequence states zero, so the floor applies. Anything else is TIME_EVIDENCE_INVALID. a = seconds × 10^9 + millis × 10^6 + micros × 10^3 nanoseconds.
   - The token's accuracy can widen U and can never take it below genTime + f.
   - A U later than 9999-12-31T23:59:59.999999999Z is TIME_EVIDENCE_INVALID, because it cannot be written as a time of section 4.

Draft 2 added a resolution allowance for the precision genTime is written in. It is removed because the number of fraction digits does not establish the authority's clock accuracy, so it is no basis for widening a bound. One symptom: a token 1 ms later could get a bound 998 ms earlier (`...00Z` against `...00.001Z`). Bounds of tokens with different accuracies may still legitimately order differently from their genTimes.

### 10.2 Timestamp policy
`{policy_id, version, entries}`, exactly these keys, policy_id and version non-empty strings. Each entry has exactly these keys.

| key | shape |
| --- | --- |
| signer_certificate | base64 of the signer's DER certificate. Its SHA-256 identifies the entry |
| trust_anchors | non-empty list of base64 DER certificates |
| policy_oid | dotted OID string, at least two arcs, the first 0, 1 or 2, and the second below 40 when the first is 0 or 1 (X.660) |
| floor_ns | integer, 0 to 2^53-1 |
| absent_accuracy_ns | integer, 0 to 2^53-1, or null |
| compromised_at | time or null |

Base64 is RFC 4648 with padding, no line breaks or other characters, and must decode to exactly one DER certificate that re-encodes to the same bytes. Two entries are identical when they have the same signer certificate, policy OID, floor_ns and absent_accuracy_ns, compromised_at denoting the same time (compared as integer nanoseconds under section 4, null equal only to null), and the same set of trust anchors, compared by DER bytes in any order. A policy whose header or any entry breaks these rules is invalid as a whole: every rfc3161 evidence entry that passed the entry check of section 3 stage 3 is unresolved CONTEXT_INVALID with no entry named, because an operator policy with a defect cannot be trusted to select. The policy is checked before any token is read, so this holds for malformed tokens too: the verifier's configuration is known to be broken before any evidence is looked at. In 0.1 compromised_at is only tested for null. Its value is kept for future renewal profiles (Appendix A.3) and is never compared with genTime.

A timestamp result that selected an entry names, in its provenance, the policy_id, version, entry position, signer certificate digest and policy OID. When identical entries count once, the position named is the lowest among them. A result reached before an entry was selected names none of them.

### 10.3 Trusted observations
An observation in the context establishes U = observed_at for exactly the digest it names. It is an operator assumption, and the result names it as such. A malformed observation makes existence of the digest it names unresolved CONTEXT_INVALID, even when another source gives a bound, because the malformed one might have been earlier (section 7.2).

### 10.4 existence per artifact
First matching: unresolved CONTEXT_INVALID when an observation of this digest is malformed or an observation's digest is unreadable (10.3). Otherwise established when any normative entry or observation establishes a bound, with U the earliest and `sources` naming every entry or observation that gives that U. Otherwise unresolved when any entry is unresolved, with that entry's reason, the first such entry by input id and position. Otherwise not_established. A failed entry supplies no bound and does not make `existence` failed. Each entry keeps its own result. upper_bound is the earliest bound under the complete rules of this binding, across every entry and observation it evaluates. That is why a context defect that could hide an earlier bound withholds the result (section 10.3) instead of reporting a later one. Withholding it is a decision about reporting a complete answer, not a finding that the other evidence is invalid: their entries keep their own results.

## 11. Revocation record content

| field | rule |
| --- | --- |
| record_form | `revocation_record` |
| record_id | non-empty string |
| record_issuer | non-empty string |
| recorded_at | time. The issuer's claim, never time evidence |
| assertions | non-empty list |

Exactly these keys. A producer must not reuse a record_id for a different record of the same issuer. Verifiers do not check this across artifacts, and a reused record_id never changes a result.

## 12. Revocation profile

### 12.1 Assertion base
Every kind defines these fields.

| field | rule |
| --- | --- |
| assertion_id | required, unique in the artifact |
| kind | required. Missing or not a string: failed STRUCTURE_INVALID_FOR_KIND. A string outside the five kinds: unresolved UNSUPPORTED_ASSERTION_KIND, and nothing else in the assertion is checked |
| actor | required, non-empty string |
| basis | required: self, observed, relayed, inferred or unknown |
| actor_role | optional string, descriptive only, may be empty |
| event_ref | optional typed reference. Binds to a label, never to an event by itself |
| related | optional list of links, section 13 |
| authority_ref, authority_instance, action_ref | authority fields, section 12.4 |

### 12.2 Kinds
| kind | required | optional | required link |
| --- | --- | --- | --- |
| request | recipient, requested_at, authority | scope, requested_effective_at | none |
| declaration | authority | scope, declared_at, declared_effective_at | none |
| acknowledgement | | received_at, authority | answers |
| application_report | outcome, authority_domain, authority | scope, applied_at, applies link | none |
| notification | recipient | notified_at, authority | notifies_about |

"authority" means authority_ref, action_ref or both. A kind defines the base fields and the fields in its row, and any other field is unknown (section 3). For an assertion whose kind is missing or unsupported, no field table applies: unknown_fields is omitted and its links are not read. Required fields are present and not null. `recipient` and `authority_domain` are non-empty strings. Every named time follows section 4. Outcome is applied, partially_applied, refused or pending. `applied_at` is allowed only with applied or partially_applied. An application report may stand alone, because a provider can withdraw authority nobody requested. Native records that lack a time are not forced to invent one. A declaration may carry when it was declared, when it takes effect, both or neither, because native records such as argentum-core's revoked_at do not say which one they mean.

### 12.3 Scope
`{"extent": "total"}`, `{"extent": "unknown"}` or `{"extent": "partial", "items": [one or more non-empty strings]}`. Omitted scope is reported as `scope_extent` unknown, with provenance saying it was derived, and the artifact is never modified. A partial outcome with unknown scope stays unknown.

### 12.4 Authority
`authority_instance` is optional, only alongside `authority_ref`, and never defaulted from it. `action_ref` (proposed) names an action taken under some authority and is never read as a grant reference.

`authority_resolution`, first matching step:
1. Only `authority_ref`: established, the reference as written with its instance if any.
2. `action_ref` is present: take the action statements whose action_ref equals it. An invalid statement list gives unresolved CONTEXT_INVALID. Statements that do not combine (section 7.2) give unresolved with that reason.
3. Only `action_ref`: no statement gives unresolved AUTHORITY_VIA_ACTION_UNRESOLVED (proposed). Otherwise established, the combined authority and instance, with the statements in provenance.
4. Both fields: with no statement, established as in step 1. With statements, compare the combined authority with the written authority_ref under section 7.3. Only when that is same, compare the combined instance with the written instance, when both exist, because an instance is named only within its authority. The first comparison that is not same decides: CONTEXT_INVALID or CONTEXT_CONFLICT is unresolved with that reason, different is failed SUBJECT_OR_AUTHORITY_MISMATCH, because the record contradicts the context, and undetermined is unresolved AUTHORITY_EQUIVALENCE_UNRESOLVED. Same throughout is established, the written reference with the written instance, or the combined instance when the record names none, with the statements in provenance.

`action_authority_link` is reported for every assertion with `action_ref`: established when its statements combine, naming them in provenance, otherwise unresolved with the reason of step 2 or 3. An authority resolved from `authority_ref` as written never shows that the accompanying action was taken under it.

## 13. Links and correlation

### 13.1 Forms and cardinality
A link to an assertion in the same artifact is `{relation, assertion_id}`. A link to another artifact is `{relation, target, assertion_id}`, with `target` the artifact digest. Any other shape, a relation value outside the three of the table below, or the same link twice in one assertion, fails `assertion_structure` with STRUCTURE_INVALID_FOR_KIND, and no link is read from that assertion, its valid links included. A kind with a required relation needs at least one link with that relation. Further links are allowed, so an acknowledgement may answer several requests. Each link is evaluated on its own and has its own results.

| relation | from | to |
| --- | --- | --- |
| answers | acknowledgement | request, declaration, notification |
| applies | application_report | request, declaration |
| notifies_about | notification | request, declaration, application_report |

0.1 defines no other relation. A defined relation used from a kind the table does not allow is read as a link and fails reference_resolution with LINK_MISMATCH. An empty `related` list is a list of zero links. `corroborates` and `supersedes`, listed in #271, are experimental (Appendix A.4, proposed narrowing). A sibling link carries no separate existence bound, because both assertions are inside one commitment.

### 13.2 Results per link
1. **reference_resolution.** First matching: failed LINK_MISMATCH when the source's kind may not use the relation (13.1), decided from the source alone whether or not the target is presented. unresolved LINK_TARGET_UNAVAILABLE when the target artifact is absent. established when the target artifact is presented and holds the named assertion with a kind the relation allows. failed LINK_MISMATCH when the assertion is absent, the kinds are incompatible (an assertion of an unsupported kind is not a kind the relation allows), or a sibling link names its own assertion.
2. **attributed_link_claim.** From the source alone. not_established when the source integrity is not established, its assertion_structure failed, or its attribution is failed or not_established. Otherwise unresolved with the reason of an unresolved attribution. An assertion of an unsupported kind is never a source here, because its links are not read (section 12.2). Otherwise established, meaning its issuer made this claim about those exact bytes.
3. **authority_match**, section 13.3.
4. **relationship_support.** First matching row:

| condition | relationship_support |
| --- | --- |
| reference_resolution is failed | not_established |
| reference_resolution is unresolved | unresolved LINK_TARGET_UNAVAILABLE |
| attributed_link_claim is not_established | not_established |
| target integrity is not established, target assertion_structure is failed, or target attribution is failed or not_established | not_established |
| source self_attestation is failed | not_established |
| source authority_resolution, target authority_resolution or authority_match is failed | not_established |
| any of these is unresolved, taken in this order: attributed_link_claim, target attribution, source self_attestation, source authority_resolution, target authority_resolution, authority_match | unresolved with the first one's reason |
| otherwise | established |

An authority_resolution that is absent (the end names no authority) counts as not_applicable and never decides a row. Both ends' resolutions are inputs, so a target that contradicts the context blocks the relationship whether or not the source names authority. A record that carries only `action_ref` therefore leaves its links unresolved until the operator supplies an action statement.

5. **recipient**, for `answers` only, section 13.4.

An acknowledgement supports an assertion of receipt, never that receipt happened. An application report establishes the reported outcome as an assertion, never enforcement. A notification establishes asserted sending, never delivery.

### 13.3 authority_match
A strictly pairwise result: do the two ends name the same authority. Each end's own resolution is reported on its assertion as `authority_resolution`. First matching step:
1. The source names no authority: not_applicable.
2. reference_resolution is failed: not_applicable, because there is no target to compare.
3. reference_resolution is unresolved: unresolved LINK_TARGET_UNAVAILABLE, because an unavailable target is not a target without authority.
4. The target names no authority: not_applicable.
5. An end's resolution is failed: that result, the source before the target.
6. An end's resolution is unresolved: that result, the source before the target.
7. Compare the resolved authorities under section 7.3. Same continues to step 8, otherwise that result.
8. Instances, as resolved by section 12.4, so an instance that action statements supply counts as present. Both present: compared under section 7.3, and the result is that comparison. One or both missing: unresolved INSTANCE_UNRESOLVED when the verification question needs instance identity (its instance_required is true, whether or not the question is otherwise valid), established otherwise.

Two different actions under one authority match.

### 13.4 recipient
Evaluated for each `answers` link. Conditions name exact states. First matching row:

| condition | recipient |
| --- | --- |
| reference_resolution is failed | not_established |
| reference_resolution is unresolved | unresolved RECIPIENT_UNRESOLVED |
| the target's kind has no recipient field (declaration) | not_applicable |
| attributed_link_claim is not_established | not_established |
| source basis is not `self` | not_established, because a report by another party is not the recipient's own acknowledgement |
| source self_attestation is failed | not_established |
| attributed_link_claim or source self_attestation is unresolved | unresolved RECIPIENT_UNRESOLVED |
| target integrity or target assertion_structure is anything other than established | not_established, because the recipient field is not authentic or not well formed |
| the issuer's identifier or the target recipient's identifier is in two party records | unresolved CONTEXT_CONFLICT |
| the issuer's party is the party of the target's `recipient` | established |
| both parties known and distinct, and the representation or representation_complete list is invalid (section 7.2) | unresolved CONTEXT_INVALID |
| both parties known and distinct, and representation rows with representative the issuer's party, principal the recipient's party and kind `acknowledgement` together cover the source artifact's W (section 9.1) | established, rows in provenance |
| both parties known and distinct, representation_complete rows for the recipient's party and kind `acknowledgement` together cover W, and no representation row with representative the issuer's party, principal the recipient's party and kind `acknowledgement` overlaps W | failed RECIPIENT_MISMATCH, rows in provenance |
| anything else | unresolved RECIPIENT_UNRESOLVED |

The comparison uses the issuer's party, which self_attestation has already tied to the actor. The actor alone never decides it. Because 0.1 has no lower bound on signing time, a representation that starts at a finite time cannot cover W, just as a key binding cannot (section 9.2), so it leaves recipient unresolved rather than established.

### 13.5 question_relevance
When the context has a verification question, every assertion whose assertion_structure is not failed gets `question_relevance`: does it concern the question's authority. It identifies the authority an assertion concerns. It does not establish the assertion's authenticity, the truth of its claims or the evidentiary support for its links. These properties are evaluated separately. Relevance is existential: an assertion may concern the asked authority while also concerning others.

- An invalid question: unresolved CONTEXT_INVALID.
- An assertion whose assertion_structure is unresolved: that result.
- An assertion that names authority: its authority_resolution if that is failed or unresolved. Otherwise the comparison of section 13.3 steps 7 and 8, with the question as the other end and the question's instance_required.
- An assertion that names no authority takes relevance through its links, following the exact target of each link, over as many links as the kinds allow. Each link contributes, first matching: not_established when reference_resolution failed, LINK_TARGET_UNAVAILABLE when the target is unavailable, not_established when the target's assertion_structure failed, otherwise the target's relevance. Then: established when any link contributes established, with those links in provenance. Otherwise the first unresolved contribution in link order. Otherwise the first failed contribution in link order. Otherwise not_established. With no links, unresolved AUTHORITY_UNSTATED (proposed).

A link's target is fixed by the digest the source committed to, so the target's bytes are exactly the bytes the source refers to whether or not their signature is valid. Whether those bytes are authentic is decided by relationship_support, not by relevance.

question_relevance is not an answer to the whole question. A relying party combines it with the other results, for example an established request, acknowledgement and application report for the same authority instance.

### 13.6 Reading results together
Each property answers one question, and none answers another's. Take an application report with attribution established, question_relevance established, and an `applies` link to the customer's request with relationship_support established. Together they say: the provider's key, bound to the provider over every possible signing time, signed a report that concerns the asked authority and points at exactly the presented request, and both records are authentic and name compatible authority. They do not say the withdrawal was enforced, that the reported outcome is true, or when the provider acted, because no record or evidence in 0.1 shows those. A verifier never combines properties into a verdict of that kind (section 17).


## 14. Limits
Input limits restrict the amount of data a verifier accepts: the document and evidence limits of section 3, and at most 256 presented documents in one evaluation. The document count is checked before any hashing, after the context shape of section 7.1. More documents give one finding INPUT_LIMIT_EXCEEDED (proposed) with empty artifacts and inputs lists, empty top-level inputs and artifacts objects, and no other result. Input limits are part of the interoperability contract. Separate processing budgets restrict the work a verifier performs when evaluating proofs and correlations. Budgets are implementation choices. A verifier that stops on a budget has not completed the evaluation, and 0.1 defines no interoperable form for a partial result, because a verifier that stopped early cannot always know which inputs, artifacts, assertions and links a finished evaluation would have reported. Such a verifier produces no result object for the evaluation, and may report the stop in its own output outside the result object of section 8. That outside report is not a result under this binding. A result object is always a completed evaluation. VERIFIER_RESOURCE_LIMIT is reserved for that outside report and never appears in a result object. Partial results may be defined by a later version. No vector depends on a budget.

## 15. Security considerations
These record defects found in review and the assumptions results rest on. They are not a completed security assessment of this binding or of any implementation.

- **Parser disagreement.** Two parsers reading the same signed bytes differently is the class behind several defects found in review (a policy OID decoded wrongly, unbounded DER elements, Unicode digits in times). Verifiers should test their parsers against an independent implementation.
- **Fields outside signatures.** The CMS SignedData version, the SignerInfo identifier and signature algorithm, the certificate set and the envelope layer are not covered by signatures, so they are validated, never trusted. In our tests OpenSSL's `ts -verify` accepted SignedData versions 1 and 4 and a SHA-1 SignerInfo, and the SignerInfo signature algorithm could be relabelled without breaking the signature.
- **Lexical precision.** An encoding detail such as the number of fraction digits must not change a bound, because canonical encodings remove information that a reader might take as meaningful.
- **Key compromise.** A thief with a key can sign new artifacts with any claimed times. Those artifacts have new digests and cannot inherit earlier evidence. A context that sets `valid_until` to the discovery date instead of the suspected start accepts forgeries made in between.
- **TSA compromise.** A compromised timestamp authority can write any genTime. An entry marked compromised gives no bound in 0.1.
- **Early signing.** A signer who holds the key can sign early and reveal late. Time evidence bounds existence, never communication, which is why request, acknowledgement, application and notification are separate records.
- **Context is trust.** Every established result depends on the context. Results are reported with the context and policy they used.

## 16. Conformance
The corpus provides reproducible tests of this binding's requirements. Each vector specifies the presented documents with input ids, the verifier context, the question and the expected result, in the abstract models of sections 7 and 8, compared under section 8.5. A passing result establishes agreement on that vector. A verifier reports which vectors it ran and how each came out, and makes no broader claim of conformance than those results support. A requirement can be normative without a vector exercising every outcome of it. Agreement on the corpus does not show that an implementation meets the parts of RFC 3161, RFC 5652 or RFC 5280 no vector reaches, so a verifier also publishes a capability statement: the standards it implements, which requirements it implements itself and which it leaves to a library, and every known limitation, which agreement on vectors never removes. Coverage is therefore counted in two categories. Requirements of this binding (Appendix F) are covered by the corpus, its key results and traceability. Requirements incorporated from RFC 3161, RFC 5652 and RFC 5280 are covered by capability statements and supplementary tests, and this binding does not restate them as requirements of its own. A reference or implementation that adapts a token to what a library can read documents which requirements it checks on the original token and which it leaves to the library, and its results and provenance always describe the original token. Ed25519 primitive vectors come from external sets pinned by commit and hash (ed25519-speccheck, C2SP CCTV). Record vectors are built from the same point and scalar constructions and signed over the real signing input.

### 16.1 Vector format
A vector is one JSON object: `vector` (identifier), `binding`, `description`, `requirements` (requirement identifiers of Appendix F), `documents` (input id to the exact document text, so stage 1 of section 3 is tested on real bytes), `context` (section 7), `key_results` (paths into the result with the values the case is about, written from the case's intent) and `expected` (the whole result object of section 8.3). A verifier runs `documents` under `context` and compares its result with `expected` under section 8.5. JSON Schemas for the document, the context, the result, the vector and the blind input accompany the corpus. Each states the rules it cannot express. The schemas are three different contracts. The vector and blind input schemas check that a test case is packaged correctly, and they accept deliberately invalid contexts. The context schema checks an operator's context as written, as a lint, and it is stricter than the verifier: it refuses an extra top-level field the verifier ignores (section 7.1), and it refuses defects the verifier reports as results. A verifier must not use it as a gate before evaluation. The result schema checks the shape of a result. Passing schema validation is not satisfying this binding: the registry of Appendix D (which state each code has, which codes 0.1 produces) and the evaluation rules are checked by running the vectors.

A key result path is a JSON array of steps applied from the result root. A string step selects an object member, a non-negative integer selects a zero-based array position. A first step `@id` selects `artifacts[inputs[id].artifact]`, and is valid only when that input's structure is established. `@` appears nowhere else.

A blind input is a vector with only `vector`, `binding`, `description`, `documents` and `context`. A package may replace `vector` with an opaque identifier (X followed by digits) so the implementer cannot tell which corpus case an input is, and keeps the map until the implementer's first results are saved. Independent implementers receive blind inputs, so neither `expected` nor `key_results` reaches them before their first run. Descriptions state the scenario, not the expected result.

Documents are UTF-8 text. A lone surrogate is written as an escape inside the document text. Vectors cannot hold bytes that are not valid UTF-8, so the byte rule of stage 1 (R3-11) is tested at the reference's byte entry point by test_utf8_14.py, eleven cases, and a byte-carrying vector field is left to a later draft.

## 17. What 0.1 does not define
Programming interfaces, storage, transport, how a relying party combines results into a decision, and processing budgets.

## Appendix A. Experimental extensions (not part of 0.1)
A verifier may implement these. Results from them are labeled experimental and are not compared in 0.1 vectors.

### A.1 Inherited existence
If artifact X has an established existence bound T and X commits to the digest of artifact A in `content.assertions[*].related[*].target`, A existed by T. Only existence moves, from the referencing artifact to the referenced one. X needs established existence and binding structure only, not a valid signature, attribution or a supported assertion kind, because a commitment is a fact about bytes. Only signature-covering digests propagate. Attribution of X, authority, receipt, delivery, acceptance and event truth never propagate. An inherited bound may let A's own signature and key binding satisfy section 9, which is A's attribution evaluated separately. Verifiers settle each artifact once at its earliest bound, choosing among equal bounds by fewest hops, then the smallest anchor key, then the smallest parent digest, keep parent pointers, and report the derivation path. When a budget stops propagation, direct bounds stand and inherited bounds are unresolved.

Prior art: RFC 4998 (Evidence Record Syntax) proves existence of many objects through hash structures under one timestamp. RFC 9921 separates timestamps over a COSE payload from timestamps over its signature. The contribution here is the rule for how such bounds feed the evaluation of linked authority records, not timestamped hash commitments themselves.

### A.2 OpenTimestamps
The proof's starting SHA-256 digest must equal the artifact digest. Only pending calendar attestations leave existence not_established (PENDING_TIME_ATTESTATION). A Bitcoin block header time is the miner's claim and is not an upper bound. A wall-clock bound needs a block time interpretation from the context, such as a trusted observation of the block. A complete profile (proof format, accepted attestations, chain data and confirmation depth, block observations) is still to be written. The VERIFY-ANCHOR procedure of draft-fassbender-scitt-time-anchor, an Internet-Draft, is a candidate basis.

### A.3 Renewal of time evidence
An accepted later timestamp over an earlier token, as in RFC 4998, would let evidence from a retired or compromised authority keep its bound. Not defined in 0.1. compromised_at keeps its time for this purpose.

### A.4 Correlation
Deciding that two assertions describe the same event (EVENT_IDENTITY_UNRESOLVED), that authentic assertions about one event disagree on a material field (CONFLICTING_ASSERTIONS), that an identifier may have been reused across authorizations (the INSTANCE_UNRESOLVED finding), and the `corroborates` and `supersedes` relations. Each needs an event identity rule and a list of material fields per kind, which 0.1 does not define. Proposed narrowing.

### A.5 Further timestamp signature algorithms
RSA-PSS and Ed25519 SignerInfos. OpenSSL 3.0.13, the toolchain of our reference harness, verifies the CMS signature of an RSA-PSS token but `ts -verify` refuses it, and cannot produce an Ed25519 CMS token. With no implementation able to exercise them, 0.1 leaves them out. A later version can add them with vectors: RSA-PSS with explicit hashAlgorithm and MGF1 hash equal to the digest algorithm and trailerField 1, Ed25519 with SHA-512 (RFC 8419).

### A.6 Presented action records as a source for action_ref
In 0.1 an action_ref resolves only through operator statements in the context. The argentum-core maintainer described what a verifier needs to resolve it from presented records instead (#311, 2026-12-06): the action record carrying that action_ref together with a delegation_ref, evidence from something the producer does not control (such as log inclusion) that this record was committed and by when, the delegation artifact recomputing to that delegation_ref, and the delegation's scope matching the scope in the action preimage. He notes that without the first two the reference stays unresolved. All four are needed before it can resolve. A later version can define this as a resolution source with its own vectors.

## Appendix B. Open issues
- The argentum-core maintainer confirmed the mapping and described the evidence an indirect reference needs (#311, 2026-12-06). 0.1 keeps operator statements as its only resolution source and labels them an operator assumption. Resolution from presented records is Appendix A.6.
- Crosswalk, not this binding: the maintainer notes that revocation-ref does not say whether revoked_at is when the revocation was declared or when it takes effect, and suggests reading it as a declared time with the effective time unknown. A crosswalk following that maps revoked_at to declared_at and leaves declared_effective_at unstated. Our first mapping table on #311 said "declared effective time", which his note corrects.
- The reference harness chooses the signer itself (10.1 step 3) and hands OpenSSL's ts -verify a copy of the token without its certificate set and with a version 1 signer identifier, because ts -verify reads tokens through PKCS #7, which cannot read a version 3 identifier and would choose among certificates of one key by itself. Until round 14e it refused every valid version 3 token. Vectors V14-G09, G10 and G25 pin the corrected behavior.
- Subject identity: the question has no subject in 0.1, because the revocation profile has no subject field.
- Corpus v14 (357 vectors) has expected results produced by the reference verifier, checked against key results stated from each case's intent. All 357 were reproduced from fresh extractions on Linux (OpenSSL 3.0.13) and macOS (OpenSSL 4.1.0). Implementer 1 agrees on 310 of the 338 it ran. Implementer 3 (Go) agrees on all 315 of its first results, and its preserved binary on 37 of the 42 vectors written after its edition, 352 of 357 in all. Implementer 2's submission was never received. That makes them reproducible and cross-checked by two implementations, not confirmed under the lab's authorship criteria.
- The external Ed25519 sets are pinned by commit and file hash in corpus/external: ed25519-speccheck 65519336 (12 cases, all rejected under section 6) and C2SP CCTV b88c4b20 (914 vectors, each accepted or rejected as its flags predict under section 6, 2 accepted). Record vectors V14-I04 to I09 test the same conditions through the binding.
- `NAMESPACE_MISMATCH` stays as a reserved code for corpus checks on verifiers. A conforming 0.1 verifier never reports it.
- Processing budgets for RFC 3161 path validation, once representative proofs are measured.

## Appendix C. Freeze checklist
Three questions per gate, kept apart: does the deliverable exist, has its behavior been reproduced, and has an implementer other than its author assessed it. Closed means the acceptance criterion in the last column is met, not that most of the work is done. Coverage is counted in the two categories of section 16: requirements of this binding against the corpus, requirements incorporated from the RFCs against capability statements.

A gate closes when at least one separately developed implementation gives evidence for the requirements of that gate, every known material difference is resolved or delimited, and its capability limits are reflected in what the gate claims. Evidence from several implementers may be combined. Closing these gates establishes readiness for an internal candidate freeze. Independence under the lab's criteria in Agent-Authority-Conformance/aps-conformance-suite#271 needs a verifier maintained by another project.

Implementer 3 wrote a verifier in Go from the builder edition, second revision, in a separate Codex session with an empty configuration, so it loaded no user instructions or earlier memories. Its command logs show no read outside its folder except one lookup of where a Python package is installed, which it reported itself. Its cryptography and certificate path validation are Go's standard library, with no OpenSSL. It is an OpenAI model, as is one reviewer of this draft, which correlates their readings of the prose without sharing any code. Its first results were preserved with hashes before any comparison. Implementer 2's submission has not been received.

| gate | state | exists | reproduced | assessed by another implementer | closes when |
| --- | --- | --- | --- | --- | --- |
| 1. Wire format | closed | sections 3 to 6, 11, 12 | 357 vectors and eleven byte cases (R3-11), from fresh extractions on Linux and macOS | implementer 3's compatibility update agrees on every corpus vector exercising these sections. Implementer 1's earlier implementation agrees on 310 of the 338 vectors it ran, and its 28 differences, among them V14-H34 (R12-02) and V14-H51 (R13-01), stay recorded per vector in TRACEABILITY.md | met |
| 2. Cryptographic profile | closed for the behavior the corpus demonstrates, with stated limits. Broader cryptographic conformance is not established | sections 6 and 10 | external Ed25519 sets, the corpus, and mutation runs over the RFC 3161 check, which show 17 structural refusals no vector reaches. In round 14n corpus v15 reaches all 14 probes that a token reached, and the campaign on the r16 source leaves 13 checks no input reaches: three the probes did not reach, eight in the RSA-PSS parser 0.1 never calls, and two that are not rules of the binding (Appendix G). Round 14m probed each with a token whose only intended defect is its rule. None changes a result's state and reason alone, but without line 140, 146 or 170 a refused token's result would name a policy entry, because only OpenSSL would refuse it then (Appendix G). Vector H75 showed the installed OpenSSL decides the notAfter second, 3.0.13 refusing and 4.1.0 accepting, so the reference learns the rule at run time, and both rules are exercised, one per environment. Vector H86 showed that two runs at neighbouring seconds could accept a token through two different paths, and the reference now uses one run (CAPABILITY.md). When OpenSSL builds a path, its per-certificate validity check is exact under the installed rule. That is not the normative rule that some valid path exists, because OpenSSL does not search every path. Run A5's comparisons with throwaway certificates found one more false acceptance, a fraction finer than a nanosecond, fixed with V14-H89. What remains is kept in three kinds of limit and one case outside the profile, each different in nature: an endpoint limit of the interval arithmetic under an OpenSSL that refuses the notAfter second (one notAfter and one notBefore at a whole-second genTime, from two certificates or from one valid for a single instant), a path discovery limit (OpenSSL tries an invalid candidate issuer first and searches no further), a library behaviour that differs from the binding (OpenSSL processes the trust anchor's own extensions, tested for its name constraints, its path length constraint and a key usage without certificate signing), and, outside the profile, an issuer reusing a serial number, which RFC 5280 forbids. The supplementary suite portability14.py, separate from the corpus, runs 90 such cases. For each path it states whether the conditions other than time are met, computes the time condition by exact arithmetic, and fails on any acceptance or refusal that differs from the text unless it is one of these limits with only the OpenSSL errors that limit predicts. A refusal the text also makes counts only when it happens at the intended condition. A self test of its classifier checks both rules. In round 14k it found that the reference refused a path ending at a trust anchor that is not self-signed, which the text accepts. The reference now lets OpenSSL end a path at any listed anchor, and the suite tests that case and an expired anchor of that kind. Equivalence for every certificate path is not established | implementer 3 (Go standard library, no OpenSSL) agrees on every RFC 3161 vector of its first results, name and policy constraints (V14-D14, D17) included, reports 914 CCTV cases with the 2 acceptances section 6 predicts, and withheld no input for an unsupported operation. Its binary agrees on the validity boundary vectors V14-H74 to H78. Its capability statement (implementer3/cleanroom-return.zip in the research archive) is part of this evidence in full. It names nine limits: name constraint forms beyond DNS, email, IP and URI, full X.501 name matching, certificate algorithms outside Go's validator, tsa name forms beyond directoryName and plain SubjectAltName, CMS and ESS fields read only generically, extension values not regenerated from typed structures, a DER depth budget of 128, abstract context strings with lone surrogates, and conformance evidence limited to its own runs. None is reached by the corpus except where Appendix G records a difference. A conformance review by another agent read the reference's RFC 3161 code against section 10.1, and its findings are in Appendix G | met for the corpus, with those limits on the claim |
| 3. Context model | closed | section 7 | yes | implementer 3 agrees, the class, precedence and party rules of round 14h included | met |
| 4. Evaluation model | closed | sections 8, 9, 12.4, 13 | yes | implementer 3 agrees. It exposed the source-kind precedence of 13.2 (V14-H34, H48), now stated | met |
| 5. Result model | closed for completed evaluations. A budget stop produces no result object (section 14) | sections 8.3 to 8.5, Appendix D, a comparator with 30 tests, including malformed results that must not agree with themselves, and every compared result checked against the result schema and the form rules by `result_problems`, which the corpus runner, the comparison script and the traceability generator all call | yes | all 357 of implementer 3's results are valid under the result schema and compare | met |
| 6. Corpus | closed for pinned v14. Corpus v15 (398 vectors, round 14n) is built, pinned and rebuilt byte-identical without private keys, and is assessed by another implementer only after implementer 3's blind run of it | 357 vectors in v14, 398 in v15, key results stated from intent | on both environments, and rebuilt byte-identical without the test PKI private keys (record-signing test keys are written in the build script, and the OpenSSL probe makes a throwaway key in memory) | implementer 3: all 315 first results agree after two reference bugs it exposed were fixed (V14-H02 checked at step 1 instead of step 6, V14-H34 link precedence). Its preserved binary differs on 5 of 42 later vectors. V14-H60, H69 and H85 test rules stated after its edition. On V14-H59 and H73, the same token, it refuses an empty signing certificate list before selecting the policy entry, so it names none, where step 6 now says explicitly that the entry is named. Implementer 1 (draft 7 code) agrees on 310 of the 338 it ran. Runs of implementer 1's code and of implementer 3's preserved binary on later vectors were made by the author and are labeled so in TRACEABILITY.md and the research archive | met |
| 7. Scope | closed | Appendix A | not applicable | not applicable | met |
| 8. Independent implementation | closed internally | Appendix G | implementer 3's first return preserved with hashes, compared unchanged, each difference classified. Its compatibility update of round 14j is kept apart from that first return, which the author's recorded check of its 662-entry manifest shows unchanged. Run A7 rehashed the 315 first-return result files itself | implementer 3 in a separate session, Go, opaque inputs, no access to counts or outcomes. Its first return covered the 315 vectors of that time and agreed on all of them. The same binary, run by the author on the 42 vectors added later, agreed on 37, so 352 of 357 in all. In round 14j the same session, given the builder edition of this draft and the list of text changes since its first edition, updated a copy of its code and agreed on all 357 vectors and 475 of 475 key results. That update is not blind, because it read the change list, so it shows the changed rules can be implemented from the text, not that a fresh reader would reach them unaided. Whether implementer 3 meets the lab's authorship criteria is for the lab to decide | met for internal readiness |
| 9. Traceability | closed, with three measures kept apart. TRACEABILITY-v15.md gives the same measures for corpus v15 (404 requirement and outcome pairs) | requirement mapping: 138 requirement identifiers (Appendix F), 131 with vectors, and a recorded reason for each of the other seven: one behavior with no result object to test (R14-02, budgets), two rules tested outside the vector format (R3-11 by eleven byte cases, R10-12 by twelve arithmetic cases), two producer obligations and two process obligations. Exercised outcomes: 402 distinct pairs of a requirement and an outcome its vectors check, listed in TRACEABILITY.md. Implementation coverage: the mutation runs (Appendix G). A mapped requirement is not shown to have every branch, combination or outcome exercised. The generator fails if a reason is missing | yes | TRACEABILITY.md maps implementer 1 and implementer 3 on every vector | met |
| 10. External proposal alignment | closed internally | Appendix E, corrected against the saved #271 text in round 14f, and extended in round 14i with every round 14h rule. Rows 17 and 30 and step 2 mark each rule taken from a cited standard as inherited and each other rule as a restriction of this binding. The additions to rows 7, 14, 16 and 29 are rules of this binding. Since round 14j each row names its change type (inherited, clarification, new restriction, relaxation, addition, scope deferral or no change), and a limit of the reference is never recorded there as a rule. Since round 14k a row names every type that applies, and "changed outcome" is a further type | not applicable | reviewed in round 14f. The round 14i and 14j additions describe this draft and were not compared again with the live #271 issue | external: raising the differences with the #271 authors needs Tima's approval |
| 11. Schemas | closed | five schemas with three documented contracts (section 16.1) | all 357 vectors validate | all of implementer 3's results validate | met |
| 12. Reference implementation | closed internally. Release r16 has passed every suite on Linux by its author. Its complete independent reproduction is pending (run A11) | run_all.sh with a strict acceptance contract, a pinned inventory, a temporary folder test with spaces, requirements.txt and requirements-tested.txt | the third revision passed every suite from fresh extractions on Linux (OpenSSL 3.0.13) and macOS (OpenSSL 4.1.0), both with cryptography 51.0.1 and temporary folders under paths with spaces, by its author, and rebuilt the corpus byte-identical on both | an agent other than its author (run A4) ran release b32bd86d from a fresh extraction on macOS, in an environment holding only the declared packages, with a temporary folder whose path has spaces: every suite passed, the rebuild was byte-identical, a damaged vector was caught, and all ten rows of its earlier difference table were resolved. Since b32bd86d the reference changed twice in round 14i: a fractional genTime under an OpenSSL that accepts the notAfter second is checked in one run, so one path, and a fraction finer than a nanosecond keeps its whole second for validity. Run A5 ran release b3790318 of round 14i from scratch on macOS with a temporary path containing spaces: every suite passed, the corpus rebuilt byte-identical and a changed vector was caught. Its first session was stopped by its provider's content filter, and a second session wrote the report (A5-review.md in the research archive). Release r6 differed from b3790318 only in text. Release r7 added portability14.py and changed run_all.sh, reqs14.py, gen_traceability14.py and the result schema. Run A6, an agent other than its author, ran r7 from scratch on macOS (OpenSSL 4.1.0) with only the declared packages and a temporary path with spaces. Every suite passed, the corpus rebuilt byte-identical and a damaged vector was caught (A6-review.md in the round 14j research archive). Release r8 changed portability14.py, the portability line of run_all.sh and one registry flag in run_corpus14.py. Run A7, a second fresh Codex session, ran r8 from scratch on macOS (OpenSSL 4.1.0) in the same way. Every suite passed and the corpus rebuilt byte-identical (A7-review.md in the round 14j research archive). Release r9 changed portability14.py and the portability line of run_all.sh, and is frozen as the second baseline. Release r10 changed the RFC 3161 check by one OpenSSL option (-partial_chain), portability14.py and the portability line of run_all.sh, and the mutation run was repeated on its RFC 3161 check. Run A8, a third fresh Codex session, ran r10 from scratch on macOS (OpenSSL 4.1.0) in the same way. Every suite passed, the corpus rebuilt byte-identical and a damaged vector was caught (A8-review.md in the round 14k research archive). Release r11 changed portability14.py only, and is frozen as the third baseline. GPT ran the r11 portability suite on OpenSSL 3.5.5 with cryptography 46.0.4, below the declared minimum, and without some declared packages. It gave 73 agreements, 14 known limits, 3 outside the profile, no new difference. That is an independent run of the supplementary suite, not of the release. Release r12 changed the RFC 3161 check (exit status 0 as well as the success message, and a trace of its runs) and portability14.py. Run A9, a fourth fresh Codex session, reproduced r12 completely on macOS (OpenSSL 4.1.0) with only the declared packages. Every suite passed, the corpus rebuilt byte-identical and a damaged vector was caught (A9-review.md in the round 14l research archive). The package released with this draft, r13, changes the RFC 3161 check again (a trace that cannot be written is ignored, and the success message must be a line of its own) and portability14.py, besides text, and keeps the record logic, verifier14.py, run_all.sh, the corpus and the inventory unchanged, as the r12 to r13 comparison in the research archive shows. The mutation run was repeated on its RFC 3161 check. Its author ran r13 from fresh extractions on Linux (OpenSSL 3.0.13) and macOS (OpenSSL 4.1.0), with temporary paths containing spaces, and every suite passed. GPT ran r13's portability suite with its trace, and the corpus runner, each also with a trace it could not write, on OpenSSL 3.5.5 with cryptography 46.0.4, below the declared minimum, and without PyNaCl and pyasn1. Every count matched the author's. That is an independent run of the supplementary suite and the corpus, not a complete reproduction of the release. r13 is frozen as the fourth baseline. Release r14 changed s2v5.py only by counting trace entries, with the counter at the end of the file so that no check changes its line, added trace14.py and test_trace14.py, and used them in portability14.py, run_corpus14.py and run_all.sh, besides research folders and text. Run A10, a fifth fresh Codex session, reproduced r14 completely on macOS (OpenSSL 4.1.0) with only the declared packages, in a temporary path with spaces. Every suite passed, the corpus rebuilt byte-identical and a damaged vector was caught (A10-review.md in the round 14m research archive). The package released with this draft, r15, also keeps a digest of the trace lines each writer wrote, so a trace is checked for content and order as well as counts, and changes trace14.py, test_trace14.py, run_all.sh, portability14.py and run_corpus14.py for that, besides the research folders and text. The record logic, verifier14.py, the corpus and the inventory are unchanged. The mutation run was repeated. Its author ran r15 from fresh extractions on Linux (OpenSSL 3.0.13, cryptography 50.0.1) and macOS (OpenSSL 4.1.0, cryptography 51.0.1), with temporary paths containing spaces. Every suite passed and the corpus rebuilt byte-identical on both. No agent other than its author has run the complete release suite of r15 | met |

## Appendix D. Reason code registry

States are fixed per code. "0.1" says whether a conforming 0.1 verifier produces the code: yes, reserved (defined, never produced by 0.1), crosswalk (for evaluating native records against this model, never for 0.1 documents), or experimental (Appendix A). Codes marked proposed are not in #271.

| code | state | 0.1 | meaning |
| --- | --- | --- | --- |
| `MALFORMED_ARTIFACT` | `failed` | yes | the document breaks the parsing rules or size limits, or the envelope, signed artifact or protected content has unknown, missing, empty or wrongly encoded fields, an assertion without a valid unique `assertion_id`, or an algorithm other than the one the binding fixes |
| `UNSUPPORTED_BINDING` | `unresolved` | yes | the document names a binding the verifier does not implement |
| `PROHIBITED_ALGORITHM` | `failed` | reserved | an algorithm policy forbids an algorithm. 0.1 fixes its algorithms and has no algorithm policy |
| `UNSUPPORTED_ASSERTION_KIND` | `unresolved` | yes | the verifier does not implement the assertion's kind or profile |
| `STRUCTURE_INVALID_FOR_KIND` | `failed` | yes | an assertion misses a field or breaks a scope rule its profile requires for its kind and outcome |
| `INVALID_VERIFICATION_KEY` | `failed` | yes | the public key fails canonical decoding, is the identity point or lies outside the prime-order subgroup |
| `INVALID_SIGNATURE` | `failed` | yes | R fails canonical decoding, S is not less than L, or the cofactorless equation fails |
| `ATTRIBUTION_FAILED` | `failed` | yes | the signature is valid, accepted bindings to known distinct parties together cover every possible signing time, and no accepted issuer binding overlaps that interval |
| `KEY_BINDING_UNAVAILABLE` | `unresolved` | yes | the context has no binding for the key |
| `ISSUER_IDENTITY_UNRESOLVED` | `unresolved` | yes | the context cannot resolve the claimed issuer to a known party |
| `KEY_VALIDITY_UNRESOLVED` | `unresolved` | yes | the accepted key bindings do not settle historical attribution over every possible signing time |
| `BASIS_CONTRADICTED` | `failed` | yes | the issuer claims `self` and the party records show the actor is a different party |
| `ACTOR_IDENTITY_UNRESOLVED` | `unresolved` | yes | on a `self` claim, the party records do not show whether issuer and actor are the same party |
| `TIME_EVIDENCE_UNBOUND` | `failed` | yes | an evidence entry's well-formed imprint commits to 32 bytes other than the artifact digest |
| `TIME_EVIDENCE_INVALID` | `failed` | yes | an evidence entry is malformed, exceeds its size limit, uses an algorithm outside the profile, or its proof over the artifact digest fails |
| `UNSUPPORTED_EVIDENCE_MECHANISM` | `unresolved` | yes | the verifier does not implement the evidence type |
| `TIME_EVIDENCE_TRUST_UNAVAILABLE` | `unresolved` | yes | the proof's signer is not found, or the authority, block data or time interpretation it relies on is not accepted in the context, or the entry marks the authority compromised |
| `WITHDRAWAL_STATUS_UNRESOLVED` | `unresolved` | crosswalk | a native record, such as a cancelled consent with no reason, cannot tell withdrawal from suspension |
| `OUT_OF_FAMILY_ASSERTION` | `failed` | crosswalk | a suspension or status observation is presented as a withdrawal |
| `LINK_MISMATCH` | `failed` | yes | a link names an assertion identifier that does not match its available target, a target of an unsupported kind, or a relation the profile does not allow between the two kinds |
| `LINK_TARGET_UNAVAILABLE` | `unresolved` | yes | the artifact a link names was not presented |
| `RECIPIENT_MISMATCH` | `failed` | yes | the context establishes that the acknowledging party is distinct and cannot be an authorized representative for this kind at any possible signing time |
| `RECIPIENT_UNRESOLVED` | `unresolved` | yes | the context does not show whether the acknowledging party is the recipient or authorized to acknowledge for it |
| `SUBJECT_OR_AUTHORITY_MISMATCH` | `failed` | yes | two references are different under section 7.3, or a record's action maps to a different authority than the one it names |
| `NAMESPACE_MISMATCH` | `failed` | reserved | a verifier treated equal values from different namespaces as the same authority without a statement. Kept as a corpus check on verifiers |
| `CONTEXT_CONFLICT` | `unresolved` | yes | the verifier context contradicts itself on a fact the result depends on |
| `CONTEXT_INVALID` | `unresolved` | yes | the verifier context breaks its own rules, such as a key binding naming a party absent from the party records |
| `VERIFIER_RESOURCE_LIMIT` | `unresolved` | reserved | the verifier stopped on its own processing budget, which says nothing about the input. Used only in a report outside the result object (section 14), never in a result object |
| `TIME_ACCURACY_UNAVAILABLE` | `unresolved` | yes | proposed. The token states no accuracy and the policy entry assumes none |
| `AUTHORITY_VIA_ACTION_UNRESOLVED` | `unresolved` | yes | proposed. An assertion names an action and no context statement links it to an authority |
| `AUTHORITY_EQUIVALENCE_UNRESOLVED` | `unresolved` | yes | proposed. Two references in different namespaces with no statement saying whether they name the same authority or instance |
| `AUTHORITY_UNSTATED` | `unresolved` | yes | proposed. An assertion names no authority and no link supplies one for question_relevance |
| `INSTANCE_UNRESOLVED` | `unresolved` | yes | proposed as a result reason. The question needs instance identity and an end names no instance |

Diagnostic findings, reported in `findings` and never as a property state:

| finding | 0.1 | meaning |
| --- | --- | --- |
| `DUPLICATE_ARTIFACT` | yes | the same artifact was presented in more than one document, so it is not evidence of another event |
| `INPUT_LIMIT_EXCEEDED` | yes | proposed. More documents than section 14 allows. Nothing else is evaluated |
| `CONTEXT_SHAPE_INVALID` | yes | proposed. The context lacks a required field or has a wrong container type (section 7.1). Nothing else is evaluated |
| `PAYLOAD_ONLY_TIME_EVIDENCE` | crosswalk | in a native record, time evidence covers content but not the signed artifact. Other entries are still evaluated |
| `PENDING_TIME_ATTESTATION` | experimental | an OpenTimestamps entry matches the artifact digest and has only pending calendar attestations |
| `EVENT_IDENTITY_UNRESOLVED` | experimental | two assertions may describe the same event and the evidence cannot settle it |
| `CONFLICTING_ASSERTIONS` | experimental | two authentic assertions of the same kind about the same established event and authority instance give different values for a material field |
| `INSTANCE_UNRESOLVED` | experimental | an identifier may have been reused and nothing shows which authorization a withdrawal applies to |

## Appendix E. Changes relative to #271
#271 (Agent-Authority-Conformance/aps-conformance-suite, posted by aeoess) is the text this draft is compared with, line by line, so that a maintainer reading #271 and this appendix understands every material change without our internal rounds. Each row gives what #271 posted, what this draft proposes, why, the effect on an implementation of the posted text, and the vectors that exercise it. A row marked "inherited" restates a requirement of a cited standard, and one marked "new" is a restriction this binding adds. Raising these in #271 needs Tima's approval.

The change type column separates kinds of change that must not be confused. Inherited: already required by a standard the binding cites. Clarification: makes the #271 contract determinate without changing what it accepts. New restriction: narrows what 0.1 accepts. Relaxation: accepts what #271 refused. Addition: a rule #271 did not have. Scope deferral: moves an operation out of 0.1. Changed outcome: the same input gives a different result than #271 describes. A row names every type that applies, so a row that is partly a clarification also names what it adds, restricts, defers or changes. A limit of the reference implementation is never a change of the binding and is not listed here. Those limits are in CAPABILITY.md and Appendix C.

| # | change type | #271 posted | proposed here | reason | effect on an implementation of #271 | vectors |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | scope deferral | evidence types rfc3161 and opentimestamps | rfc3161 only. OpenTimestamps experimental (A.2) | no block time interpretation is defined, so two verifiers could not agree on a bound | reports UNSUPPORTED_EVIDENCE_MECHANISM for OpenTimestamps entries | V14-T08 |
| 2 | new restriction, scope deferral | no restriction on timestamp signature algorithms | RSA PKCS #1 v1.5 or ECDSA with SHA-2, the named hash equal to the digest. RSA-PSS and Ed25519 out (A.5) | the algorithm field is unsigned and can be relabelled. OpenSSL 3.0.13 and 3.0.2, the versions tested, cannot verify RSA-PSS tokens with ts -verify or produce Ed25519 ones | must refuse mismatched pairs, RSA-PSS and Ed25519 | V14-TP11 to TP15 |
| 3 | addition, new restriction | bound is the time plus stated accuracy, or the context default | U = genTime + max(floor, accuracy) with a floor per entry. A bound beyond year 9999 is invalid | a floor lets an operator widen bounds for authorities that truncate, and the token cannot narrow below it | identical with floor 0, within the time range of section 4 and the other rules of this profile | V14-T01, T06, TP01 to TP05 |
| 4 | addition, new restriction, scope deferral | timestamp policy lists trusted authority certificates, a default accuracy, block data and a block mapping | {policy_id, version, entries}. The entry is chosen by signer certificate digest and policy OID, with its own anchors, floor, absent accuracy and compromised_at | a policy keyed on the issuing CA alone accepted any authority under that CA (round 8). A non-null compromised_at withholds every bound from that entry with TIME_EVIDENCE_TRUST_UNAVAILABLE and is never compared with genTime, and CRL and OCSP are not consulted | must pin the signer and match the policy OID, and withhold bounds from a compromised entry | V14-TP09, TP10, TP20 to TP27, T04 |
| 5 | scope deferral | algorithm policy and correlation policy in the context | neither in 0.1. PROHIBITED_ALGORITHM reserved | the binding fixes its algorithms, and correlation has no defined rule yet | never produces PROHIBITED_ALGORITHM | none |
| 6 | scope deferral | EVENT_IDENTITY_UNRESOLVED, the CONFLICTING_ASSERTIONS detector, supersedes, corroborates | experimental (A.4) | there is no event identity rule and no list of material fields per kind | produces none of them in 0.1 | none |
| 7 | clarification, addition, changed outcome | authority statements name identifiers from different namespaces for one authority instance | same_authority and same_instance statements join references into classes. One identity operation decides between whole classes: same, different when distinct classes share a namespace, undetermined otherwise. A statement may join values of one namespace as aliases, but a class whose values in one namespace are connected only through another namespace is contradictory, and comparisons of unequal references involving it are CONTEXT_CONFLICT, while equal references stay same because equality is decided before classes (7.3) | authority and instance are different questions, a missing statement across namespaces leaves sameness undetermined, deciding on classes keeps the outcome from depending on which alias a record carries, and an alias inside a namespace must be stated in that namespace | reports AUTHORITY_EQUIVALENCE_UNRESOLVED where it might have reported a mismatch, a mismatch where an alias's class shares a namespace, and CONTEXT_CONFLICT for fan-in through another namespace | V14-U10 to U17, D05, D06, G11, G12, H06, H07 |
| 8 | clarification, scope deferral, changed outcome | SUBJECT_OR_AUTHORITY_MISMATCH: an assertion evaluated against an authority, instance or subject it does not name | two references different under 7.3, or a record whose action maps elsewhere | 0.1 has no subject field, and a mismatch needs proof of difference | narrower use | V14-U04, U14, Q02 |
| 9 | clarification, changed outcome | NAMESPACE_MISMATCH, failed, for equal values across namespaces treated as one | reserved and never produced. A conforming verifier reports AUTHORITY_EQUIVALENCE_UNRESOLVED | the code describes a verifier error, not a property of the input | never produces it | V14-U11 |
| 10 | clarification, scope deferral | the question names its target, such as an authority instance and subject | an optional question {authority_ref, authority_instance, instance_required}, no subject. Without one, question_relevance is not reported | the revocation profile has no subject field | no subject in the question | V14-Q01 to Q09, U19 |
| 11 | clarification, new restriction, scope deferral | representation: party, principal, kinds, an optional interval, completeness by period and purpose | rows with representative, principal, kinds and an interval (null for unbounded), completeness by kinds | purpose had no defined values, while kinds can be checked. Rows may list any of the five kinds, but 0.1 reads them only for the recipient of an acknowledgement | completeness keyed by kinds, read only for acknowledgements | V14-L08 to L21 |
| 12 | new restriction | a link to another artifact names its relation, digest and optionally an assertion_id | assertion_id required | every revocation relation is between assertions, and the kind check needs the target assertion | such links fail assertion_structure | V14-L29 |
| 13 | addition | none | action_ref with operator action statements (proposed). Presented action records experimental (A.6) | argentum-core identifies authority through an action, and its maintainer described the evidence that needs | a new optional field and context list | V14-U01 to U09, P09 |
| 14 | clarification, addition, changed outcome | correlation output reports whether typed links hold, and a failed assertion_structure blocks every link from or to that assertion | per link reference_resolution, attributed_link_claim, authority_match, relationship_support and recipient, each with an ordered rule. Per assertion authority_resolution, action_authority_link and question_relevance. In reference_resolution a source kind that may not use the relation gives LINK_MISMATCH before target availability is checked (13.2). A failed assertion_structure still prevents relationship_support and recipient on its links, but authority_match is computed from that end's well-formed authority fields (R13-16, section 8.2) | two verifiers need the same decision order to agree, and naming an authority is a separate question from whether a malformed assertion supports a relationship | defines the results to report, and reports authority_match on a link whose end failed assertion_structure, where #271 blocked the whole link | most L, U and Q vectors, V14-H34, H48 |
| 15 | addition | codes as listed | adds the reasons TIME_ACCURACY_UNAVAILABLE, AUTHORITY_VIA_ACTION_UNRESOLVED, AUTHORITY_EQUIVALENCE_UNRESOLVED, AUTHORITY_UNSTATED and INSTANCE_UNRESOLVED (also kept as an experimental finding), and the findings INPUT_LIMIT_EXCEEDED and CONTEXT_SHAPE_INVALID. Marks PROHIBITED_ALGORITHM and NAMESPACE_MISMATCH reserved, WITHDRAWAL_STATUS_UNRESOLVED, OUT_OF_FAMILY_ASSERTION and PAYLOAD_ONLY_TIME_EVIDENCE crosswalk only, PENDING_TIME_ATTESTATION, EVENT_IDENTITY_UNRESOLVED and CONFLICTING_ASSERTIONS experimental (Appendix D) | cases the posted codes could not name, and codes 0.1 has no mechanism to produce | new codes, and some posted codes are never produced by 0.1 | V14-T05, U01, U10, Q08, U19, M01, C01 |
| 16 | new restriction, scope deferral | document size and depth limits | adds at most 256 documents per evaluation, checked before hashing | input limits bound what a verifier accepts. Processing work is bounded separately by budgets, which are implementation choices. A budget stop produces no result object, because 0.1 defines results only for completed evaluations and leaves partial results to a later version (section 14) | refuses larger evaluations, and gives no result object after a budget stop | V14-M01, M02. The budget rule has no vector (R14-02) |
| 17 | inherited, new restriction | stage 1 under I-JSON refuses number tokens, duplicate keys and lone surrogates, and counts depth on objects and arrays. Unknown keys in the envelope, artifact and protected content are malformed | inherited from I-JSON and now stated: noncharacters refused, and the bytes must be well-formed UTF-8 (RFC 3629). New: a leading byte order mark is refused, which RFC 8259 section 8.1 would let a parser ignore, an empty assertion_id is malformed, the record content's keys are closed too, and a null in a field this binding defines is malformed at stage 2, fails assertion_structure inside an assertion and fails only its entry inside an evidence entry. An assertion field its kind does not define is included in the digest, listed in unknown_fields and never interpreted. An assertion of an unsupported kind has no field table and its links are not read | room for later fields inside assertions without letting them be interpreted, and parsers that disagree on noncharacters | must not fail on extra assertion fields, and must refuse noncharacters, empty identifiers and nulls in defined fields | V14-P05, P13 to P18, S05, S30 to S32, B12, G16, and the byte cases of test_utf8_14.py (R3-11) |
| 18 | clarification, new restriction | times in UTC, `YYYY-MM-DDTHH:MM:SS` with an optional fraction of 1 to 9 digits, uppercase T and Z, compared as instants | retained from #271: that form and comparison as instants. Clarified: calendar validity and ASCII digits, which RFC 3339 already requires. New restrictions: years 0001 to 9999, no leap second, comparison in exact integer nanoseconds over the whole range, including when deciding whether two policy entries are identical. evaluation_time is not checked, because no rule reads it | parsers disagreed on invalid dates and Unicode digits, and 64-bit nanosecond counts overflow after 2262 | refuses year 0000, second 60 and times outside the range | V14-S24 to S29, B02, B11, D27 |
| 19 | addition | declaration fields not posted (they are in #311) | declaration with optional declared_at and declared_effective_at, either, both or neither | a native record may not say which time it carries. How a crosswalk maps argentum-core's revoked_at is a crosswalk decision recorded in Appendix B, not a rule of this binding | none | V14-P09, D11 |
| 20 | clarification, addition, scope deferral | results per assertion with an optional summary by kind | result object, presence rules and comparison (8.3 to 8.5). A state and its reason are one string, `state:REASON`. No summary by kind | two verifiers must report identical objects to be compared on a vector, and a summary would add nothing the per-assertion results lack | defines the output | all |
| 21 | no change | Ed25519 external sets pinned by commit and hash, plus record vectors | no change: implemented as posted, speccheck and CCTV pinned, record vectors for each condition | listed so a reader sees it was done | none | V14-I04 to I09, ed25519_external14.py |
| 22 | no change | behavior assessments as cases in lease-revocation-axes and ancestor-revocation-chain | no change to the proposal. This binding states its boundary: it evaluates records and evidence, and behavior assessments stay in those families (sections 13.6 and 17) | the binding has no propagation or timing model, and #271 already places behavior cases in those families | none | none |
| 23 | clarification, scope deferral | four inputs: documents, verifier context, a versioned verification policy, the question | two inputs: documents and the context. The question and the timestamp policy are fields of the context. There is no separate verification, algorithm or correlation policy, and results name context_id and the timestamp policy's id and version | 0.1 fixes its algorithms, has no separate correlation policy (typed links are evaluated under section 13), and the only policy it needs is the timestamp policy | reads the question and policy from the context | all |
| 24 | clarification, addition | an optional observed_at for the identified artifact | a list of observations, each for one digest. The earliest bound wins, sources name every item giving it, and a malformed observation withholds existence of its digest | an operator may hold several observations of one digest, and a defect that could hide an earlier bound must not produce a later one | accepts many observations | V14-T16, E01 to E03 |
| 25 | clarification, addition, changed outcome | structure applies to the artifact | structure applies to each presented document by input id. Artifacts are keyed by digest, and one artifact in several documents is one artifact with a DUPLICATE_ARTIFACT finding | a malformed document has no artifact to key a result by | reports structure per document | V14-S02, T14 |
| 26 | clarification, scope deferral, changed outcome | registration and event_time in the property table, never established by the first binding | kept in 8.2 as never established, and left out of the result object | a property no 0.1 mechanism can produce would only add constant values to compare | does not report them | none |
| 27 | scope deferral | four answers per assertion, the last whether the underlying event is independently established | not reported. Section 13.6 says what results do and do not show together | 0.1 has no mechanism that establishes an event | does not report it | none |
| 28 | clarification, changed outcome | LINK_TARGET_UNAVAILABLE when the artifact or assertion a link names was not presented | only when the artifact is absent. A missing assertion in a presented artifact, or one of an unsupported kind, is LINK_MISMATCH | a presented artifact shows the assertion is not there, which is a mismatch, not unavailability | reports LINK_MISMATCH for a missing assertion | V14-L01, L02, D09 |
| 29 | clarification, addition | CONTEXT_INVALID for a key binding naming an absent party, CONTEXT_CONFLICT for contradictions | a table of what each context defect reaches (7.2), a CONTEXT_SHAPE_INVALID finding for a context of the wrong shape, checked before everything else, and an ordered list of attribution reasons (9.2). A party_id is the context's handle for a party and is never an identifier, so it cannot match a reference in a record (7.1, R7-25) | two verifiers must agree on which results a defect touches and in which order reasons apply | defines the reach of each defect | V14-A12 to A23, C01, C02, B01 to B06, H49 |
| 30 | inherited, new restriction, relaxation | rfc3161 is a DER TimeStampToken under RFC 3161 and RFC 5816 whose imprint equals the artifact digest | the whole token X.690 DER with two relaxations: the order of the certificate set and of the revocation information set is not checked, so a token #271 would refuse for that order is accepted. Inherited: TSTInfo and the signed attributes DER (RFC 3161, RFC 5652), certificates DER (RFC 5280), ECDSA values DER. Every embedded certificate is checked for DER, used or not. The entry check of section 3 stage 3 precedes the policy check. Signer chosen by identifier, signature and, among certificates of one key, the signing certificate attribute. RFC 5280 path validation with any-policy and constraints processed, plus the anchor's validity at genTime, which RFC 5280 does not require. Not processing the trust anchor's extensions as path constraints is a choice of this binding, which RFC 5280 section 6.2 permits and does not require. The policy is checked before any token is read, TSTInfo is evaluated completely before the imprint, and an imprint that is not 32 bytes is invalid (10.1). Added in round 14h, each marked by origin. Inherited: content-type, message-digest and signing-time have one value (RFC 5652 section 11), SigningCertificate and SigningCertificateV2 one value (RFC 5035 section 5.4), unsigned attributes are not empty (RFC 5652 section 5.3), the SignerInfo digest algorithm and SHA-2 entries have absent or NULL parameters (RFC 5754 section 2), issuerSerial holds only a directoryName for a public key certificate (RFC 5035 section 5.4.1.1), and validity includes both endpoint instants at the exact genTime, with one path valid at that instant (RFC 5280 section 4.1.2.5). Restrictions of this binding: those attribute counts are checked at step 1, before signer discovery, so the refusal names no policy entry, every other digestAlgorithms entry also has absent or NULL parameters, membership in digestAlgorithms is by object identifier, a present tsa must name the signer by DER bytes as the subject directoryName or a subjectAltName entry, and the issuerSerial directoryName is compared with the signer's issuer by DER bytes | a token must be well formed or not under every verifier, signers write certificate sets in chain order, and renewed certificates keep their key | refuses non-DER tokens and unused malformed certificates, accepts any certificate order, reports CONTEXT_INVALID under a broken policy | V14-TP06, TP09, TP31, B07 to B15, D14 to D26, G01 to G10, G25, G26, H01 to H05, H56 to H60, H63 to H65, H71 to H78, H85 to H88 |
| 31 | clarification, changed outcome | UNSUPPORTED_BINDING when the verifier does not implement the named binding | set aside only for a document whose envelope, artifact and protected content have this binding's container shape and name another binding. Anything else is read under 0.1 and fails if malformed | a later binding may change field forms, but a document that is not even shaped like one is not evidence of another binding | reports MALFORMED_ARTIFACT for a misshapen document naming another binding | V14-S09, D03, D04 |
| 32 | no change | RFC 8785 canonical JSON, including recursive UTF-16 property ordering, string serialization and UTF-8 output | no change to the requirement. 5.2 adds the cases where general serializers differ from RFC 8785, and vectors exercise them | a verifier that sorts by code point computes another signing input for names above U+FFFF | none, if it implements RFC 8785 as posted | V14-D01, D02 |
| 33 | no change | the lab's rules on author-produced and independent runs carry over | unchanged. Appendix G records the runs of implementers 1 and 3 under stated conditions, and does not claim they meet the lab's authorship criteria for independence | the number of implementations is not by itself independence | none | none |

Consistency with #311: the five revocation kinds match #311's request, declaration, acknowledgement, application and notification. #311's event identifier corresponds to event_ref. The evidence_package form and the other four record forms are outside this binding.

## Appendix F. Requirement identifiers

Stable identifiers for the normative requirements of this draft (138 after the round 14h additions). An identifier never changes meaning. A withdrawn requirement keeps its identifier. Corpus vectors cite these identifiers. TRACEABILITY.md lists, for each, the vectors, the outcome the key results of each vector check, whether an implementer other than the reference agreed on it, and the reason for each requirement without a vector. A requirement with vectors is mapped. Only the outcomes listed there are exercised.

| id | section | requirement |
| --- | --- | --- |
| R3-01 | 3 | stage 1: a document that is not I-JSON (duplicate key, JSON number, lone surrogate) is MALFORMED_ARTIFACT |
| R3-02 | 3 | stage 1: more than 1,048,576 bytes of UTF-8 is MALFORMED_ARTIFACT, exactly that many is accepted |
| R3-03 | 3 | stage 1: nesting deeper than 64 open objects and arrays, envelope at depth 1, is MALFORMED_ARTIFACT, exactly 64 is accepted |
| R3-04 | 3 | stage 2: envelope, artifact and protected shaped, binding a non-empty string other than this binding: unresolved UNSUPPORTED_BINDING |
| R3-05 | 3 | stage 2: more than 256 assertions or more than 32 evidence entries is MALFORMED_ARTIFACT |
| R3-06 | 3 | a failed document never stops the evaluation of other documents |
| R3-07 | 3 | stage 3: each evidence entry is evaluated alone and affects only existence |
| R3-08 | 3 | an unknown key in the envelope, artifact, protected content or record content is MALFORMED_ARTIFACT |
| R3-09 | 3 | a field the assertion kind does not define is included in the digest, listed in unknown_fields, and never interpreted |
| R3-10 | 3 | stage 1: a noncharacter (U+FDD0 to U+FDEF, U+xFFFE, U+xFFFF) in any string or member name is MALFORMED_ARTIFACT, as I-JSON requires |
| R3-11 | 3 | stage 1 at the byte boundary: bytes that are not well-formed UTF-8 (RFC 3629), or that begin with a byte order mark, are MALFORMED_ARTIFACT |
| R3-12 | 3 | the digest is computed from the same parsed value that is evaluated, so documents differing only in formatting give one artifact |
| R3-13 | 3 | producer: a producer does not rely on a verifier reading an unknown field |
| R4-01 | 4 | binary values are lowercase hex only: uppercase, a trailing newline or a wrong length fails |
| R4-02 | 4 | times: RFC 3339 UTC, uppercase T and Z, 1 to 9 fraction digits, real calendar dates, seconds 00 to 59, years 0001 to 9999 |
| R4-03 | 4 | times are compared as integer nanoseconds, exact over the whole range |
| R4-04 | 4 | typed references have exactly namespace and value, both non-empty strings |
| R5-01 | 5.1 | protected content has exactly binding, alg, pub, content. alg other than Ed25519 is MALFORMED_ARTIFACT |
| R5-02 | 5.1 | assertions is a non-empty list of objects with unique string assertion_id values |
| R5-03 | 5.2 | the signature covers the binding name, one 0x00 byte and the RFC 8785 canonical protected content |
| R5-04 | 5.3 | the artifact digest is SHA-256 over the canonical signed artifact, signature included |
| R5-05 | 5.4 | the evidence layer is outside the signature: adding evidence does not change the digest |
| R5-06 | 5.4 | the same artifact in several documents is one artifact, evidence from all counts, one DUPLICATE_ARTIFACT finding |
| R5-07 | 5.1 | an empty assertion_id is MALFORMED_ARTIFACT, because identifiers are non-empty |
| R5-08 | 5.2 | canonical JSON is RFC 8785: member names sorted by UTF-16 code units, strings escaped as RFC 8785 says |
| R6-01 | 6 | a non-canonical public key encoding is INVALID_VERIFICATION_KEY |
| R6-02 | 6 | the identity point or a key outside the prime-order subgroup is INVALID_VERIFICATION_KEY |
| R6-03 | 6 | a non-canonical R is INVALID_SIGNATURE |
| R6-04 | 6 | S not less than L is INVALID_SIGNATURE |
| R6-05 | 6 | the equation is checked without the cofactor: an R with a small-order component fails |
| R7-01 | 7.2 | a key binding or representation row naming a party absent from the party records is CONTEXT_INVALID |
| R7-02 | 7.2 | an interval whose end is not after its start, or a malformed reference or statement, is CONTEXT_INVALID |
| R7-03 | 7.2 | one identifier in two party records is CONTEXT_CONFLICT for results that need it |
| R7-04 | 7.2 | two bindings of one key to distinct parties over overlapping intervals is CONTEXT_CONFLICT where the overlap meets W |
| R7-05 | 7.2 | action statements for one action combine under the complete comparison and precedence rules of section 7.3 |
| R7-06 | 7.2 | a context defect affects only results that depend on the defective facts |
| R7-07 | 7.3 | identity: equal, or joined by statements of the right kind into one consistent class, is same, transitively. A comparison of unequal references involving a contradictory class is CONTEXT_CONFLICT (7.3) |
| R7-08 | 7.3 | identity: two distinct classes that share a namespace are different, so equal namespaces with different values and no statement are different |
| R7-09 | 7.3 | identity: different namespaces, no statement is undetermined, including equal values |
| R7-10 | 7.3 | a same_authority statement never makes two instances the same |
| R7-11 | 7.2 | a question with instance_required that names no instance is CONTEXT_INVALID |
| R7-12 | 7.2 | invalid party records (shape, empty identifier, duplicate party_id) make attribution CONTEXT_INVALID, and through it every result that needs attribution |
| R7-13 | 7.2 | a key binding row that is malformed makes attribution CONTEXT_INVALID for its key, or for every key when its own key is unreadable |
| R7-14 | 7.1 | a context missing a required field or with a wrong container type: one CONTEXT_SHAPE_INVALID finding and no other result |
| R7-15 | 7.3 | equal references are same without consulting statements, even when the statements are malformed |
| R7-16 | 7.1 | the context shape is checked before anything else, the document limit included |
| R7-17 | 7.1 | extra top-level context fields and an evaluation_time that is not a section 4 time change no result |
| R7-18 | 7.2 | a list row of the wrong type is a value defect of that list, read as the 7.2 table says |
| R7-19 | 7.3 | identity is a property of consistent classes: a statement may join values of one namespace, and a class differs from every distinct class sharing a namespace with it. Equal references are same before classes are formed. Otherwise a contradictory class gives CONTEXT_CONFLICT and a malformed statement CONTEXT_INVALID, ranked as 7.3 states |
| R7-20 | 7.3 | per class and namespace, the references of that namespace must be connected by edges between references one statement names together, otherwise comparisons of unequal references involving the class are CONTEXT_CONFLICT |
| R7-21 | 7.3 | a malformed statement of either kind makes every unequal comparison CONTEXT_INVALID, and a statement repeating one reference is well formed |
| R7-22 | 7.2 | party_id and identifiers are non-empty, and one record may list an identifier more than once |
| R7-23 | 7.1 | every context row and the verification question have exactly their listed keys, and instance_required is a boolean |
| R7-24 | 7.3 | in one comparison CONTEXT_INVALID precedes CONTEXT_CONFLICT, and the authority and instance comparisons of one action are ranked together |
| R7-25 | 7.1 | a party_id is not an identifier: an identifier that no record lists is unknown, even when it equals a party_id |
| R8-01 | 8.1 | every property result is "state" or "state:REASON", failed and unresolved always carry a registered reason. The other members of the result object have the shapes of 8.3 |
| R8-02 | 8.3 | documents are keyed by input id, artifacts by digest with their inputs, evidence identified by input and position |
| R8-03 | 8.3 | provenance has the shapes of section 8.3 and names only, and all, the items used |
| R8-04 | 8.4 | keys are present, null, empty or omitted exactly as the table of section 8.4 says |
| R8-05 | 8.5 | collections are ordered or compared as sets exactly as the table of section 8.5 says |
| R8-06 | 8.3 | upper_bound is minimal RFC 3339: no zero fraction, no trailing zeros |
| R8-07 | 8.2 | when integrity is not established, attribution is not_established, whatever the context says |
| R9-01 | 9.1 | W is (-inf, U], U the earliest established existence bound. Times inside the artifact are never used |
| R9-02 | 9.2 | established when the issuer intervals cover W and no distinct party binding overlaps it |
| R9-03 | 9.2 | failed ATTRIBUTION_FAILED when distinct parties cover W and no issuer binding overlaps it |
| R9-04 | 9.2 | unresolved attribution reasons are chosen in the order of section 9.2, ending with KEY_VALIDITY_UNRESOLVED |
| R9-05 | 9.2 | a finite valid_until needs U strictly before it. A finite valid_from alone cannot cover W. Adjacent intervals combine |
| R9-06 | 9.3 | self_attestation follows the six rows of section 9.3. not_applicable whenever basis is not exactly self |
| R9-07 | 9.2 | unresolved reasons in order: KEY_BINDING_UNAVAILABLE, CONTEXT_INVALID for the key, issuer in two records, ISSUER_IDENTITY_UNRESOLVED, binding conflict in W |
| R10-01 | 10 | evidence of a type other than rfc3161, in an entry that passed section 3 stage 3, is unresolved UNSUPPORTED_EVIDENCE_MECHANISM |
| R10-02 | 10.1 | step 1: the whole token is DER (definite minimal lengths, primitive strings, minimal integers, DER booleans, empty NULL, valid object identifiers, SET OF order, nothing after the ContentInfo), TSTInfo included, except the order of the certificate set and of the revocation information set |
| R10-03 | 10.1 | step 2: SignedData version 3, one SignerInfo with signed attributes, version matching its identifier, digest listed |
| R10-04 | 10.1 | step 2: digests SHA-2 only with absent or NULL parameters, signature RSA PKCS #1 v1.5 or ECDSA, a named hash equal to the digest. RSA-PSS and Ed25519 refused |
| R10-05 | 10.1 | step 3: no candidate certificate for the signer is TIME_EVIDENCE_TRUST_UNAVAILABLE, a failing signature is INVALID |
| R10-06 | 10.1 | step 4: TSTInfo version 1, a 32-byte SHA-256 imprint (else INVALID) equal to the digest (else UNBOUND), no critical extension |
| R10-07 | 10.1 | step 5: entry chosen by signer certificate digest and policy OID. None is TRUST_UNAVAILABLE, differing duplicates CONTEXT_CONFLICT, identical count once |
| R10-08 | 10.1 | step 6: one path to an entry anchor valid at the exact genTime instant, fraction and both validity endpoints included, no platform store, signer validity and critical timestamping-only EKU even when it is an anchor |
| R10-09 | 10.1 | step 7: an entry with compromised_at gives TRUST_UNAVAILABLE, the time is never compared |
| R10-10 | 10.1 | step 8: U = genTime + max(floor, accuracy). No accuracy and no absent_accuracy is TIME_ACCURACY_UNAVAILABLE |
| R10-11 | 10.1 | step 8: accuracy domain (seconds 0 to 2^31-1, millis and micros 1 to 999, order). Empty Accuracy is zero |
| R10-12 | 10.1 | step 8: a bound beyond 9999-12-31T23:59:59.999999999Z is TIME_EVIDENCE_INVALID |
| R10-13 | 10.2 | policy shape: exact keys, strict base64 DER certificates, non-empty anchors, integers 0 to 2^53-1, else CONTEXT_INVALID |
| R10-14 | 10.3 | a trusted observation bounds exactly the digest it names |
| R10-15 | 10.4 | existence: earliest bound with every source giving it, else the first unresolved entry, else not_established. A failed entry never fails existence |
| R10-16 | 10.2 | one invalid entry or header makes the whole timestamp policy invalid: every rfc3161 entry that passed section 3 stage 3 is CONTEXT_INVALID |
| R10-17 | 10.1 | step 6: the trust anchor a path ends at must be valid at genTime. An expired anchor that ends no path changes nothing |
| R10-18 | 10.1 | step 6: a token without a signing certificate attribute (ESSCertID or ESSCertIDv2) is TIME_EVIDENCE_INVALID |
| R10-19 | 10.1 | step 4 reads TSTInfo completely, genTime form, accuracy encoding and extensions included, before the imprint is compared and before entry selection, so these failures name no entry |
| R10-20 | 3 | stage 3: entry shape and proof encoding are checked for every entry before its type |
| R10-21 | 10.3 | a malformed observation makes existence of the digest it names CONTEXT_INVALID, of every digest when its digest is unreadable |
| R10-22 | 10.2 | the timestamp policy is checked before any token is read: an invalid policy makes every rfc3161 entry that passed section 3 stage 3 CONTEXT_INVALID, tokens that are not DER included |
| R10-23 | 10.2 | entries are identical when compromised_at denotes the same time, compared as integer nanoseconds |
| R10-24 | 10.1 | step 1: the order of the embedded certificate set and of the revocation information set is not checked. Every other SET OF, the signed and unsigned attributes included, is in DER order |
| R10-25 | 10.1 | step 6: RFC 5280 path validation with any-policy as the initial policy set, explicit policy not required by the verifier, name and policy constraints processed |
| R10-26 | 10.1 | step 3: when several matching certificates verify, the signer is the one the signing certificate attribute names |
| R10-27 | 10.1 | step 1: every embedded certificate, used or not, is a DER X.509 certificate |
| R10-28 | 10.1 | step 1: an ECDSA signature value is a DER ECDSA-Sig-Value with nothing after it |
| R10-29 | 10.1 | step 6: a present issuerSerial in the signing certificate attribute must name the signer |
| R10-30 | 10.2 | among identical policy entries, provenance names the lowest position |
| R10-31 | 10.1 | ESSCertIDv2 uses SHA-256, SHA-384 or SHA-512 with absent or NULL parameters, and omits id-sha256 without parameters, its DEFAULT value |
| R10-32 | 10.1 | step 1: every tag number in every class is in the low-tag-number form, 0 to 30, a restriction of this profile |
| R10-33 | 10.1 | step 1: content-type, message-digest and signing-time (RFC 5652 section 11) and SigningCertificate and SigningCertificateV2 (RFC 5035 section 5.4) each have exactly one value, failing before any signer is sought |
| R10-34 | 10.1 | step 4: a present tsa names the signer, a directoryName equal to its subject or a GeneralName equal to one of its subject alternative names, by DER bytes |
| R10-35 | 10.1 | step 1: a signed attribute type appears at most once in the signed attributes |
| R10-36 | 10.1 | step 3: a SignerInfo naming a subject key identifier matches only a certificate whose subjectKeyIdentifier extension holds that value, never a value computed from the key |
| R11-01 | 11 | record content has exactly record_form (revocation_record), record_id, record_issuer, recorded_at, assertions |
| R11-02 | 11 | producer: record_id is unique among the records of one record_issuer |
| R12-01 | 12.1 | assertion base: actor non-empty, basis one of five values, optional actor_role and event_ref well formed |
| R12-02 | 12.2 | kind table: required fields present and not null, authority on request, declaration and report, required links |
| R12-03 | 12.2 | outcome values, applied_at only with applied or partially_applied |
| R12-04 | 12.2 | an unknown kind is unresolved UNSUPPORTED_ASSERTION_KIND, its links are not read and unknown_fields is omitted |
| R12-05 | 12.3 | scope forms, omitted scope reported as unknown with derived provenance |
| R12-06 | 12.4 | authority_instance only with authority_ref |
| R12-07 | 12.4 | authority_resolution steps 1 to 4, including both fields against statements under the identity operation |
| R12-08 | 12.4 | action_authority_link: established only through statements, never from authority_ref as written |
| R12-10 | 12.1 | a missing kind, or one that is not a string, is failed STRUCTURE_INVALID_FOR_KIND. Only a string kind outside the five is unsupported |
| R12-11 | 12.1 | actor_role may be any string, empty included |
| R12-12 | 3 | a null inside an unknown field is allowed and receives no interpretation, though it is part of the signed content. A null in a field the kind defines fails assertion_structure |
| R13-01 | 13.1 | link forms, the same link twice, an extra key: STRUCTURE_INVALID_FOR_KIND and no links read |
| R13-02 | 13.1 | relations allowed only between the kinds of the table |
| R13-03 | 13.2 | reference_resolution: established, LINK_TARGET_UNAVAILABLE, LINK_MISMATCH including a self link |
| R13-04 | 13.2 | attributed_link_claim from the source alone |
| R13-05 | 13.2 | relationship_support table, first matching row, both ends authority_resolution as inputs |
| R13-06 | 13.3 | authority_match steps 1 to 8, source before target |
| R13-07 | 13.4 | recipient table rows 1 to 10 (link, target kind, claim, basis, self_attestation, target soundness, party conflict, same party) |
| R13-08 | 13.4 | recipient by representation over the source W, rows of the issuer party, recipient party and kind acknowledgement |
| R13-09 | 13.4 | RECIPIENT_MISMATCH only with completeness covering W and no such representation row overlapping W |
| R13-10 | 13.4 | an invalid representation or completeness list gives CONTEXT_INVALID once the representation rows are reached |
| R13-11 | 13.5 | relevance of an assertion naming authority: its resolution, else comparison with the question |
| R13-12 | 13.5 | relevance through links, over as many hops as the kinds allow, existential, unresolved before failed, link order |
| R13-13 | 13.5 | relevance does not require an authentic target, only a well-formed one |
| R13-14 | 13.2 | a link to an assertion of an unsupported kind fails reference_resolution with LINK_MISMATCH |
| R13-15 | 13.3 | step 8 compares the resolved instances, so an instance resolved through action statements counts |
| R13-16 | 8.2 | an end whose assertion_structure failed is resolved by 12.4 from its well-formed authority fields, a malformed one read as absent |
| R14-01 | 14 | more than 256 documents: one INPUT_LIMIT_EXCEEDED finding, empty inputs and artifacts, nothing hashed |
| R14-02 | 14 | a verifier that stops on a budget produces no result object, a result object is always a completed evaluation, and VERIFIER_RESOURCE_LIMIT never appears in one |
| R16-01 | 16 | process: an implementation publishes its capability limits and the checks of any adapter it uses |
| R16-02 | 16.1 | process: expected and key results are withheld from an implementer until its first run is preserved with hashes |

## Appendix G. Independent build record (gate 8)
Each subsection records what was decided and believed at its time, unchanged. Where a later subsection changes a decision or an explanation, the later one holds, and the earlier text stays as the record of what that run was given.
An implementer working only from draft 5, the public standards, the schemas and 176 blind inputs (no expected results, no key results, blank descriptions) built a verifier and ran every input. Its isolation was by instruction inside the same machine as the reference verifier, which is a stated limit of this run. It wrote down 34 ambiguities before deciding each.

Result before any correction: 174 of 176 vectors and 255 of 256 key results agreed with the reference verifier's expected results.

| vector | difference | traced to | resolution |
| --- | --- | --- | --- |
| V14-P14 | missing kind: the build said failed STRUCTURE_INVALID_FOR_KIND, the reference said unresolved UNSUPPORTED_ASSERTION_KIND | reference verifier, against draft 5 section 12.1 (kind is required) | reference corrected. Vector expectation changed. 12.1 now says it outright |
| V14-TP04 | accuracy millis 0: both invalid, the build named the selected policy entry, the reference named none | draft 5 placed the accuracy domain in step 8, after entry selection, while the reference checks it while reading TSTInfo | text changed: step 4 reads TSTInfo completely before selection, so a malformed token gets the same result under every policy (superseded in draft 8: the claim holds only once the signer is found). Vector V14-TP34 added |

Decisions on the 34 recorded ambiguities. "Ref" says whether the reference verifier changed.

| # | question | decision in draft 6 | ref | vector |
| --- | --- | --- | --- | --- |
| A1 | where structure stops inside assertions | stage 2 reads only assertion_id, the rest is assertion_structure (3) | no | V14-S25 to S28 |
| A2 | null inside an assertion | null in a defined field fails assertion_structure, null in an unknown field changes nothing (3, 4) | no | V14-P13, P15, P18 |
| A3 | missing kind | failed STRUCTURE_INVALID_FOR_KIND (12.1) | yes | V14-P14, P17 |
| A4 | unsupported kind and the base fields | nothing else is checked (12.1) | yes | V14-P06 |
| A5 | defined relation from the wrong kind | LINK_MISMATCH. An undefined relation fails assertion_structure (13.1) | no | V14-L26 |
| A6, A7 | binding conflicts and the order of unresolved reasons | one ordered list in 9.2 | yes | V14-A13, A14, A22, A23 |
| A8 | representation_complete rows with an unknown kind | same rules as representation rows (7.2 table) | no | V14-L19 |
| A9 | reach of a context defect | table in 7.2 | yes (party records, binding rows, observations) | V14-A12, A19 to A21, E01 to E03 |
| A10 | malformed observation | existence of its digest CONTEXT_INVALID, every digest if unreadable (10.3) | yes | V14-E01 to E03 |
| A11 | noncharacters | refused at stage 1 (3) | yes | V14-S30, S32 |
| A12 | empty assertion_id | MALFORMED_ARTIFACT (5.1) | yes | V14-S31 |
| A13 | evidence entry check order | shape and proof encoding first, then type (3) | no | V14-T17 |
| A14 | attribution when integrity fails | not_established (8.2) | no | V14-I01 |
| A15 | how strict DER is | the listed rules are what 0.1 requires (10.1 step 1) | no | V14-TP06, TP09 |
| A16 | anchor validity at genTime | anchors are checked too (10.1 step 6). The reference, through OpenSSL, already refused an expired anchor | no | V14-TP31 |
| A17 | where genTime form is checked | step 4, before selection | no | V14-TP33 |
| A18 | several candidate signer certificates | the matching certificate whose key verifies (10.1 step 3) | no | V14-TP20, TP21 |
| A19 | signing certificate attribute absent | TIME_EVIDENCE_INVALID (10.1 step 6). OpenSSL already refused it | no | V14-TP32 |
| A20 | identical entries | same set of anchors in any order (10.2) | no | V14-TP29 |
| A21 | which invalid timestamp entries matter | any invalid entry invalidates the policy (10.2) | no | V14-TP25 to TP27, TP30 |
| A22 | meaning of "blocks" for authority_match | authority_match still compares, the tables carry the block (8.2) | no | V14-L27 |
| A23 | equal references and malformed statements | equal is same without statements (7.3) | yes | V14-U21 |
| A24 | order of authority and instance in 12.4 step 4 | authority first, instance only when same (already written) | no | V14-U04 to U06 |
| A25 | precedence in combining statements | CONTEXT_INVALID first (7.3) | no | V14-U07, U08 |
| A26 | invalid party records in 9.3 | reached through attribution (9.2 order) | yes | V14-A19 |
| A27 | unknown recipient identifier | falls to RECIPIENT_UNRESOLVED (already written) | no | V14-L21 |
| A28 | invalid question and instance_required | instance_required read whenever true (13.3 step 8) | no | V14-Q04 |
| A29 | evidence of a duplicated artifact | all entries, ordered by input then position (already written) | no | V14-T14 |
| A30 | empty actor_role | allowed (12.1) | yes | V14-P16 |
| A31, A32 | missing context list, malformed policy header | CONTEXT_SHAPE_INVALID finding, nothing evaluated (7.1) | yes | V14-C01, C02 |
| A33 | equation as points or encodings | group elements, k over the bytes as written (6) | no | V14-I06 |
| A34 | empty related list | zero links (13.1) | no | V14-S01 family |



### Second run (draft 6)
The same implementer updated its verifier from draft 6 alone and ran all 201 blind inputs. It kept the draft 5 verifier and results unchanged so the first run can be reproduced. Result: 201 of 201 vectors and 290 of 290 key results agreed with the reference. It recorded 15 new ambiguities, decided in draft 7 as follows.

| # | question | decision in draft 7 | builder's choice | ref | vector |
| --- | --- | --- | --- | --- | --- |
| B1 | shape defect together with too many documents | shape first, only CONTEXT_SHAPE_INVALID (7.1, 14) | same | no | V14-B01 |
| B2 | wrong type below the top level | verification_question not an object is a shape defect. A list row of the wrong type is a value defect, and a key binding row that is not an object affects every attribution (7.1, 7.2) | same | no | V14-B04, B05 |
| B3 | evaluation_time that is not a time | changes nothing, no rule reads it (7.1) | same | no | V14-B02 |
| B4 | which anchors must be valid at genTime | the anchor the path ends at (10.1 step 6) | same | no | V14-B10 |
| B5 | invalid policy at step 3 | the policy is checked before any token is read (10.1 step 0, 10.2) | candidates kept, CONTEXT_INVALID at step 5 | no | V14-B07 |
| B6 | order inside step 4 | TSTInfo read completely, extensions included, before the imprint (10.1 step 4) | imprint before the critical extension check | no | V14-B08 |
| B7 | critical FALSE in a TSTInfo extension | an encoded DEFAULT, refused (10.1 step 1) | same | no | V14-B09 |
| B8 | a key with only invalid binding rows | CONTEXT_INVALID, an invalid row is a row for the key (9.2) | same | no | V14-A21 |
| B9 | null nested inside a defined field | fails assertion_structure (4) | same | no | V14-B12 |
| B10 | invalid party records and a failed signature | the integrity gate first, not_established (7.2) | same | no | V14-B06 |
| B11 | extra top-level context field | ignored (7.1). The context schema still refuses it, as a lint for operators | same | no | V14-B03 |
| B12 | compromised_at in entry comparison | compared as a time (10.2) | same | yes | V14-B11 |
| B13 | R9-04 worded differently from 9.2 | R9-04 now points to the order of 9.2 (Appendix F) | same | no | V14-A13, A14 |
| B14 | when absent accuracy is decided | at step 8 against the chosen entry, which it names (10.1 step 4) | same | no | V14-T05 |
| B15 | does existence CONTEXT_INVALID reach attribution | no, it gives no bound and W is computed without it (7.2) | same | no | V14-E01, E03 |

On B5 and B6 the text now goes against the builder's reading, and on B12 the reference changed toward the builder. A third run on draft 7 checks that the builder reaches the same results from the text alone.

### Third run (draft 7)
The same implementer kept its draft 6 verifier frozen, updated a copy from draft 7 alone and ran all 213 blind inputs. Result: 213 of 213 vectors and 305 of 305 key results agreed. On B5 and B6, where draft 7 went against its earlier reading, it changed its verifier to the text and reached the reference results. It recorded three new points, all decided in draft 7.1 the way it chose, which is also what the reference does.

| # | question | decision in draft 7.1 | vector |
| --- | --- | --- | --- |
| C1 | an rfc3161 entry whose proof is not hex, under an invalid policy | the entry check of section 3 comes first, TIME_EVIDENCE_INVALID (10.1 step 0) | V14-B13 |
| C2 | a SHA-256 imprint of the wrong length | unequal, so TIME_EVIDENCE_UNBOUND (10.1 step 4) | V14-B14 |
| C3 | how much of an extension is read | its three-part shape, not the value (10.1 step 4) | V14-B15 |

### Round 14d reviews (draft 8)
Two reviews of draft 7.1 (one by GPT, one by another model) were checked claim by claim against the text, the reference code, the corpus, the saved #271 and #311 text and the RFCs before anything changed. Each decision below has its reason and the vector that pins it.

| finding | source | checked | decision in draft 8 | vector |
| --- | --- | --- | --- | --- |
| the comparator treated provenance lists as sets and compared upper_bound as text | GPT | confirmed in verifier14 | comparator rewritten to 8.5, a separate form check (8.5), 25 tests of the comparator alone. Earlier agreement is unchanged under it | test_compare14.py |
| identity between literal references, not classes | GPT F4, review 2 item 5 | confirmed: an alias joined to one namespace was undetermined against another value there | identity decided between classes (7.3 table). A statement may join values of one namespace. Provenance never names authority statements, so which statements joined a class is not compared | V14-D05, D06 |
| representative of a class | GPT F5 | | any member may represent a class internally, and the choice changes no result (7.3) | V14-D05, D06 |
| "may refuse more tokens" leaves the encoding contract open | GPT F1, review 2 item 8 | confirmed. #271 posted "a DER TimeStampToken" | one closed list in three parts (10.1 step 1): the CMS structure the verifier walks, TSTInfo and the signed attributes DER in full as RFC 3161 and RFC 5652 require, and certificates DER. The certificate set's order is not checked. Each listed rule has a portable vector | V14-D18 to D26 |
| RFC 5280 coverage | GPT F2 | confirmed a reference gap: OpenSSL enforced name constraints but accepted a path breaking requireExplicitPolicy | inputs of RFC 5280 section 6.1.1 stated, reference runs policy processing with any-policy. Constraints sit on intermediates, since anchor extensions are not processed | V14-D14 to D17 |
| a renewed certificate with the same key | review 2 item 8 | the reference's OpenSSL chooses the signer itself | rule written (10.1 step 3), R10-26 recorded without a vector and with its reason | none |
| a SHA-256 imprint of 31 bytes | review 2, against draft 7.1 C2 | RFC 3161 sections 2.4.1 and 2.4.2 | reversed to TIME_EVIDENCE_INVALID: a value of another length is not a SHA-256 digest | V14-B14 |
| B5 wording | GPT | | an invalid policy makes no determination about the token (step 0) | V14-B07, D12, D13 |
| B6 wording overstated "same result under every valid policy" | GPT | confirmed: steps 2 and 3 run first and depend on the certificates | step 4 reworded to evaluation after the signer is found | V14-B08 |
| invalid policy, no evidence, and a retired key | review 2 item B5 | | existence not_established without evidence. With a token under an invalid policy, existence is CONTEXT_INVALID and attribution stays KEY_VALIDITY_UNRESOLVED | V14-D12, D13 |
| RFC 8785 order and escaping, Python monoculture | review 2 items 1, 2 | the reference sorts by UTF-16 code units, checked by assertion in the corpus build | stated in 5.2. The second builder is asked to avoid general JSON serializers | V14-D01, D02 |
| UNSUPPORTED_BINDING shape | review 2 item 3 | the text already required exact keys | pinned | V14-D03, D04 |
| an assertion of an unsupported kind as a link target | review 2 item 10 | | LINK_MISMATCH, stated in 13.2 | V14-D09 |
| an instance resolved through action statements | review 2 item 9 | | 13.3 step 8 compares resolved instances | V14-D08 |
| representation rows disjoint from W | review 2 item 11 | the text already said every matching row | pinned | V14-D10 |
| declaration with no times and no scope | review 2 item 12 | | pinned | V14-D11 |
| unknown issuer and unbound key | review 2 item 7 | already covered by V14-A22 and A15 | no new vector | V14-A15, A22 |
| duplicate party_id, shape against limit | review 2 items 4, 6 | already decided in draft 7 | no change | V14-A19, B01 |
| schema layers | GPT F3 | confirmed: the contexts of deliberately invalid cases fail the context schema by design | three contracts stated in 16.1 | V14-B03 |
| reading results together, interval example, existence meaning | GPT F6 to F8 | | explanations added in 13.6, 9.1 and 10.4, no rule changed | none |
| a split table in 7.2 | own check | draft 7 inserted a paragraph inside the table | repaired | none |
| draft 8's first step 1 said the whole token is checked, while the reference checked only the walked structure and TSTInfo | own check | confirmed: OpenSSL accepted signed attributes out of DER order when signed over those bytes | the reference checks the signed attributes with a strict DER walker. The first implementer accepts that token, so the difference is recorded | V14-D26 |
| encoding rules with only local controls | own check | non-minimal lengths and integers, BER booleans and overruns had no portable vector | one vector each | V14-D20 to D25 |
| R4-03 had no vector | own check, review 2 item 2 | a verifier counting nanoseconds in 64 bits overflows after 2262, which Python hides | a binding ending in 2300 against an observation in 2200 | V14-D27 |
| 10.4 said established before the malformed observation rule of 10.3 | own check | the rule order contradicted 10.3 | 10.4 states the order | V14-E01 |
| 8.4 had no null for the context fields of CONTEXT_SHAPE_INVALID | own check | 7.1 required nulls the presence table did not allow | 8.4 allows them with that finding only | V14-C01 |
| 7.3 cited section 4 for a rule section 4 did not state | own check | | section 4 states that different values in one namespace name different things unless joined | none |
| Appendix E incomplete | both | confirmed against the saved #271 text | rows 23 to 33 added, rows 7, 15, 17 to 19, 21 and 22 corrected | none |
| A.6 implied two of four requirements suffice | GPT | the maintainer wrote that without the first two the reference stays unresolved | all four stated as needed | none |
| revoked_at mapping | both | the maintainer's note on #311 suggests reading revoked_at as a declared time, correcting our table's "declared effective time" | crosswalk note in Appendix B following his suggestion. No rule of the binding maps native fields | none |
| clean room package carries Appendices E and G with vector identifiers | review 2 | confirmed | the second builder's package drops Appendices E and G and renames vectors to opaque identifiers | none |
| preserved evidence of the first runs | GPT | the original comparison had been superseded | run 1 reconstructed from the saved corpus and blind inputs: 174 of 176, the same two differences. All three runs' inputs, code, outputs and comparisons kept with a SHA-256 manifest | reproduce_runs.py |

On two points the reviews disagreed with each other. GPT advised running the second builder on the package unchanged, while the other review found that the package's Appendices E and G list vector identifiers with their outcomes. The second builder had not started, so changing its package removes a leak at no cost to evidence. On revoked_at, GPT advised assigning no meaning and the other review a conservative mapping. The native record's maintainer had already suggested the mapping, so the crosswalk follows him and says so.

### Round 14e reviews (draft 9)
Two reviews of draft 8, both checked against the text, the code, the saved #271 text and the RFCs before anything changed.

| finding | source | checked | decision in draft 9 | vector |
| --- | --- | --- | --- | --- |
| R10-24 and R10-02 contradicted step 1 | both | confirmed | rewritten (Appendix F) | none |
| encoding gaps: bytes after the ContentInfo, a constructed OCTET STRING, unsigned attributes and unused certificates, NULL with content, ECDSA values | review 2 items 2 to 5 | all real tokens and every synthetic token pass a whole-token DER check, except the one built to break attribute order | the whole token is DER except the certificate set order. Every embedded certificate is DER. The only DEFAULT outside TSTInfo and certificates, ESSCertIDv2.hashAlgorithm, is refused when written | V14-G01 to G08, G26 |
| certificate encoding coverage | GPT T2 | the text favored every certificate | every embedded certificate, used or not | V14-G05 |
| R10-26 untested | both | review 2 proposed choosing the signer before OpenSSL | the reference now chooses the signer itself, which exposed a real defect: OpenSSL's ts -verify reads tokens through PKCS #7 and refused every valid version 3 token. It now gets a copy without the certificate set and with a version 1 identifier, both unsigned | V14-G09, G10, G25 |
| a present issuerSerial that does not name the signer | review 2 item 6 | OpenSSL refuses it, a hash-only check would not | stated in step 6 | V14-G08 |
| fan-in through another namespace | review 2 item 1 | confirmed: two values of one namespace merged silently | a class holding them only through another namespace is CONTEXT_CONFLICT. Direct aliases and chains within the namespace stay allowed | V14-G11, G12 |
| missing aliases give different | review 2 item 1 | | kept: different is relative to the operator's statements, as GPT asked 7.3 to say. A completeness flag per namespace would stop the posted default (same namespace, different values) from ever being different | none |
| malformed statement of the other kind, repeated reference | review 2 item 1 | | a malformed statement of either kind reaches every unequal comparison. A repeated reference is well formed | V14-G13, G14 |
| failed end's authority | review 2 item 2 | the reference read malformed fields unchecked | resolved by 12.4 from well-formed fields, a malformed one read as absent | V14-G17, G18 |
| unknown fields cannot leave every result unchanged | GPT S1 | | reworded: included in the digest and listed, never interpreted | none |
| null in an evidence entry | GPT S2 | | the entry fails stage 3 alone | V14-G16 |
| blocking language in 8.2 | GPT S3 | | defers to the ordered tables | none |
| provenance among identical entries | GPT S4 | the reference already kept the lowest | stated | V14-G15 |
| duplicate set members | GPT | none in the stored results | malformed, checked by the form check | test_compare14.py |
| context strings | review 2 item 2 | | party_id and identifiers non-empty, a repeated identifier in one record allowed, stage 1 character rules apply to documents only | V14-G19, G20 |
| self_attestation precedence | implementer 2's notes reported a defect no input exercised | the corpus had no case for several row pairs of 9.3 | four vectors, one per row pair | V14-G21 to G24 |
| Appendix E | both | rows 17, 18, 30 and 32 checked against the saved #271 text. The quoted phrase about reasons "never folded" into states is not in it | rows 2 to 4, 10, 11, 16 to 18, 20, 24, 30 and 32 corrected | none |
| historical explanations | GPT S6 | | marked superseded where a later round changed them | none |
| aggregate counts in the builder edition | implementer 2's disclosure | confirmed in Appendix B | later builder editions omit them | none |

### Round 14f reviews (draft 10)
Two reviews of draft 9, checked against the text, the code, the saved #271 text and RFCs 5035 and 5652 before anything changed.

| finding | source | checked | decision in draft 10 | vector |
| --- | --- | --- | --- | --- |
| a contradictory class is not proof the systems disagree | GPT I1 | | stated in 7.3 | none |
| representative independence cannot be unconditional | GPT I2 | confirmed: equality is decided before classes | limited to consistent classes | none |
| connectivity needs an exact definition | GPT I3, review 2 | a three-reference statement and a ladder read differently under the old wording | a graph per class and namespace, edges between references one statement names together. The reference already did this | V14-H06, H07 |
| CONTEXT_CONFLICT missing from the combining order | both | | INVALID, CONFLICT, different, undetermined, in the text and the reference | none |
| internal resolution of a failed end | GPT S2 | | stated, never reported as authority_resolution | none |
| orphan authority_instance on a failed end | review 2 | the reference already dropped it | stated | V14-H12 |
| X.690 as baseline, the list as explanation | GPT T3 | review 2 showed DEFAULT and named-bit rules need the type | X.690 DER applies to the whole token, and the text names where type-dependent rules are checked | none |
| BIT STRING unused bits and time forms | review 2 | the reference did not check them | checked everywhere in the token | V14-H05 (time form), H14 (a set unused bit, which OpenSSL clears without refusing, so only the step 1 check catches it) |
| ESSCertIDv2 with {id-sha256, NULL} | review 2 | only id-sha256 without parameters is the DEFAULT value | {id-sha256, NULL} accepted, the exact DEFAULT refused, hashes limited to SHA-256, SHA-384, SHA-512 | V14-G26, H01, H02 |
| first certificate identifier in step 6 | review 2 | RFC 5035 section 3 requires the first identifier to be the signer | stated, and checked by the reference itself, not only by OpenSSL | V14-H03 |
| repeated attribute types | review 2 | RFC 5652 has no general rule, only for content-type, message-digest and signing-time (section 11), and RFC 5035 for the signing certificate attribute | at most once for every type, stated as a restriction of this profile | V14-H04 |
| crls order | review 2 | the reference did not check it | exempt like the certificate set, stated | none |
| no computed key identifier | review 2 | the reference matched the extension only | stated | V14-G25 |
| colliding issuer and serial among untrusted certificates | review 2 | | the reference never passes one to OpenSSL | none |
| closed keys for context rows and the question | review 2 | the reference checked every row but not the question | the question too, and instance_required a boolean | V14-H08 to H10 |
| a valid link beside an unknown relation | review 2 | the reference already read no link | the rule moved into the first sentence of 13.1 | V14-H11 |
| the compatibility layer | GPT 5 | | documented in the reference's CAPABILITY.md, and section 16 requires the same of any verifier | none |
| Appendix E rows 7, 17, 18, 30 | both | row 18: #271 already posted the form with uppercase T and Z and 1 to 9 fraction digits | corrected | none |

### Round 14f, the author's own check and the first independent run (draft 10)
| finding | source | checked | decision in draft 10 | vector |
| --- | --- | --- | --- | --- |
| the reference finished the authority comparisons of a combination before the instance comparisons, so an undetermined authority pair hid a different instance pair | the author's reread of 7.3 against the code | the old code returns AUTHORITY_EQUIVALENCE_UNRESOLVED, the text and implementer 1 give CONTEXT_CONFLICT | the code ranks every comparison of the combination together, and 7.3 says so | V14-H13 |
| the precedence of CONTEXT_INVALID over CONTEXT_CONFLICT was stated only for combining | the author's reread | the reference already gave CONTEXT_INVALID first in one comparison | stated for one comparison too (R7-24) | V14-H13 with the existing CONTEXT_INVALID vectors |
| the last row of the 7.3 table gave y a class without the reference x shares with it | the author's reread | | corrected | none |
| the release declared two of the five Python packages its suites need, so a run with only the declared dependencies failed one suite and skipped one negative control | the first run by an agent other than the author, from a fresh extraction on macOS | reproduced: missing asn1crypto stops the independent cryptography suite, missing pyasn1 skips R9-25 | requirements.txt with all five, run_all.sh stops and names any missing package, and a skipped check fails the run. Verified on macOS both ways | none |
| 55 of the 79 refusals in the reference's RFC 3161 check could be disabled one at a time without any test failing. Instrumenting every refusal showed 40 never fired on any test input, so their rules had no vector, although the requirement table counted R10-03, R10-04 and R10-13 as covered | a mutation run by the author, prompted by H14 | the first harness read only the last 4,000 characters of each output and reported no survivors. That was wrong, found by running one mutant by hand, and the harness now judges by each suite's summary line | vectors for every rule a validly signed or validly configured input can break alone: V14-H15 to H30. Seven of H15 to H28 (H16, H18 to H21, H24, H25) and H29 are also refused by a second check in the reference, often OpenSSL once it is handed the token. They stay, because an implementation without OpenSSL underneath has only its own check. Checks that duplicate another check, malformed structures any parser refuses, and the RSA-PSS parameter path, which 0.1 does not support, are left without a vector of their own | V14-H15 to H30 |
| the SignerInfo digest algorithm's parameters were read by neither the text nor the reference, so INTEGER parameters were accepted | the mutation run (V14-H22) | RFC 5754 section 2: implementations must accept SHA-2 identifiers with absent or NULL parameters. Implementer 1 already refused other parameters | step 2 requires absent or NULL, and the reference checks it | V14-H22 |
| the reference refused tag numbers above 30, which the text did not state | the mutation run (V14-H19) | no type this profile reads uses one | stated in step 1 as a restriction of this profile (R10-32) | V14-H19 |
| a policy whose entries are not a list | the mutation run | 7.1 makes it a shape defect, already tested by V14-C02. The vector first written for it expected CONTEXT_INVALID and was withdrawn | no change | V14-C02 |
| NULL with content and the TSTInfo field order had no vector | the second mutation run, after H15 to H28 | the field order check is the only one that refuses V14-H30. V14-H29 is also refused by OpenSSL when the reference passes it the token, so in the reference that rule is checked twice | vectors added | V14-H29, H30 |
| in the context and record logic, 18 of 73 guarded early returns could be skipped without any test failing. Instrumented, 16 never fired on any input, among them the CONTEXT_INVALID and CONTEXT_CONFLICT branches of combining action statements, closed keys and times of representation rows, and five assertion structure rules (non-string recipient, malformed reference, instance without authority_ref, missing required link, outcome value, scope extent) | a second mutation run by the author, on scenario10.py | ten of the eleven new vectors fail when their one check is skipped. V14-H41 is also refused by the general time check of 7.2, so that rule is checked twice. Implementer 1 agrees on ten, and on V14-H39 it lacks the contradictory class rule added after its run | vectors added. Left without a vector: a duplicate of the unsupported kind check, checks the shape check of 7.1 runs first, a party record check that has vectors at another place, and the pass-through of an unsupported kind when it is a link source | V14-H31 to H41 |

### Round 14g reviews (draft 10, second revision)
Two reviews of draft 10, checked against the text, the code, RFC 5652 section 11 and the ITU listing for X.690 before anything changed. Both accept the architecture and agree that two of twelve gates are closed.

| finding | source | checked | decision | vector |
| --- | --- | --- | --- | --- |
| the runner checked that packages exist, not their versions, discarded the exit status of run10 and of the real token runner, and passed a suite with no summary line | GPT REL-01 to 04 | confirmed in run_all.sh | every suite must exit 0 and print its expected summary and count, nothing skipped, minimum versions enforced. Each failure was then produced on purpose in a copy and the runner caught all four | none |
| no exact environment recorded | GPT REL-05 | | requirements-tested.txt pins the versions the author ran, and run-record.txt records the versions of each run | none |
| representative independence was stated before literal equality and statement validity | GPT ID-01 | | scoped to after both | none |
| 7.2 restated the combining order in the old form, 12.4 step 4 did not say how its two comparisons combine | GPT ID-02, review 2 | the reference compares instances only after the authorities are the same, as 13.3 step 7 says in words. Ranking both together, as combining does, was considered and rejected, because an instance is named only within its authority and changing 13.3 would split every builder from the text in edge cases | 7.2 defers to 7.3. 12.4 step 4 states the short circuit and the two context error outcomes. Implementer 1 agrees | V14-H42 |
| the first bullet of 7.3 said one class, not one consistent class, and the reach of a contradictory class was not stated | review 2 | the reference already limited it to comparisons involving the class | both stated | V14-H07 and existing vectors |
| 13.2 named an unresolved assertion_structure as a reason, which cannot occur | review 2 | an assertion of an unsupported kind has no links read, so it is never a source. V14-P06 already gives such an assertion a link and expects none | clause removed, and the matching dead branch and a duplicate check removed from the reference with no result changed | V14-P06 |
| type-independent rules cannot see implicitly tagged fields | both | the reference already applies the underlying type's rules to the signed and unsigned attribute sets, the version 3 signer identifier and accuracy millis and micros | stated in step 1, with what a passing token does not show for values the profile does not read. X.690 pinned to 02/2021 | V14-H43, H44 |
| attribute values | review 2 | RFC 5652 section 11 gives one value to content-type, message-digest and signing-time. Its Attribute type has no size limit and leaves the count to each attribute type, so a general non-empty rule was not adopted | the three attributes and the signing certificate attribute have exactly one value, refused at step 1 (R10-33). The reference already refused both test tokens | V14-H45, H46 |
| step of the ESSCertIDv2 checks | review 2 | the text already placed the DEFAULT rule in step 1 and the hash list in step 6 | stated that a step 1 failure names no policy entry, because implementer 1 refuses H46 at step 6 and names one | V14-H01, H02, H46 |
| CAPABILITY.md said the compatibility copy can never make the reference accept | GPT | an argument, not a demonstration | replaced by what the corpus exercises and what remains argued | none |
| R10-02, R10-24 and R7-05 were stale | GPT | | corrected | none |
| "implementer 2 or 3" too weak where implementer 2 ran only the draft 8 inputs | both | | the closure rule in Appendix C, and internal readiness kept apart from the lab's independence criteria | none |
| kinds of a representation row | review 2 | | a non-empty list of the five kinds, stated in 7.2 | V14-L19 (unknown kind), H47 (empty list) |


### Round 14h, implementer 3 and three agent reviews (draft 10, third revision)
Sources: implementer 3's first return and its preserved binary on later vectors, run A (a fresh reproduction of release b2cda43f on macOS by an agent other than the author), run B2 (a conformance review of the reference against the text), run C (a specification review), GPT's round 14h review with its release audit script, and review 2. Every finding was reproduced against the text or the code before anything changed. The last fixes (V14-H71 to H85) were each run on the reference from before the fix: it fails H59, H71, H73, H75 and H82 to H84 and passes the rest, which test rules the reference already kept and now have their own vector.

| finding | source | checked | decision | vector |
| --- | --- | --- | --- | --- |
| the reference checked the ESSCertIDv2 hash list at step 1, so a refusal named no policy entry | implementer 3 | the text places the list at step 6 | moved to step 6, the entry is named | V14-H02 |
| a forbidden source kind beside an unavailable target gave the unavailable result | implementer 3, run B2 item 9 | 13.2 checks the source kind first | the reference checks it first, the text says so | V14-H34, H48 |
| a party_id was treated as an identifier, and the string CONFLICT collided with an internal marker | run B2 items 1 and 2 | 7.1 resolves identifiers only through the identifier lists | party_id is never an identifier (R7-25), and the marker is an object no string equals | V14-H49, H50 |
| a link relation or representation party of the wrong JSON type stopped the whole evaluation | run B2 items 3 and 4 | | type checks come before any lookup, the defect stays local | V14-H51, H52 |
| the comparator assumed both results well formed | run B2 item 5, run C C19 | an empty result compared equal to itself | `result_problems` validates against the result schema and the form rules, `agree` refuses any malformed result, 8.1 scoped to property results | three new comparator controls (30 in all) |
| instance_required read from the top level, an empty question skipped, a string flag read as true | run B2 items 6 to 8 | | the question alone, present means checked, only the boolean true counts | V14-H53, H54, H55 |
| step 1 checks ran after signer discovery | run B2 item 11 | a token with no candidate gave TRUST_UNAVAILABLE where step 1 must refuse | attribute value counts, ECDSA-Sig-Value, implicit integers and empty unsigned attributes are checked before discovery | V14-H56 to H58, H60 |
| tsa was not checked by the reference | run B2 item 12 | | step 4 checks it by DER bytes (R10-34) | V14-H63 to H65 |
| anchor lists differing only by repetition conflicted | run B2 item 13 | the text compares sets | compared as sets | V14-H61 |
| step 2 structure left to OpenSSL | run B2 item 14 | three structures passed the reference and reached signer discovery | optional SignedData field order and uniqueness, OID tags in both SignerInfo algorithms, nothing after the signature but unsigned attributes | V14-H82 to H84 |
| policy OIDs such as 1.40 accepted | run B2 item 15 | X.660 limits the second arc under 0 and 1 to 39 | refused, the table row states it | V14-H62 |
| CAPABILITY.md overstated what the reference does itself | run B2 item 16, run C C20 | | corrected, the compatibility copy described by what the corpus exercises | none |
| the path filter could remove a certificate a valid path needs | run B2 item 17 | a removed certificate either verifies the signature, so shares the signer's key, or has the signer's issuer and serial, which RFC 5280 section 4.1.2.2 forbids for another certificate | delimited in CAPABILITY.md | none |
| issuerSerial accepted only as one directoryName compared by DER bytes, not stated | run B2 item 18 | RFC 5035 section 5.4.1.1 allows only the directoryName for a public key certificate | stated in step 6 | V14-H85 |
| an exception after entry selection lost the provenance | run B2 item 19 | V14-H59 reached it, and its stored result had empty provenance | provenance kept on every later failure. V14-H59's expected result changed | V14-H73, H59 |
| "a null changes nothing" contradicts the signature | run C C01 | replacing a value with null changes the digest | allowed and receives no interpretation, and remains signed content | none |
| the general evidence rules of 10 and 10.2 ignored the stage 3 entry check that precedes them | run C C02 | V14-B13 and T17 already expect the entry check first | qualified in 10, 10.2 and R10-01, R10-16, R10-22 | V14-B13, T17 |
| R7-07 omitted the consistency exception | run C C03 | | R7-07 restated with it | none |
| no reporting rule for a budget stop | run C C06 | | section 14 states where VERIFIER_RESOURCE_LIMIT goes, that dependents carry it, and that existence with an unfinished entry is unresolved. The reference has no budget, so R14-02 stays without a vector | none |
| bytes that are not UTF-8 cannot be carried by a vector | run C C07 | | stage 1 states the byte rule (R3-11). The reference has a byte entry point, tested by test_utf8_14.py with eleven cases in run_all.sh | none, a byte test |
| digestAlgorithms entries' parameters unread, and membership undefined | run C C10 | RFC 5754 section 2 | absent or NULL for every entry, membership by object identifier | V14-H71, H72 |
| certificate validity at a fractional genTime | run C C13 | OpenSSL takes whole seconds. Vector H75 then showed OpenSSL 3.0.13 refuses a certificate at its notAfter second, which RFC 5280 section 4.1.2.5 includes, while OpenSSL 4.1.0 accepts it | step 6 states both boundaries. The reference learns the installed rule once and checks at the seconds that make the result exact under it. One residual case is a limitation in CAPABILITY.md. Implementer 3's binary agrees on all five | V14-H74 to H78 |
| obligations without identifiers | run C C16 | | R3-11 to R3-13, R10-35, R10-36, R11-02, R16-01, R16-02. Producer and process obligations carry their evidence as a recorded reason | V14-H81 (R3-12), H79 and H80 (R10-36, the computed key identifier the extension rule excludes), H04 (R10-35) |
| evidence for gate claims | run C C17 | implementer 2's submission was never received, and runs were not labeled by author | Appendix C rests on implementer 3 and implementer 1 alone and labels who ran what. Run records of each environment are kept in the research archive | none |
| the round 14f record claimed a precedence check the original code failed, and cited V14-H05 for unused bits | run C C18 | release b2cda43f already held the joint control and an unused-bit control | no change: V14-H13 tests joint ranking within one combination, H42 the 12.4 step 4 short-circuit, H14 a set unused bit | V14-H13, H42, H14 |
| the release runner could pass with a failing or silent suite, the inventory could be damaged unnoticed, the README missed packages, and the run record could be stale | run A | reproduced from release b2cda43f | every suite must exit 0 with its count, the inventory is pinned and checked first, the record is written even when the environment is refused | none, runner checks |
| the coverage generator did not exit on a requirement without vector or reason | GPT round 14h | | it exits 1 | none |
| the time bound arithmetic had no direct test | GPT round 14h | | test_bound14.py runs twelve independently computed cases | none, a unit test |

Implementer 3's preserved binary (SHA-256 d2fde05f…) was then run by the author on V14-H71 to H85 under new opaque identifiers X339 to X353 (probe-id-map-r4.json). It agrees on 13 of 15, and all 15 results are valid under the result schema. It differs on V14-H85, whose rule was stated after its edition, and on V14-H73, where it refuses an empty signing certificate list before entry selection, as it already did on V14-H59, the same token. The text already placed that failure at step 6 by implication, and now says it explicitly.

Run A3, the gate 12 rerun by the same reproduction agent on release 75f4e691 of the third revision. It confirmed the hash, installed only the declared packages, passed every suite and the byte-identical rebuild, and saw both damage controls fail with the problem named. Its findings, each checked before acting:

| finding | checked | decision | test |
| --- | --- | --- | --- |
| with a temporary folder under a path that contains spaces, three suites fail, because OpenSSL splits the -untrusted file argument at a space | reproduced in the cloud with OpenSSL 3.0.13 too: the real tokens gave 0 of 9 | every OpenSSL command runs in its own temporary folder with plain file names | a run_all.sh suite with a temporary folder whose name has spaces, 9 of 9 |
| implementer 3 differs on 5 of 38 later vectors, not 4, because V14-H59 also lacks the provenance | compare_cleanroom14.py: 348 agree, 5 differ | counts corrected | none |
| implementer 1 agrees on 310 of 338, not 309 | the same script: 310 agree, 28 differ | corrected | none |
| gate 5 still counted 338 of implementer 3's results | | 353 | none |
| the opaque map for V14-H71 to H85 was not in the package | | probe-id-map-r4.json added | none |
| after an inventory failure the runner skipped expect10 without saying so | | expect10 always runs | none |
| CAPABILITY.md said cryptography is used only for certificate parsing in 10.1 | the OpenSSL probe makes a throwaway key | stated | none |
| gate 6 said the rebuild needs no private key | record-signing test keys are written in the build script | narrowed to the test PKI keys | none |
| not every comparison path called result_problems | | the corpus runner, the comparison script and the traceability generator all call it | none |
| requirements-tested.txt pinned cryptography 50.0.1 while the third revision ran 51.0.1 | | pinned to the third revision's runs, which used the same versions on both environments | none |

Run A4, the same agent on release b32bd86d with these fixes, passed every suite with a temporary folder under a path with spaces, rebuilt the corpus byte-identical, saw a damaged vector caught, and marked all ten rows above resolved. Implementer 3's five differences remain, now counted correctly. Its report is in the research archive.

Mutation after these fixes (exp/r14/mutation in the research archive, with the hashes of the sources it ran on): in the RFC 3161 check, 49 of 89 refusals can be disabled alone without a suite failing and 27 are reached by no input, against 55 of 79 and 40 in round 14f. Of the 27, five parse RSA-PSS parameters, which 0.1 refuses before they run, one is a sanity check of the OpenSSL probe, one is a shape defect section 7.1 refuses first, and 20 check CMS, TSTInfo and AlgorithmIdentifier structure that no vector reaches. Those 20 are the remaining coverage gap of the RFC 3161 check. In the record logic, 5 of 72 guarded returns survive and 4 are reached by no input, all refusing a JSON container type that section 7.1 or stage 2 refuses first, against 18 of 73 and 16 in round 14f.

### Round 14i, GPT's completion assessment (draft 10, fourth revision)
GPT checked the three archives itself: the hashes, 353 pinned vectors, 471 key results, implementer 3's 662 manifest entries and its 315 inputs against the corpus, and it reproduced every agreement count. It supported nine of twelve gate closures and asked for corrections at gates 2, 10 and 12 and in five places of the text. Each item was checked before acting.

| finding | checked | decision | test |
| --- | --- | --- | --- |
| "the notAfter second" can be read as the whole final second | RFC 5280 section 4.1.2.5 speaks of the validity period, and times there are whole seconds | step 6 says the exact genTime instant and both endpoint instants | none |
| the claim that the OpenSSL compatibility checks are exact, and that one residual case is the only one, was not established | checking it found a second case. Where OpenSSL accepts the notAfter second, a fractional genTime was checked in two runs, at the seconds below and above it, and each run could use a different path. A token was then accepted with no single path valid at genTime | one run at the second above, with every certificate that begins at that second removed first, so one path is checked. On the Mac's OpenSSL 4.1.0 the previous reference accepts V14-H86 and the fixed one refuses it. Implementer 3's binary agrees on all three new vectors, and on V14-H89 below. CAPABILITY.md now says the check is exact per certificate for the path OpenSSL builds, and that equivalence for every path is not established | V14-H86 to H88 |
| Appendix C named only part of implementer 3's limits | its CAPABILITY.md lists nine | gate 2 incorporates that statement in full and names all nine, and its state reads closed for the behavior the corpus demonstrates | none |
| Appendix E lacked the round 14h rules | | added to rows 7, 14, 16, 17, 29, 30 and 33. Rows 17 and 30 mark each rule as inherited from a cited standard or a restriction of this binding, and the additions to the other rows are rules of this binding. Row 7 keeps the literal equality exception | none |
| step 2 cited RFC 5754 for every digestAlgorithms entry | RFC 5754 section 2 covers the SHA-2 identifiers | the rule for other entries is marked as a restriction of this binding | none |
| 7.3 said one of three outcomes, though it can also give context errors | | three ordinary outcomes and two context error outcomes, named | none |
| section 14 did not relate unfinished properties to key presence | section 8.4 decides presence | presence is still decided by 8.4 from the reported states, and no unreached entry is added. Marked as not exercised | none, R14-02 |
| R8-01 and R7-19 summaries differed from their sections | | restated | none |
| Appendix C called R10-12 untested | test_bound14.py tests it outside the vector format | gate 9 lists it with R3-11 as tested outside the vector format | none |
| the shared copy of the round 14f archive kept the original manifest, which names the removed keys | | a manifest of the shared copy is added beside the original | none |
| run A5's comparisons with throwaway certificates (96 cases on OpenSSL 3.6.3 and 4.1.0): 23 differ from the text | each kind read against step 6 | a genTime fraction finer than a nanosecond was rounded up to the next whole second before the validity check, a false acceptance, now fixed. The others refuse tokens the text accepts: one certificate ending and another beginning at a whole-second genTime (the documented case), an invalid candidate issuer tried first, a name constraint in the trust anchor, and a serial number reused by one issuer. They are stated as limits in CAPABILITY.md and gate 2 | V14-H89 |
| run A5 on release b3790318: hashes, comparison and every suite reproduce, 4 of the 23 earlier differences are fixed and the other 19 stated as limits, with no new difference. It lists nine statements its evidence does not support | read against the release and the archive | three name evidence outside the release, the mutation rerun, the shared-copy manifest and the Linux run record, which are in the research archive. The other six were worded too broadly and are corrected: gate 12 now names both round 14i changes and the session that wrote the report, gate 10 says which rows carry origin labels, the exactness sentences say they hold for the path OpenSSL builds, CAPABILITY's statement on false acceptances is limited to the comparisons run, README names the revision, and requirements-tested.txt names the runs it pins | none |
| the mutation record described an earlier source revision | | mutation rerun on the round 14i sources, recorded in mutation14i/ at the root of the round 14i research archive with their hashes | none |
| the A4 reproduction tested b32bd86d, not the final package | | the research archive now holds b32bd86d and a file-by-file comparison of the packages. Run A5 ran release b3790318 itself, the author ran the later text-only packages, and the comparison connects them | none |

Two recommendations were not taken now. Updating implementer 3's code for the five remaining differences needs a builder edition of this text and a new session. Three of the five test rules written after its edition, so an update would mostly show it can implement them, and the gate rule already accepts delimited differences. It is better done before a candidate goes outside. Naming the package AAR-0.1-RC1 commits a contract to outside implementers, which is Tima's decision.

### Round 14j, GPT's second completion review (draft 10, fifth revision)
GPT checked four archives by hash, reproduced the agreement counts for implementers 1 and 3, and built its own interval model of step 6 over 14,460 abstract cases, with no false acceptance by the reference and false refusals only under an OpenSSL that refuses the notAfter second at a whole-second genTime. It accepted all twelve gates for internal readiness, gate 2 with limits, gate 5 for completed evaluations and gate 9 with a coverage qualification, and named five open issues and a work order. Each item was read against the text and the code before a decision. Release r6 (492ad01c), the package it reviewed, is kept unchanged as the first internal baseline with its hash. GPT proposed naming it AAR-0.1-internal-candidate-1. The name is Tima's decision.

| finding | checked | decision | test |
| --- | --- | --- | --- |
| section 14 still described partial results, so two implementations could report a stopped evaluation differently | the result schema allowed VERIFIER_RESOURCE_LIMIT, and no vector can show a budget stop | 0.1 defines results for completed evaluations only. A verifier that stops on its budget produces no result object and may report the stop outside it. VERIFIER_RESOURCE_LIMIT is reserved for that outside report and removed from the result schema. R14-02 is restated. Partial results are left to a later version | none, R14-02 |
| 131 of 138 requirements with vectors could be read as behavioral coverage | a mapped requirement can still have branches no vector reaches | gate 9 and TRACEABILITY.md keep three measures apart, requirement mapping (131 of 138, with a reason for each of the seven), exercised outcomes (402 requirement and outcome pairs) and implementation coverage by mutation | none |
| the stated limits of step 6 had no direct test | | portability14.py, a supplementary suite outside the corpus. Its first version, in release r7, built 15 configurations at three genTime forms and compared accepted or refused only. Run A6 showed that version too weak, and it was reworked (row below) | portability14.py |
| the four kinds of refusal differ in nature and should not be listed as one kind | each read against step 6 and RFC 5280 | gate 2 and CAPABILITY.md name an endpoint limit, a path discovery limit and a library behaviour (OpenSSL processing the trust anchor's own extensions), and place serial number reuse outside the profile, because RFC 5280 section 4.1.2.2 forbids it. The endpoint limit now includes a certificate valid for a single instant | portability14.py |
| Appendix E mixed rules of different origin | | a change type column marks each row as inherited, clarification, new restriction, relaxation, addition, scope deferral or no change. A limit of the reference is never recorded as a rule | none |
| CAPABILITY.md named only one ordering exception at step 1 and mixed three claims about validity | | both exceptions named. Exact validity arithmetic, path validation by OpenSSL and the absence of exhaustive path discovery are stated apart | none |
| the mutation record described earlier code | | rerun on the exact s2v5.py, scenario10.py and INVENTORY.json of release r6, which this release keeps unchanged (56dec70a, 6a91918a, 2e9c65ed). The counts equal round 14i. The RFC 3161 check has 89 refusals and 49 survivors, 27 reached by no input, 20 of them the structural gap. The record logic has 72 guarded returns and 5 survivors, 4 reached by no input. Recorded in mutation-r6/ at the root of the round 14j research archive. The tool disables refusals, and the step 6 validity decision is made by returns and OpenSSL's answer, so its evidence is the corpus vectors and the portability suite | mutate14.py |
| implementer 3's five remaining differences | | implementer 3's session was resumed with a builder edition of this text and the list of text changes. It updated a copy of its code and agreed on all 357 vectors and 475 key results, and its first code and results stayed byte for byte unchanged. Because it read the change list, this run is not blind and is kept apart from the first return. It found that Appendix F row R14-02 of its edition still described partial results while section 14 did not. It followed section 14, and the row is corrected. The fourth builder edition differs from the one it read only in that row and in one sentence of section 14 that now names its subject | compare_cleanroom14.py on exp/r14/builder3-r3 |
| CAPABILITY.md and the reason recorded for R14-02 said the reference has no processing budget | found by the author while checking the deferral. s2v5.py keeps existence(), a routine from the earlier experiments with node and edge budgets that returns partial bounds marked VERIFIER_RESOURCE_LIMIT. The reference verifier, verifier14.py, does not call it. run_s2v5.py and neg_s2v5.py use and test it, and neither produces a result object | both statements now name verifier14.py, and CAPABILITY.md describes the routine as the partial form section 14 defers. The code is unchanged | none |
| Appendix G gave the mutation path as exp/r14/mutation14i and said the reproduction agent ran the final package | | the path is mutation14i/ at the root of the round 14i research archive, and the provenance row says which run tested which package | none |

Run A6, a fresh Codex session, reviewed release r7 (b9f42a85) from scratch on macOS with OpenSSL 4.1.0, a virtual environment holding only the declared packages and a temporary path with spaces. Every suite passed, the corpus rebuilt byte-identical, a damaged vector was caught, the r6 to r7 comparison was byte-exact, implementer 3's update reproduced at 357 of 357 with every map entry and result byte checked, and the mutation record matched the released files. It found the following, each checked and decided before release r8.

| finding | checked | decision | test |
| --- | --- | --- | --- |
| the portability suite computed time only, so its expected answer was right only if every listed path met the other conditions of step 6. With an intermediate name constraint added, it expected valid where the text says invalid | reproduced | each path now carries the author's statement of whether the conditions other than time are met, with its reason. Two controls added, an intermediate whose name constraint the signer breaks and one it meets, and a third, an intermediate whose path length constraint is broken. The reference agrees on all three | portability14.py |
| the classifier accepted any refusal on a listed case as that limit, so an unrelated refusal would pass, and placed a case outside the profile by its label alone | shown by A6 with injected answers | a known limit now counts only when the reference refuses at its step 6 OpenSSL run and OpenSSL itself, run on the same certificates at the same instants, reports the error that limit predicts. A case outside the profile counts only when its certificates do reuse a serial number. A self test of ten cases checks these rules before any case runs, and the suite stops if it fails | portability14.py self test |
| OpenSSL also processes a trust anchor's path length constraint, which step 6 does not | reproduced | stated as library behaviour with the name constraint case, OpenSSL processing the anchor's own extensions, and tested by a configuration. Other anchor extensions are not tested | portability14.py |
| run_corpus14.py's registry table still marked VERIFIER_RESOURCE_LIMIT as produced by 0.1 verifiers | the result schema refused it, so the combined check held | marked as not produced, so the registry check also refuses it in a result | none |
| the comparison command in two READMEs failed from the release root | the comparison imports files by name from exp/s1 | both READMEs give the command run from exp/s1 | none |
| gate 8 called 352 of 357 the first return | the first return covered 315 vectors | gate 8 says 315 of 315 in the first return and 37 of 42 later, run by the author | none |
| the preservation of implementer 3's first code and results rested on its own statement and a hash A6 could not recompute | | all 662 entries of the manifest implementer 3 shipped with its first return, held in the round 14h research archive, still verify after the update. The check and its output are in the round 14j research archive | none |
| Appendix E rows 18 and 30 had types that missed part of their own text | | row 18 is also a new restriction, row 30 also a relaxation, and relaxation is added to the defined types | none |
| the mutation summary claimed what masks each reached survivor, and repeated the round 14i counts without pointing to them | | it now says which outcome is unchanged without claiming the cause, and points to the round 14i record | none |

After these changes portability14.py runs 57 cases. OpenSSL 3.0.13: 43 agree, 11 known limits, 3 outside the profile, 0 new differences. OpenSSL 4.1.0: 45 agree, 9 known limits, 3 outside the profile, 0 new differences. The two cases that differ between versions are the endpoint limit, which only an OpenSSL refusing the notAfter second has. A6 also listed statements it could not check because their evidence was not in what it was given, such as the Linux runs and GPT's interval model. Those stay attributed to the run that made them.

Run A7, a second fresh Codex session, reviewed release r8 (e997846b) from scratch on macOS with OpenSSL 4.1.0, the declared packages only and a temporary path with spaces. Every suite passed and the corpus rebuilt byte-identical. It checked each A6 decision against the r8 files, found the per-path statements of 18 configurations correct against step 6 and RFC 5280, confirmed the classifier and its self test, reran A6's injected answers (each now fails the suite), and rehashed the 315 first-return result files of implementer 3 against its manifest. It found the following, each checked and decided before release r9.

| finding | checked | decision | test |
| --- | --- | --- | --- |
| OpenSSL refuses a valid path when the trust anchor's key usage does not allow certificate signing, a third anchor extension step 6 does not process | reproduced on OpenSSL 3.0.13 with OpenSSL's error "key usage does not include certificate signing" | stated as library behaviour with the other two anchor extensions, and tested by A7's configuration | portability14.py |
| three more configurations of new kinds, a trust anchor whose extended key usage names only server authentication, an intermediate that is not a CA, and a self-issued CA exempt from a name constraint | the reference agrees with the text on all three | added as controls | portability14.py |
| the serial reuse case printed "normative valid" although the suite claims no answer for it | | its path is marked as having no stated answer and the case prints "none" | portability14.py |
| "fails on any difference" could be read as a comparison of whole results | the suite compares acceptance or refusal only | gate 2, CAPABILITY.md and README.md say so | none |
| the preservation statements read as if A7 or A6 had rechecked every file | the original source and binary were not in the material given to either run | the statements name the author's recorded check, and say A7 rehashed the 315 result files itself | none |
| the mutation summary revision named in the A6 table was not in A7's material | it is in mutation-r6/ of the round 14j research archive, which A7 was not given | no change | none |
| statements about the Linux runs, run A5's comparisons and GPT's interval model could not be rerun from A7's material | their records are in the research archives | they stay attributed to the run that made them | none |

After these changes portability14.py runs 69 cases. OpenSSL 3.0.13: 52 agree, 14 known limits, 3 outside the profile, 0 new differences. OpenSSL 4.1.0: 54 agree, 12 known limits, 3 outside the profile, 0 new differences.

Four things stay open after this round. No vector reaches 20 structural refusals of the RFC 3161 check. Partial results for a stopped evaluation are deferred to a later version. The round 14i and 14j changes have not been compared with the live #271 discussion, and raising them with its authors needs Tima's approval. Naming the candidate is Tima's decision.

### Round 14k, GPT's review of release r9 (draft 10, sixth revision)
GPT checked the hashes of release r9 and the round 14j research archive and all 52 archive manifest entries, confirmed the six files that changed from r8, the 357 vector hashes and the unchanged checked sources, recomputed the stored results of implementers 1 and 3 (310 of 338, 352 of 357 preserved, 357 of 357 updated, with 475 of 475 key results) and validated them against the result schema, and verified all 662 entries of implementer 3's preserved first return against its manifest. It did not rerun the release, because its environment lacked a declared package. It gave GO for freezing r9 as an internal research candidate and named five issues. Release r9 (26647933) is kept unchanged as the second internal baseline with its hash. GPT proposed naming it AAR-0.1-internal-candidate-2 and advised against RC1. The name is Tima's decision.

| finding | checked | decision | test |
| --- | --- | --- | --- |
| P01. The portability classifier counted any refusal as agreement when the text refuses, so a refusal for an unrelated reason showed nothing about the condition tested, and a known limit passed when an unrelated OpenSSL error appeared beside the predicted one | confirmed by reading the code. The author's run of the new classifier on r9's 23 configurations on OpenSSL 3.0.13 found no case refused for another reason, recorded in portability-checks/ of the round 14k research archive. Run A8 did not have that record and did not check it | a refusal the text makes counts as agreement only when the reference refuses at its step 6 OpenSSL run and every OpenSSL error is one that case expects, or, for a signer that begins after genTime, when the reference's own check says so. Any other refusal is counted as refused for another reason and fails the suite. A known limit must show only its predicted errors. The self test grows from 10 to 21 cases, including GPT's three controls | portability14.py self test |
| the first version of that rule failed on OpenSSL 4.1.0, which words some errors differently, and when the only anchor begins after genTime and is removed before the run at the next second, so OpenSSL prints no path error | found by the author's macOS run before release | errors are compared by OpenSSL's numeric codes, and a run with every anchor removed is recorded as that time refusal. Both cases are in the self test | portability14.py self test |
| P02. RFC 5280 section 6.2 lets an implementation process or ignore the information in a trust anchor certificate, so ignoring the anchor's extensions is a choice of this binding, not a requirement of RFC 5280, and OpenSSL's processing of them does not violate RFC 5280 | read in RFC 5280 sections 6.1 and 6.2 | step 6, CAPABILITY.md, Appendix E row 30 and the suite's reason text say so. No expected result changes | none |
| P03. Appendix E called several rows clarifications that add, restrict, defer or change results | read against the saved #271 text | a row now names every type that applies, and "changed outcome" is a new type for the same input giving a different result than #271 describes. GPT's rows 3, 4, 7, 8, 11, 20, 23 and 28 are reclassified as it proposed, and rows 9, 14, 24, 25, 26, 29 and 31 by the same rule | none |
| P04. Gate 1 said implementer 1 agrees on every wire vector it ran, but its differences include V14-H34 (R12-02) and V14-H51 (R13-01) | confirmed in TRACEABILITY.md | gate 1 rests on implementer 3's compatibility update and gives implementer 1's 310 of 338 with its differences recorded per vector | none |
| P05. Certificate path categories not yet covered | each checked against the corpus and the negative controls first. V14-TP17 already covers a self-signed signer as its own anchor, V14-D16 and D17 explicit policy | seven configurations added, an anchor that is not self-signed, the same anchor expired, a signer issued by another CA listed as its own anchor, an intermediate whose key usage does not allow certificate signing, one with an unrecognized critical extension, a self-issued CA under a path length constraint of 0, and two anchors of one name and key with the constrained one first | portability14.py |
| the reference refused a path ending at an anchor that is not self-signed, and a signer listed as its own anchor when another CA issued it, which the text accepts, because OpenSSL ends a path only at a self-signed certificate unless told otherwise | found by the P05 configurations, reproduced on OpenSSL 3.0.13 | the reference passes -partial_chain, so OpenSSL ends a path at any listed anchor. The expired anchor that is not self-signed is still refused, every suite passes, and the corpus results do not change. This changes s2v5.py, so the mutation run is repeated | portability14.py, run_all.sh |

The mutation run was repeated on the s2v5.py of release r10 (c5876b74), with scenario10.py and INVENTORY.json unchanged. The RFC 3161 check gives the same 49 surviving refusals at the same lines as round 14j, 27 reached by no input, and the record logic the same 72 returns and 5 survivors. The new option is an argument, not a refusal, so the run does not mutate it, and its evidence is the portability configurations. Recorded in mutation-r10/ at the root of the round 14k research archive.

Run A8, a fresh Codex session, reviewed release r10 (558da7df) from scratch on macOS with OpenSSL 4.1.0, the declared packages only and a temporary path with spaces. Every suite passed, the corpus rebuilt byte-identical and a damaged vector was caught. Its six configurations aimed at -partial_chain (a valid anchor that is not the needed issuer, the needed root supplied only as untrusted, an anchor with the right name and the wrong key, an expired and a not yet valid anchor, and an intermediate listed as anchor) gave the text's answer in all 18 cases, so none made the reference accept a token the text refuses. It confirmed the classifier against its own injected answers, the seven new configurations, P02 and P04, and the mutation record. It found the following, each checked and decided before release r11.

| finding | checked | decision | test |
| --- | --- | --- | --- |
| the suite read only OpenSSL's numbered error lines and discarded every other line, so an unrelated unnumbered failure beside an expected error was not seen, and "every OpenSSL error" claimed more than the code did | reproduced by reading the parser | every output line must be a numbered error, a certificate subject, or the final OK or verification failed line. Any other line, or a failed exit with no numbered error, is an unexpected error that no case allows. When every anchor was removed the suite no longer runs OpenSSL and records that as the time refusal. Three parser cases join the self test, now 24 | portability14.py self test |
| Appendix E rows 8 and 25 change outcomes without saying so, and row 26 needed checking against #271 | row 8 narrows when SUBJECT_OR_AUTHORITY_MISMATCH is reported, row 25 reports structure per document instead of per artifact, and #271 lists registration and event_time in its property table with not_applicable still reported, while 0.1 leaves both out of the result | all three now name changed outcome | none |
| Appendix E row 23 said 0.1 has no correlation, which conflicts with typed links | | it says no separate correlation policy, with typed links under section 13 | none |
| CAPABILITY.md counted the expired anchor among controls refused for reasons other than time | | five such controls, and one time control | none |
| the round 14k claim that none of r9's cases was misclassified rested on a record A8 was not given | the record is in portability-checks/ of the round 14k research archive | the claim names that record and says A8 did not check it | none |
| gate 10 dated the changed outcome type to round 14j | it came in round 14k | the gate separates the two dates | none |

Policy mapping and inhibition, names equal under RFC 5280 section 7.1 in different encodings, and further anchor extensions stay on the supplementary list. CAPABILITY.md states the name comparison limit. No corpus vector was added, so the 357 vectors, their expected results and both implementers' stored results are unchanged, and the portability counts are reported beside the corpus count, never added to it.

### Round 14l, GPT's review of release r11 (draft 10, seventh revision)
GPT checked the hashes of release r11 and the round 14k research archive and all 36 archive manifest entries, compared r10 with r11 file by file, and confirmed that the mutation source hashes match r11. It also ran the r11 portability suite on a third OpenSSL version, 3.5.5, with cryptography 46.0.4, below the declared minimum, and without some declared packages. The suite exited 0 with 73 agreements (41 accepted, 32 refused at the intended condition), 14 known limits, 3 outside the profile, nothing refused for another reason and no new difference, and the classifier passed 24 of 24. GPT counts that as an independent run of the supplementary suite, not a reproduction of the full release. It accepted the -partial_chain correction and the seven new configurations, gave GO for freezing r11 as the next internal baseline, and named the work below. Release r11 (d37f8d57) is kept unchanged as the third internal baseline, and release r10 (558da7df), the package run A8 reproduced, is kept unchanged beside it, both with their hashes. Naming them is Tima's decision.

| finding | checked | decision | test |
| --- | --- | --- | --- |
| the parser still accepted three outputs that disagree with themselves or carry unrelated text, namely failure output with a successful exit, an unrelated line shaped like a certificate subject, and the OK line beside an error | confirmed by reading the parser | the outcome must agree with itself, a successful exit with the OK line and no error, or a failed exit with a numbered error and the verification failed line. A subject line must name a certificate of that configuration, in either form OpenSSL prints it (`CN = name` under 3.0, `CN=name` under 4.1, found on the author's macOS run before release). GPT's three controls and one more join the self test, now 28 | portability14.py self test |
| the reference took `Verification: OK` in OpenSSL's output as a pass without checking the exit status | confirmed in s2v5.py | a run passes only with exit status 0 and that message. The author's trace of every step 6 run in the 90 portability cases (103 runs on OpenSSL 3.0.13, 85 on 4.1.0) shows no run where the two disagree, so no result changes | run_all.sh, portability14.py |
| the suite's parser reads a separate `openssl verify` run, not the reference's own `openssl ts -verify` run | | the reference records each step 6 run in the file named by AAR_STEP6_TRACE when it is set, never in a result, and `portability14.py FILE` turns that on and marks each case. Both systems' traces are in the round 14l research archive | portability14.py |
| #271 says a failed assertion_structure blocks every link from or to that assertion, while the binding still computes authority_match from that end's well-formed authority fields (R13-16) | read in the saved #271 text and section 8.2 | Appendix E row 14 names changed outcome and describes the difference. The binding's behaviour does not change, because naming an authority is a separate question from whether a malformed assertion supports a relationship | none |
| gate 12 said no agent other than the author had run r11, while GPT ran its portability suite | | gate 12 says no agent other than the author has run the complete release suite of the current package, and records GPT's OpenSSL 3.5.5 run with its dependency limits | none |

The mutation run was repeated on the s2v5.py of release r12 (60c9916c), with scenario10.py and INVENTORY.json unchanged. Both halves give the same surviving checks at the same lines as rounds 14j and 14k. Recorded in mutation-r12/ at the root of the round 14l research archive.

Run A9, a fourth fresh Codex session, reproduced release r12 (99b4accb) completely on macOS with OpenSSL 4.1.0 and only the declared packages, in a temporary path with spaces. Every suite passed, the corpus rebuilt byte-identical and a damaged vector was caught. Its trace held 85 step 6 runs with no disagreement between exit status and message. It confirmed the exit status condition with injected OpenSSL answers, GPT's three parser controls and ten of its own, Appendix E row 14 against section 8.2, R13-16 and the saved #271 text, and the mutation record. It found the following, each checked and decided before release r13.

| finding | checked | decision | test |
| --- | --- | --- | --- |
| a trace that could not be written, such as a path naming a directory or a missing directory, raised an error inside the reference's step 6, so a valid token came back failed with the error and the path in its detail, against the claim that a trace is never part of a result | reproduced | a failed trace write is ignored. With AAR_STEP6_TRACE naming a directory or a missing path, the 90 portability cases and the 357 vectors give the same results on both systems | portability14.py, run_corpus14.py |
| the reference accepted `Verification: OK` anywhere in OpenSSL's output, as a substring | | it must be a line of its own, besides exit status 0 | run_all.sh |
| the parser accepted the result line twice, before the errors, or naming another file, while the text called it the final line | reproduced with A9's injected outputs | the last non-empty line must be the one result line for the certificate checked, and every line before it a numbered error or a known subject. A9's three cases join the self test, now 31 | portability14.py self test |
| gate 12 said no agent other than the author had run the complete suite of r12 | A9 had | gate 12 records A9's reproduction of r12 and what r13 changes | none |

The mutation run was repeated on the s2v5.py of release r13 (80b27695). Its survivor and fired records are byte-identical to the r12 run. Recorded in mutation-r13/ at the root of the round 14l research archive.

Before an external release candidate, GPT asks for corpus vectors for a trust anchor that is not self-signed and for a CA-issued signer listed as its own anchor, with controls for validity and the timestamping key usage, and for a complete independent reproduction of that candidate. Adding vectors changes the pinned corpus and both implementers' comparison, so it waits for a corpus revision. The supplementary list stays as before, policy mapping and inhibition, names equal under RFC 5280 section 7.1 in different encodings, and other anchor extensions.

### Round 14m, GPT's review of release r13 (draft 10, seventh revision)

GPT checked the hashes of release r13 and the round 14l research archive, all 44 archive manifest entries, the byte identity of the standalone and packaged binding, the embedded r12 release hash, the four files that changed from r12, the 357 pinned vector hashes, and the source hashes and identical survivor and fired records of both mutation runs. It parsed the four archived traces itself and found the recorded counts. It ran r13 on OpenSSL 3.5.5 with cryptography 46.0.4, below the declared minimum, and without PyNaCl and pyasn1. The portability suite passed its 31 self tests and gave 73 agreements, 14 known limits and 3 outside the profile. Its trace held 103 step 6 runs, 41 with exit status 0 and 62 without, and none where exit status and message disagree. With a trace that could not be written, the portability suite printed the same output and the corpus runner gave 357 of 357 vectors, both with exit status 0. These are independent runs of the supplementary suite and the corpus, not a complete reproduction of the release under the declared dependencies. It accepted the parser, exit status, success line and trace corrections and Appendix E row 14, found no incorrect acceptance or refusal, and gave GO for freezing r13 as the fourth internal baseline and HOLD for an external candidate. r13 is frozen unchanged, and r12, the package run A9 reproduced, is kept beside it. Naming both is Tima's decision.

| finding | checked | decision | test |
| --- | --- | --- | --- |
| a trace that cannot be written no longer changes a result, but nothing told a reviewer that the trace was incomplete. The portability suite also creates the trace file and writes the case lines itself, outside the reference's guarded write | confirmed by reading the code | the reference counts the trace entries it wrote and could not write, and portability14.py guards and counts its own writes. trace14.py calls a trace complete only when nothing went unwritten, every line is a well formed entry, and the file holds as many entries as were written. Both runners print that line when tracing. Neither a failed write nor the line changes a result, a count or the exit status. Run A10 made this stricter, below | test_trace14.py, run by run_all.sh |
| the archive held no separate logs of the author's runs with an unwritable trace | confirmed | each such run now has its own log, on both systems, for a trace in a missing folder and a trace path that is a folder, for the portability suite and the corpus runner | runs14m/ in the round 14m research archive |
| the parser claim could be read as detecting every unexpected OpenSSL diagnostic | | CAPABILITY.md limits it to the documented grammar of the separate `openssl verify` run. The diagnostics of the reference's own `openssl ts -verify` runs are recorded in the trace, not classified | none |
| corpus vectors for a trust anchor that is not self-signed and a CA-issued signer listed as its own anchor, with validity and key usage controls | | 13 candidate vectors, 22 after run A10's controls, kept outside corpus v14 until a corpus revision | candidates14m/ |
| the 20 unreached structural checks and the 22 reached survivors of the RFC 3161 check | | analysed, below | survivors14m/ |

The candidate vectors C15-01 to C15-22 have key results written from step 6 before the reference ran. Their full expected results are the reference's output. On Linux (OpenSSL 3.0.13) and macOS (OpenSSL 4.1.0) the reference and implementer 1, which validates paths in its own code without OpenSSL, agree with all 22, full results included, and the trace of each OpenSSL run shows every refusal at its intended condition: an expired or not yet valid anchor or signer, or an unsuitable purpose. They are not corpus vectors yet: their keys were temporary, and implementer 3 has not run them.

The surviving checks were examined two ways. For the 22 that some input fires, a copy with each one disabled recorded what decided next on every input that reached it: another named check with the same result for 13, the CMS signature check for 4, and only the generic handler that turns an unexpected error into the right code for 5 (lines 94, 268, 371, 398 and 411). Of the 27 that no input fires, 8 are in the RSA-PSS parameter parser, which 0.1 verification never calls (lines 321, 323 and 325, counted earlier among the structural checks, belong there), 1 is the OpenSSL probe's sanity check and 1 a policy shape that section 7.1 refuses first. Each of the other 17 was probed with a token whose only intended defect is its rule. Three were not reached by the supplied probes, because the whole-token DER rules that precede them refused those inputs first. That they cannot be reached by any token is not established (round 14n). The other 14 are reached: 7 are followed by another named check, 5 by a later refusal, and 2 (lines 140 and 146, a TSTInfo with another outer tag and a messageImprint with a third element) only by OpenSSL at step 6. No probed check changes a result's state and reason alone. Run A10 showed that the full result does change: without line 140 or 146 the refused token's evidence names the policy entry it was matched to, because OpenSSL refuses it only after the entry is chosen. A companion probe, S15-170b, a tsa of two GeneralNames whose first is the signer's subject, shows the same for line 170. The probes now compare full results under section 8.5 as well. The 18 probe tokens are candidate vectors S15-084 to S15-249. The reference refuses all 18 on both systems. Implementer 1 accepts S15-170 and S15-170b, because its edition does not read the tsa field, the same difference it has on V14-H63 and H65. The recommended order for a corpus revision is S15-140, S15-146 and S15-170b with their full results first, then S15-170, then the other 11 reachable probes. The five checks covered only by the generic handler need negative controls that pin their detail, not vectors (survivors14m/ANALYSIS.md).

The mutation run was repeated on the s2v5.py of release r14 (aebb08d5), whose only change counts trace entries at the end of the file. All four survivor and fired files are byte-identical to the r13 run. Recorded in mutation-r14/ at the root of the round 14m research archive.

Run A10, a fifth fresh Codex session in a new Codex home holding only the sign-in file, reproduced release r14 (cc5aff17) completely on macOS with OpenSSL 4.1.0 and only the declared packages, in a temporary path with spaces. Every suite passed, the corpus rebuilt byte-identical and a damaged vector was caught. It checked each of C15-01 to C15-13 against step 6 read independently and found every stated result follows and every refusal is at its intended condition. It reproduced the probe classifications exactly and the 22 survivor groupings from their records. It found the following, each checked and decided before release r15.

| finding | checked | decision | test |
| --- | --- | --- | --- |
| trace14.py called a trace complete after a run line was deleted and replaced by a copy of another, after every line was reversed, with a blank line, and with values of the wrong type, such as a null time, a list for a case name, or returncode false | reproduced | each writer keeps a SHA-256 over the exact lines it wrote, in order, and the suite records how many runs stood before each case line. trace14.py now requires the counts, digests and positions to match and every value to have its type, and a blank line is malformed. It checks the file against what the writers recorded, not that they recorded every OpenSSL run | test_trace14.py, 35 checks, A10's alterations among them |
| the claim that no surviving check decides a result alone held for state and reason only. Without line 140 or 146 the full result names a policy entry | reproduced with a full section 8.5 comparison | the claim now names state and reason, and the full result change is recorded for 140, 146 and 170. The probes compare full results | probe_unreached14m.py |
| trace_survivors.py lost the schemas in its temporary copy, so the corpus suite failed early, and it ignored child exit statuses | reproduced | it points the schema checks at the release's schemas, stops on any failed suite or missing summary, and its rerun on all 22 lines gives the same records | survivors14m/rerun/ |
| S15-170 also lacked any name of the signer, so it did not isolate the rule of one GeneralName | confirmed | companion S15-170b puts the signer's subject first | S15-170b |
| further candidate controls: timestamping among other purposes, no extended key usage, both endpoints of a signer that is its own anchor, a non-critical purpose under an intermediate anchor, an unused expired anchor, the first second of an intermediate anchor | | C15-14 to C15-22, all agreeing in the reference and implementer 1 on both systems | candidates14m/ |
| "ends with" the trace line was literally wrong, and "breaks only its rule" and "correctly signed" overstated the probes | confirmed | the line is printed, and a probe's only intended defect is its rule, with TSTInfo edits signed again and other edits keeping the signature bytes | none |

A10 could not compare the r14 mutation files with r13's, which were not in its material, and found them byte-identical to r12's. It could not authenticate the author's logs, which are in the round 14m research archive. The mutation run was repeated on the s2v5.py of release r15 (b5981391). Its only change keeps the trace digest inside the trace write, and all four survivor and fired files are byte-identical to the r14 run. Recorded in mutation-r15/ at the root of the round 14m research archive.

Before an external release candidate the list stays as GPT set it: a complete independent reproduction of that candidate, the candidate vectors added in a corpus revision with implementer 3's run, the material differences from #271 presented to its authors, and further certificate path coverage (policy constraints, names equal under RFC 5280 section 7.1 in different encodings, other anchor extensions). Presenting the differences is Tima's decision.

### Round 14n, GPT's review of release r15 (draft 10, eighth revision)

GPT checked the hashes of release r15 (867e5e01), the round 14m research archive (e8855baf), the archived r14 (cc5aff17) and the frozen r13 (444306c9), all 374 entries of the archive manifest with no unlisted file, the byte identity of the standalone and packaged binding, the 357 pinned vector hashes, the release file comparisons, the six mutation source hashes, the four mutation records (byte-identical across r13, r14 and r15), the 22 survivor tracing records against the corrected rerun, the eight unwritable-trace logs against their ordinary runs, and the four final trace counts, with no exit and message disagreement. It ran the 35 trace controls and all 22 candidate vectors of exact r15 itself under OpenSSL 3.5.5 and cryptography 46.0.4, and all passed in the reference and implementer 1, full results included. It decoded the certificates and genTime of every candidate and found the stated outcomes follow from step 6. Its environment lacked PyNaCl and pyasn1 and was below the declared cryptography minimum, so these were targeted independent executions, not a complete reproduction of r15. It did not rerun a mutation campaign. It also corrected its own count: 53 existing files changed from r14 to r15, not 46, with 33 added and none removed.

| finding | checked | decision | test |
| --- | --- | --- | --- |
| the writers' digests were used in the live completeness check but not kept, so an archived trace could not be compared with its writers again | confirmed by reading trace14.py | the runners write FILE.commitments.json beside each trace (offset, each writer's count, failed writes and digest, case positions, creation, verdict), and `trace14.py --recheck FILE` repeats the comparison. Research evidence only, it changes no result, count, printed line or exit status | test_r15.py (a recheck, and a replaced, removed and reordered line and an edited digest each caught), traces14n/ in the research archive |
| promote the 22 trust anchor candidates and the 15 reachable structural probes, with full expected results, provenance included, for lines 140, 146 and 170b, and S15-170 with its distinction documented | | corpus v15: V15-T01 to T22 and V15-P01 to P15, made on the persistent PKI of corpus/pki/v15. P04, P05, P07 and P10 state as a key result that the refused token names no policy entry. P04's description says why line 170 does not decide it. Corpus v14 is unchanged inside v15 | build_corpus15.py, run_corpus14.py corpus/v15 |
| further trust configuration controls: a fractional genTime before an intermediate anchor begins, embedded issuer and root without a configured path, a directly trusted signer with an unavailable or expired issuer, policy constraints, equivalent names in different encodings, anchor extensions | coverage of v14 checked first (corpus README) | V15-X01 to X04 added. Policy constraints are covered by V14-D16 and D17, an unavailable issuer by V15-T07. The expired issuer case is refused by the reference although the text accepts it, so it is research vector L15-01 and a known limit, below. The anchor extensions OpenSSL enforces stay known limits in portability14.py | V15-X01 to X04, L15-01 |
| five reached checks are followed only by the generic exception handler | | lines 94, 268, 371, 398 and 411 of s2v5.py raise a stable internal identifier, no line number changes, and a direct control calls each, requires its identifier, and requires that a copy without the check no longer raises it | test_r15.py |
| the survivor analysis must stay qualified to the inputs tested, and "cannot be reached through a token" overstated the three unreached probes | confirmed | ANALYSIS.md and gate 2 now say the supplied probes did not reach them because the preceding DER rules refused those inputs first, and that no class shows a check redundant for every input | none |
| implementer 3 should evaluate the new inputs blind | | package impl3-r4 prepared: 398 opaque inputs, X001 to X357 identical to its blind-r3 inputs and X358 to X398 the 41 new vectors in random order, the builder edition r4 and its diff from r3, and a task that preserves its unchanged verifier's first return before any update. Not yet run | impl3-r4/ in the research archive |
| the #271 brief listed only the eight changed-outcome rows | confirmed | revised into decision semantics, profile restrictions, result contract and deferred capabilities. Not sent | 271-DIFFERENCES-BRIEF.md (private) |

One new finding came from building a requested control. When an entry lists a CA-issued signer as its own trust anchor and the token also embeds that signer's issuer, expired at genTime, the path of the signer alone is valid, so the text accepts the token. OpenSSL builds the path through the embedded issuer, reports it expired and refuses. Implementer 1 accepts it. It is recorded as research vector exp/r15/limits/L15-01.json and as a known limit in CAPABILITY.md, another instance of the path discovery limit, and not fixed in the reference, because a fix changes how the reference calls OpenSSL at step 6 and needs its own review.

Implementer 1's code, run by the author, agrees with 38 of the 41 new vectors. It differs on V15-P04 and P10, the two tsa probes where it differed in round 14m, and on V15-X03, where it compares the two encodings of the issuer name by bytes while RFC 5280 section 7.1 matches them.

The RFC 3161 check was mutated once more, on the final s2v5.py of r16 (SHA-256 6cc310d8), with mutate15.py, which runs the suites of mutate14.py against corpus v15 and adds test_r15.py. Of 89 checks, 48 are now detected and 41 survive, against 40 and 49 in round 14m. The eight checks no longer surviving are the ones this round targeted: lines 94, 268, 371, 398 and 411, caught by the direct controls, and lines 140, 146 and 170, caught by the provenance key results of corpus v15. Every one of the 14 reached probes is now fired by a corpus input. Of the 41 survivors, 28 are reached and 13 are not: the three the probes did not reach (89, 108, 111), the eight in the RSA-PSS parser that 0.1 never calls, and 400 and 525, which are not rules of the binding. That a reached survivor changes no suite result describes the inputs tested, not every input. The campaign covers the RFC 3161 check only. scenario10.py is unchanged since round 14h, and its campaign stays with its earlier source and corpus v14 scope. Records in mutation15/ of the round 14n research archive.

Release r16 passed every suite on Linux (OpenSSL 3.0.13, cryptography 51.0.1) from its author's working copy and again from a fresh extraction, and both corpora rebuilt byte-identical without any private key. No agent other than the author has run r16. Before an external review candidate: run A11's complete reproduction of r16 on macOS with its disposition, implementer 3's blind return on the 398 inputs compared under section 8.5 with every difference classified, and Tima's decision on the #271 discussion. An external review candidate would still not be a conformance confirmation by another lab project.
