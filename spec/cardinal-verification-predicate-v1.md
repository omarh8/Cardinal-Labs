# The Cardinal Compensating-Control Verification Predicate for in-toto Attestations, Version 1

```
Document:  draft-cardinal-verification-predicate-00 (Internet-Draft style)
Status:    Experimental working document of Cardinal Labs. NOT an IETF
           document and NOT submitted to the IETF.
Date:      December 2026
Predicate: https://github.com/omarh8/Cardinal-Labs/attestation/v1
Reference: Cardinal Verifier v0.12.0-defense (attestation.py, verify.py)
```

## Abstract

This document specifies an in-toto Attestation Framework predicate that
records the result of a read-only verification of compensating controls on an
operational-technology (OT) controller against an approved golden baseline,
and the DSSE envelope profile, canonicalization, hybrid Ed25519 + ML-DSA-65
signature policy, freshness fields and verification procedure that a relying
party applies to it. Test vectors generated with the reference verifier are in
`spec/test-vectors/vectors-v1.json`.

## 1. Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174)
when, and only when, they appear in all capitals.

Producer: the verifier that runs the checks and signs. Relying party (RP): any
party that verifies an envelope. Policy: the RP's locally held configuration
(trusted keys, required algorithms, acceptance window). "Implemented" marks
behaviour of the reference verifier v0.12.0-defense; "specified" marks
behaviour this document requires that the reference verifier does not yet
implement.

## 2. Layers

An attestation is a DSSE envelope whose payload is an in-toto Statement v1
whose predicate is defined here.

* Envelope: `payloadType` MUST be `application/vnd.in-toto+json`; `payload`
  is the standard base64 (RFC 4648, Section 4) encoding of the Statement bytes;
  `signatures` is an array (Section 5).
* Statement: `_type` MUST be `https://in-toto.io/Statement/v1`; `subject` lists
  every input by `name` and `digest.sha256` (lowercase hex of SHA-256 over the
  exact file bytes); the golden baseline SHOULD be the first subject;
  `predicateType` MUST be the URI in Section 3; `predicate` is defined in
  Section 4.

## 3. Predicate type and versioning

The predicate type is `https://github.com/omarh8/Cardinal-Labs/attestation/v1`.
Following the in-toto parsing rules, the URI carries the major version; the
predicate has a SemVer version, currently 1.0.0, recorded only in this
document.

* A minor version MAY add OPTIONAL fields that follow the in-toto monotonic
  principle: ignoring them never turns a reject into an accept.
* Any change to the meaning of an existing field, to canonicalization, to
  the signing input, or to the signature-policy semantics REQUIRES a new major
  version and therefore a new URI (`.../attestation/v2`).
* Consumers MUST ignore unrecognized predicate fields (in-toto parsing rules)
  with one exception: a consumer MUST NOT ignore an unrecognized check
  identifier when its policy requires that check (Section 6, step 9).

## 4. Predicate fields

| Field | Req. | Type | Meaning |
|---|---|---|---|
| `verifier.name` | REQUIRED | string | producer name |
| `verifier.version` | REQUIRED | string | producer version; RP policy MAY restrict accepted versions |
| `verifier.mode` | REQUIRED | string | MUST be `defense-only-read-only` |
| `verifier.signaturePolicy` | REQUIRED | string | MUST be `hybrid-AND` in v1 |
| `verifier.signatureAlgorithms` | REQUIRED | array of string | the algorithms the producer signed with, in policy order; v1: `["ed25519", "ML-DSA-65"]` |
| `verifier.canonicalization` | REQUIRED | string | MUST be `RFC8785-JCS` |
| `verifier.pae` | REQUIRED | string | MUST be `DSSEv1` |
| `issuedAt` | REQUIRED | RFC 3339 UTC string | start of validity (producer clock) |
| `expires` | REQUIRED | RFC 3339 UTC string | end of validity; MUST NOT precede `issuedAt` |
| `nonce` | REQUIRED | string | at least 128 bits of entropy in hex, or the RP-issued nonce |
| `when` | REQUIRED | RFC 3339 UTC string | time of the run; equals `issuedAt` in the reference verifier |
| `site_id`, `controller_id` | REQUIRED | string | identifiers taken from the inputs |
| `baseline.id`, `baseline.version` | REQUIRED | string | golden-baseline identifier and version |
| `run_label` | REQUIRED | string | human-readable label |
| `checks` | REQUIRED | array | one object per check: `id` (e.g. `C3`), `name`, `role`, `verdict` (`PASS`, `FAIL`, or `ADVISORY`), `summary`, `evidence` (array of strings), and check-specific OPTIONAL members (e.g. `weekly_report` for C3) |
| `claim` | REQUIRED | string | the narrow claim (paper Section 7.3) |
| `inputs` | OPTIONAL (specified) | array | per subject: source system, collection method, collection time, and a reference to the source's own signature |
| `checkDefinitions` | OPTIONAL (specified) | object | digest of the check code or check specification |
| `baseline.approval` | OPTIONAL (specified) | object | reference to and digest of the signed MOC approval establishing the baseline |
| `rpNonce` | OPTIONAL (specified) | boolean | true when `nonce` was issued by the requesting RP |

Field names follow the reference verifier; `site_id`, `controller_id` and
`run_label` predate the in-toto lowerCamelCase recommendation and are kept in
v1 for compatibility.

## 5. Canonicalization and signatures

### 5.1 Canonicalization

The Statement MUST be serialized with the JSON Canonicalization Scheme
(RFC 8785). An RP MUST parse the decoded payload, re-serialize it with JCS,
and reject the envelope unless the result is byte-identical to the payload
(implemented). This rejects non-canonical whitespace and member order,
non-JCS number forms, and duplicate member names, so every accepted payload
corresponds to exactly one JSON value.

### 5.2 Signing input

Every signature is computed over the DSSE v1 pre-authentication encoding

```
PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body
```

where `LEN` is the ASCII decimal byte length and SP is one space (0x20)
(implemented).

### 5.3 Algorithms

| Identifier | Algorithm | Parameters |
|---|---|---|
| `ed25519` | Ed25519 (RFC 8032, pure) | 32-byte public key, 64-byte signature |
| `ML-DSA-65` | ML-DSA-65 (FIPS 204), pure (not HashML-DSA), empty context string | 1,952-byte public key, 3,309-byte signature; hedged signing RECOMMENDED, deterministic signing permitted |

Each signature object carries `alg`, `keyid` and `sig` (base64). `keyid` is a
lookup hint only. An `ML-DSA-65` entry MAY carry `publicKey`; if present, an RP
MUST reject the envelope unless it equals the trusted key (implemented).

### 5.4 Hybrid policy

The RP's policy fixes a required algorithm set R; in v1, R = {`ed25519`,
`ML-DSA-65`}. The RP MUST:

1. reject an envelope containing a signature object without `alg`, two
   objects with the same `alg`, or any `alg` outside R;
2. reject unless the envelope contains exactly |R| signatures, one per
   algorithm in R, each valid over the PAE under a key the RP trusts for that
   algorithm (an AND policy);
3. reject unless the signed `predicate.verifier.signatureAlgorithms` equals
   the policy's ordered list and `predicate.verifier.signaturePolicy` is
   `hybrid-AND`;
4. ignore any unsigned envelope field (for example `signaturePolicy` or
   `verificationHints`) when deciding acceptance.

All four are implemented, with R pinned as a constant in the reference
verifier. Producers MUST NOT reuse either key in any other signing context,
including single-algorithm signing of other artifacts (cf. RFC 10073, Section
9.3).

## 6. Verification procedure

An RP holding policy P and envelope E performs, in order, rejecting on the
first failure:

1. require `payload` and `payloadType`; require `payloadType` =
   `application/vnd.in-toto+json`;
2. decode `payload` with strict base64;
3. apply Section 5.4 steps 1 and 2 over PAE(`payloadType`, payload);
4. apply Section 5.1;
5. require `_type` = `https://in-toto.io/Statement/v1` (specified; the
   reference verifier does not check `_type`) and `predicateType` = the v1 URI;
6. apply Section 5.4 step 3; require `verifier.version` to be accepted by P
   (specified);
7. require `issuedAt`, `expires`, `nonce`; require `expires` ≥ `issuedAt` and
   now ≤ `expires`; if P sets a maximum age, require 0 ≤ now − `issuedAt` ≤
   maximum age; if the RP issued a nonce, require equality;
8. if P requires inputs, recompute each subject digest over the presented
   input bytes and require equality (implemented in the demonstration
   scripts); if P requires reruns, rerun the producer at `verifier.version` and
   require identical verdicts (specified);
9. require that every check id that P requires is present, and evaluate
   verdicts only against P; a missing required check is a reject;
10. if P requires trusted time or transparency, require a time-stamp token
    or log inclusion proof over SHA-256 of E and check revocation of the
    signing keys at that time (specified; not implemented).

Only after step 10 does the RP interpret verdicts.

## 7. Security considerations

* Unforgeability. Under policy R, an accepted envelope for a Statement the
  producer never signed requires valid forgeries of both Ed25519 and ML-DSA-65
  on the same PAE; acceptance is therefore unforgeable while either scheme is
  (paper Section 7.9, Theorem 1). The construction is not strongly
  unforgeable: two signatures on the same Statement can be recombined.
* Stripping and downgrade. Step 3 and the signed algorithm list (5.4.3) bind
  the algorithm set into the signed content. A single-algorithm verifier that
  ignores the signed list would accept a stripped envelope; this is why keys
  MUST NOT be shared with any single-algorithm context and why v1 provides
  only weak non-separability in the sense of RFC 9955.
* Type and representation binding. PAE is injective, so a signature binds the
  payload type and payload jointly; JCS round-tripping gives each accepted
  payload exactly one parsed meaning.
* Input binding. Subject digests bind the Statement to exact input bytes
  under SHA-256 collision resistance. They do not show that the inputs
  describe the plant (paper trust boundaries TB1 to TB3).
* Freshness. `issuedAt`, `expires` and `nonce` are signed but self-asserted;
  only an RP-issued nonce proves that a Statement postdates a request, and
  time bounds are only as good as the producer's and RP's clocks.
* Monotonic policy. Policies SHOULD be of the form "accept only if every
  required check is present with verdict PASS". A policy of the form "reject
  if a FAIL is present" is not monotonic and is unsafe with step 9 omitted.

## 8. Privacy considerations

The predicate names a site and controller and records which controls failed.
Producers SHOULD share envelopes beyond the operator only with digests and
verdicts, not raw inputs, and transparency logging SHOULD be digest-only by
default (paper Section 7.7).

## 9. IANA considerations

This document requests no IANA action. The payload type
`application/vnd.in-toto+json` is used as defined by the in-toto Attestation
Framework. The predicate type is a URI under the publisher's control; in-toto
TypeURIs are not registered. The algorithm identifiers in Section 5.3 are
defined by this document. Should the predicate be proposed for standardization,
a registry "Cardinal Verification Signature Algorithm Identifiers" with policy
Specification Required (RFC 8126) and initial entries `ed25519` and `ML-DSA-65`
would be requested, together with a check-identifier registry seeded with
C1 to C12 (paper Appendix D).

## 10. Test vectors

`spec/test-vectors/generate_vectors.py` regenerates `vectors-v1.json` with the
reference verifier and test-only keys derived from published seeds:

```
Ed25519 seed      SHA-256("cardinal-test-vector-ed25519-v1")
                  = a99c38142bbeb66c5c01833de9b1f4062a91f653bb58ae1ce091e73866f8ff0f
Ed25519 public    61da4e8166f3a6a922e2b5dde10eeffa5823dca0068c60279eb904ef3ad7b37b
ML-DSA-65 seed    SHA-256("cardinal-test-vector-ml-dsa-65-v1")
                  = 60c2f806bf58f78d6fd9fd16047850a7e8cdc7910d125bf9bcd3845e3de1a499
ML-DSA-65 public  SHA-256 = afd60fcd3f493894b9a6b0a8f3da062ccb43dda64d73fc6a8859d72df82769c9
Statement (TV-1)  configs/golden_baseline.json + configs/state_after.json,
                  issuedAt 2026-12-10T12:00:00Z, nonce 000102030405060708090a0b0c0d0e0f,
                  verifier 0.12.0-defense; 3,829 JCS bytes,
                  SHA-256 3badc9553aa45abd16ece16b06278cdc48a9d878259a14add3358392d7acbd0a
PAE prefix        "DSSEv1 28 application/vnd.in-toto+json 3829 "
PAE SHA-256       79757971bac34b12793bdbb89db4ea797c21d211adb9b304159ae61c2df8a4f0
Ed25519 sig       eaeb0384dc3d4f38a8e55e19864a54022e216ff31723d8a202943b3bfc455a53
                  d93660d839ebd7d6c9dc26acef525daebc80a9888793208b167dcbc77bd2a308
ML-DSA-65 sig     deterministic; SHA-256 = 655221699a69ada249488153e165cb0506354ec1e0d5b8f73ff66e6fdf44d25c
```

| Vector | Modification | Reference verifier |
|---|---|---|
| TV-1 | none (checked 300 s after issue) | ACCEPT |
| TV-1n | none, expected nonce supplied | ACCEPT |
| TV-2 | ML-DSA-65 signature removed | REJECT: signature set mismatch |
| TV-3 | Ed25519 signature duplicated | REJECT: duplicate algorithms |
| TV-4 | payloadType changed, signatures unchanged | REJECT: payload type |
| TV-5 | validly re-signed under payloadType application/json | REJECT: payload type |
| TV-6 | validly signed non-JCS payload | REJECT: not JCS-canonical |
| TV-7 | validly signed payload with a duplicate member name | REJECT: not JCS-canonical |
| TV-8 | checked after `expires` | REJECT: expired |
| TV-9 | wrong expected nonce | REJECT: nonce mismatch |
| TV-10 | maximum age 60 s, checked at 300 s | REJECT: age exceeded |
| TV-11 | validly signed, signed algorithm list = [ed25519] | REJECT: signed algorithms |
| TV-12 | signature values swapped between entries | REJECT: Ed25519 failed |

The test `benchmark/tests/test_benchmark.py::TestVectorTests` regenerates the
vectors and requires byte-identical output.

Cycle 4 (Check C4 cryptographic migration readiness) added advisory fields to the
C4 finding sealed in the statement (`migration_tier`, `quantum_vulnerable`,
`signing_provenance`, `update_path_provenance`, `warnings`, and related
metadata) plus advisory evidence lines, so the TV-1 statement bytes and
signatures changed. The vector outcomes are unchanged (TV-1 and TV-1n ACCEPT;
TV-2 to TV-12 REJECT). Envelopes issued before Cycle 4 still verify: the
verifier checks the signatures over the envelope's own payload and does not
recompute findings. Previous TV-1 values: 3,404 JCS bytes, statement SHA-256
`d38cb78f443244293fb06ae172475df37e6b7cc0d3e52f94db86ca329b2c1100`.

Updating `VERIFIER_VERSION` from `0.7.1-defense` to `0.12.0-defense` changed only
the signed version string. The vector outcomes are unchanged, and envelopes
issued with the previous version still verify. Previous TV-1 values: 3,828 JCS
bytes, statement SHA-256
`75cb8d8b1df52ac8453c9566a8e5f069806ee6219f405786b7b95542827b520f`.

## 11. References

RFC 2119, RFC 3339, RFC 4648, RFC 8032, RFC 8126, RFC 8174, RFC 8785,
RFC 9955, RFC 10073; FIPS 204; in-toto Attestation Framework v1 (Statement,
parsing rules, TypeURI); DSSE protocol specification.
