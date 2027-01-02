# Cardinal Verifier — Systems Architecture & Failure-Mode Specification

**Version:** `0.12.0-defense` (Apache-2.0, read-only, offline); code sizes reflect `main`, including unreleased changes after the `v0.12.0-defense` tag  
**Historical benchmark snapshot (2026-12-21, recorded as `0.7.1-defense`):** `benchmark/systems_bench_results.json` (measured `2026-12-21T21:43:23Z` on `Intel(R) Xeon(R) Processor`, 8 logical cores, `Linux 6.12.115+ x86_64`, Python `3.13.5`)

---

## 1. Trusted Computing Base (TCB) & Non-Goals

On `main`, the offline verification TCB consists of twenty auditable Python modules totaling **7,586 non-blank, non-comment LOC** (counted via `tokenize` in `benchmark/systems_bench.py`). The Z3 solver and third-party cryptographic and canonicalization libraries are external dependencies outside these Python counts.

| Module | Code LOC | Raw Lines | Size (B) | Responsibility |
|---|---:|---:|---:|---|
| `verify.py` | 1,078 | 1,328 | 59,586 | Deterministic `C1–C6` predicate evaluation, unified verification and report rendering |
| `attestation.py` | 488 | 592 | 21,246 | RFC 8785 JCS canonicalization, DSSEv1 PAE framing, hybrid Ed25519 + ML-DSA-65 sign/verify |
| `merkle_log.py` | 353 | 442 | 15,440 | Content-addressed RFC 6962 SHA-256 Merkle log, O(log N) inclusion & consistency proofs |
| `moc.py` | 185 | 260 | 11,250 | Management-of-Change (MoC) register seal verification, scope/window/origin reconciliation |
| `crypto_policy.py` | 213 | 308 | 13,809 | Advisory `C4` cryptographic migration-readiness policy and provenance |
| `bmc/*.py` (8 modules) | 4,138 | 4,707 | 184,089 | PLC IR, Structured Text parsing, coverage checks, Z3 bounded model checking (`C5`), concrete witness replay and BMC attestation |
| `parsers/*.py` (7 modules) | 1,131 | 1,344 | 50,880 | Read-only L5X, PLCopen and SCADA CSV parsing and Modbus/DNP3 register-map verification (`C6`) |
| **Total Offline TCB** | **7,586** | **8,981** | **356,300** | **Zero network I/O, zero PLC sessions, zero write paths** |

### Trust Boundaries (What Is Proved vs. What Is Trusted)

- **Cryptographically proved offline:**
  1. Given canonical subject digests `(baseline, state, moc_register)`, `verify.py` is a pure deterministic function producing bit-identical `C1–C4` verdicts independent of JSON key ordering.
  2. Every DSSE attestation envelope binds `payloadType` and the RFC 8785 JCS statement body under **verifier-pinned hybrid AND** (`Ed25519` AND `ML-DSA-65`); flipping any single bit in payload, subject digest, `payloadType`, or either signature fails verification.
  3. Every fleet Merkle root commits to an ordered sequence of canonical envelopes under RFC 6962 domain separation (`0x00` leaf / `0x01` internal node); offline auditors verify inclusion or append-only prefix growth in `O(log N)` SHA-256 operations without downloading the fleet log.
- **Explicitly outside the TCB (assumed / out of scope):**
  1. *Export fidelity:* The verifier trusts that the engineering workstation or historian export faithfully reflects live PLC memory at capture time. A compromised engineering workstation that lies during export is outside the read-only export boundary.
  2. *Key custody:* Demo keys under `keys/` are runtime-generated lab material (mode `0600`). Production deployments must bind signing to an air-gapped HSM or hardware-backed root.
  3. *Live remediation / scanning:* Cardinal Verifier never opens sockets, never speaks Modbus/DNP3/OPC-UA on the wire, and never mutates controller state.

---

## 2. Wire Formats & Byte Layouts

### 2.1 RFC 8785 JCS + DSSEv1 PAE Preimage

Both signatures are computed over the DSSE Pre-Authentication Encoding (PAE), which length-prefixes `payloadType` and `body` so neither field can be ambiguate-spliced:

```text
+--------+---+--------------+---+-----------------------------+---+--------------+---+------------------+
| DSSEv1 |   | len(type)    |   | payloadType (UTF-8)         |   | len(body)    |   | JCS(statement)   |
| 6 B    |1 B| ASCII dec    |1 B| 28 B                        |1 B| ASCII dec    |1 B| N bytes (UTF-8)  |
+--------+---+--------------+---+-----------------------------+---+--------------+---+------------------+
  "DSSEv1" 0x20    "28"     0x20 "application/vnd.in-toto+json" 0x20  "3829"     0x20  RFC 8785 bytes
```

- `verify_envelope()` re-parses `body` and enforces `jcs_dumps(json.loads(body)) == body`, rejecting non-canonical JSON even if signed.
- `len(body)` is the **UTF-8 byte length**, never the Unicode code-point count (verified in `spec/canonical_vectors.json`).
- The lengths above are for the current TV-1 vector in `spec/test-vectors/vectors-v1.json`.

### 2.2 Verifier-Pinned Hybrid Signature Envelope

```text
DSSE Envelope (JSON)
├── payloadType : "application/vnd.in-toto+json"          (authenticated via PAE)
├── payload     : base64(JCS(in-toto Statement v1))       (3,829 B TV-1 example)
└── signatures  : exact cardinality = 2 (verifier-pinned REQUIRED_ALGS)
    ├── [0] alg = "ed25519"
    │       sig = base64(64 B)    | pubkey = 32 B         (OpenSSL C via cryptography)
    └── [1] alg = "ML-DSA-65"     (FIPS 204, NIST Level 3)
            sig = base64(3,309 B) | pubkey = 1,952 B      (dilithium-py==1.5.1)
```

Total raw signature material per envelope: **3,373 bytes** (`64 B + 3,309 B`). Unsigned `signaturePolicy` fields on the envelope are ignored for acceptance; the verifier pins `REQUIRED_ALGS = ("ed25519", "ML-DSA-65")` in code and cross-checks `predicate.verifier.signatureAlgorithms` inside the signed body.

### 2.3 RFC 6962 Content-Addressed Merkle Tree Nodes

```text
Empty Tree (N = 0):
  MTH({}) = SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

Leaf Node (domain = 0x00):
  +------+---------------------------------------------------+
  | 0x00 | JCS(dsse_envelope) or raw leaf_bytes (L bytes)    |  --> SHA-256 --> 32 B leaf_hash
  +------+---------------------------------------------------+

Internal Node (domain = 0x01):
  +------+---------------------------+---------------------------+
  | 0x01 | left_child (32 B)         | right_child (32 B)        |  --> SHA-256 --> 32 B node_hash
  +------+---------------------------+---------------------------+
```

Split rule for `n > 1`: `k = 1 << ((n - 1).bit_length() - 1)` (largest power of two strictly less than `n`).  
Because `MerkleTree` caches complete power-of-two levels `levels[h][i] = MTH(D[i*2^h : (i+1)*2^h])`, tree construction is strictly `O(N)` hashes with zero recursion overhead, and both `inclusion_proof(i)` and `consistency_proof(old_size)` execute in `O(log N)` time and emit `<= 32 * ceil(log2(N))` bytes.

---

## 3. Complexity & Measured Performance

All measurements below are a **historical snapshot** recorded on 2026-12-21 (recorded verifier version `0.7.1-defense`) by `python3 benchmark/systems_bench.py` on `Intel(R) Xeon(R) Processor` (8 logical cores), `Linux 6.12.115+ x86_64`, Python `3.13.5`. They are preserved in `benchmark/systems_bench_results.json`, including the 3,575-byte payload used for the cryptographic measurements, and do not represent current `main` performance.

### 3.1 Single-PLC `C1–C4` Verification (`2,000` iterations)

| Metric | Complexity | Measured |
|---|---|---:|
| p50 latency | `O(|tags| + |change_log| + |moc|)` | **33.37 µs** |
| p95 latency | — | **35.58 µs** |
| p99 latency | — | **43.90 µs** |
| p99.9 latency | — | **64.60 µs** |
| Single-core throughput | — | **30,088.2 PLCs/sec** |

### 3.2 Fleet Scaling (`N = 10 .. 10,000`, uninstrumented wall time + separate `tracemalloc` pass)

| Fleet Size (`N`) | Wall Time (ms) | Throughput (PLCs/sec) | µs / PLC | Peak Heap Delta (KB) | Process Peak RSS (MB) |
|---:|---:|---:|---:|---:|---:|
| 10 | 0.44 | 22,542.4 | 44.36 | 4.6 | 29.93 |
| 100 | 3.55 | 28,170.4 | 35.50 | 4.3 | 30.11 |
| 1,000 | 33.93 | 29,474.4 | 33.93 | 4.3 | 30.11 |
| 10,000 | **258.36** | **38,705.8** | **25.84** | **4.3** | **30.11** |

Peak heap delta stays flat at **4.3 KB** across `N = 100 .. 10,000` (`O(1)` working set per controller, linear `O(N)` wall time).

### 3.3 Industrial Export Parser Throughput (stdlib-only)

| Format | Sample Size | p50 (µs) | p99 (µs) | Exports / sec | Throughput (MB/s) |
|---|---:|---:|---:|---:|---:|
| L5X XML (Rockwell Studio 5000) | 1,952 B | 53.41 | 68.20 | 18,549.5 | **34.53** |
| PLCopen XML (IEC 61131-10) | 1,753 B | 58.73 | 91.82 | 16,398.9 | **27.42** |
| SCADA Historian CSV | 273 B | 12.27 | 13.49 | 80,923.1 | **21.07** |

### 3.4 Cryptographic & DSSE Budget (Amortization via Merkle Root)

| Operation | Backend | Output / Sig Size | p50 (µs) | p99 (µs) |
|---|---|---:|---:|---:|
| RFC 8785 JCS | `rfc8785==0.1.4` (Python) | 3,575 B | 102.05 | 174.37 |
| SHA-256 (PAE) | `hashlib` / OpenSSL | 32 B | 2.77 | 2.86 |
| Ed25519 sign | `cryptography` / OpenSSL (C) | 64 B | 42.77 | 49.52 |
| Ed25519 verify | `cryptography` / OpenSSL (C) | 64 B | 108.44 | 140.29 |
| ML-DSA-65 sign | `dilithium-py==1.5.1` (pure Python) | 3,309 B | 42,921.8 | 131,948.3 |
| ML-DSA-65 verify | `dilithium-py==1.5.1` (pure Python) | 3,309 B | 8,366.5 | 9,562.2 |
| Full `verify_envelope` | Ed25519 AND ML-DSA-65 + JCS check | 3,373 B sigs | 8,915.8 | 10,919.7 |

**Architectural takeaway:** Pure-Python ML-DSA-65 signing (`42.9 ms` p50) is ~1,000x slower than C/OpenSSL Ed25519 (`42.8 µs`). Signing every individual PLC in a 10,000-PLC plant with pure-Python ML-DSA-65 would take ~429 seconds. Building a **10,000-leaf RFC 6962 Merkle tree** takes **12.40 ms** and requires **one** hybrid signature over the 32-byte Merkle root — amortizing PQ signing from `O(N)` to `O(1)` while giving every individual PLC a **448-byte** offline inclusion proof verifiable in **12.40 µs**.

### 3.5 RFC 6962 Merkle Attestation Log Scaling

| Leaves (`N`) | Build (ms) | Inclusion Proof | Inclusion Verify p50 (µs) | Consistency Proof (`N/2 -> N`) | Consistency Verify p50 (µs) |
|---:|---:|---:|---:|---:|---:|
| 1,000 | 1.19 | 320 B (10 hashes) | 9.22 | 288 B (9 hashes) | 10.75 |
| 10,000 | 12.40 | 448 B (14 hashes) | 12.40 | 384 B (12 hashes) | 12.65 |
| 50,000 | 67.73 | 512 B (16 hashes) | 14.16 | 448 B (14 hashes) | 14.87 |

---

## 4. Failure Modes, Edge Cases & Invariants

1. **Offline Clock Skew in MoC Windows (`moc.py`):**
   - Air-gapped OT historians and engineering workstations frequently drift from NTP. `verify.run_checks(..., tolerance_s=...)` accepts an explicit skew bound rather than silently widening approval windows. Unparseable timestamps fail closed (`BAD_TIMESTAMP`); temporary MoC records whose window has expired while the modified setpoint remains live fail closed (`TEMP_EXPIRED`).
2. **Float / Int JCS Serialization Traps (RFC 8785):**
   - IEEE 754 `-0.0` must serialize as `0`, and float exponent boundaries (`1e-6` vs `1e-7`, `1e20` vs `1e21`) must follow ES6 shortest round-trip formatting. `spec/canonical_vectors.json` pins these exact byte sequences; `tests/test_determinism_fuzz.py` verifies 200 randomized key-permuted configs produce bit-identical JCS bytes and SHA-256 digests.
3. **XML Entity Expansion / XXE Defense (`parsers/l5x.py`, `parsers/plcopen.py`):**
   - Python's stdlib `xml.etree.ElementTree` (Expat) does not fetch external DTDs or expand external entities (`SYSTEM "file:///etc/passwd"`). `tests/test_determinism_fuzz.py` fuzzes XXE, billion-laughs DTDs, truncated XML, NUL bytes, and malformed CSVs to verify zero network I/O, zero file disclosure, and clean `ParseError` handling.
4. **Merkle Second-Preimage Resistance (`merkle_log.py`):**
   - Without domain separation, an attacker can submit the 64-byte concatenation `left || right` of two internal hashes as a single leaf and collide with an internal node. Prefixing leaves with `0x00` and internal nodes with `0x01` eliminates this class of collision by construction (verified in `test_second_preimage_domain_separation`).
5. **RLVR Reward Hacking & Abstention Calibration (`rlvr/env.py`):**
   - The deterministic verifier oracle scores grounded correct claims `+1.0`, abstention on undecidable/missing-evidence cases `0.0`, and ungrounded/hallucinated claims or wrong failing predicates `-1.0`. Because `-1.0 < 0.0`, guessing on unobservable faults (e.g., faults that leave exports unchanged) has strictly negative expected reward.

---

## 5. One-Command Reproduction

```bash
# 1. Run all unit, MoC, parser, RLVR, Merkle, determinism fuzz, and benchmark tests
.venv/bin/pytest -q

# Run the 60-case synthetic PLC benchmark and concrete witness replay
.venv/bin/python benchmark/murder_board.py

# 2. Reproduce hardware-stamped systems latency, scaling, crypto & Merkle benchmarks
.venv/bin/python benchmark/systems_bench.py --out /tmp/systems_bench_results.json

# 3. Build and verify an offline RFC 6962 Merkle proof over fleet attestations
.venv/bin/python merkle_log.py build reports/attestations/*.intoto.json
.venv/bin/python merkle_log.py prove --index 0 reports/attestations/*.intoto.json > /tmp/proof.json
.venv/bin/python merkle_log.py verify-inclusion \
  --leaf reports/attestations/fleet_site_a_as_found.intoto.json \
  --proof /tmp/proof.json
```
