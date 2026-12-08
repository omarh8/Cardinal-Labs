# Changelog

## v0.5.0-defense — 2026-12-08

### Headline
- **C3 weekly drift / MOC report is now the lead** of the demo (console,
  HTML/PDF report, docs). Answers: *did anything change that nobody approved?*
- C2 stays in the same weekly run; C1 supporting; C4 annual advisory.
- README and `docs/WALKTHROUGH.md` lead with C3; mention NERC CIP-010 /
  process-safety MOC as framing only (no compliance or customer claims).

### Unchanged
- Hybrid attestation: DSSE PAE, in-toto v1, RFC 8785 JCS, verifier-pinned
  Ed25519 AND ML-DSA-65, freshness (nonce / issuedAt / expires).
- Negative attestation tests still reject downgrade and tamper cases.
- Definitive fleet coverage still counts PASS/FAIL only (ADVISORY excluded).

## v0.4.0-defense — 2026-12-08

- Pinned hybrid AND policy; DSSE PAE; RFC 8785 JCS; freshness; nested demo
  keys with 0600 privates; predicateType under github.com/omarh8/Cardinal-Labs.

## v0.3.0-defense

- Dual Ed25519 + ML-DSA-65 signatures (dilithium-py).

## v0.2.0-defense

- Initial public defense-only verifier release (Apache-2.0).
