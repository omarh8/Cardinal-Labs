# Changelog

## v0.5.1-defense — 2026-12-08

### Added
- Sample weekly C3 drift / MOC report PDF (`docs/sample-weekly-drift-report.pdf`)
  generated from simulated Site B (unapproved drifts), plus regenerator
  `scripts/generate_sample_weekly_report.py`.
- Terminal walkthrough GIF/MP4 (~40s): C3 → C2 → C1 → C4 → hybrid attestation
  (`docs/demo-walkthrough.gif`, `.mp4`, `.tape`; `scripts/demo_walkthrough_clip.sh`).
- README and `docs/WALKTHROUGH.md` link both artifacts near the top / Docs.

### Unchanged
- Defense-only, read-only demo; hybrid Ed25519 AND ML-DSA-65 attestations;
  C3 weekly headline from v0.5.0.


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
