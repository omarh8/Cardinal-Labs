# Walkthrough — C3 weekly drift / MOC first

Defense-only, read-only lab prototype. Simulated water plant. No real devices.

## 0. Fastest path: `./demo`

`./demo` tells the whole story in ~40 seconds on simulated data: baseline
PASS → one approved and two unapproved changes → C3 FAIL with MOC
reconciliation → hybrid-signed record → forged PASS, stripped ML-DSA-65
signature and edited input all rejected. See [demo-story.gif](demo-story.gif).

## 1. The weekly question (C3)

Plant managers already ask: **did anything change that nobody approved?**

C3 compares live PLC logic fingerprint, firmware, and baselined setpoints to
golden baseline `MOC-0001`, then reconciles each difference with the
change/MOC log:

- **MOC-MATCHED** — drift has an approved MOC reference
- **UNAPPROVED** / **UNAPPROVED-NO-LOG** — flag for follow-up

This is the same *family* of concern as NERC CIP-010 baseline monitoring and
process-safety MOC workflows. The demo does not assert compliance.

## 2. Same weekly run — C2

Protocol write-blocking on safety tags (Modbus FC 5/6/15/16) runs second.

## 3. Supporting — C1

Network write allowlist (HMI-only) remains available as a supporting check.
The classic “as found / after fix” allowlist gap still appears in the matrix.

## 4. Annual advisory — C4

Firmware-signing readiness (e.g. ECDSA-P256 → ML-DSA/LMS planning) is
advisory, not a weekly fail.

## 5. Attestation

Each run emits an in-toto Statement v1 envelope dual-signed (Ed25519 AND
ML-DSA-65) over DSSE PAE of an RFC 8785 JCS body, with nonce and validity
window. See the README post-quantum section.

```bash
./run_demo.sh
```


## Sample artifacts

- [sample-weekly-drift-report.pdf](sample-weekly-drift-report.pdf) — weekly C3 drift / MOC report a plant manager would receive for **simulated Site B** (unapproved drifts). Marked *Simulated lab data, not a customer site.* Regenerate: `python3 scripts/generate_sample_weekly_report.py`.
- [demo-walkthrough.gif](demo-walkthrough.gif) (~40s; also [demo-walkthrough.mp4](demo-walkthrough.mp4)) — recorded terminal run: C3 → C2 → C1 → C4 → hybrid Ed25519 + ML-DSA-65 verification. Reproduce: `./scripts/demo_walkthrough_clip.sh` or `vhs docs/demo-walkthrough.tape`.

![Demo walkthrough](demo-walkthrough.gif)
