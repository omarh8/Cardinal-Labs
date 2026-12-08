# Security Policy

## Scope

This repository is a **defense-only, read-only** lab prototype. It audits
exported configuration and controller-state snapshots from a **simulated**
plant model. It does not send traffic to devices, write to devices, or
include exploit or attack tooling.

## Supported versions

This prototype is provided as-is for research and evaluation. There is no
supported production release.

## Reporting a vulnerability

Please report security issues in this repository by email to:

**omar@cardinallab.io**

Include a description of the issue, steps to reproduce against this
repository (not against third-party systems), and any impact assessment.
We will acknowledge receipt and work with you on coordinated disclosure.

Do **not** use this project—or reports about it—to probe, scan, or attack
real industrial control systems, utilities, or other third-party networks
without explicit written authorization from the asset owner.

## Demo signing keys

Any keys under `keys/ed25519/` and `keys/mldsa65/` are **lab demo keys only**
(Ed25519 and ML-DSA-65). Private material is created with mode 0600 on first
run for verifier-pinned hybrid AND attestation signing, must never be treated
as a production trust root, and must not be used to attest real plants or
production evidence. Do not commit these files.
