# Demo signing keys (lab only)

Hybrid signing material used by `attestation.py` is **generated automatically
on first run** into this directory:

- `verifier_ed25519.pem` / `verifier_ed25519.pub` — Ed25519 (classical)
- `verifier_mldsa65.sk` / `verifier_mldsa65.pk` — ML-DSA-65 (NIST FIPS 204)
- `DEMO_ONLY` — marker file reminding that none of this is a production root

Every attestation envelope carries **both** signatures over the same DSSE
payload; verification requires both to pass (hybrid AND).

These files are gitignored. Do not commit them. Do not use them to sign
evidence about real plants, operators, or production systems. Rotate by
deleting the files and re-running the demo.
