# Demo signing keys (lab only)

Ed25519 key material used by `attestation.py` is **generated automatically on
first run** into this directory:

- `verifier_ed25519.pem` — private key (**demo only; never a production root**)
- `verifier_ed25519.pub` — public key for offline verification

These files are gitignored. Do not commit them. Do not use them to sign
evidence about real plants, operators, or production systems. Rotate by
deleting the files and re-running the demo.
