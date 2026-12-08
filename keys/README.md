# Demo signing keys (lab only)

Hybrid signing material used by `attestation.py` is **generated automatically
on first run** into separate directories:

- `ed25519/private.pem` (mode 0600) / `ed25519/public.pem` — Ed25519
- `mldsa65/private.sk` (mode 0600) / `mldsa65/public.pk` — ML-DSA-65 (FIPS 204)
- `DEMO_ONLY` — marker that none of this is a production trust root

Every attestation envelope carries **both** signatures over DSSE PAE of the
JCS-canonical statement; verification requires both (verifier-pinned hybrid
AND). Unsigned `signaturePolicy` fields are ignored for acceptance.

These files are gitignored. Do not commit them. Do not use them to sign
evidence about real plants. Rotate by deleting the key directories and
re-running the demo.
