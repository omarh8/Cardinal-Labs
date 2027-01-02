"""in-toto-style attestation for Cardinal Verifier runs (§7.2).

Statement (in-toto Attestation Framework, Statement layer v1) binds a
predicate to subjects by digest (baseline + input configs only). The
Statement body is canonicalized with RFC 8785 JCS, then both signatures
are computed over DSSE PAE(payloadType, body) so payloadType is
authenticated.

Hybrid AND (verifier-pinned): Ed25519 AND ML-DSA-65 (FIPS 204) must both
verify. The required algorithm list is also inside the signed predicate;
unsigned envelope policy fields are ignored for acceptance decisions.

ML-DSA via dilithium-py; JCS via rfc8785. Demo keys are runtime-generated
under keys/ed25519/ and keys/mldsa65/ (0600 private material) and never
committed.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from dilithium_py.ml_dsa import ML_DSA_65

ROOT = Path(__file__).resolve().parent
KEYS = ROOT / "keys"
VERIFIER_VERSION = "0.12.0-defense"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://github.com/omarh8/Cardinal-Labs/attestation/v1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"

ALG_ED25519 = "ed25519"
ALG_ML_DSA_65 = "ML-DSA-65"
# Verifier-pinned policy — never taken from the unsigned envelope.
REQUIRED_ALGS: tuple[str, ...] = (ALG_ED25519, ALG_ML_DSA_65)

DEFAULT_VALIDITY = timedelta(hours=24)

ED25519_DIR = KEYS / "ed25519"
MLDSA_DIR = KEYS / "mldsa65"
ED25519_PRIV = ED25519_DIR / "private.pem"
ED25519_PUB = ED25519_DIR / "public.pem"
MLDSA_PRIV = MLDSA_DIR / "private.sk"
MLDSA_PUB = MLDSA_DIR / "public.pk"


class AttestationError(Exception):
    """Raised when hybrid verification rejects an envelope."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def jcs_dumps(obj) -> bytes:
    """RFC 8785 JSON Canonicalization Scheme (JCS)."""
    return rfc8785.dumps(obj)


def dsse_pae(payload_type: str, body: bytes) -> bytes:
    """DSSE PAE: DSSEv1 SP len(type) SP type SP len(body) SP body."""
    type_b = payload_type.encode("utf-8")
    return b"".join([
        b"DSSEv1",
        b" ",
        str(len(type_b)).encode("ascii"),
        b" ",
        type_b,
        b" ",
        str(len(body)).encode("ascii"),
        b" ",
        body,
    ])


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Write privately: open with 0600 when possible.
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def ensure_demo_keys() -> None:
    """Create DEMO-ONLY Ed25519 + ML-DSA-65 keypairs in separate dirs."""
    KEYS.mkdir(parents=True, exist_ok=True)
    marker = KEYS / "DEMO_ONLY"
    if not marker.exists():
        marker.write_text(
            "DEMO-ONLY signing material for Cardinal Verifier lab runs.\n"
            "Hybrid keypairs in keys/ed25519/ and keys/mldsa65/ "
            "(Ed25519 + ML-DSA-65 / FIPS 204).\n"
            "Private files are mode 0600. Not a production trust root.\n"
            "Do not use for real plant evidence. Do not commit.\n"
        )

    created: list[str] = []

    # Migrate legacy flat key paths if present (dev convenience only).
    legacy_ed_priv, legacy_ed_pub = KEYS / "verifier_ed25519.pem", KEYS / "verifier_ed25519.pub"
    legacy_ml_priv, legacy_ml_pub = KEYS / "verifier_mldsa65.sk", KEYS / "verifier_mldsa65.pk"

    ED25519_DIR.mkdir(parents=True, exist_ok=True)
    MLDSA_DIR.mkdir(parents=True, exist_ok=True)

    if not ED25519_PRIV.exists() and legacy_ed_priv.exists() and legacy_ed_pub.exists():
        _write_private(ED25519_PRIV, legacy_ed_priv.read_bytes())
        ED25519_PUB.write_bytes(legacy_ed_pub.read_bytes())
        created.append("Ed25519(migrated)")
    if not MLDSA_PRIV.exists() and legacy_ml_priv.exists() and legacy_ml_pub.exists():
        _write_private(MLDSA_PRIV, legacy_ml_priv.read_bytes())
        MLDSA_PUB.write_bytes(legacy_ml_pub.read_bytes())
        created.append("ML-DSA-65(migrated)")

    if not (ED25519_PRIV.exists() and ED25519_PUB.exists()):
        key = Ed25519PrivateKey.generate()
        _write_private(
            ED25519_PRIV,
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        ED25519_PUB.write_bytes(
            key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        created.append("Ed25519")

    if not (MLDSA_PRIV.exists() and MLDSA_PUB.exists()):
        pk, sk = ML_DSA_65.keygen()
        _write_private(MLDSA_PRIV, sk)
        MLDSA_PUB.write_bytes(pk)
        created.append("ML-DSA-65")

    # Re-assert private perms every run.
    for p in (ED25519_PRIV, MLDSA_PRIV):
        if p.exists():
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass

    if created:
        print(
            "[attestation] generated DEMO-ONLY hybrid keypairs under "
            f"keys/ed25519/ and keys/mldsa65/ ({', '.join(created)}; "
            "lab use only; not a production trust root)",
            flush=True,
        )


def load_ed25519_private() -> Ed25519PrivateKey:
    ensure_demo_keys()
    return serialization.load_pem_private_key(ED25519_PRIV.read_bytes(), password=None)


def load_ed25519_public() -> Ed25519PublicKey:
    ensure_demo_keys()
    return serialization.load_pem_public_key(ED25519_PUB.read_bytes())


def load_mldsa_private() -> bytes:
    ensure_demo_keys()
    return MLDSA_PRIV.read_bytes()


def load_mldsa_public() -> bytes:
    ensure_demo_keys()
    return MLDSA_PUB.read_bytes()


def build_statement(subjects: list[dict], predicate: dict) -> dict:
    return {
        "_type": STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }


def sign_statement(statement: dict) -> dict:
    """DSSE-style envelope: JCS body, PAE-authenticated dual signatures."""
    ensure_demo_keys()
    body = jcs_dumps(statement)
    pae = dsse_pae(PAYLOAD_TYPE, body)

    ed_key = load_ed25519_private()
    t0 = time.perf_counter()
    ed_sig = ed_key.sign(pae)
    ed_ms = (time.perf_counter() - t0) * 1000
    ed_pub_raw = ed_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )

    mldsa_sk = load_mldsa_private()
    mldsa_pk = load_mldsa_public()
    t0 = time.perf_counter()
    mldsa_sig = ML_DSA_65.sign(mldsa_sk, pae)
    mldsa_ms = (time.perf_counter() - t0) * 1000

    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(body).decode("ascii"),
        "signatures": [
            {
                "keyid": "cardinal-verifier-ed25519:" + sha256_bytes(ed_pub_raw)[:16],
                "sig": base64.b64encode(ed_sig).decode("ascii"),
                "alg": ALG_ED25519,
                "demo_timing_ms_sign": round(ed_ms, 3),
            },
            {
                "keyid": "cardinal-verifier-mldsa65:" + sha256_bytes(mldsa_pk)[:16],
                "sig": base64.b64encode(mldsa_sig).decode("ascii"),
                "alg": ALG_ML_DSA_65,
                "publicKey": base64.b64encode(mldsa_pk).decode("ascii"),
                "demo_timing_ms_sign": round(mldsa_ms, 3),
                "demo_sizes": {
                    "public_key_bytes": len(mldsa_pk),
                    "secret_key_bytes": len(mldsa_sk),
                    "signature_bytes": len(mldsa_sig),
                },
            },
        ],
        # Informational only — acceptance uses verifier-pinned REQUIRED_ALGS.
        "signaturePolicy": {
            "mode": "hybrid-AND",
            "required": list(REQUIRED_ALGS),
            "note": (
                "Verifier ignores this unsigned field for acceptance; "
                "REQUIRED_ALGS are pinned in attestation.py and mirrored "
                "inside the signed predicate."
            ),
        },
        "verificationHints": {
            "ed25519PublicKeyPemPath": str(ED25519_PUB),
            "mldsa65PublicKeyPath": str(MLDSA_PUB),
            "keyMaterial": (
                "DEMO-ONLY lab keypairs under keys/ed25519/ and keys/mldsa65/; "
                "not a production trust root"
            ),
            "mlDsaLibrary": "dilithium-py==1.5.1 (pure-Python FIPS 204)",
            "canonicalization": "RFC 8785 JCS via rfc8785==0.1.4",
            "pae": "DSSEv1 PAE over payloadType + JCS body",
            "verifierVersion": VERIFIER_VERSION,
        },
    }


def _parse_dt(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _b64_strict(value: Any, what: str) -> bytes:
    """Decode standard base64, rejecting non-string, non-alphabet and
    non-canonical encodings (unused trailing bits set, embedded whitespace).

    Canonical encodings keep each signed envelope byte-unique, so a recorded
    envelope cannot be re-encoded into a different byte string that still
    verifies.
    """
    if not isinstance(value, str):
        raise AttestationError(f"{what} must be a base64 string")
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as e:
        raise AttestationError(f"{what} is not valid base64: {e}") from e
    if base64.b64encode(raw).decode("ascii") != value:
        raise AttestationError(f"{what} is not canonical base64")
    return raw


def verify_envelope(
    envelope: dict,
    *,
    ed25519_public: Ed25519PublicKey | None = None,
    mldsa_public: bytes | None = None,
    expected_nonce: str | None = None,
    max_age_seconds: float | None = None,
    now: datetime | None = None,
) -> dict:
    """Hybrid AND verification with pinned algs, PAE, freshness, and nonce."""
    ensure_demo_keys()
    ed25519_public = ed25519_public or load_ed25519_public()
    mldsa_public = mldsa_public or load_mldsa_public()
    now = now or datetime.now(timezone.utc)

    if not isinstance(envelope, dict):
        raise AttestationError("envelope must be a JSON object")

    if "payload" not in envelope or "payloadType" not in envelope:
        raise AttestationError("envelope missing payload or payloadType")

    payload_type = envelope["payloadType"]
    if payload_type != PAYLOAD_TYPE:
        raise AttestationError(
            f"unsupported payloadType {payload_type!r}; expected {PAYLOAD_TYPE!r}"
        )

    try:
        body = base64.b64decode(envelope["payload"], validate=True)
    except Exception as e:
        raise AttestationError(f"invalid payload encoding: {e}") from e

    # Authenticate payloadType via PAE.
    pae = dsse_pae(payload_type, body)

    sigs = envelope.get("signatures")
    if not isinstance(sigs, list):
        raise AttestationError("signatures must be a list")

    for i, s in enumerate(sigs):
        if not isinstance(s, dict):
            raise AttestationError(f"signature entry {i} must be an object")
    algs_present = [s.get("alg") for s in sigs]
    if None in algs_present:
        raise AttestationError("signature entry missing alg")
    if len(algs_present) != len(set(algs_present)):
        raise AttestationError(f"duplicate signature algorithms: {algs_present}")
    if set(algs_present) != set(REQUIRED_ALGS):
        raise AttestationError(
            "signature set mismatch with verifier-pinned REQUIRED_ALGS "
            f"{list(REQUIRED_ALGS)}; envelope has {algs_present}"
        )
    # Exact cardinality: no missing, no extras.
    if len(sigs) != len(REQUIRED_ALGS):
        raise AttestationError(
            f"expected exactly {len(REQUIRED_ALGS)} signatures, got {len(sigs)}"
        )

    by_alg = {s["alg"]: s for s in sigs}
    checks: dict[str, dict] = {}

    # Ed25519 over PAE
    ed = by_alg[ALG_ED25519]
    try:
        t0 = time.perf_counter()
        ed25519_public.verify(_b64_strict(ed.get("sig"), "Ed25519 signature"), pae)
        checks[ALG_ED25519] = {
            "ok": True,
            "keyid": ed.get("keyid"),
            "verify_ms": round((time.perf_counter() - t0) * 1000, 3),
        }
    except InvalidSignature as e:
        raise AttestationError(f"Ed25519 signature failed: {e}") from e
    except Exception as e:
        raise AttestationError(f"Ed25519 signature error: {e}") from e

    # ML-DSA-65 over PAE
    ml = by_alg[ALG_ML_DSA_65]
    pk = mldsa_public
    if ml.get("publicKey") is not None:
        embedded = _b64_strict(ml.get("publicKey"), "embedded ML-DSA-65 public key")
        if embedded != pk:
            raise AttestationError(
                "embedded ML-DSA-65 public key does not match trusted demo key"
            )
    try:
        t0 = time.perf_counter()
        ml_sig = _b64_strict(ml.get("sig"), "ML-DSA-65 signature")
        ok = ML_DSA_65.verify(pk, pae, ml_sig)
        if not ok:
            raise AttestationError("ML-DSA-65 verify returned False")
        checks[ALG_ML_DSA_65] = {
            "ok": True,
            "keyid": ml.get("keyid"),
            "verify_ms": round((time.perf_counter() - t0) * 1000, 3),
            "signature_bytes": len(ml_sig),
            "public_key_bytes": len(pk),
        }
    except AttestationError:
        raise
    except Exception as e:
        raise AttestationError(f"ML-DSA-65 signature error: {e}") from e

    # Re-parse statement; require JCS round-trip match (canonical form).
    try:
        statement = json.loads(body.decode("utf-8"))
    except Exception as e:
        raise AttestationError(f"payload is not JSON: {e}") from e
    if jcs_dumps(statement) != body:
        raise AttestationError("payload is not RFC 8785 JCS-canonical")

    if statement.get("predicateType") != PREDICATE_TYPE:
        raise AttestationError(
            f"predicateType mismatch: {statement.get('predicateType')!r}"
        )

    predicate = statement.get("predicate") or {}
    verifier_meta = predicate.get("verifier") or {}
    signed_algs = verifier_meta.get("signatureAlgorithms")
    if list(signed_algs or []) != list(REQUIRED_ALGS):
        raise AttestationError(
            "signed signatureAlgorithms do not match verifier-pinned "
            f"REQUIRED_ALGS {list(REQUIRED_ALGS)}; got {signed_algs}"
        )
    if verifier_meta.get("signaturePolicy") != "hybrid-AND":
        raise AttestationError("signed signaturePolicy must be hybrid-AND")

    # Freshness
    issued_raw = predicate.get("issuedAt")
    expires_raw = predicate.get("expires")
    nonce = predicate.get("nonce")
    if not issued_raw or not expires_raw or not nonce:
        raise AttestationError("signed predicate missing issuedAt, expires, or nonce")
    issued_at = _parse_dt(issued_raw)
    expires = _parse_dt(expires_raw)
    if expires < issued_at:
        raise AttestationError("expires precedes issuedAt")
    if now > expires:
        raise AttestationError(
            f"attestation expired at {expires.isoformat()} (now {now.isoformat()})"
        )
    if max_age_seconds is not None:
        age = (now - issued_at).total_seconds()
        if age < 0:
            raise AttestationError("issuedAt is in the future")
        if age > max_age_seconds:
            raise AttestationError(
                f"attestation age {age:.1f}s exceeds max_age_seconds={max_age_seconds}"
            )
    if expected_nonce is not None and nonce != expected_nonce:
        raise AttestationError("nonce mismatch")

    return {
        "ok": True,
        "policy": "hybrid-AND",
        "required_algs": list(REQUIRED_ALGS),
        "checks": checks,
        "keyids": [checks[a]["keyid"] for a in REQUIRED_ALGS],
        "statement": statement,
        "issuedAt": issued_raw,
        "expires": expires_raw,
        "nonce": nonce,
    }


def make_run_attestation(
    *,
    run_label: str,
    baseline_path: Path,
    input_paths: list[Path],
    findings: list[dict],
    site_id: str,
    controller_id: str,
    baseline_id: str,
    baseline_version: str,
    nonce: str | None = None,
    validity: timedelta = DEFAULT_VALIDITY,
    issued_at: datetime | None = None,
) -> dict:
    subjects = []
    for p in [baseline_path, *input_paths]:
        subjects.append({
            "name": p.name,
            "digest": {"sha256": sha256_file(p)},
        })
    issued = (issued_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    expires = issued + validity
    nonce = nonce or secrets.token_hex(16)
    predicate = {
        "verifier": {
            "name": "Cardinal Verifier",
            "version": VERIFIER_VERSION,
            "mode": "defense-only-read-only",
            "signaturePolicy": "hybrid-AND",
            # Authenticated copy of the verifier-pinned algorithm list.
            "signatureAlgorithms": list(REQUIRED_ALGS),
            "canonicalization": "RFC8785-JCS",
            "pae": "DSSEv1",
        },
        "issuedAt": issued.isoformat().replace("+00:00", "Z"),
        "expires": expires.isoformat().replace("+00:00", "Z"),
        "nonce": nonce,
        "when": issued.isoformat().replace("+00:00", "Z"),
        "site_id": site_id,
        "controller_id": controller_id,
        "baseline": {"id": baseline_id, "version": baseline_version},
        "run_label": run_label,
        "checks": findings,
        "claim": (
            "At the stated time, given these input digests and this baseline, "
            "these controls met these predicates. This does not establish that "
            "the inputs describe the whole network, that controls remain in "
            "place after the run, or that the site is secure in any general sense (§7.3)."
        ),
    }
    statement = build_statement(subjects, predicate)
    return sign_statement(statement)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) >= 2 and argv[0] == "verify":
        env = json.loads(Path(argv[1]).read_text())
        kwargs = {}
        # Optional: --nonce X --max-age SECONDS
        if "--nonce" in argv:
            kwargs["expected_nonce"] = argv[argv.index("--nonce") + 1]
        if "--max-age" in argv:
            kwargs["max_age_seconds"] = float(argv[argv.index("--max-age") + 1])
        try:
            result = verify_envelope(env, **kwargs)
        except AttestationError as e:
            print(json.dumps({"ok": False, "error": str(e)}, indent=2))
            return 1
        print(json.dumps({
            "ok": result["ok"],
            "policy": result["policy"],
            "required_algs": result["required_algs"],
            "checks": result["checks"],
            "keyids": result["keyids"],
            "issuedAt": result["issuedAt"],
            "expires": result["expires"],
            "nonce": result["nonce"],
            "run_label": result["statement"]["predicate"]["run_label"],
            "checks_verdicts": [
                (c["id"], c["verdict"])
                for c in result["statement"]["predicate"]["checks"]
            ],
        }, indent=2))
        return 0
    if len(argv) >= 1 and argv[0] == "bench":
        ensure_demo_keys()
        msg = dsse_pae(PAYLOAD_TYPE, jcs_dumps({"bench": True, "n": 1}))
        ed = load_ed25519_private()
        t0 = time.perf_counter(); es = ed.sign(msg); t1 = time.perf_counter()
        ed.public_key().verify(es, msg); t2 = time.perf_counter()
        sk, pk = load_mldsa_private(), load_mldsa_public()
        t3 = time.perf_counter(); ms = ML_DSA_65.sign(sk, msg); t4 = time.perf_counter()
        ok = ML_DSA_65.verify(pk, msg, ms); t5 = time.perf_counter()
        print(json.dumps({
            "pae_bytes": len(msg),
            "ed25519": {
                "sig_bytes": len(es),
                "sign_ms": round((t1 - t0) * 1000, 3),
                "verify_ms": round((t2 - t1) * 1000, 3),
            },
            "ML-DSA-65": {
                "pk_bytes": len(pk),
                "sk_bytes": len(sk),
                "sig_bytes": len(ms),
                "sign_ms": round((t4 - t3) * 1000, 3),
                "verify_ms": round((t5 - t4) * 1000, 3),
                "ok": ok,
            },
        }, indent=2))
        return 0
    print(
        "usage: attestation.py verify <envelope.json> [--nonce X] [--max-age SEC]\n"
        "       attestation.py bench",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
