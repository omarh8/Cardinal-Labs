"""in-toto-style attestation for Cardinal Verifier runs (§7.2).

Builds a Statement (in-toto Attestation Framework, Statement layer v1) that
binds a predicate (checks, verdicts, evidence) to subjects identified by
digest (input configs + baseline only; report is an output). The Statement is
wrapped in a DSSE-style authenticated envelope that is **dual-signed**:

  • Ed25519 (classical)
  • ML-DSA-65 (NIST FIPS 204 / Dilithium3 parameter set)

Verification uses a hybrid AND policy: BOTH signatures over the same payload
must verify, or the envelope is rejected.

ML-DSA via dilithium-py (pinned in requirements.txt). liboqs-python was tried
first but needs cmake + a native liboqs build; PyPI package name "oqs" is a
different, unrelated project.

Offline verification: `python attestation.py verify <envelope.json>`.
Signing keys are DEMO-ONLY and are generated under keys/ on first run.
"""
from __future__ import annotations
import base64, hashlib, json, sys, time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
from dilithium_py.ml_dsa import ML_DSA_65

ROOT = Path(__file__).resolve().parent
KEYS = ROOT / "keys"
VERIFIER_VERSION = "0.3.0-defense"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://cardinallabs.example/verification/v1"

# Exact algorithm identifiers recorded in every envelope
ALG_ED25519 = "ed25519"
ALG_ML_DSA_65 = "ML-DSA-65"  # NIST FIPS 204, security category 3

ED25519_PRIV = KEYS / "verifier_ed25519.pem"
ED25519_PUB = KEYS / "verifier_ed25519.pub"
MLDSA_PRIV = KEYS / "verifier_mldsa65.sk"
MLDSA_PUB = KEYS / "verifier_mldsa65.pk"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ensure_demo_keys() -> None:
    """Create lab-only Ed25519 + ML-DSA-65 keypairs on first run. Never commit."""
    KEYS.mkdir(parents=True, exist_ok=True)
    marker = KEYS / "DEMO_ONLY"
    if not marker.exists():
        marker.write_text(
            "DEMO-ONLY signing material for Cardinal Verifier lab runs.\n"
            "Hybrid keypairs: Ed25519 + ML-DSA-65 (FIPS 204).\n"
            "Not a production trust root. Do not use for real plant evidence.\n"
        )

    created = []
    if not (ED25519_PRIV.exists() and ED25519_PUB.exists()):
        key = Ed25519PrivateKey.generate()
        ED25519_PRIV.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        ED25519_PUB.write_bytes(
            key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        try:
            ED25519_PRIV.chmod(0o600)
        except OSError:
            pass
        created.append("Ed25519")

    if not (MLDSA_PRIV.exists() and MLDSA_PUB.exists()):
        pk, sk = ML_DSA_65.keygen()
        MLDSA_PRIV.write_bytes(sk)
        MLDSA_PUB.write_bytes(pk)
        try:
            MLDSA_PRIV.chmod(0o600)
        except OSError:
            pass
        created.append("ML-DSA-65")

    if created:
        print(
            "[attestation] generated DEMO-ONLY hybrid keypairs under keys/ "
            f"({', '.join(created)}; lab use only; not a production trust root)",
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


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_statement(subjects: list[dict], predicate: dict) -> dict:
    return {
        "_type": STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }


def sign_statement(statement: dict) -> dict:
    """DSSE-style envelope: one payload, two signatures (hybrid AND policy)."""
    ensure_demo_keys()
    payload = canonical_json(statement)

    # --- Ed25519 ---
    ed_key = load_ed25519_private()
    t0 = time.perf_counter()
    ed_sig = ed_key.sign(payload)
    ed_ms = (time.perf_counter() - t0) * 1000
    ed_pub_raw = ed_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )

    # --- ML-DSA-65 ---
    mldsa_sk = load_mldsa_private()
    mldsa_pk = load_mldsa_public()
    t0 = time.perf_counter()
    mldsa_sig = ML_DSA_65.sign(mldsa_sk, payload)
    mldsa_ms = (time.perf_counter() - t0) * 1000

    return {
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(payload).decode("ascii"),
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
        "signaturePolicy": {
            "mode": "hybrid-AND",
            "required": [ALG_ED25519, ALG_ML_DSA_65],
            "note": (
                "Both Ed25519 and ML-DSA-65 signatures over the same DSSE payload "
                "must verify. Either failure rejects the envelope."
            ),
        },
        "verificationHints": {
            "ed25519PublicKeyPemPath": str(ED25519_PUB),
            "mldsa65PublicKeyPath": str(MLDSA_PUB),
            "keyMaterial": (
                "DEMO-ONLY lab keypairs generated locally "
                "(Ed25519 + ML-DSA-65); not a production trust root"
            ),
            "mlDsaLibrary": "dilithium-py==1.5.1 (pure-Python FIPS 204)",
        },
    }


def verify_envelope(
    envelope: dict,
    ed25519_public: Ed25519PublicKey | None = None,
    mldsa_public: bytes | None = None,
) -> dict:
    """Hybrid AND verification: both signatures must pass."""
    ensure_demo_keys()
    ed25519_public = ed25519_public or load_ed25519_public()
    mldsa_public = mldsa_public or load_mldsa_public()

    payload = base64.b64decode(envelope["payload"])
    statement = json.loads(payload.decode("utf-8"))

    sigs = envelope.get("signatures") or []
    by_alg = {s.get("alg"): s for s in sigs}

    checks = {}

    # Ed25519
    ed = by_alg.get(ALG_ED25519)
    if not ed:
        checks[ALG_ED25519] = {"ok": False, "error": "missing signature"}
    else:
        try:
            t0 = time.perf_counter()
            ed25519_public.verify(base64.b64decode(ed["sig"]), payload)
            checks[ALG_ED25519] = {
                "ok": True,
                "keyid": ed.get("keyid"),
                "verify_ms": round((time.perf_counter() - t0) * 1000, 3),
            }
        except InvalidSignature as e:
            checks[ALG_ED25519] = {"ok": False, "error": f"InvalidSignature: {e}"}

    # ML-DSA-65
    ml = by_alg.get(ALG_ML_DSA_65)
    if not ml:
        checks[ALG_ML_DSA_65] = {"ok": False, "error": "missing signature"}
    else:
        pk = mldsa_public
        if ml.get("publicKey"):
            # Prefer the key embedded in the envelope when present, but it must
            # match the locally trusted demo public key for this lab verifier.
            embedded = base64.b64decode(ml["publicKey"])
            if embedded != pk:
                checks[ALG_ML_DSA_65] = {
                    "ok": False,
                    "error": "embedded ML-DSA-65 public key does not match trusted demo key",
                }
                pk = None
        if pk is not None:
            t0 = time.perf_counter()
            ok = ML_DSA_65.verify(pk, payload, base64.b64decode(ml["sig"]))
            if ok:
                checks[ALG_ML_DSA_65] = {
                    "ok": True,
                    "keyid": ml.get("keyid"),
                    "verify_ms": round((time.perf_counter() - t0) * 1000, 3),
                    "signature_bytes": len(base64.b64decode(ml["sig"])),
                    "public_key_bytes": len(pk),
                }
            else:
                checks[ALG_ML_DSA_65] = {"ok": False, "error": "ML-DSA-65 verify returned False"}

    policy = envelope.get("signaturePolicy") or {}
    required = policy.get("required") or [ALG_ED25519, ALG_ML_DSA_65]
    hybrid_ok = all(checks.get(a, {}).get("ok") for a in required)

    if not hybrid_ok:
        failed = [a for a in required if not checks.get(a, {}).get("ok")]
        raise SystemExit(
            "HYBRID AND FAILED — signature(s) did not verify: "
            + ", ".join(failed)
            + " :: "
            + json.dumps(checks)
        )

    return {
        "ok": True,
        "policy": "hybrid-AND",
        "checks": checks,
        "keyids": [checks[a].get("keyid") for a in required if checks.get(a, {}).get("ok")],
        "statement": statement,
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
) -> dict:
    # Subjects are only immutable inputs (baseline + configs). The HTML/PDF
    # report is an output and may list attestation digests, so it must never
    # be a subject — that would require rewriting the report after signing (§7.2).
    subjects = []
    for p in [baseline_path, *input_paths]:
        subjects.append({
            "name": p.name,
            "digest": {"sha256": sha256_file(p)},
        })
    predicate = {
        "verifier": {
            "name": "Cardinal Verifier",
            "version": VERIFIER_VERSION,
            "mode": "defense-only-read-only",
            "signaturePolicy": "hybrid-AND",
            "signatureAlgorithms": [ALG_ED25519, ALG_ML_DSA_65],
        },
        "when": datetime.now(timezone.utc).isoformat(),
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


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "verify":
        env = json.loads(Path(sys.argv[2]).read_text())
        result = verify_envelope(env)
        print(json.dumps({
            "ok": result["ok"],
            "policy": result["policy"],
            "checks": result["checks"],
            "keyids": result["keyids"],
            "run_label": result["statement"]["predicate"]["run_label"],
            "checks_verdicts": [
                (c["id"], c["verdict"]) for c in result["statement"]["predicate"]["checks"]
            ],
        }, indent=2))
        return 0
    if len(sys.argv) >= 2 and sys.argv[1] == "bench":
        ensure_demo_keys()
        msg = b"cardinal-bench-" + sha256_bytes(b"x").encode()
        ed = load_ed25519_private()
        t0 = time.perf_counter(); es = ed.sign(msg); t1 = time.perf_counter()
        ed.public_key().verify(es, msg); t2 = time.perf_counter()
        sk, pk = load_mldsa_private(), load_mldsa_public()
        t3 = time.perf_counter(); ms = ML_DSA_65.sign(sk, msg); t4 = time.perf_counter()
        ok = ML_DSA_65.verify(pk, msg, ms); t5 = time.perf_counter()
        print(json.dumps({
            "ed25519": {"sig_bytes": len(es), "sign_ms": round((t1-t0)*1000,3),
                        "verify_ms": round((t2-t1)*1000,3)},
            "ML-DSA-65": {"pk_bytes": len(pk), "sk_bytes": len(sk), "sig_bytes": len(ms),
                          "sign_ms": round((t4-t3)*1000,3),
                          "verify_ms": round((t5-t4)*1000,3), "ok": ok},
        }, indent=2))
        return 0
    print("usage: attestation.py verify <envelope.json> | bench", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
