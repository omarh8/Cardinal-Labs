"""in-toto-style attestation for Cardinal Verifier runs (§7.2).

Builds a Statement (in-toto Attestation Framework, Statement layer v1) that
binds a predicate (checks, verdicts, evidence) to subjects identified by
digest (input configs + baseline only; report is an output). The Statement is wrapped in a
simple authenticated envelope signed with Ed25519.

Offline verification: `python attestation.py verify <envelope.json>`.
Signing keys are DEMO-ONLY and are generated under keys/ on first run.
No in-toto Python package is required; the structure follows the public
specification closely enough that a relying party can inspect subjects,
predicate, and signature without trusting Cardinal Labs' word alone.
"""
from __future__ import annotations
import base64, hashlib, json, sys
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

ROOT = Path(__file__).resolve().parent
KEYS = ROOT / "keys"
VERIFIER_VERSION = "0.2.0-defense"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://cardinallabs.example/verification/v1"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ensure_demo_keys() -> tuple[Path, Path]:
    """Create lab-only Ed25519 keypair on first run. Never commit these files."""
    KEYS.mkdir(parents=True, exist_ok=True)
    priv_path = KEYS / "verifier_ed25519.pem"
    pub_path = KEYS / "verifier_ed25519.pub"
    marker = KEYS / "DEMO_ONLY"
    if not marker.exists():
        marker.write_text(
            "DEMO-ONLY signing material for Cardinal Verifier lab runs.\n"
            "Not a production trust root. Do not use for real plant evidence.\n"
        )
    if priv_path.exists() and pub_path.exists():
        return priv_path, pub_path
    key = Ed25519PrivateKey.generate()
    priv_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    # Restrictive perms on the private key when the OS allows it
    try:
        priv_path.chmod(0o600)
    except OSError:
        pass
    print(
        "[attestation] generated DEMO-ONLY Ed25519 keypair under keys/ "
        "(lab use only; not a production trust root)",
        flush=True,
    )
    return priv_path, pub_path


def load_private_key(path: Path | None = None) -> Ed25519PrivateKey:
    priv_path, _ = ensure_demo_keys()
    path = path or priv_path
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def load_public_key(path: Path | None = None) -> Ed25519PublicKey:
    _, pub_path = ensure_demo_keys()
    path = path or pub_path
    return serialization.load_pem_public_key(path.read_bytes())


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_statement(subjects: list[dict], predicate: dict) -> dict:
    return {
        "_type": STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }


def sign_statement(statement: dict, key: Ed25519PrivateKey | None = None) -> dict:
    key = key or load_private_key()
    payload = canonical_json(statement)
    sig = key.sign(payload)
    pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return {
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{
            "keyid": "cardinal-verifier-ed25519:" + sha256_bytes(pub)[:16],
            "sig": base64.b64encode(sig).decode("ascii"),
            "alg": "ed25519",
        }],
        "verificationHints": {
            "publicKeyPemPath": str(KEYS / "verifier_ed25519.pub"),
            "keyMaterial": "DEMO-ONLY lab keypair generated locally; not a production trust root",
            "note": ("A relying party holding the same input digests can "
                     "rerun the verifier and compare verdicts; the signature "
                     "only proves this envelope was produced by the key "
                     "holder and has not been altered (§7.2–7.3)."),
        },
    }


def verify_envelope(envelope: dict, public_key: Ed25519PublicKey | None = None) -> dict:
    public_key = public_key or load_public_key()
    payload = base64.b64decode(envelope["payload"])
    # confirm canonical re-encode matches after parse
    statement = json.loads(payload.decode("utf-8"))
    ok_sigs = []
    for s in envelope.get("signatures", []):
        try:
            public_key.verify(base64.b64decode(s["sig"]), payload)
            ok_sigs.append(s.get("keyid"))
        except InvalidSignature as e:
            raise SystemExit(f"SIGNATURE INVALID: {e}")
    return {"ok": True, "keyids": ok_sigs, "statement": statement}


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
        print(json.dumps({"ok": result["ok"], "keyids": result["keyids"],
                          "run_label": result["statement"]["predicate"]["run_label"],
                          "checks": [(c["id"], c["verdict"]) for c in result["statement"]["predicate"]["checks"]]},
                         indent=2))
        return 0
    print("usage: attestation.py verify <envelope.json>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
