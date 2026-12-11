#!/usr/bin/env python3
"""Test vectors for the Cardinal verification predicate v1 (paper Appendix N).

TEST-ONLY KEYS. The Ed25519 and ML-DSA-65 keys below are derived from
published 32-byte seeds so that anyone can reproduce every byte. They are
not demonstration keys and must never be trusted for real evidence.

Every vector is produced and then checked with the real verifier code in
attestation.py (jcs_dumps, dsse_pae, verify_envelope). ML-DSA-65 signing
uses the FIPS 204 deterministic variant (dilithium-py deterministic=True) so
the signature bytes are reproducible.

  python3 spec/test-vectors/generate_vectors.py [--check]
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from dilithium_py.ml_dsa import ML_DSA_65  # noqa: E402

import attestation as A  # noqa: E402
import moc as MOC  # noqa: E402
import verify as V  # noqa: E402

ED_SEED = hashlib.sha256(b"cardinal-test-vector-ed25519-v1").digest()
ML_SEED = hashlib.sha256(b"cardinal-test-vector-ml-dsa-65-v1").digest()
ISSUED = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
NOW_OK = datetime(2026, 12, 10, 12, 5, 0, tzinfo=timezone.utc)
NOW_LATE = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)
NONCE = "000102030405060708090a0b0c0d0e0f"
OUT = Path(__file__).resolve().parent / "vectors-v1.json"


def keys():
    ed = Ed25519PrivateKey.from_private_bytes(ED_SEED)
    ml_pk, ml_sk = ML_DSA_65.key_derive(ML_SEED)
    return ed, ml_pk, ml_sk


def statement():
    baseline_path = REPO / "configs" / "golden_baseline.json"
    state_path = REPO / "configs" / "state_after.json"
    baseline = V.load_json(baseline_path)
    state = V.load_json(state_path)
    findings = V.run_checks(state, baseline, MOC.load_register(REPO / "configs" / "moc_register.json"))
    iso = ISSUED.isoformat().replace("+00:00", "Z")
    predicate = {
        "verifier": {"name": "Cardinal Verifier", "version": A.VERIFIER_VERSION,
                     "mode": "defense-only-read-only", "signaturePolicy": "hybrid-AND",
                     "signatureAlgorithms": list(A.REQUIRED_ALGS),
                     "canonicalization": "RFC8785-JCS", "pae": "DSSEv1"},
        "issuedAt": iso,
        "expires": ISSUED.replace(day=11).isoformat().replace("+00:00", "Z"),
        "nonce": NONCE,
        "when": iso,
        "site_id": state["site_id"],
        "controller_id": state["controller_id"],
        "baseline": {"id": baseline["baseline_id"], "version": baseline["baseline_version"]},
        "run_label": "Test vector TV-1 (state_after.json)",
        "checks": findings,
        "claim": ("At the stated time, given these input digests and this baseline, these controls "
                  "met these predicates. This does not establish that the inputs describe the whole "
                  "network, that controls remain in place after the run, or that the site is secure "
                  "in any general sense (§7.3)."),
    }
    subjects = [{"name": p.name, "digest": {"sha256": A.sha256_file(p)}} for p in (baseline_path, state_path)]
    return A.build_statement(subjects, predicate)


def sign_body(body: bytes, payload_type: str, ed, ml_sk, ml_pk):
    pae = A.dsse_pae(payload_type, body)
    ed_pub = ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(body).decode(),
        "signatures": [
            {"keyid": "test-ed25519:" + A.sha256_bytes(ed_pub)[:16], "alg": A.ALG_ED25519,
             "sig": base64.b64encode(ed.sign(pae)).decode()},
            {"keyid": "test-mldsa65:" + A.sha256_bytes(ml_pk)[:16], "alg": A.ALG_ML_DSA_65,
             "sig": base64.b64encode(ML_DSA_65.sign(ml_sk, pae, deterministic=True)).decode()},
        ],
    }


def run_verifier(env, ed, ml_pk, **kw):
    try:
        A.verify_envelope(copy.deepcopy(env), ed25519_public=ed.public_key(), mldsa_public=ml_pk, **kw)
        return "ACCEPT", None
    except A.AttestationError as e:
        return "REJECT", str(e)


def build():
    ed, ml_pk, ml_sk = keys()
    st = statement()
    body = A.jcs_dumps(st)
    pae = A.dsse_pae(A.PAYLOAD_TYPE, body)
    env = sign_body(body, A.PAYLOAD_TYPE, ed, ml_sk, ml_pk)
    ed_pub = ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    vectors = []

    def add(vid, desc, e, expect_kw=None, **kw):
        res, reason = run_verifier(e, ed, ml_pk, now=kw.pop("now", NOW_OK), **kw)
        vectors.append({"id": vid, "description": desc, "verifier_kwargs": {k: str(v) for k, v in kw.items()},
                        "result": res, "reason": reason,
                        "envelope_sha256": hashlib.sha256(A.jcs_dumps(e)).hexdigest(), "envelope": e})

    add("TV-1", "valid hybrid envelope", env)
    add("TV-1n", "valid envelope, expected nonce matches", env, expected_nonce=NONCE)
    e = copy.deepcopy(env); e["signatures"] = [s for s in e["signatures"] if s["alg"] == A.ALG_ED25519]
    add("TV-2", "ML-DSA-65 signature stripped", e)
    e = copy.deepcopy(env); e["signatures"].append(copy.deepcopy(e["signatures"][0]))
    add("TV-3", "duplicate Ed25519 signature entry", e)
    e = copy.deepcopy(env); e["payloadType"] = "application/json"
    add("TV-4", "payloadType changed", e)
    e = sign_body(body, "application/json", ed, ml_sk, ml_pk)
    add("TV-5", "validly signed under a different payloadType", e)
    noncanon = json.dumps(st, indent=1).encode()
    e = sign_body(noncanon, A.PAYLOAD_TYPE, ed, ml_sk, ml_pk)
    add("TV-6", "validly signed, non-canonical (non-JCS) payload", e)
    dup = body[:-1] + b',"predicateType":"https://example.invalid/other"}'
    e = sign_body(dup, A.PAYLOAD_TYPE, ed, ml_sk, ml_pk)
    add("TV-7", "validly signed payload with a duplicate member name", e)
    add("TV-8", "valid envelope checked after expiry", env, now=NOW_LATE)
    add("TV-9", "valid envelope, wrong expected nonce", env, expected_nonce="ff" * 16)
    add("TV-10", "valid envelope, max-age 60 s exceeded (checked 300 s after issue)", env, max_age_seconds=60)
    st2 = copy.deepcopy(st); st2["predicate"]["verifier"]["signatureAlgorithms"] = ["ed25519"]
    e = sign_body(A.jcs_dumps(st2), A.PAYLOAD_TYPE, ed, ml_sk, ml_pk)
    add("TV-11", "validly signed, signed algorithm list does not match pinned policy", e)
    e = copy.deepcopy(env)
    e["signatures"][0]["sig"], e["signatures"][1]["sig"] = e["signatures"][1]["sig"], e["signatures"][0]["sig"]
    add("TV-12", "signature values swapped between entries", e)

    return {
        "warning": "TEST-ONLY KEYS derived from published seeds. Never trust for real evidence.",
        "verifier_version": A.VERIFIER_VERSION,
        "predicateType": A.PREDICATE_TYPE,
        "payloadType": A.PAYLOAD_TYPE,
        "keys": {
            "ed25519_seed_hex": ED_SEED.hex(),
            "ed25519_public_hex": ed_pub.hex(),
            "ml_dsa_65_seed_hex": ML_SEED.hex(),
            "ml_dsa_65_public_sha256": hashlib.sha256(ml_pk).hexdigest(),
            "ml_dsa_65_public_b64": base64.b64encode(ml_pk).decode(),
        },
        "statement_jcs_sha256": hashlib.sha256(body).hexdigest(),
        "statement_jcs_bytes": len(body),
        "pae_sha256": hashlib.sha256(pae).hexdigest(),
        "pae_prefix": pae[: len(b"DSSEv1 28 application/vnd.in-toto+json ") + len(str(len(body))) + 1].decode(),
        "ed25519_sig_hex": base64.b64decode(env["signatures"][0]["sig"]).hex(),
        "ml_dsa_65_sig_sha256": hashlib.sha256(base64.b64decode(env["signatures"][1]["sig"])).hexdigest(),
        "fixed_times": {"issuedAt": ISSUED.isoformat(), "check_time": NOW_OK.isoformat(),
                        "late_check_time": NOW_LATE.isoformat()},
        "vectors": vectors,
    }


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    doc = build()
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    if "--check" in argv:
        same = OUT.exists() and OUT.read_text() == text
        print("vectors reproducible:", same)
        return 0 if same else 1
    OUT.write_text(text)
    for v in doc["vectors"]:
        print(f"{v['id']:6} {v['result']:6} {v['reason'] or ''}  {v['description']}")
    print("statement sha256", doc["statement_jcs_sha256"], "pae sha256", doc["pae_sha256"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
