"""Bridge between Z3 BMC results and Cardinal's hybrid Ed25519 + ML-DSA-65 attestation."""
from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any

import attestation

from .solver import BMCResult


def attest_bmc_result(result: BMCResult, *, nonce: str | None = None) -> dict[str, Any]:
    """Create and sign a hybrid (Ed25519 AND ML-DSA-65) in-toto attestation for a BMC run."""
    subjects = [
        {
            "name": f"{result.controller_id}.{result.fmt}",
            "digest": {"sha256": result.program_sha256},
        },
        {
            "name": f"{result.controller_id}.{result.invariant_id}.smt2",
            "digest": {"sha256": result.smt2_sha256},
        },
    ]
    now = datetime.now(timezone.utc)
    expires = now + attestation.DEFAULT_VALIDITY
    predicate = {
        "verifier": {
            "name": "cardinal-z3-bmc",
            "version": attestation.VERIFIER_VERSION,
            "signatureAlgorithms": list(attestation.REQUIRED_ALGS),
            "signaturePolicy": "hybrid-AND",
        },
        "issuedAt": now.isoformat().replace("+00:00", "Z"),
        "expires": expires.isoformat().replace("+00:00", "Z"),
        "nonce": nonce or secrets.token_hex(16),
        "bmc": {
            "controller_id": result.controller_id,
            "format": result.fmt,
            "invariant_id": result.invariant_id,
            "attack_class": result.attack_class,
            "status": result.status,
            "verdict": result.verdict,
            "max_scans": result.max_scans,
            "violation_scan": result.violation_scan,
            "solve_time_ms": round(result.solve_time_ms, 3),
            "smt2_sha256": result.smt2_sha256,
            "trace_length": len(result.trace),
        },
    }
    stmt = attestation.build_statement(subjects, predicate)
    return attestation.sign_statement(stmt)


def verify_bmc_attestation(envelope: dict[str, Any], *, expected_nonce: str | None = None) -> dict[str, Any]:
    """Verify both Ed25519 and ML-DSA-65 signatures on a BMC attestation envelope."""
    return attestation.verify_envelope(envelope, expected_nonce=expected_nonce)
