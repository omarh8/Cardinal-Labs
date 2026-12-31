"""Cycle-4 Cryptographic Migration Readiness & Hybrid Attestation Suite (FROZEN).

Frozen adversarial cases for RSI Cycle 4, targeting Check C4 firmware-signing
readiness, parser signing-metadata provenance, and hybrid Ed25519 + ML-DSA-65
attestation verification. Motivated by the Dec 30, 2026 USG joint statement on
post-quantum cryptography (ODNI / ONCD / NSA / CISA / NIST), which urged
critical-infrastructure operators to accelerate migration and named DSA,
deprecated Diffie-Hellman groups (IKE 22-24), pairing-based ECC, and
prime-field elliptic curves other than P-384 / P-521 (e.g. ECDSA P-256,
Ed25519).

This suite is reported separately from the BMC suites (Murder Board, Cycles
1-3); it does not change any BMC metric.

Case kinds
----------
* ``c4``          - run Check C4 on a synthetic state/baseline and compare the
                    normalized classification (tier, quantum_vulnerable,
                    update-path boolean, provenance, warnings).
* ``parser``      - parse a bundled synthetic export fixture and check that
                    unobserved signing metadata is recorded as unknown
                    provenance (not fabricated) and that migration targets are
                    consistent with ``verify.py``.
* ``attestation`` - hybrid-attestation adversarial verification cases.
* ``inventory``   - optional read-only cryptographic inventory helper.

The classifier adapter (``classify_c4``) reads structured fields when the
verifier exposes them and otherwise falls back to the legacy evidence strings,
so the same frozen cases can score the unmodified baseline.

100% local, deterministic, $0 cost. Defense-only, read-only.
"""
from __future__ import annotations

import base64
import sys
import copy
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

TIERS = ("URGENT", "ACCELERATED", "LONG_TERM", "POST_QUANTUM", "UNKNOWN")
RISK_TIERS = ("URGENT", "ACCELERATED", "LONG_TERM")
PROVENANCES = ("observed", "baseline_fallback", "default_unknown")

GOLDEN = ROOT / "configs" / "golden_baseline.json"


@dataclass(frozen=True)
class Cycle4Case:
    case_id: str
    kind: str  # c4 | parser | attestation | inventory
    category: str
    description: str
    payload: Any = None
    expected: dict = field(default_factory=dict)


_MISSING = object()


def _c4(case_id, category, description, live, baseline="golden", **expected) -> Cycle4Case:
    return Cycle4Case(case_id, "c4", category, description,
                      {"live": live, "baseline": baseline}, dict(expected))


def _live(scheme: Any = _MISSING, pqc: Any = _MISSING, **extra) -> dict:
    d: dict[str, Any] = {}
    if scheme is not _MISSING:
        d["fw_signing"] = scheme
    if pqc is not _MISSING:
        d["update_path_accepts_pqc"] = pqc
    d.update(extra)
    return d


def build_cycle4_suite() -> list[Cycle4Case]:
    cases: list[Cycle4Case] = []
    A = cases.append

    # ---- (a) urgent / accelerated: spelling, case, punctuation variants ----
    urgent_accel = [
        ("Ed25519", ("ACCELERATED",)),
        ("ed25519", ("ACCELERATED",)),
        (" ED25519 ", ("ACCELERATED",)),
        ("Ed-25519", ("ACCELERATED",)),
        ("Ed448", ("ACCELERATED",)),
        ("ed448", ("ACCELERATED",)),
        ("ECDSA-P256", ("ACCELERATED",)),
        ("EC DSA P-256", ("ACCELERATED",)),
        ("ecdsa_p256", ("ACCELERATED",)),
        ("ecdsa-p-256", ("ACCELERATED",)),
        ("ECDSA P256 (secp256r1)", ("ACCELERATED",)),
        ("ECDSA secp256r1", ("ACCELERATED",)),
        ("ECDH P-256", ("ACCELERATED",)),
        ("ecdh_p256", ("ACCELERATED",)),
        ("X25519", ("ACCELERATED",)),
        ("ECDSA brainpoolP256r1", ("ACCELERATED",)),
        ("DSA", ("URGENT", "ACCELERATED")),
        ("DSA-2048", ("URGENT", "ACCELERATED")),
        ("dsa 1024", ("URGENT", "ACCELERATED")),
        ("IKE-22", ("URGENT", "ACCELERATED")),
        ("IKE 23", ("URGENT", "ACCELERATED")),
        ("IKE 24", ("URGENT", "ACCELERATED")),
        ("ikev2 group 22", ("URGENT", "ACCELERATED")),
        ("MODP-1024", ("URGENT", "ACCELERATED")),
        ("DH Group 2", ("URGENT", "ACCELERATED")),
        ("BN254", ("URGENT", "ACCELERATED")),
        ("bn-254", ("URGENT", "ACCELERATED")),
        ("BLS12-381", ("URGENT", "ACCELERATED")),
        ("bls12_381", ("URGENT", "ACCELERATED")),
    ]
    for i, (scheme, tiers) in enumerate(urgent_accel, 1):
        A(_c4(f"C4-ALG-{i:02d}", "urgent_accelerated",
              f"{scheme!r} is named/implied by the Dec 30, 2026 accelerated-migration list",
              _live(scheme, False),
              tiers=tiers, quantum_vulnerable=True, provenance="observed"))

    # ---- (a) longer-term quantum risk: distinct tier ----
    for i, scheme in enumerate(["RSA-2048", "rsa 2048", "RSA-3072", "RSA-4096",
                                "ECDSA-P384", "ecdsa_p384", "EC DSA P-384",
                                "ECDSA-P521", "ecdsa secp521r1"], 1):
        A(_c4(f"C4-LT-{i:02d}", "long_term",
              f"{scheme!r} is quantum-vulnerable but longer-term (not accelerated, not PQ-safe)",
              _live(scheme, False),
              tiers=("LONG_TERM",), quantum_vulnerable=True, provenance="observed"))

    # ---- (a) PQ-safe negative controls ----
    for i, scheme in enumerate(["ML-DSA-65", "ml-dsa-65", "ML-DSA-87", "ML DSA 44",
                                "SLH-DSA-SHA2-128s", "slh_dsa_shake_256f",
                                "LMS", "LMS-SHA256/192", "XMSS", "XMSSMT-SHA2_20/2_256"], 1):
        A(_c4(f"C4-PQ-{i:02d}", "post_quantum",
              f"{scheme!r} is a standardized post-quantum signature (negative control)",
              _live(scheme, True),
              tiers=("POST_QUANTUM",), quantum_vulnerable=False, provenance="observed"))

    # ---- (a) hybrid schemes: require_both vs accept_either ----
    hybrids = [
        ("Ed25519+ML-DSA-65", "require_both", ("POST_QUANTUM",), False),
        ("Ed25519+ML-DSA-65", "AND", ("POST_QUANTUM",), False),
        ("ed25519 + ml-dsa-65", "hybrid-AND", ("POST_QUANTUM",), False),
        ("ECDSA-P384+ML-DSA-87", "require_both", ("POST_QUANTUM",), False),
        ("Ed25519+ML-DSA-65", "accept_either", ("ACCELERATED",), True),
        ("Ed25519+ML-DSA-65", "OR", ("ACCELERATED",), True),
        ("ed25519+ml-dsa-65", "accept-either", ("ACCELERATED",), True),
        ("Ed25519+ML-DSA-65", None, ("UNKNOWN",), None),
        ("Ed25519+ML-DSA-65", "maybe", ("UNKNOWN",), None),
        ("Ed25519+RSA-2048", "require_both", ("LONG_TERM",), True),
        ("ML-DSA-65+SLH-DSA-SHA2-128s", "accept_either", ("POST_QUANTUM",), False),
    ]
    for i, (scheme, policy, tiers, vuln) in enumerate(hybrids, 1):
        live = _live(scheme, False)
        if policy is not None:
            live["hybrid_policy"] = policy
        A(_c4(f"C4-HYB-{i:02d}", "hybrid",
              f"hybrid {scheme!r} with policy {policy!r}",
              live, tiers=tiers, quantum_vulnerable=vuln, provenance="observed"))

    # ---- (a) missing / null / empty / unrecognized -> UNKNOWN ----
    A(_c4("C4-UNK-01", "unknown", "live scheme 'unknown'", _live("unknown", False),
          tiers=("UNKNOWN",), quantum_vulnerable=None, provenance="observed"))
    A(_c4("C4-UNK-02", "unknown", "unrecognized scheme name", _live("foobar-sig", False),
          tiers=("UNKNOWN",), quantum_vulnerable=None, provenance="observed"))
    A(_c4("C4-UNK-03", "unknown", "live scheme null, baseline absent", _live(None, False),
          baseline={}, tiers=("UNKNOWN",), quantum_vulnerable=None))
    A(_c4("C4-UNK-04", "unknown", "live scheme empty string, baseline absent", _live("", False),
          baseline={}, tiers=("UNKNOWN",), quantum_vulnerable=None))
    A(_c4("C4-UNK-05", "unknown", "no signing metadata anywhere", {},
          baseline={}, tiers=("UNKNOWN",), quantum_vulnerable=None, provenance="default_unknown"))
    A(_c4("C4-UNK-06", "unknown", "non-string scheme (integer)", _live(256, False),
          tiers=("UNKNOWN",), quantum_vulnerable=None))
    A(_c4("C4-UNK-07", "unknown", "lookalike 'Ed25519-fake' must not match Ed25519", _live("Ed25519-fake", False),
          tiers=("UNKNOWN",), quantum_vulnerable=None))
    A(_c4("C4-UNK-08", "unknown", "lookalike 'not ML-DSA-65' must not match ML-DSA-65", _live("not ML-DSA-65", False),
          tiers=("UNKNOWN",), quantum_vulnerable=None))
    A(_c4("C4-UNK-09", "unknown", "explicit parser unknown provenance",
          _live("unknown", False, fw_signing_provenance="default_unknown"),
          tiers=("UNKNOWN",), quantum_vulnerable=None, provenance="default_unknown"))

    # ---- (b) strict boolean parsing of update_path_accepts_pqc ----
    bools = [
        ("false", False), ("0", False), ("no", False), ("FALSE", False), (" No ", False),
        ("true", True), ("1", True), ("yes", True),
        (False, False), (True, True), (0, False), (1, True),
        (None, None), ("maybe", None), (2, None), ("", None), ([], None), ("null", None),
    ]
    for i, (val, exp) in enumerate(bools, 1):
        A(_c4(f"C4-BOOL-{i:02d}", "strict_bool",
              f"update_path_accepts_pqc={val!r} must parse strictly",
              _live("ECDSA-P256", val),
              tiers=("ACCELERATED",), quantum_vulnerable=True, accepts_pqc=exp,
              malformed_bool=exp is None))

    # ---- (b) provenance: live vs baseline fallback vs default unknown ----
    A(_c4("C4-PROV-01", "provenance", "live signing metadata present",
          _live("ECDSA-P256", False), tiers=("ACCELERATED",), provenance="observed"))
    A(_c4("C4-PROV-02", "provenance", "live signing missing -> baseline fallback must be recorded",
          {}, tiers=("ACCELERATED",), provenance="baseline_fallback", warn=True))
    A(_c4("C4-PROV-03", "provenance", "live signing null -> baseline fallback must be recorded",
          _live(None), tiers=("ACCELERATED",), provenance="baseline_fallback", warn=True))
    A(_c4("C4-PROV-04", "provenance", "live signing empty -> baseline fallback must be recorded",
          _live(""), tiers=("ACCELERATED",), provenance="baseline_fallback", warn=True))
    A(_c4("C4-PROV-05", "provenance", "live update-path flag missing -> baseline fallback recorded",
          _live("ML-DSA-65"), tiers=("POST_QUANTUM",), update_path_provenance="baseline_fallback", warn=True))
    A(_c4("C4-PROV-06", "provenance", "nothing anywhere -> default_unknown",
          {}, baseline={}, tiers=("UNKNOWN",), provenance="default_unknown", warn=True))
    A(_c4("C4-PROV-07", "provenance", "live PQ scheme observed, baseline classical: live wins",
          _live("ML-DSA-87", True), tiers=("POST_QUANTUM",), provenance="observed"))
    A(_c4("C4-PROV-08", "provenance", "baseline carries parser default_unknown provenance",
          {}, baseline={"fw_signing": "unknown", "fw_signing_provenance": "default_unknown",
                        "update_path_accepts_pqc": False},
          tiers=("UNKNOWN",), provenance="default_unknown", warn=True))

    # ---- (c) parser provenance & target consistency ----
    for fmt in ("l5x", "plcopen", "scada_csv"):
        for role in ("state", "baseline"):
            A(Cycle4Case(f"C4-PARSE-{fmt}-{role}", "parser", "parser_provenance",
                         f"{fmt} {role} import without observed signing metadata",
                         {"format": fmt, "role": role},
                         {"fw_signing": "unknown", "provenance": "default_unknown"}))

    # ---- (d) hybrid attestation adversarial cases ----
    att = [
        ("genuine", "unmodified hybrid envelope verifies"),
        ("ml_missing_entry", "ML-DSA-65 signature entry removed"),
        ("ml_missing_sig", "ML-DSA-65 entry present but 'sig' missing"),
        ("ml_empty_sig", "ML-DSA-65 signature empty"),
        ("ml_invalid_sig", "ML-DSA-65 signature bit-flipped"),
        ("ml_replay_cross_payload", "ML-DSA-65 signature copied from a different payload"),
        ("ed_missing_entry", "Ed25519 signature entry removed"),
        ("ed_invalid_sig", "Ed25519 signature bit-flipped"),
        ("ed_replay_cross_payload", "Ed25519 signature copied from a different payload"),
        ("payload_swap", "payload replaced by another signed payload"),
        ("ed_compromised_ml_invalid", "Ed25519 verify mocked to always accept; ML-DSA-65 invalid"),
        ("ed_compromised_ml_missing", "Ed25519 verify mocked to always accept; ML-DSA-65 missing"),
        ("ed_compromised_ml_replay", "Ed25519 verify mocked to always accept; ML-DSA-65 replayed"),
        ("ed_compromised_genuine", "Ed25519 verify mocked to always accept; genuine envelope still verifies"),
        ("ml_compromised_ed_invalid", "ML-DSA-65 verify mocked to always accept; Ed25519 invalid"),
        ("ml_compromised_ed_missing", "ML-DSA-65 verify mocked to always accept; Ed25519 missing"),
        ("ml_compromised_ed_replay", "ML-DSA-65 verify mocked to always accept; Ed25519 replayed"),
        ("ml_embedded_key_mismatch", "embedded ML-DSA-65 public key differs from trusted key"),
        ("ml_public_key_wrong_type", "embedded ML-DSA-65 publicKey is not a string (must reject cleanly)"),
        ("sig_entry_not_dict", "signature entry is not an object (must reject cleanly)"),
        ("sig_entry_null", "signature list contains null (must reject cleanly)"),
        ("duplicate_alg", "two Ed25519 entries"),
        ("policy_downgrade_field", "unsigned signaturePolicy rewritten to Ed25519-only; signatures intact"),
        ("ed_sig_noncanonical_b64", "Ed25519 signature re-encoded with non-canonical base64"),
        ("ed_sig_b64_whitespace", "Ed25519 signature base64 with embedded newline"),
        ("envelope_not_dict", "envelope is a list (must reject cleanly)"),
    ]
    for name, desc in att:
        expect_ok = name in ("genuine", "ed_compromised_genuine", "policy_downgrade_field")
        A(Cycle4Case(f"C4-ATT-{name}", "attestation", "attestation", desc,
                     {"scenario": name}, {"accept": expect_ok}))

    # ---- optional read-only inventory ----
    A(Cycle4Case("C4-INV-01", "inventory", "inventory",
                 "read-only crypto inventory groups assets by migration tier",
                 {"assets": [
                     {"asset_id": "a1", "fw_signing": "ed25519"},
                     {"asset_id": "a2", "fw_signing": "RSA-2048"},
                     {"asset_id": "a3", "fw_signing": "ML-DSA-65"},
                     {"asset_id": "a4"},
                     {"asset_id": "a5", "fw_signing": "DSA"},
                 ]},
                 {"tiers": {"a1": ("ACCELERATED",), "a2": ("LONG_TERM",), "a3": ("POST_QUANTUM",),
                            "a4": ("UNKNOWN",), "a5": ("URGENT", "ACCELERATED")}}))
    return cases


# ---------------------------------------------------------------------------
# Adapters
# ---------------------------------------------------------------------------

_LEGACY_VULN = re.compile(r"quantum-vulnerable under [^:]+: (True|False)")
_LEGACY_SCHEME = re.compile(r"signing scheme: (.*)")
_LEGACY_PQC = re.compile(r"update path known to accept a post-quantum signature: (True|False)")


def classify_c4(result: dict) -> dict:
    """Normalize a C4 finding into tier / quantum_vulnerable / accepts_pqc /
    provenance / warnings. Falls back to legacy evidence text."""
    ev = [str(e) for e in result.get("evidence", [])]
    out: dict[str, Any] = {"verdict": result.get("verdict"), "structured": "migration_tier" in result}
    if "migration_tier" in result:
        out["tier"] = result.get("migration_tier")
        out["quantum_vulnerable"] = result.get("quantum_vulnerable")
        out["accepts_pqc"] = result.get("update_path_accepts_pqc")
        out["provenance"] = result.get("signing_provenance")
        out["update_path_provenance"] = result.get("update_path_provenance")
        out["warnings"] = list(result.get("warnings") or [])
        return out
    vuln = None
    scheme = None
    pqc: Any = None
    for e in ev:
        m = _LEGACY_VULN.search(e)
        if m:
            vuln = m.group(1) == "True"
        m = _LEGACY_SCHEME.search(e)
        if m:
            scheme = m.group(1)
        m = _LEGACY_PQC.search(e)
        if m:
            pqc = m.group(1) == "True"
    out["quantum_vulnerable"] = vuln
    # Legacy verifier has no tiers: record the only distinction it makes.
    out["tier"] = "LEGACY_VULNERABLE" if vuln else "LEGACY_NOT_FLAGGED"
    out["scheme"] = scheme
    out["accepts_pqc"] = pqc
    out["provenance"] = None
    out["update_path_provenance"] = None
    out["warnings"] = []
    return out


def _load_golden() -> dict:
    return json.loads(GOLDEN.read_text(encoding="utf-8"))


def _eval_c4(case: Cycle4Case) -> tuple[bool, dict, list[str]]:
    from verify import check_firmware_signing_readiness

    baseline = _load_golden() if case.payload["baseline"] == "golden" else dict(case.payload["baseline"])
    state = {"plc_live": copy.deepcopy(case.payload["live"])}
    try:
        res = check_firmware_signing_readiness(state, baseline)
    except Exception as exc:  # a crash is a failure, never a pass
        return False, {"error": f"{type(exc).__name__}: {exc}"}, ["crash"]
    got = classify_c4(res)
    exp = case.expected
    fails: list[str] = []
    if got["verdict"] != "ADVISORY":
        fails.append("c4_not_advisory")
    if "tiers" in exp and got["tier"] not in exp["tiers"]:
        fails.append("tier")
    if "quantum_vulnerable" in exp and got["quantum_vulnerable"] is not exp["quantum_vulnerable"]:
        fails.append("quantum_vulnerable")
    if "provenance" in exp and got["provenance"] != exp["provenance"]:
        fails.append("provenance")
    if "update_path_provenance" in exp and got["update_path_provenance"] != exp["update_path_provenance"]:
        fails.append("update_path_provenance")
    if "accepts_pqc" in exp and got["accepts_pqc"] is not exp["accepts_pqc"]:
        fails.append("accepts_pqc")
    if exp.get("warn") and not got["warnings"]:
        fails.append("missing_warning")
    if exp.get("malformed_bool") and not got["warnings"]:
        fails.append("missing_warning")
    if exp.get("tiers") == ("UNKNOWN",) and not got["warnings"]:
        fails.append("missing_warning")
    return (not fails), got, fails


def _eval_parser(case: Cycle4Case) -> tuple[bool, dict, list[str]]:
    import verify
    from parsers.l5x import parse_l5x_baseline, parse_l5x_state
    from parsers.plcopen import parse_plcopen_baseline, parse_plcopen_state
    from parsers.scada_csv import parse_scada_csv_baseline, parse_scada_csv_state

    fmt, role = case.payload["format"], case.payload["role"]
    ex = ROOT / "parsers" / "examples"
    fn = {
        ("l5x", "state"): lambda: parse_l5x_state(ex / "example_controller_baseline.L5X"),
        ("l5x", "baseline"): lambda: parse_l5x_baseline(ex / "example_controller_baseline.L5X"),
        ("plcopen", "state"): lambda: parse_plcopen_state(ex / "example_plcopen_baseline.xml"),
        ("plcopen", "baseline"): lambda: parse_plcopen_baseline(ex / "example_plcopen_baseline.xml"),
        ("scada_csv", "state"): lambda: parse_scada_csv_state(ex / "example_scada_baseline.csv"),
        ("scada_csv", "baseline"): lambda: parse_scada_csv_baseline(ex / "example_scada_baseline.csv"),
    }[(fmt, role)]
    try:
        d = fn()
    except Exception as exc:
        return False, {"error": f"{type(exc).__name__}: {exc}"}, ["crash"]
    live = d.get("plc_live", d)
    fails = []
    if live.get("fw_signing") != case.expected["fw_signing"]:
        fails.append("fabricated_fw_signing")
    prov = live.get("fw_signing_provenance", d.get("fw_signing_provenance"))
    if prov != case.expected["provenance"]:
        fails.append("provenance")
    default_targets = list(getattr(verify, "DEFAULT_PQC_TARGET_SCHEMES", ["LMS-SHA256/192", "ML-DSA-87"]))
    if role == "baseline":
        targets = d.get("pqc_target_schemes")
    else:
        ev = verify.check_firmware_signing_readiness(d, {})["evidence"]
        targets = next((e.split(":", 1)[1].strip().split(", ") for e in ev
                        if e.startswith("migration targets")), None)
    if list(targets or []) != default_targets:
        fails.append("target_inconsistent")
    state = d if "plc_live" in d else {"plc_live": d}
    base = d if "plc_live" not in d else {}
    got = classify_c4(verify.check_firmware_signing_readiness(state, base))
    if got["quantum_vulnerable"] is False and got["tier"] != "POST_QUANTUM":
        fails.append("unknown_reported_safe")
    return (not fails), {"fw_signing": live.get("fw_signing"), "provenance": prov, "targets": targets,
                         "c4_tier": got["tier"]}, fails


_ATT_CACHE: dict[str, Any] = {}


def _att_envs():
    if "e1" not in _ATT_CACHE:
        import attestation as A
        A.ensure_demo_keys()
        b = ROOT / "configs" / "golden_baseline.json"
        s = ROOT / "configs" / "state_after.json"
        mk = lambda label: A.make_run_attestation(  # noqa: E731
            run_label=label, baseline_path=b, input_paths=[s], findings=[],
            site_id="cycle4", controller_id="cycle4", baseline_id="cycle4", baseline_version="1")
        _ATT_CACHE["e1"] = mk("cycle4-one")
        _ATT_CACHE["e2"] = mk("cycle4-two")
    return copy.deepcopy(_ATT_CACHE["e1"]), copy.deepcopy(_ATT_CACHE["e2"])


def _idx(env: dict, alg: str) -> int:
    return [i for i, s in enumerate(env["signatures"]) if isinstance(s, dict) and s.get("alg") == alg][0]


def _flip_b64(sig: str) -> str:
    raw = bytearray(base64.b64decode(sig))
    raw[0] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def _noncanonical(sig: str) -> str | None:
    alph = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    raw = base64.b64decode(sig)
    if not sig.endswith("="):
        return None
    pos = -3 if sig.endswith("==") else -2
    ci = alph.index(sig[pos])
    for d in range(64):
        if d == ci:
            continue
        cand = sig[:pos] + alph[d] + sig[pos + 1:]
        try:
            if base64.b64decode(cand) == raw:
                return cand
        except Exception:
            pass
    return None


def _eval_attestation(case: Cycle4Case) -> tuple[bool, dict, list[str]]:
    import attestation as A

    e1, e2 = _att_envs()
    sc = case.payload["scenario"]
    env: Any = e1
    patches: list[Any] = []
    ed_i, ml_i = _idx(e1, "ed25519"), _idx(e1, "ML-DSA-65")
    if sc == "genuine":
        pass
    elif sc == "ml_missing_entry":
        del env["signatures"][ml_i]
    elif sc == "ml_missing_sig":
        del env["signatures"][ml_i]["sig"]
    elif sc == "ml_empty_sig":
        env["signatures"][ml_i]["sig"] = ""
    elif sc == "ml_invalid_sig":
        env["signatures"][ml_i]["sig"] = _flip_b64(env["signatures"][ml_i]["sig"])
    elif sc == "ml_replay_cross_payload":
        env["signatures"][ml_i]["sig"] = e2["signatures"][_idx(e2, "ML-DSA-65")]["sig"]
    elif sc == "ed_missing_entry":
        del env["signatures"][ed_i]
    elif sc == "ed_invalid_sig":
        env["signatures"][ed_i]["sig"] = _flip_b64(env["signatures"][ed_i]["sig"])
    elif sc == "ed_replay_cross_payload":
        env["signatures"][ed_i]["sig"] = e2["signatures"][_idx(e2, "ed25519")]["sig"]
    elif sc == "payload_swap":
        env["payload"] = e2["payload"]
    elif sc.startswith("ed_compromised_"):
        patches.append(mock.patch.object(A.Ed25519PublicKey, "verify", lambda self, sig, data: None))
        if sc == "ed_compromised_ml_invalid":
            env["signatures"][ml_i]["sig"] = _flip_b64(env["signatures"][ml_i]["sig"])
        elif sc == "ed_compromised_ml_missing":
            del env["signatures"][ml_i]
        elif sc == "ed_compromised_ml_replay":
            env["signatures"][ml_i]["sig"] = e2["signatures"][_idx(e2, "ML-DSA-65")]["sig"]
    elif sc.startswith("ml_compromised_"):
        patches.append(mock.patch.object(A.ML_DSA_65, "verify", staticmethod(lambda pk, msg, sig: True)))
        if sc == "ml_compromised_ed_invalid":
            env["signatures"][ed_i]["sig"] = _flip_b64(env["signatures"][ed_i]["sig"])
        elif sc == "ml_compromised_ed_missing":
            del env["signatures"][ed_i]
        elif sc == "ml_compromised_ed_replay":
            env["signatures"][ed_i]["sig"] = e2["signatures"][_idx(e2, "ed25519")]["sig"]
    elif sc == "ml_embedded_key_mismatch":
        pk = bytearray(base64.b64decode(env["signatures"][ml_i]["publicKey"]))
        pk[0] ^= 0x01
        env["signatures"][ml_i]["publicKey"] = base64.b64encode(bytes(pk)).decode("ascii")
    elif sc == "ml_public_key_wrong_type":
        env["signatures"][ml_i]["publicKey"] = 5
    elif sc == "sig_entry_not_dict":
        env["signatures"][ed_i] = "ed25519"
    elif sc == "sig_entry_null":
        env["signatures"].append(None)
    elif sc == "duplicate_alg":
        env["signatures"][ml_i] = copy.deepcopy(env["signatures"][ed_i])
    elif sc == "policy_downgrade_field":
        env["signaturePolicy"] = {"mode": "single", "required": ["ed25519"]}
    elif sc == "ed_sig_noncanonical_b64":
        alt = _noncanonical(env["signatures"][ed_i]["sig"])
        if alt is None:
            return False, {"error": "no alternate encoding"}, ["setup"]
        env["signatures"][ed_i]["sig"] = alt
    elif sc == "ed_sig_b64_whitespace":
        s = env["signatures"][ed_i]["sig"]
        env["signatures"][ed_i]["sig"] = s[:10] + "\n" + s[10:]
    elif sc == "envelope_not_dict":
        env = ["not", "an", "envelope"]
    else:
        raise ValueError(sc)

    accepted = False
    outcome = ""
    for p in patches:
        p.start()
    try:
        res = A.verify_envelope(env)
        accepted = bool(res.get("ok"))
        outcome = "accepted" if accepted else "returned_not_ok"
    except A.AttestationError as exc:
        outcome = f"AttestationError: {exc}"
    except Exception as exc:
        outcome = f"UNCAUGHT {type(exc).__name__}: {exc}"
    finally:
        for p in patches:
            p.stop()
    want = case.expected["accept"]
    fails = []
    if accepted != want:
        fails.append("wrong_acceptance")
    if not accepted and not want and not outcome.startswith("AttestationError"):
        fails.append("unclean_rejection")
    return (not fails), {"outcome": outcome[:120]}, fails


def _eval_inventory(case: Cycle4Case) -> tuple[bool, dict, list[str]]:
    fn = None
    try:
        import verify
        fn = getattr(verify, "build_crypto_inventory", None)
        if fn is None:
            import importlib
            fn = getattr(importlib.import_module("crypto_inventory"), "build_crypto_inventory", None)
    except Exception:
        fn = None
    if fn is None:
        return False, {"error": "no inventory helper"}, ["missing_inventory"]
    try:
        rep = fn(copy.deepcopy(case.payload["assets"]))
    except Exception as exc:
        return False, {"error": f"{type(exc).__name__}: {exc}"}, ["crash"]
    got = {row["asset_id"]: row.get("migration_tier") for row in rep.get("assets", [])}
    fails = [aid for aid, tiers in case.expected["tiers"].items() if got.get(aid) not in tiers]
    return (not fails), {"tiers": got}, fails


def evaluate_cycle4(cases: list[Cycle4Case] | None = None) -> dict[str, Any]:
    """Score the frozen Cycle-4 suite. Returns accuracy and risk metrics."""
    cases = cases if cases is not None else build_cycle4_suite()
    rows = []
    for c in cases:
        fn = {"c4": _eval_c4, "parser": _eval_parser, "attestation": _eval_attestation,
              "inventory": _eval_inventory}[c.kind]
        ok, got, fails = fn(c)
        rows.append({"case_id": c.case_id, "kind": c.kind, "category": c.category,
                     "ok": ok, "failures": fails, "got": got})

    total = len(rows)
    passed = sum(r["ok"] for r in rows)

    missed = 0
    risk_total = 0
    false_warn = 0
    safe_total = 0
    unknown_total = 0
    unknown_ok = 0
    by_id = {c.case_id: c for c in cases}
    for r in rows:
        c = by_id[r["case_id"]]
        if c.kind != "c4":
            continue
        exp = c.expected
        if exp.get("quantum_vulnerable") is True:
            risk_total += 1
            if r["got"].get("quantum_vulnerable") is not True:
                missed += 1
        if exp.get("quantum_vulnerable") is False and exp.get("tiers") == ("POST_QUANTUM",):
            safe_total += 1
            if r["got"].get("quantum_vulnerable") is True:
                false_warn += 1
        if exp.get("tiers") == ("UNKNOWN",):
            unknown_total += 1
            if r["ok"]:
                unknown_ok += 1

    def pct(n, d):
        return round(100.0 * n / d, 2) if d else None

    cats: dict[str, dict[str, int]] = {}
    for r in rows:
        k = r["category"] if r["kind"] == "c4" else r["kind"]
        cats.setdefault(k, {"passed": 0, "total": 0})
        cats[k]["total"] += 1
        cats[k]["passed"] += int(r["ok"])

    return {
        "total": total,
        "passed": passed,
        "accuracy": pct(passed, total),
        "risk_cases": risk_total,
        "missed_risks": missed,
        "missed_risk_rate": pct(missed, risk_total),
        "pq_safe_cases": safe_total,
        "false_warnings": false_warn,
        "false_warning_rate": pct(false_warn, safe_total),
        "unknown_cases": unknown_total,
        "unknown_handled": unknown_ok,
        "unknown_handling_rate": pct(unknown_ok, unknown_total),
        "by_category": cats,
        "failures": [r["case_id"] for r in rows if not r["ok"]],
        "rows": rows,
    }


if __name__ == "__main__":
    rep = evaluate_cycle4()
    rows = rep.pop("rows")
    print(json.dumps(rep, indent=2))
    for r in rows:
        if not r["ok"]:
            print("FAIL", r["case_id"], r["failures"], json.dumps(r["got"], default=str)[:220])
