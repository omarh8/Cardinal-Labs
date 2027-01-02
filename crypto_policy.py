"""Normalized cryptographic migration-readiness policy for Check C4 (advisory).

Defense-only, read-only, standard-library only, deterministic.

Classifies a firmware / software signing (or key-exchange) algorithm name into
a post-quantum migration tier, tolerant of case, whitespace and punctuation
variants (e.g. ``ed25519``, ``EC DSA P-256``, ``ecdsa_p256``):

* ``URGENT``       - DSA and deprecated finite-field Diffie-Hellman groups
                     (IKE groups 22-24, MODP-1024 and smaller), pairing-based
                     ECC (BN254, BLS12-381).
* ``ACCELERATED``  - prime-field elliptic curves other than P-384 / P-521
                     (ECDSA / ECDH P-256, secp256r1, Ed25519, Ed448, X25519,
                     brainpoolP256r1, ...), as named for accelerated migration
                     in the Dec 30, 2026 USG joint statement on PQC.
* ``LONG_TERM``    - quantum-vulnerable but not on the accelerated list:
                     RSA (all sizes), ECDSA / ECDH P-384 and P-521.
* ``POST_QUANTUM`` - standardized PQ signatures: ML-DSA (FIPS 204), SLH-DSA
                     (FIPS 205), LMS / HSS and XMSS / XMSS^MT (SP 800-208).
* ``UNKNOWN``      - missing, empty, non-string or unrecognized names, and
                     hybrid names whose combiner policy is not stated.
                     UNKNOWN is never reported as safe.

Hybrid names (``Ed25519+ML-DSA-65``) are evaluated by combiner policy:
``require_both`` / AND is as strong as its strongest component; ``accept_either``
/ OR is only as strong as its weakest component (so a classical component keeps
it quantum-vulnerable).

The tiers are advisory planning labels for migration inventory; they are not
PLC safety verdicts.
"""
from __future__ import annotations

import re
from typing import Any

TIER_URGENT = "URGENT"
TIER_ACCELERATED = "ACCELERATED"
TIER_LONG_TERM = "LONG_TERM"
TIER_POST_QUANTUM = "POST_QUANTUM"
TIER_UNKNOWN = "UNKNOWN"

TIERS = (TIER_URGENT, TIER_ACCELERATED, TIER_LONG_TERM, TIER_POST_QUANTUM, TIER_UNKNOWN)

# Higher = stronger against a cryptographically relevant quantum computer.
_STRENGTH = {
    TIER_URGENT: 0,
    TIER_ACCELERATED: 1,
    TIER_LONG_TERM: 2,
    TIER_POST_QUANTUM: 3,
}

PROV_OBSERVED = "observed"
PROV_BASELINE_FALLBACK = "baseline_fallback"
PROV_DEFAULT_UNKNOWN = "default_unknown"

# Shared advisory migration targets (kept identical in parsers and verify.py).
DEFAULT_PQC_TARGET_SCHEMES: tuple[str, ...] = ("LMS-SHA256/192", "ML-DSA-65")

_UNKNOWN_TOKENS = {"", "unknown", "none", "null", "na", "n/a", "unspecified", "notobserved"}


_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def _compact(name: str) -> str:
    return _NON_ALNUM.sub("", name.lower())


_UNKNOWN_COMPACT = frozenset(_compact(t) for t in _UNKNOWN_TOKENS)
_PAREN_RE = re.compile(r"^(.*?)\((.*)\)\s*$")
_RSA_RE = re.compile(r"(?:rsa(?:pss|ssa)?|rsassapkcs1v15)(\d{3,5})?")
_DH_RE = re.compile(r"(?:dh|modp|diffiehellman|ffdh)(?:group)?(\d{1,5})")


# Exact compact-name table. Lookup is exact so that lookalikes such as
# "Ed25519-fake" or "not ML-DSA-65" stay UNKNOWN.
_TABLE: dict[str, tuple[str, str]] = {}


def _add(tier: str, family: str, *names: str) -> None:
    for n in names:
        _TABLE[_compact(n)] = (tier, family)


# --- post-quantum ---
_add(TIER_POST_QUANTUM, "ML-DSA", "ML-DSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
     "MLDSA44", "MLDSA65", "MLDSA87", "Dilithium2", "Dilithium3", "Dilithium5")
_add(TIER_POST_QUANTUM, "SLH-DSA", "SLH-DSA", "SPHINCS+")
for _h in ("SHA2", "SHAKE"):
    for _n in ("128", "192", "256"):
        for _s in ("s", "f"):
            _add(TIER_POST_QUANTUM, "SLH-DSA", f"SLH-DSA-{_h}-{_n}{_s}")
_add(TIER_POST_QUANTUM, "LMS/HSS", "LMS", "HSS", "LMS-SHA256", "LMS-SHA256/192",
     "LMS_SHA256_192", "LMS-SHA256/256")
_add(TIER_POST_QUANTUM, "XMSS", "XMSS", "XMSSMT", "XMSS^MT")
for _h in ("SHA2", "SHAKE"):
    for _n in ("256", "512"):
        for _p in ("10", "16", "20"):
            _add(TIER_POST_QUANTUM, "XMSS", f"XMSS-{_h}-{_p}-{_n}", f"XMSS{_h}-{_p}-{_n}")
            for _d in ("2", "4", "8"):
                _add(TIER_POST_QUANTUM, "XMSS", f"XMSSMT-{_h}-{_p}/{_d}-{_n}",
                     f"XMSSMT-{_h}-{_p}-{_d}-{_n}")

# --- urgent ---
_add(TIER_URGENT, "DSA", "DSA", "DSA-1024", "DSA-2048", "DSA-3072", "DSA-SHA256", "FIPS186 DSA")
for _g in ("22", "23", "24"):
    _add(TIER_URGENT, "deprecated DH group", f"IKE-{_g}", f"IKE {_g}", f"IKEv2 group {_g}",
         f"DH group {_g}", f"MODP group {_g}", f"Oakley group {_g}")
for _g in ("1", "2", "5"):
    _add(TIER_URGENT, "deprecated DH group", f"DH group {_g}", f"MODP group {_g}", f"IKE group {_g}")
_add(TIER_URGENT, "deprecated DH group", "MODP-768", "MODP-1024", "DH-1024", "Diffie-Hellman-1024")
_add(TIER_URGENT, "pairing-based ECC", "BN254", "BN-256", "BN256", "BLS12-381", "BLS12381",
     "BLS12-377", "BN128", "alt_bn128")

# --- accelerated ---
_add(TIER_ACCELERATED, "EdDSA", "Ed25519", "Ed448", "EdDSA", "EdDSA-Ed25519")
_add(TIER_ACCELERATED, "Montgomery curve", "X25519", "X448", "Curve25519", "Curve448")
for _alg in ("ECDSA", "ECDH", "EC", "ECC"):
    for _c in ("P-256", "P256", "secp256r1", "prime256v1", "secp256k1", "P-224", "secp224r1",
               "P-192", "secp192r1", "brainpoolP256r1", "brainpoolP256", "brainpoolP224r1",
               "brainpoolP320r1"):
        _add(TIER_ACCELERATED, "prime-field ECC (not P-384/P-521)", f"{_alg} {_c}", f"{_alg}-{_c}")
_add(TIER_ACCELERATED, "prime-field ECC (not P-384/P-521)", "secp256r1", "prime256v1", "P-256",
     "secp256k1", "brainpoolP256r1")

# --- longer-term ---
for _n in ("1024", "2048", "3072", "4096", "7680", "15360"):
    _add(TIER_LONG_TERM, "RSA", f"RSA-{_n}", f"RSA{_n}")
_add(TIER_LONG_TERM, "RSA", "RSA", "RSA-PSS", "RSASSA-PSS", "RSASSA-PKCS1-v1_5", "RSA-PSS-2048",
     "RSA-PSS-3072", "RSA-OAEP")
for _alg in ("ECDSA", "ECDH", "EC", "ECC"):
    for _c in ("P-384", "P384", "secp384r1", "P-521", "P521", "secp521r1",
               "brainpoolP384r1", "brainpoolP512r1"):
        _add(TIER_LONG_TERM, "NIST P-384/P-521 ECC", f"{_alg} {_c}", f"{_alg}-{_c}")
_add(TIER_LONG_TERM, "NIST P-384/P-521 ECC", "secp384r1", "secp521r1", "P-384", "P-521")

_HYBRID_SPLIT = re.compile(r"\s*(?:\+|,|&)\s*", re.IGNORECASE)
_WITH_SPLIT = re.compile(r"\s+with\s+", re.IGNORECASE)
_KNOWN_HASHES = {"sha1", "sha224", "sha256", "sha384", "sha512", "sha3224", "sha3256", "sha3384", "sha3512"}

_OR_SPLIT = re.compile(r"\s+or\s+", re.IGNORECASE)

_REQUIRE_BOTH = {"requireboth", "and", "hybridand", "both", "all", "requireall"}
_ACCEPT_EITHER = {"accepteither", "or", "hybridor", "either", "any", "acceptany"}


def normalize_hybrid_policy(policy: Any) -> str | None:
    """Return 'require_both', 'accept_either', or None when unstated/unrecognized."""
    if not isinstance(policy, str):
        return None
    key = _compact(policy)
    if key in _REQUIRE_BOTH:
        return "require_both"
    if key in _ACCEPT_EITHER:
        return "accept_either"
    return None


_HASH_PREFIX = re.compile(r"^(?:sha-?(?:1|224|256|384|512)|sha3-?(?:224|256|384|512))[-_ ]*with[-_ ]*", re.IGNORECASE)
_HASH_SUFFIX = re.compile(r"[-_ ]+(?:sha-?(?:1|224|256|384|512)|sha3-?(?:224|256|384|512))$|[-_ ]*with[-_ ]*(?:sha-?(?:1|224|256|384|512))$", re.IGNORECASE)


def _strip_hash_affixes(raw: str) -> str:
    s = _HASH_PREFIX.sub("", raw.strip())
    s = _HASH_SUFFIX.sub("", s)
    if s.lower().endswith("encryption") and "rsa" in s.lower():
        s = s[: -len("encryption")]
    if _compact(s) in ("ed25519ph", "ed448ph"):
        s = s[:-2]
    return s.strip(" -_")


def _classify_single(name: str) -> dict[str, Any]:
    raw = name.strip()
    key = _compact(raw)
    if key in _UNKNOWN_COMPACT or raw.lower() in _UNKNOWN_TOKENS:
        return {"tier": TIER_UNKNOWN, "family": None, "canonical": None}
    hit = _TABLE.get(key)
    if hit is not None:
        return {"tier": hit[0], "family": hit[1], "canonical": raw}
    # Parenthetical curve alias, e.g. "ECDSA P256 (secp256r1)": accept the full
    # name, the name without the parenthetical, or the parenthetical alone.
    candidates = [key]
    # Signature-algorithm names that carry a hash, e.g. "ecdsa-with-SHA256",
    # "sha256WithRSAEncryption", "ECDSA-P256-SHA384", "Ed25519ph".
    stripped = _strip_hash_affixes(raw)
    if stripped != raw:
        candidates.append(_compact(stripped))
    m = _PAREN_RE.match(raw)
    if m:
        candidates += [_compact(m.group(1)), _compact(m.group(2))]
    for cand in candidates[1:]:
        hit = _TABLE.get(cand)
        if hit is not None:
            return {"tier": hit[0], "family": hit[1], "canonical": raw}
    for cand in candidates:
        if _RSA_RE.fullmatch(cand):
            return {"tier": TIER_LONG_TERM, "family": "RSA", "canonical": raw}
        m = _DH_RE.fullmatch(cand)
        if m:
            n = int(m.group(1))
            # IKE/MODP group numbers are small; bit sizes are >= 512.
            if n <= 24:
                tier = TIER_URGENT if n in (1, 2, 5, 22, 23, 24) else TIER_LONG_TERM
            else:
                tier = TIER_URGENT if n <= 1024 else TIER_LONG_TERM
            return {"tier": tier, "family": "finite-field DH", "canonical": raw}
    for cand in candidates:
        if cand in ("ecdsa", "ecdh", "ecc", "ecdsawith", "ec"):
            return {"tier": TIER_ACCELERATED,
                    "family": "ECC with unspecified curve (treated as accelerated)",
                    "canonical": raw}
    return {"tier": TIER_UNKNOWN, "family": None, "canonical": None}


def _vuln(tier: str) -> bool | None:
    if tier == TIER_UNKNOWN:
        return None
    return tier != TIER_POST_QUANTUM


def classify_algorithm(name: Any, hybrid_policy: Any = None) -> dict[str, Any]:
    """Classify an algorithm name.

    Returns ``{"tier", "quantum_vulnerable", "family", "components",
    "hybrid_policy", "reason"}``. ``quantum_vulnerable`` is True for URGENT /
    ACCELERATED / LONG_TERM, False for POST_QUANTUM, and None for UNKNOWN.
    """
    if not isinstance(name, str):
        return {"tier": TIER_UNKNOWN, "quantum_vulnerable": None, "family": None,
                "components": [], "hybrid_policy": None,
                "reason": "signing algorithm missing or not a string"}
    # A whole-name table hit wins (e.g. "SPHINCS+" contains '+').
    whole = _classify_single(name)
    parts = [p for p in _HYBRID_SPLIT.split(name.strip()) if p.strip()]
    if whole["tier"] != TIER_UNKNOWN or (
        len(parts) <= 1 and not _OR_SPLIT.search(name) and "/" not in name
        and not _WITH_SPLIT.search(name)
    ):
        single = _classify_single(name)
        tier = single["tier"]
        return {"tier": tier, "quantum_vulnerable": _vuln(tier), "family": single["family"],
                "components": [name.strip()], "hybrid_policy": None,
                "reason": ("unrecognized or missing algorithm name" if tier == TIER_UNKNOWN
                           else f"{single['family']} classified {tier}")}

    implied_either = False
    if len(parts) <= 1:
        or_parts = [p for p in _OR_SPLIT.split(name.strip()) if p.strip()]
        if len(or_parts) > 1:
            parts, implied_either = or_parts, True
    if len(parts) <= 1 and _WITH_SPLIT.search(name):
        with_parts = [p for p in _WITH_SPLIT.split(name.strip()) if p.strip()]
        if len(with_parts) > 1 and all(
            _classify_single(p)["tier"] != TIER_UNKNOWN and _compact(p) not in _KNOWN_HASHES
            for p in with_parts
        ):
            parts = with_parts
    if len(parts) <= 1 and "/" in name:
        slash_parts = [p for p in name.split("/") if p.strip()]
        if len(slash_parts) > 1 and all(
            _classify_single(p)["tier"] != TIER_UNKNOWN for p in slash_parts
        ):
            parts = slash_parts
    comps = [_classify_single(p) for p in parts]
    comp_tiers = [c["tier"] for c in comps]
    policy = normalize_hybrid_policy(hybrid_policy)
    if implied_either and policy is None:
        policy = "accept_either"
    base = {"family": "hybrid", "components": [p.strip() for p in parts], "hybrid_policy": policy}
    if policy is None:
        return {**base, "tier": TIER_UNKNOWN, "quantum_vulnerable": None,
                "reason": "hybrid scheme without a stated combiner policy (require_both / accept_either)"}
    known = [t for t in comp_tiers if t != TIER_UNKNOWN]
    if policy == "require_both":
        # Forgery requires breaking every component: as strong as the strongest.
        if TIER_POST_QUANTUM in comp_tiers:
            tier = TIER_POST_QUANTUM
        elif len(known) != len(comp_tiers):
            tier = TIER_UNKNOWN
        else:
            tier = max(known, key=lambda t: _STRENGTH[t])
    else:
        # accept_either: forgery of the weakest component suffices.
        weak = [t for t in comp_tiers if t != TIER_POST_QUANTUM]
        if not weak:
            tier = TIER_POST_QUANTUM
        elif TIER_UNKNOWN in weak:
            tier = TIER_UNKNOWN
        else:
            tier = min(weak, key=lambda t: _STRENGTH[t])
    return {**base, "tier": tier, "quantum_vulnerable": _vuln(tier),
            "reason": f"hybrid ({policy}) components {comp_tiers} classified {tier}"}


_TRUE_STRINGS = {"true", "yes", "y", "1"}
_FALSE_STRINGS = {"false", "no", "n", "0"}


def parse_strict_bool(value: Any) -> tuple[bool | None, bool]:
    """Strictly parse a boolean-ish metadata value.

    Returns ``(parsed, well_formed)``. Accepts real bools, integer 0/1, and the
    unambiguous strings true/false/yes/no/y/n/1/0 (case-insensitive, trimmed).
    Anything else (None, other strings, other numbers, containers) returns
    ``(None, False)`` so callers never treat malformed input as True.
    """
    if isinstance(value, bool):
        return value, True
    if isinstance(value, int) and value in (0, 1):
        return bool(value), True
    if isinstance(value, str):
        s = value.strip().lower()
        if s in _TRUE_STRINGS:
            return True, True
        if s in _FALSE_STRINGS:
            return False, True
    return None, False
