"""Shared helpers for read-only industrial export format parsers.

Defense-only, read-only, standard-library only. All XML parsing rejects
DOCTYPE and ENTITY declarations before parsing to prevent XXE and entity
expansion attacks.
"""
from __future__ import annotations

import hashlib
import re
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from crypto_policy import DEFAULT_PQC_TARGET_SCHEMES

MAX_XML_BYTES = 20 * 1024 * 1024  # 20 MiB safety cap

# Signing metadata is not present in L5X, PLCopen XML or SCADA CSV exports.
# Imports therefore record the scheme as unknown with explicit provenance
# instead of fabricating an observed classical algorithm.
UNKNOWN_FW_SIGNING = "unknown"
PROV_OBSERVED = "observed"
PROV_DEFAULT_UNKNOWN = "default_unknown"
_UNSET: Any = object()


def _signing_defaults(fw_signing: Any, provenance: str | None) -> tuple[Any, str]:
    if fw_signing is _UNSET or fw_signing is None or (
        isinstance(fw_signing, str) and fw_signing.strip().lower() in ("", "unknown")
    ):
        return UNKNOWN_FW_SIGNING, PROV_DEFAULT_UNKNOWN
    if provenance in (PROV_OBSERVED, PROV_DEFAULT_UNKNOWN):
        return fw_signing, provenance
    return fw_signing, PROV_OBSERVED


_FORBIDDEN_XML = re.compile(rb"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)


class ParseError(ValueError):
    """Raised when an industrial export file is malformed or unsafe to parse."""


def safe_parse_xml(source: str | bytes | Path) -> ET.Element:
    """Parse XML from a path, str, or bytes while rejecting DOCTYPE/ENTITY."""
    if isinstance(source, Path):
        raw = source.read_bytes()
    elif isinstance(source, str):
        raw = source.encode("utf-8")
    elif isinstance(source, bytes):
        raw = source
    else:
        raise ParseError(f"unsupported XML input type: {type(source).__name__}")
    if len(raw) > MAX_XML_BYTES:
        raise ParseError(f"XML input exceeds {MAX_XML_BYTES} bytes")
    if _FORBIDDEN_XML.search(raw):
        raise ParseError("XML containing DOCTYPE or ENTITY declarations is rejected")
    try:
        return ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ParseError(f"malformed XML: {exc}") from None


def local_name(tag: str) -> str:
    """Strip XML namespace prefix '{uri}local' -> 'local'."""
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def compute_fingerprint(parts: list[str]) -> str:
    """Deterministic 8-hex-char uppercase SHA-256 prefix for logic/config fingerprinting."""
    h = hashlib.sha256()
    for part in parts:
        h.update(part.encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()[:8].upper()


_BASED_INT_RE = re.compile(r"^([+-]?)(2|8|10|16)#([0-9A-Fa-f_]+)$")


def parse_based_int(raw: str) -> int | None:
    """Parse an IEC 61131-3 / Rockwell based integer literal (2#, 8#, 10#, 16#).

    Supports optional leading sign and underscore digit separators (e.g.
    8#00_000_002_322, 2#0000_0001, 16#FFFF_FFFF). Returns None if
    the input is not a valid based integer literal.
    """
    s = raw.strip()
    m = _BASED_INT_RE.match(s)
    if not m:
        return None
    sign, base_s, digits_raw = m.groups()
    digits = digits_raw.replace("_", "")
    if not digits:
        return None
    try:
        val = int(digits, int(base_s))
    except ValueError:
        return None
    return -val if sign == "-" else val



_ROCKWELL_ESC = {
    "$": 0x24, "'": 0x27, "L": 0x0A, "l": 0x0A,
    "N": 0x0A, "n": 0x0A, "P": 0x0C, "p": 0x0C,
    "R": 0x0D, "r": 0x0D, "T": 0x09, "t": 0x09,
}


def parse_rockwell_ascii_int(raw: str) -> int | None:
    """Parse a Rockwell ASCII-radix integer literal (e.g. "'$00$00$00$00'", "'ABCD'") into an int."""
    s = raw.strip()
    if len(s) < 3 or not (s.startswith("'") and s.endswith("'")):
        return None
    body = s[1:-1]
    out: list[int] = []
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if ch == "$":
            if i + 1 >= n:
                return None
            nxt = body[i + 1]
            if nxt in _ROCKWELL_ESC:
                out.append(_ROCKWELL_ESC[nxt])
                i += 2
            elif i + 2 < n:
                try:
                    out.append(int(body[i + 1 : i + 3], 16))
                except ValueError:
                    return None
                i += 3
            else:
                return None
        else:
            code = ord(ch)
            if code > 0xFF:
                return None
            out.append(code)
            i += 1
    if not (1 <= len(out) <= 8):
        return None
    val = 0
    for b in out:
        val = (val << 8) | b
    return val

def parse_scalar(raw: str | int | float | bool):
    """Parse a scalar tag value into int, float, or str (keeping booleans as 1/0 if numeric)."""
    if isinstance(raw, bool):
        return int(raw)
    if isinstance(raw, (int, float)):
        return raw
    s = str(raw).strip()
    low = s.lower()
    if low == "true":
        return 1
    if low == "false":
        return 0
    based = parse_based_int(s)
    if based is not None:
        return based
    try:
        if "." not in s and "e" not in low:
            return int(s)
        val = float(s)
        return int(val) if val.is_integer() and "." not in s else val
    except ValueError:
        return s


def build_canonical_baseline(
    *,
    controller_id: str,
    site_id: str,
    plant: str,
    logic_fingerprint: str,
    firmware: str,
    tags: dict,
    safety_relevant_tags: list[str] | None = None,
    baseline_id: str = "BASELINE-EXPORT",
    fw_signing: Any = _UNSET,
    update_path_accepts_pqc: bool = False,
    fw_signing_provenance: str | None = None,
) -> dict:
    """Build a Cardinal Verifier golden baseline dict from parsed export fields."""
    safety = list(safety_relevant_tags) if safety_relevant_tags is not None else sorted(tags)
    fw_signing, signing_prov = _signing_defaults(fw_signing, fw_signing_provenance)
    return {
        "plant": plant,
        "site_id": site_id,
        "controller_id": controller_id,
        "baseline_id": baseline_id,
        "baseline_version": "1.0",
        "logic_fingerprint": logic_fingerprint,
        "firmware": firmware,
        "fw_signing": fw_signing,
        "fw_signing_provenance": signing_prov,
        "update_path_accepts_pqc": update_path_accepts_pqc,
        "update_path_provenance": PROV_DEFAULT_UNKNOWN,
        "pqc_target_schemes": list(DEFAULT_PQC_TARGET_SCHEMES),
        "safety_relevant_tags": safety,
        "tags": dict(tags),
    }


def build_canonical_state(
    *,
    controller_id: str,
    site_id: str,
    vendor: str,
    label: str,
    logic_fingerprint: str,
    firmware: str,
    tags: dict,
    safety_relevant_tags: list[str] | None = None,
    exported_at: str | None = None,
    hmi_ip: str = "10.10.20.5",
    plc_ip: str = "10.10.30.10",
    modbus_write_allow: list[str] | None = None,
    fw_signing: Any = _UNSET,
    update_path_accepts_pqc: bool = False,
    change_log: list[dict] | None = None,
) -> dict:
    """Build a Cardinal Verifier controller state export dict from parsed fields."""
    safety = list(safety_relevant_tags) if safety_relevant_tags is not None else sorted(tags)
    fw_signing, signing_prov = _signing_defaults(fw_signing, None)
    state = {
        "label": label,
        "simulated": True,
        "site_id": site_id,
        "controller_id": controller_id,
        "vendor": vendor,
        "network": {
            "hmi_ip": hmi_ip,
            "plc_ip": plc_ip,
            "modbus_write_allow": list(modbus_write_allow) if modbus_write_allow is not None else [f"{hmi_ip}/32"],
        },
        "dpi_proxy": {
            "enabled": True,
            "block_write_fcs": [5, 6, 15, 16],
            "protected_tags": safety,
            "exempt_sources": [hmi_ip],
        },
        "integrity_monitor": {
            "enabled": True,
            "poll_seconds": 30,
            "alert_channel": "SCADA + syslog",
        },
        "plc_live": {
            "logic_fingerprint": logic_fingerprint,
            "logic_crc": logic_fingerprint,
            "firmware": firmware,
            "fw_signing": fw_signing,
            "fw_signing_provenance": signing_prov,
            "update_path_accepts_pqc": update_path_accepts_pqc,
            "update_path_provenance": PROV_DEFAULT_UNKNOWN,
            "tags": dict(tags),
        },
        "change_log": list(change_log) if change_log is not None else [],
    }
    if exported_at:
        state["exported_at"] = exported_at
    return state
