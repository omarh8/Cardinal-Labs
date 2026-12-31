"""Deterministic, read-only Modbus & DNP3 register-map configuration verifier.

Checks industrial PLC/RTU register maps (JSON or dict) for four high-impact
OT/ICS misconfiguration classes:
  1. REGISTER_OVERLAP       — overlapping Modbus register spans (including 32/64-bit
                              multi-register types) or duplicate DNP3 (group, index) points.
  2. WRITABLE_SAFETY_POINT  — safety-critical coils/registers/points exposed as RW/W
                              instead of read-only (RO).
  3. SCALING_OUT_OF_BOUNDS  — invalid raw/engineering ranges or engineering-unit scaling
                              that exceeds declared safety_min / safety_max limits.
  4. INVALID_ADDRESS_RANGE  — Modbus address outside its table range or negative DNP3
                              group/index.

Defense-only, read-only, deterministic. Zero network I/O.
"""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

_MODBUS_TABLE_RANGES: dict[str, tuple[int, int]] = {
    "coil": (1, 9999),
    "discrete_input": (10001, 19999),
    "input_register": (30001, 39999),
    "holding_register": (40001, 49999),
}

_WRITABLE_ACCESS = {"RW", "W", "WO", "WRITE", "WRITE_ONLY", "READ_WRITE"}
_READ_ONLY_ACCESS = {"RO"}
_SCALING_FIELDS = ("raw_min", "raw_max", "eng_min", "eng_max", "safety_min", "safety_max")

_MODBUS_READ_ONLY_TABLES = {"discrete_input", "input_register"}

_TYPE_WIDTH_REGISTERS: dict[str, int] = {
    "BOOL": 1,
    "BIT": 1,
    "INT16": 1,
    "UINT16": 1,
    "INT": 1,
    "WORD": 1,
    "INT32": 2,
    "UINT32": 2,
    "DINT": 2,
    "DWORD": 2,
    "FLOAT32": 2,
    "REAL": 2,
    "INT64": 4,
    "UINT64": 4,
    "LINT": 4,
    "FLOAT64": 4,
    "LREAL": 4,
}


@dataclass(frozen=True)
class RegisterIssue:
    code: str
    severity: str
    point_name: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "point_name": self.point_name,
            "message": self.message,
        }


def _load_payload(source: dict[str, Any] | str | bytes | Path) -> tuple[dict[str, Any], str]:
    if isinstance(source, dict):
        canonical = json.dumps(source, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return source, hashlib.sha256(canonical).hexdigest()
    if isinstance(source, Path):
        raw = source.read_bytes()
        return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()
    if isinstance(source, bytes):
        return json.loads(source.decode("utf-8")), hashlib.sha256(source).hexdigest()
    raw = source.encode("utf-8")
    return json.loads(source), hashlib.sha256(raw).hexdigest()


def _finite_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _invalid_map(controller_id: str, protocol: str, sha256: str, message: str) -> dict[str, Any]:
    return {
        "controller_id": controller_id,
        "protocol": protocol,
        "register_count": 0,
        "verdict": "FAIL",
        "sha256": sha256,
        "issues": [RegisterIssue(
            code="INVALID_REGISTER_MAP",
            severity="FAIL",
            point_name=controller_id,
            message=message,
        ).to_dict()],
    }


def _extract_plc_safety_tags(
    plc_program: Any | None = None,
    plc_safety_tags: Iterable[str] | None = None,
) -> dict[str, str]:
    """Build case-insensitive map of PLC [SAFETY]-tagged variable & alias names."""
    tags: dict[str, str] = {}
    if plc_safety_tags:
        for t in plc_safety_tags:
            s = str(t).strip()
            if s:
                tags[s.lower()] = s
    if plc_safety_tags:
        for t in list(tags.values()):
            parts = t.split(".")
            for i in range(1, len(parts)):
                parent = ".".join(parts[:i])
                tags.setdefault(parent.lower(), parent)
    if plc_program is not None:
        prog = plc_program
        if isinstance(prog, (Path, str, bytes)):
            from bmc.ir import compile_plc
            prog = compile_plc(prog)
        safety_targets: set[str] = set()
        for vname, decl in getattr(prog, "variables", {}).items():
            if getattr(decl, "is_safety", False):
                tags[vname.lower()] = vname
                safety_targets.add(vname)
        # A writable mapping of an enclosing structure also exposes its safety members.
        parents: dict[str, str] = {}
        for vname in sorted(safety_targets):
            parts = vname.split(".")
            for i in range(1, len(parts)):
                parent = ".".join(parts[:i])
                parents.setdefault(parent.lower(), parent)

        aliases = getattr(prog, "aliases", {})

        def canonical(name: str) -> str:
            cur = name
            seen: set[str] = set()
            while cur not in seen:
                seen.add(cur)
                if cur in aliases:
                    cur = aliases[cur]
                    continue
                parts = cur.split(".")
                for i in range(len(parts) - 1, 0, -1):
                    prefix = ".".join(parts[:i])
                    if prefix in aliases:
                        cur = aliases[prefix] + cur[len(prefix):]
                        break
                else:
                    break
            return cur

        for parent_lower, parent in parents.items():
            tags.setdefault(parent_lower, parent)

        for alias_name in aliases:
            target = canonical(alias_name)
            if target in safety_targets:
                tags[alias_name.lower()] = f"{alias_name} -> {target}"
            elif target.lower() in parents:
                tags.setdefault(alias_name.lower(), f"{alias_name} -> {target}")
            for vname in sorted(safety_targets):
                if vname.startswith(target + "."):
                    parts = vname[len(target) + 1:].split(".")
                    for i in range(1, len(parts) + 1):
                        suffix = ".".join(parts[:i])
                        member_alias = f"{alias_name}.{suffix}"
                        tags.setdefault(
                            member_alias.lower(),
                            f"{member_alias} -> {target}.{suffix}",
                        )
    return tags


def verify_register_map(
    source: dict[str, Any] | str | bytes | Path,
    *,
    plc_program: Any | None = None,
    plc_safety_tags: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Verify a Modbus or DNP3 register-map configuration and return a structured report.

    When plc_program or plc_safety_tags is supplied, also enforces cross-artifact
    safety-point consistency: any register mapped to a PLC [SAFETY]-tagged variable
    (or an L5X alias of one) must be strictly read-only (RO).
    """
    safety_lookup = _extract_plc_safety_tags(plc_program, plc_safety_tags)
    data, sha256 = _load_payload(source)
    if not isinstance(data, dict):
        return _invalid_map("UNKNOWN-CONTROLLER", "unknown", sha256, "Register map must be a JSON object")
    controller_id = str(data.get("controller_id") or "UNKNOWN-CONTROLLER")
    protocol = str(data.get("protocol") or "modbus").strip().lower()
    registers = data.get("registers")
    if registers is None:
        registers = []

    issues: list[RegisterIssue] = []

    if protocol not in ("modbus", "dnp3"):
        issues.append(RegisterIssue(
            code="UNSUPPORTED_PROTOCOL",
            severity="FAIL",
            point_name=controller_id,
            message=f"Unsupported register-map protocol: {protocol!r}",
        ))
        return {
            "controller_id": controller_id,
            "protocol": protocol,
            "register_count": len(registers),
            "verdict": "FAIL",
            "sha256": sha256,
            "issues": [i.to_dict() for i in issues],
        }

    if not isinstance(registers, list) or not registers:
        return _invalid_map(controller_id, protocol, sha256,
                            "Register map must contain a non-empty 'registers' list")

    # Track occupied slots to detect overlaps
    # Modbus: (table, address) -> first point name
    modbus_occupied: dict[tuple[str, int], str] = {}
    # DNP3: (group, index) -> first point name
    dnp3_occupied: dict[tuple[int, int], str] = {}

    for idx, reg in enumerate(registers):
        if not isinstance(reg, dict):
            issues.append(RegisterIssue(
                code="INVALID_REGISTER_ENTRY",
                severity="FAIL",
                point_name=f"point_{idx}",
                message=f"Register entry {idx} must be a JSON object",
            ))
            continue
        name = str(reg.get("name") or f"point_{idx}")
        raw_dtype = reg.get("data_type", "INT16")
        raw_access = reg.get("access", "RO")
        dtype = raw_dtype.strip().upper() if isinstance(raw_dtype, str) else str(raw_dtype)
        access = raw_access.strip().upper() if isinstance(raw_access, str) else str(raw_access)
        safety_value = reg.get("safety", False)
        is_safety = safety_value is True

        if not isinstance(raw_access, str) or access not in _WRITABLE_ACCESS | _READ_ONLY_ACCESS:
            issues.append(RegisterIssue(
                code="INVALID_ACCESS_MODE",
                severity="FAIL",
                point_name=name,
                message=f"Unknown access mode {raw_access!r} on point {name!r}",
            ))
        if not isinstance(safety_value, bool):
            issues.append(RegisterIssue(
                code="INVALID_SAFETY_FLAG",
                severity="FAIL",
                point_name=name,
                message=f"Safety flag on point {name!r} must be a boolean, got {safety_value!r}",
            ))
        if protocol == "modbus" and (not isinstance(raw_dtype, str) or dtype not in _TYPE_WIDTH_REGISTERS):
            issues.append(RegisterIssue(
                code="UNSUPPORTED_DATA_TYPE",
                severity="FAIL",
                point_name=name,
                message=f"Unsupported Modbus data type {raw_dtype!r} on point {name!r}",
            ))

        # 1. Writable safety point check
        if is_safety and access in _WRITABLE_ACCESS:
            issues.append(RegisterIssue(
                code="WRITABLE_SAFETY_POINT",
                severity="FAIL",
                point_name=name,
                message=f"Safety-critical {protocol.upper()} point {name!r} has writable access={access!r} (must be RO)",
            ))

        # 1b. Cross-artifact PLC [SAFETY] tag <-> register-map consistency check
        if safety_lookup:
            candidates = [
                reg.get("plc_tag"),
                reg.get("tag"),
                reg.get("name"),
            ]
            matched_tag: str | None = None
            for cand in candidates:
                if isinstance(cand, str):
                    key = cand.strip().lower()
                    if key in safety_lookup:
                        matched_tag = safety_lookup[key]
                        break
                    # A writable numeric bit selector also exposes its parent tag.
                    parent, dot, bit = key.rpartition(".")
                    if dot and bit.isascii() and bit.isdigit() and parent in safety_lookup:
                        matched_tag = f"{safety_lookup[parent]} (bit {bit})"
                        break
            if matched_tag is not None and access not in _READ_ONLY_ACCESS:
                issues.append(RegisterIssue(
                    code="CROSS_ARTIFACT_SAFETY_WRITE",
                    severity="FAIL",
                    point_name=name,
                    message=(
                        f"Cross-artifact safety violation: {protocol.upper()} point {name!r} maps to "
                        f"PLC [SAFETY] tag {matched_tag!r} with non-RO access={raw_access!r} (must be RO)"
                    ),
                ))

        # 2. Protocol-specific address range & overlap checks
        if protocol == "modbus":
            table = str(reg.get("table") or "holding_register").strip().lower()
            addr = reg.get("address")
            if table not in _MODBUS_TABLE_RANGES:
                issues.append(RegisterIssue(
                    code="INVALID_ADDRESS_RANGE",
                    severity="FAIL",
                    point_name=name,
                    message=f"Unknown Modbus table {table!r} on point {name!r}",
                ))
            elif not isinstance(addr, int) or isinstance(addr, bool):
                issues.append(RegisterIssue(
                    code="INVALID_ADDRESS_RANGE",
                    severity="FAIL",
                    point_name=name,
                    message=f"Non-integer Modbus address {addr!r} on point {name!r}",
                ))
            else:
                lo, hi = _MODBUS_TABLE_RANGES[table]
                width = 1 if table in ("coil", "discrete_input") else _TYPE_WIDTH_REGISTERS.get(dtype, 1)
                end_addr = addr + width - 1
                if addr < lo or end_addr > hi:
                    issues.append(RegisterIssue(
                        code="INVALID_ADDRESS_RANGE",
                        severity="FAIL",
                        point_name=name,
                        message=(
                            f"Modbus {table} {name!r} span [{addr}..{end_addr}] "
                            f"outside valid range [{lo}..{hi}]"
                        ),
                    ))
                if table in _MODBUS_READ_ONLY_TABLES and access in _WRITABLE_ACCESS:
                    issues.append(RegisterIssue(
                        code="INVALID_ACCESS_MODE",
                        severity="FAIL",
                        point_name=name,
                        message=f"Read-only Modbus table {table!r} point {name!r} declared with access={access!r}",
                    ))
                for slot in range(addr, end_addr + 1):
                    key = (table, slot)
                    if key in modbus_occupied:
                        issues.append(RegisterIssue(
                            code="REGISTER_OVERLAP",
                            severity="FAIL",
                            point_name=name,
                            message=(
                                f"Modbus {table} address {slot} on {name!r} ({dtype}) "
                                f"overlaps with {modbus_occupied[key]!r}"
                            ),
                        ))
                    else:
                        modbus_occupied[key] = name
        else:
            # DNP3
            grp = reg.get("group")
            pt_idx = reg.get("index")
            if not isinstance(grp, int) or isinstance(grp, bool) or grp < 0 or not isinstance(pt_idx, int) or isinstance(pt_idx, bool) or pt_idx < 0:
                issues.append(RegisterIssue(
                    code="INVALID_ADDRESS_RANGE",
                    severity="FAIL",
                    point_name=name,
                    message=f"Invalid DNP3 group={grp!r} / index={pt_idx!r} on point {name!r}",
                ))
            else:
                key = (grp, pt_idx)
                if key in dnp3_occupied:
                    issues.append(RegisterIssue(
                        code="REGISTER_OVERLAP",
                        severity="FAIL",
                        point_name=name,
                        message=(
                            f"DNP3 Group {grp} Index {pt_idx} on {name!r} "
                            f"collides with {dnp3_occupied[key]!r}"
                        ),
                    ))
                else:
                    dnp3_occupied[key] = name

        # 3. Analog engineering-unit scaling & safety envelope checks
        scaling: dict[str, Any] = {}
        for field in _SCALING_FIELDS:
            value = reg.get(field)
            if value is not None and not _finite_number(value):
                issues.append(RegisterIssue(
                    code="SCALING_OUT_OF_BOUNDS",
                    severity="FAIL",
                    point_name=name,
                    message=f"Invalid scaling on {name!r}: {field} must be a finite number, got {value!r}",
                ))
                value = None
            scaling[field] = value
        raw_min = scaling["raw_min"]
        raw_max = scaling["raw_max"]
        eng_min = scaling["eng_min"]
        eng_max = scaling["eng_max"]
        safety_min = scaling["safety_min"]
        safety_max = scaling["safety_max"]

        if raw_min is not None and raw_max is not None and raw_min >= raw_max:
            issues.append(RegisterIssue(
                code="SCALING_OUT_OF_BOUNDS",
                severity="FAIL",
                point_name=name,
                message=f"Invalid raw scaling on {name!r}: raw_min ({raw_min}) >= raw_max ({raw_max})",
            ))
        if eng_min is not None and eng_max is not None and eng_min >= eng_max:
            issues.append(RegisterIssue(
                code="SCALING_OUT_OF_BOUNDS",
                severity="FAIL",
                point_name=name,
                message=f"Invalid engineering scaling on {name!r}: eng_min ({eng_min}) >= eng_max ({eng_max})",
            ))
        if eng_min is not None and safety_min is not None and eng_min < safety_min:
            issues.append(RegisterIssue(
                code="SCALING_OUT_OF_BOUNDS",
                severity="FAIL",
                point_name=name,
                message=f"Engineering floor eng_min={eng_min} < safety_min={safety_min} on {name!r}",
            ))
        if eng_max is not None and safety_max is not None and eng_max > safety_max:
            issues.append(RegisterIssue(
                code="SCALING_OUT_OF_BOUNDS",
                severity="FAIL",
                point_name=name,
                message=f"Engineering ceiling eng_max={eng_max} > safety_max={safety_max} on {name!r}",
            ))

        if safety_min is not None and safety_max is not None and safety_min > safety_max:
            issues.append(RegisterIssue(
                code="SCALING_OUT_OF_BOUNDS",
                severity="FAIL",
                point_name=name,
                message=f"Invalid safety limits on {name!r}: safety_min ({safety_min}) > safety_max ({safety_max})",
            ))

    verdict = "FAIL" if issues else "PASS"
    return {
        "controller_id": controller_id,
        "protocol": protocol,
        "register_count": len(registers),
        "verdict": verdict,
        "sha256": sha256,
        "cross_artifact_safety_tags_checked": len(safety_lookup),
        "issues": [i.to_dict() for i in issues],
    }
