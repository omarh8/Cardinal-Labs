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
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_MODBUS_TABLE_RANGES: dict[str, tuple[int, int]] = {
    "coil": (1, 9999),
    "discrete_input": (10001, 19999),
    "input_register": (30001, 39999),
    "holding_register": (40001, 49999),
}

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


def verify_register_map(source: dict[str, Any] | str | bytes | Path) -> dict[str, Any]:
    """Verify a Modbus or DNP3 register-map configuration and return a structured report."""
    data, sha256 = _load_payload(source)
    controller_id = str(data.get("controller_id") or "UNKNOWN-CONTROLLER")
    protocol = str(data.get("protocol") or "modbus").strip().lower()
    registers = data.get("registers") or []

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

    # Track occupied slots to detect overlaps
    # Modbus: (table, address) -> first point name
    modbus_occupied: dict[tuple[str, int], str] = {}
    # DNP3: (group, index) -> first point name
    dnp3_occupied: dict[tuple[int, int], str] = {}

    for idx, reg in enumerate(registers):
        name = str(reg.get("name") or f"point_{idx}")
        dtype = str(reg.get("data_type") or "INT16").strip().upper()
        access = str(reg.get("access") or "RO").strip().upper()
        is_safety = bool(reg.get("safety", False))

        # 1. Writable safety point check
        if is_safety and access in ("RW", "W", "WRITE", "READ_WRITE"):
            issues.append(RegisterIssue(
                code="WRITABLE_SAFETY_POINT",
                severity="FAIL",
                point_name=name,
                message=f"Safety-critical {protocol.upper()} point {name!r} has writable access={access!r} (must be RO)",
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
            elif not isinstance(addr, int):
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
                if table in _MODBUS_READ_ONLY_TABLES and access in ("RW", "W", "WRITE", "READ_WRITE"):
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
            if not isinstance(grp, int) or grp < 0 or not isinstance(pt_idx, int) or pt_idx < 0:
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
        raw_min = reg.get("raw_min")
        raw_max = reg.get("raw_max")
        eng_min = reg.get("eng_min")
        eng_max = reg.get("eng_max")
        safety_min = reg.get("safety_min")
        safety_max = reg.get("safety_max")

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

    verdict = "FAIL" if issues else "PASS"
    return {
        "controller_id": controller_id,
        "protocol": protocol,
        "register_count": len(registers),
        "verdict": verdict,
        "sha256": sha256,
        "issues": [i.to_dict() for i in issues],
    }
