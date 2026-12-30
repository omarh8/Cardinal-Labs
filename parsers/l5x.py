"""Read-only parser for Rockwell Studio 5000 L5X XML controller exports.

Standard-library only. Extracts controller identity, firmware revision,
controller-scoped tag values, safety-tag markers, and a deterministic logic
fingerprint over all Program Routines (RLL rungs and Structured Text lines),
mapping them into Cardinal Verifier's canonical state/baseline schema.
"""
from __future__ import annotations

from pathlib import Path

from .common import (
    ParseError,
    build_canonical_baseline,
    build_canonical_state,
    compute_fingerprint,
    local_name,
    parse_scalar,
    safe_parse_xml,
)


def _extract_l5x(source: str | bytes | Path) -> dict:
    root = safe_parse_xml(source)
    if local_name(root.tag) != "RSLogix5000Content":
        raise ParseError(f"expected RSLogix5000Content root, got {local_name(root.tag)!r}")

    ctrl = None
    for child in root:
        if local_name(child.tag) == "Controller":
            ctrl = child
            break
    if ctrl is None:
        raise ParseError("L5X export is missing a <Controller> element")

    controller_id = ctrl.attrib.get("Name") or root.attrib.get("TargetName") or "L5X-CONTROLLER"
    processor = ctrl.attrib.get("ProcessorType") or "Studio 5000 Controller"
    major = ctrl.attrib.get("MajorRev", "0")
    minor = ctrl.attrib.get("MinorRev", "0")
    firmware = f"{major}.{minor}"
    exported_at = root.attrib.get("ExportDate")

    tags: dict = {}
    safety_tags: list[str] = []
    raw_aliases: dict[str, str] = {}

    def _collect_tags(tags_container, prefix: str = "") -> None:
        for tag_el in tags_container:
            if local_name(tag_el.tag) != "Tag":
                continue
            name = tag_el.attrib.get("Name")
            if not name:
                continue
            full_name = f"{prefix}{name}" if prefix else name
            alias_for = tag_el.attrib.get("AliasFor")
            if alias_for:
                raw_aliases[full_name] = alias_for.strip()
            desc_text = ""
            val = None
            for sub in tag_el:
                sname = local_name(sub.tag)
                if sname == "Description" and sub.text:
                    desc_text = sub.text.strip()
                elif sname == "Data":
                    fmt = sub.attrib.get("Format", "")
                    if fmt == "Decorated" or val is None:
                        for dv in sub.iter():
                            dname = local_name(dv.tag)
                            if dname == "DataValue" and "Value" in dv.attrib:
                                val = parse_scalar(dv.attrib["Value"])
                                break
                            if dname == "DataValueMember" and "Value" in dv.attrib:
                                mname = dv.attrib.get("Name")
                                if mname:
                                    tags[f"{full_name}.{mname}"] = parse_scalar(dv.attrib["Value"])
            if val is not None:
                tags[full_name] = val
            elif "Value" in tag_el.attrib:
                tags[full_name] = parse_scalar(tag_el.attrib["Value"])
            is_safety = (
                tag_el.attrib.get("Safety", "").lower() == "true"
                or tag_el.attrib.get("Class", "").lower() == "safety"
                or "[safety]" in desc_text.lower()
            )
            if is_safety and full_name in tags:
                safety_tags.append(full_name)

    for child in ctrl:
        if local_name(child.tag) == "Tags":
            _collect_tags(child)

    logic_parts: list[str] = []
    for child in ctrl:
        if local_name(child.tag) == "Programs":
            for prog in child:
                if local_name(prog.tag) != "Program":
                    continue
                pname = prog.attrib.get("Name", "")
                for psub in prog:
                    psname = local_name(psub.tag)
                    if psname == "Tags":
                        _collect_tags(psub, prefix=f"{pname}." if pname else "")
                        continue
                    if psname != "Routines":
                        continue
                    for rt in psub:
                        if local_name(rt.tag) != "Routine":
                            continue
                        rname = rt.attrib.get("Name", "")
                        rtype = rt.attrib.get("Type", "")
                        logic_parts.append(f"PROGRAM:{pname}|ROUTINE:{rname}|TYPE:{rtype}")
                        for el in rt.iter():
                            ename = local_name(el.tag)
                            if ename in ("Text", "Line") and el.text:
                                logic_parts.append(f"{ename}:{el.text.strip()}")

    # Reject circular AliasFor chains
    for alias in raw_aliases:
        cur = alias
        seen = {cur}
        while cur in raw_aliases:
            nxt = raw_aliases[cur]
            if nxt in seen:
                raise ParseError(f"circular AliasFor chain involving {alias!r} -> {nxt!r}")
            seen.add(nxt)
            cur = nxt

    if not logic_parts:
        logic_parts.append(f"EMPTY_LOGIC:{controller_id}:{firmware}")

    return {
        "controller_id": controller_id,
        "vendor": f"Rockwell Automation ({processor})",
        "firmware": firmware,
        "tags": tags,
        "safety_tags": sorted(set(safety_tags)) if safety_tags else sorted(tags),
        "logic_fingerprint": compute_fingerprint(logic_parts),
        "exported_at": exported_at,
    }


def parse_l5x_state(
    source: str | bytes | Path,
    *,
    site_id: str = "l5x-import",
    safety_tags: list[str] | None = None,
    change_log: list[dict] | None = None,
) -> dict:
    """Parse an L5X XML file/string into a Cardinal Verifier state export."""
    data = _extract_l5x(source)
    return build_canonical_state(
        controller_id=data["controller_id"],
        site_id=site_id,
        vendor=data["vendor"],
        label=f"L5X export ({data['controller_id']})",
        logic_fingerprint=data["logic_fingerprint"],
        firmware=data["firmware"],
        tags=data["tags"],
        safety_relevant_tags=safety_tags if safety_tags is not None else data["safety_tags"],
        exported_at=data["exported_at"],
        change_log=change_log,
    )


def parse_l5x_baseline(
    source: str | bytes | Path,
    *,
    site_id: str = "l5x-import",
    baseline_id: str = "L5X-BASELINE",
    safety_tags: list[str] | None = None,
) -> dict:
    """Parse an L5X XML file/string into a Cardinal Verifier golden baseline."""
    data = _extract_l5x(source)
    return build_canonical_baseline(
        controller_id=data["controller_id"],
        site_id=site_id,
        plant=f"L5X Reference Export ({data['controller_id']})",
        logic_fingerprint=data["logic_fingerprint"],
        firmware=data["firmware"],
        tags=data["tags"],
        safety_relevant_tags=safety_tags if safety_tags is not None else data["safety_tags"],
        baseline_id=baseline_id,
    )
