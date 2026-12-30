"""Read-only parser for PLCopen XML (IEC 61131-10) project exports.

Standard-library only. Supports namespaced (e.g. http://www.plcopen.org/xml/tc6_0201)
and un-namespaced PLCopen XML documents. Extracts project/product metadata,
global variables (initial values), safety-tag markers, and a deterministic
logic fingerprint over all Program Organization Units (POUs).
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


def _extract_plcopen(source: str | bytes | Path) -> dict:
    root = safe_parse_xml(source)
    if local_name(root.tag) != "project":
        raise ParseError(f"expected PLCopen <project> root, got {local_name(root.tag)!r}")

    company = "PLCopen IEC 61131-10"
    product = "IEC 61131-3 Controller"
    firmware = "0.0"
    controller_id = "PLCOPEN-CONTROLLER"
    exported_at = None

    for child in root:
        cname = local_name(child.tag)
        if cname == "fileHeader":
            company = child.attrib.get("companyName", company)
            product = child.attrib.get("productName", product)
            firmware = child.attrib.get("productVersion", firmware)
            exported_at = child.attrib.get("creationDateTime", exported_at)
        elif cname == "contentHeader":
            controller_id = child.attrib.get("name", controller_id)
            exported_at = child.attrib.get("modificationDateTime", exported_at)

    tags: dict = {}
    safety_tags: list[str] = []
    logic_parts: list[str] = []

    for el in root.iter():
        ename = local_name(el.tag)
        if ename == "pou":
            pname = el.attrib.get("name", "")
            ptype = el.attrib.get("pouType", "")
            logic_parts.append(f"POU:{pname}|TYPE:{ptype}")
            for sub in el.iter():
                sname = local_name(sub.tag)
                if sname in ("localVars", "inputVars", "outputVars"):
                    for var in sub:
                        if local_name(var.tag) != "variable":
                            continue
                        vname = var.attrib.get("name")
                        if not vname:
                            continue
                        doc_text = ""
                        val = None
                        for vsub in var.iter():
                            vsname = local_name(vsub.tag)
                            if vsname == "simpleValue" and "value" in vsub.attrib:
                                val = parse_scalar(vsub.attrib["value"])
                            elif vsname == "documentation":
                                doc_text = "".join(vsub.itertext()).strip()
                        if val is not None:
                            key = f"{pname}.{vname}" if pname else vname
                            tags[key] = val
                            if "[safety]" in doc_text.lower() or var.attrib.get("safety", "").lower() == "true":
                                safety_tags.append(key)
                elif sname == "xhtml":
                    txt = "".join(sub.itertext()).strip()
                    if txt:
                        logic_parts.append(f"BODY:{txt}")
                elif sname == "expression":
                    txt = "".join(sub.itertext()).strip()
                    if txt:
                        logic_parts.append(f"EXPR:{txt}")
        elif ename == "globalVars":
            for var in el:
                if local_name(var.tag) != "variable":
                    continue
                vname = var.attrib.get("name")
                if not vname:
                    continue
                doc_text = ""
                val = None
                for sub in var.iter():
                    sname = local_name(sub.tag)
                    if sname == "simpleValue" and "value" in sub.attrib:
                        val = parse_scalar(sub.attrib["value"])
                    elif sname == "documentation":
                        doc_text = "".join(sub.itertext()).strip()
                if val is not None:
                    tags[vname] = val
                    if "[safety]" in doc_text.lower() or var.attrib.get("safety", "").lower() == "true":
                        safety_tags.append(vname)

    if not logic_parts:
        logic_parts.append(f"EMPTY_POUS:{controller_id}:{firmware}")

    return {
        "controller_id": controller_id,
        "vendor": f"{company} ({product})",
        "firmware": firmware,
        "tags": tags,
        "safety_tags": sorted(set(safety_tags)) if safety_tags else sorted(tags),
        "logic_fingerprint": compute_fingerprint(logic_parts),
        "exported_at": exported_at,
    }


def parse_plcopen_state(
    source: str | bytes | Path,
    *,
    site_id: str = "plcopen-import",
    safety_tags: list[str] | None = None,
    change_log: list[dict] | None = None,
) -> dict:
    """Parse a PLCopen XML file/string into a Cardinal Verifier state export."""
    data = _extract_plcopen(source)
    return build_canonical_state(
        controller_id=data["controller_id"],
        site_id=site_id,
        vendor=data["vendor"],
        label=f"PLCopen XML export ({data['controller_id']})",
        logic_fingerprint=data["logic_fingerprint"],
        firmware=data["firmware"],
        tags=data["tags"],
        safety_relevant_tags=safety_tags if safety_tags is not None else data["safety_tags"],
        exported_at=data["exported_at"],
        change_log=change_log,
    )


def parse_plcopen_baseline(
    source: str | bytes | Path,
    *,
    site_id: str = "plcopen-import",
    baseline_id: str = "PLCOPEN-BASELINE",
    safety_tags: list[str] | None = None,
) -> dict:
    """Parse a PLCopen XML file/string into a Cardinal Verifier golden baseline."""
    data = _extract_plcopen(source)
    return build_canonical_baseline(
        controller_id=data["controller_id"],
        site_id=site_id,
        plant=f"PLCopen Reference Export ({data['controller_id']})",
        logic_fingerprint=data["logic_fingerprint"],
        firmware=data["firmware"],
        tags=data["tags"],
        safety_relevant_tags=safety_tags if safety_tags is not None else data["safety_tags"],
        baseline_id=baseline_id,
    )
