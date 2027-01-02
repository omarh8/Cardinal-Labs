"""Detect exported PLC logic that the C5 front-end cannot fully represent."""
from __future__ import annotations

from typing import Any
from parsers.common import local_name
from .ast_nodes import AoiCallStmt, IfStmt, JsrStmt, PLCProgram, Stmt

_L5X_METADATA = {"Description", "Revision", "Revisions", "RevisionNote", "AdditionalHelpText",
                 "LocalHelpText", "EngineeringUnits", "Min", "Max", "State0", "State1"}


def _routine_issues(routine: Any, label: str) -> list[str]:
    issues: list[str] = []
    rtype = routine.attrib.get("Type", "RLL").upper()
    if rtype not in ("ST", "RLL"):
        return [f"{label}: unsupported L5X routine type {rtype!r}"]
    expected = "STContent" if rtype == "ST" else "RLLContent"
    contents = []
    if routine.attrib.get("Use", "").lower() == "reference":
        issues.append(f"{label}: referenced routine body is missing")
    for child in routine:
        name = local_name(child.tag)
        if name == expected:
            contents.append(child)
        elif name not in _L5X_METADATA:
            issues.append(f"{label}: unsupported or mismatched {name!r} in {rtype} routine")
    if len(contents) > 1:
        issues.append(f"{label}: multiple logic contents are ambiguous")
    for content in contents:
        for el in content.iter():
            if "OnlineEditType" in el.attrib:
                issues.append(f"{label}: online edit content is not modeled")
            name = local_name(el.tag)
            if rtype == "RLL":
                if name == "Rung" and el.attrib.get("Type", "N") != "N":
                    issues.append(f"{label}: unsupported ladder rung type {el.attrib.get('Type')!r}")
                if el is content:
                    allowed = {"Rung"}
                elif name == "Rung":
                    allowed = {"Text", "Comment"}
                else:
                    continue
                for child in el:
                    if local_name(child.tag) not in allowed:
                        issues.append(f"{label}: unsupported ladder element {local_name(child.tag)!r}")
            else:
                if el is content:
                    for child in el:
                        if local_name(child.tag) != "Line":
                            issues.append(f"{label}: unsupported structured text element {local_name(child.tag)!r}")
                        elif len(child):
                            issues.append(f"{label}: nested structured text line content is not modeled")
                    if len(content) and content.text and content.text.strip():
                        issues.append(f"{label}: structured text outside exported lines is not modeled")
                    for child in content:
                        if child.tail and child.tail.strip():
                            issues.append(f"{label}: structured text between exported lines is not modeled")
    return issues


def l5x_coverage_issues(root: Any) -> tuple[str, ...]:
    issues: list[str] = []
    controllers = [c for c in root if local_name(c.tag) == "Controller"]
    if len(controllers) > 1:
        issues.append("L5X export contains multiple controllers; only one is compiled")
    controller = controllers[0] if controllers else None
    if controller is None:
        return tuple(issues)
    for el in controller.iter():
        name = local_name(el.tag)
        if name.startswith("Encoded"):
            issues.append(f"L5X {name}: protected or encoded content is not modeled")
    for child in controller:
        cname = local_name(child.tag)
        if cname == "Programs":
            for prog in child:
                pname = prog.attrib.get("Name", "<unnamed>")
                if local_name(prog.tag) != "Program":
                    issues.append(f"L5X program {pname!r}: unsupported element {local_name(prog.tag)!r}")
                    continue
                ptype = prog.attrib.get("Type", "Normal").lower()
                if ptype not in ("normal", "safety", ""):
                    issues.append(f"L5X program {pname!r}: unsupported program type {prog.attrib.get('Type')!r}")
                seen: set[str] = set()
                routines: dict[str, Any] = {}
                for sub in prog:
                    if local_name(sub.tag) != "Routines":
                        continue
                    for idx, routine in enumerate(sub):
                        rn = routine.attrib.get("Name") or f"__Routine_{idx}"
                        if local_name(routine.tag) != "Routine":
                            issues.append(f"L5X program {pname!r}: unsupported routine element {local_name(routine.tag)!r}")
                            continue
                        if rn.casefold() in seen:
                            issues.append(f"L5X program {pname!r}: duplicate routine {rn!r}")
                        seen.add(rn.casefold())
                        routines[rn] = routine
                        issues.extend(_routine_issues(routine, f"L5X routine {pname}.{rn}"))
                main = prog.attrib.get("MainRoutineName")
                if main is not None and main not in routines:
                    issues.append(f"L5X program {pname!r}: main routine {main!r} is missing")
                fault = prog.attrib.get("FaultRoutineName")
                if fault:
                    issues.append(f"L5X program {pname!r}: fault routine {fault!r} is not modeled")
        elif cname == "Tasks":
            for task in child:
                if local_name(task.tag) == "Task":
                    fault = task.attrib.get("FaultRoutineName")
                    if fault:
                        issues.append(f"L5X task: fault routine {fault!r} is not modeled")
    fault = controller.attrib.get("FaultRoutineName") or controller.attrib.get("PowerLossProgram")
    if fault:
        issues.append(f"L5X controller handler {fault!r} is not modeled")
    return tuple(dict.fromkeys(issues))


def l5x_aoi_issues(root: Any, statements: Any, aoi_defs: Any) -> tuple[str, ...]:
    """Inspect invoked AOIs, including nested invocations, before inlining."""
    definitions: dict[str, Any] = {}
    controller = next((c for c in root if local_name(c.tag) == "Controller"), None)
    if controller is None:
        return ()
    for child in controller:
        if local_name(child.tag) == "AddOnInstructionDefinitions":
            for aoi in child:
                if local_name(aoi.tag) == "AddOnInstructionDefinition" and aoi.attrib.get("Name"):
                    definitions[aoi.attrib["Name"].upper()] = aoi

    issues: list[str] = []
    visited: set[str] = set()

    def calls(stmts: Any) -> list[str]:
        out: list[str] = []
        for s in stmts:
            if isinstance(s, AoiCallStmt):
                out.append(s.aoi_name.upper())
            elif isinstance(s, IfStmt):
                for _, body in s.branches:
                    out.extend(calls(body))
                out.extend(calls(s.else_body))
        return out

    pending = calls(statements)
    while pending:
        key = pending.pop()
        if key in visited:
            continue
        visited.add(key)
        aoi = definitions.get(key)
        if aoi is None:
            continue  # Existing compiler reports unresolved AOIs.
        routines = [
            r
            for sub in aoi if local_name(sub.tag) == "Routines"
            for r in sub if local_name(r.tag) == "Routine"
        ]
        chosen = None
        for r in routines:
            if chosen is None or r.attrib.get("Name", "").lower() == "logic":
                chosen = r
        if chosen is None:
            issues.append(f"L5X AOI {key!r}: no logic routine exported")
            continue
        for r in routines:
            label = f"L5X AOI {key}.{r.attrib.get('Name', '<unnamed>')}"
            if r is chosen:
                issues.extend(_routine_issues(r, label))
            else:
                rtype = r.attrib.get("Type", "RLL").upper()
                # Empty auxiliary routines have no effect. Nonempty prescan,
                # postscan, or enable-in-false logic is not modeled.
                nonempty = False
                for child in r:
                    if local_name(child.tag) in _L5X_METADATA:
                        continue
                    if local_name(child.tag) not in ("STContent", "RLLContent"):
                        nonempty = True
                        continue
                    for el in child.iter():
                        if rtype == "RLL" and local_name(el.tag) == "Text":
                            nonempty = nonempty or bool((el.text or "").strip())
                        elif rtype == "ST":
                            if local_name(el.tag) in ("Line", "STContent"):
                                nonempty = nonempty or bool("".join(el.itertext()).strip())
                        elif rtype not in ("ST", "RLL"):
                            nonempty = True
                if nonempty:
                    issues.append(f"{label}: additional AOI routine is not modeled")
        definition = aoi_defs.get(key)
        if definition is not None:
            pending.extend(calls(definition.statements))
    return tuple(dict.fromkeys(issues))


def plcopen_coverage_issues(root: Any) -> tuple[str, ...]:
    issues: list[str] = []
    parents = {child: parent for parent in root.iter() for child in parent}

    def ancestors(el: Any) -> list[Any]:
        out = []
        while el in parents:
            el = parents[el]
            out.append(el)
        return out

    for idx, el in enumerate(root.iter()):
        name = local_name(el.tag)
        if name.lower() == "body":
            language = [c for c in el if local_name(c.tag) not in ("documentation", "addData")]
            if len(language) != 1:
                issues.append(f"PLCopen body {idx}: expected one supported ST body")
            for child in language:
                lang = local_name(child.tag)
                if lang != "ST":
                    issues.append(f"PLCopen body {idx}: unsupported body language {lang!r}")
        elif name == "ST":
            xhtml = [c for c in el if local_name(c.tag) == "xhtml"]
            if el.text and el.text.strip():
                issues.append(f"PLCopen ST body {idx}: text outside xhtml is not modeled")
            for child in el:
                if local_name(child.tag) != "xhtml":
                    issues.append(f"PLCopen ST body {idx}: unsupported content {local_name(child.tag)!r}")
                if child.tail and child.tail.strip():
                    issues.append(f"PLCopen ST body {idx}: text outside xhtml is not modeled")
            if len(xhtml) > 1:
                issues.append(f"PLCopen ST body {idx}: multiple xhtml contents are ambiguous")
            for parent in ancestors(el):
                pname = local_name(parent.tag).lower()
                if pname in ("action", "transition", "adddata", "method", "property"):
                    issues.append(f"PLCopen ST body {idx}: {local_name(parent.tag)!r} execution is not modeled")
                    break
        elif name.lower() == "st":
            issues.append(f"PLCopen ST body {idx}: unsupported spelling {name!r}")
        elif name == "pou":
            pou_name = el.attrib.get("name") or el.attrib.get("Name") or "<unnamed>"
            pou_type = el.attrib.get("pouType", "").lower()
            if pou_type != "interface" and not any(local_name(c.tag) == "body" for c in el):
                issues.append(f"PLCopen POU {pou_name!r}: body is missing")
            nested = [local_name(p.tag).lower() for p in ancestors(el)]
            if "adddata" in nested:
                issues.append(f"PLCopen POU {pou_name!r}: nested extension logic is not modeled")
    return tuple(dict.fromkeys(issues))


def verification_gaps(program: PLCProgram) -> tuple[str, ...]:
    issues = list(program.incomplete_logic)
    executable = False

    def walk(stmts: tuple[Stmt, ...] | list[Stmt]) -> None:
        nonlocal executable
        for s in stmts:
            if isinstance(s, IfStmt):
                for _, body in s.branches:
                    walk(body)
                walk(s.else_body)
            elif isinstance(s, (JsrStmt, AoiCallStmt)):
                issues.append(f"unresolved {type(s).__name__} in compiled PLC program")
            elif isinstance(s, Stmt) and type(s) is not Stmt:
                executable = True
            else:
                issues.append(f"unsupported statement node: {type(s).__name__}")

    walk(program.statements)
    if not executable:
        issues.append("no executable PLC statements were compiled")
    return tuple(dict.fromkeys(issues))
