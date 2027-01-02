"""Synthetic defensive tests: C5 must not certify incomplete or empty PLC logic."""
import random
import unittest

import verify
from bmc.invariants import SafetyInvariant
from bmc.ir import PLCProgram, compile_plc
from bmc.solver import check_invariant, replay_trace, verify_candidate_trace


def st(name, body, attrs=""):
    return (f'<Routine Name="{name}" Type="ST">{attrs}'
            f'<STContent><Line Number="0"><![CDATA[{body}]]></Line></STContent></Routine>')


def rll(name, body):
    return (f'<Routine Name="{name}" Type="RLL"><RLLContent><Rung Number="0" Type="N">'
            f'<Text><![CDATA[{body}]]></Text></Rung></RLLContent></Routine>')


def l5x(routines, *, main="", extra="", programs=""):
    attr = f' MainRoutineName="{main}"' if main else ""
    return (f'<RSLogix5000Content><Controller Name="Test"><Tags>'
            f'<Tag Name="Flag" DataType="BOOL"><Data><DataValue Value="0"/></Data></Tag>'
            f'</Tags>{extra}<Programs><Program Name="P" {attr}><Routines>{routines}'
            f'</Routines></Program>{programs}</Programs></Controller></RSLogix5000Content>')


def plcopen(bodies, extra=""):
    return (f'<project xmlns="http://www.plcopen.org/xml/tc6_0201" '
            f'xmlns:h="http://www.w3.org/1999/xhtml"><types><pous>'
            f'<pou name="Main" pouType="program"><interface><localVars><variable name="Flag"><type><BOOL/></type><initialValue><simpleValue value="false"/></initialValue></variable></localVars></interface>{bodies}{extra}</pou>'
            f'</pous></types></project>')


def pst(body):
    return f'<body><ST><h:xhtml><![CDATA[{body}]]></h:xhtml></ST></body>'


INV = SafetyInvariant(id="SAFE", attack_class="INTERLOCK_BYPASS",
                      description="Flag remains false", expression="NOT Flag")

SAFE = st("Main", "Heartbeat := FALSE;")


def aoi(body, extra_routines=""):
    return (f'<AddOnInstructionDefinitions><AddOnInstructionDefinition Name="Custom">'
            f'<Parameters><Parameter Name="Out" DataType="BOOL" Usage="Output"/></Parameters>'
            f'<Routines>{st("Logic", body)}{extra_routines}</Routines>'
            f'</AddOnInstructionDefinition></AddOnInstructionDefinitions>')


class FailClosedCoverageTests(unittest.TestCase):
    def assert_unknown(self, source, inv=INV):
        result = verify.check_bmc_formal_safety(source, [inv], max_scans=2, adaptive=False)
        self.assertEqual(result["verdict"], "ADVISORY", result)
        self.assertTrue(result["bmc_results"], result)
        for entry in result["bmc_results"]:
            self.assertEqual(entry["status"], "UNKNOWN")
            self.assertEqual(entry["verdict"], "UNKNOWN")
        self.assertNotIn("PASS SAFE", "\n".join(result["evidence"]))
        program = compile_plc(source) if not isinstance(source, PLCProgram) else source
        for inductive in (False, True):
            direct = check_invariant(program, inv, max_scans=2, k_induction=inductive)
            self.assertEqual((direct.status, direct.verdict), ("UNKNOWN", "UNKNOWN"))

    def incomplete_cases(self):
        cases = {
            "empty controller": l5x(""),
            "empty project": "<project/>",
            "empty L5X": l5x(st("Main", "")),
            "comment only": l5x(st("Main", "(* no logic *)")),
            "empty branch": l5x(st("Main", "IF TRUE THEN END_IF;")),
            "nested empty branch": l5x(st("Main", "IF TRUE THEN IF FALSE THEN END_IF; END_IF;")),
            "empty main": l5x(st("Main", "") + st("Other", "Flag := TRUE;"), main="Main"),
            "PLCopen empty": plcopen(pst("")),
            "PLCopen direct text": plcopen(pst("") + "<body><ST>Flag := TRUE;</ST></body>"),
            "PLCopen standalone direct text": plcopen("<body><ST>Flag := TRUE;</ST></body>"),
            "encoded program": l5x(SAFE, programs='<EncodedProgram Name="Hidden"><EncodedData EncodedType="Program"/></EncodedProgram>'),
            "mismatched body": l5x('<Routine Name="Main" Type="ST"><STContent><Line Number="0">Heartbeat := FALSE;</Line></STContent><SFCContent><Step name="S"/></SFCContent></Routine>'),
            "reference routine": l5x(SAFE + '<Routine Name="Missing" Type="ST" Use="Reference"/>'),
            "duplicate routine": l5x(st("Main", "Flag := TRUE;") + st("Main", "Flag := FALSE;")),
            "online edit": l5x('<Routine Name="Main" Type="ST"><STContent><Line Number="0">Flag := FALSE;</Line></STContent><STContent OnlineEditType="Pending"><Line Number="1">Flag := TRUE;</Line></STContent></Routine>'),
            "fault routine": l5x(SAFE + st("Fault", "Flag := TRUE;"), main="Main").replace('<Program Name="P"', '<Program FaultRoutineName="Fault" Name="P"'),
            "declared missing main": '<RSLogix5000Content><Controller><Tags><Tag Name="Flag" DataType="BOOL"><Data><DataValue Value="0"/></Data></Tag></Tags><Programs><Program Name="A"><Routines>' + SAFE + '</Routines></Program><Program Name="B" MainRoutineName="Missing"/></Programs></Controller></RSLogix5000Content>',
        }
        for kind in ("SFC", "FBD", "VendorLogic"):
            unsupported = (f'<Routine Name="Hidden" Type="{kind}"><{kind}Content>'
                           '<Step name="Initial"><![CDATA[Flag := TRUE;]]></Step>'
                           f'</{kind}Content></Routine>')
            cases[f"{kind} alone"] = l5x(unsupported)
            cases[f"{kind} mixed"] = l5x(SAFE + unsupported)
            cases[f"{kind} called"] = l5x(rll("Main", "XIO(Flag)OTE(Heartbeat)JSR(Hidden)") + unsupported, main="Main")

        for kind in ("LD", "FBD", "SFC", "IL", "vendorGraph"):
            graphical = f'<body><{kind}/></body>'
            cases[f"PLCopen {kind}"] = plcopen(graphical)
            cases[f"PLCopen mixed {kind}"] = plcopen(pst("Heartbeat := FALSE;") + graphical)

        cases["PLCopen action"] = plcopen(pst("Heartbeat := FALSE;"),
                                          '<actions><action name="A"><body><LD/></body></action></actions>')
        cases["PLCopen transition"] = plcopen(pst("Heartbeat := FALSE;"),
                                              '<transitions><transition name="T"><body><LD/></body></transition></transitions>')
        cases["PLCopen missing pou body"] = plcopen(pst("Heartbeat := FALSE;")).replace(
            "</pou></pous>", '</pou><pou name="Other" pouType="program"/></pous>')
        cases["PLCopen method"] = plcopen(
            pst("Heartbeat := FALSE;"),
            '<addData><data name="methods"><Method name="M">' + pst("Flag := FALSE;") + '</Method></data></addData>')
        cases["PLCopen unsupported nested body"] = plcopen(
            '<body><ST><h:xhtml>Heartbeat := FALSE;</h:xhtml></ST><LD/></body>')
        cases["PLCopen empty body"] = plcopen(pst("Heartbeat := FALSE;") + "<body/>")

        for kind in ("FBD", "SFC"):
            hidden = (f'<AddOnInstructionDefinitions><AddOnInstructionDefinition Name="Custom">'
                      f'<Parameters><Parameter Name="Out" DataType="BOOL" Usage="Output"/></Parameters><Routines><Routine Name="Logic" Type="{kind}">'
                      f'<{kind}Content/></Routine></Routines></AddOnInstructionDefinition>'
                      f'</AddOnInstructionDefinitions>')
            cases[f"AOI {kind}"] = l5x(rll("Main", "Custom(Instance1, Flag)OTE(Heartbeat)"), extra=hidden)
        cases["AOI extra prescan"] = l5x(
            rll("Main", "Custom(Instance1, Flag)OTE(Heartbeat)"),
            extra=aoi("Out := FALSE;", st("Prescan", "Out := TRUE;")))
        return cases

    def test_incomplete_and_empty_programs_are_unknown(self):
        for name, source in self.incomplete_cases().items():
            with self.subTest(case=name):
                self.assert_unknown(source)

    def test_randomized_identifiers_do_not_change_verdict(self):
        rng = random.Random(73191)
        for _ in range(12):
            tag = "T_" + "".join(rng.choice("abcdefghijk") for _ in range(8))
            routine = "R_" + "".join(rng.choice("lmnopqrstuv") for _ in range(8))
            inv = SafetyInvariant(id="SAFE", attack_class="INTERLOCK_BYPASS",
                                  description="Randomized tag remains false", expression=f"NOT {tag}")
            hidden = f'<Routine Name="{routine}" Type="SFC"><SFCContent>{tag} := TRUE;</SFCContent></Routine>'
            with self.subTest(tag=tag):
                self.assert_unknown(l5x(SAFE + hidden), inv)
                self.assert_unknown(plcopen(pst("Heartbeat := FALSE;") + f"<body><LD><{tag}/></LD></body>"), inv)
                unsafe = verify.check_bmc_formal_safety(
                    l5x(st(routine, f"IF TRUE THEN {tag} := TRUE; END_IF;")), [inv], max_scans=2)
                self.assertEqual(unsafe["verdict"], "FAIL")
                self.assertIs(unsafe["bmc_results"][0]["witness_verified"], True)

    def test_supported_controls_and_witness_replay(self):
        safe_cases = [
            l5x(st("Main", "IF InputA THEN Flag := FALSE; ELSE Flag := FALSE; END_IF;")),
            l5x(rll("Main", "JSR(Sub)") + st("Sub", "Flag := FALSE;"), main="Main"),
            plcopen('<body><ST><h:xhtml>Flag := FALSE;</h:xhtml></ST>'
                    '<documentation><h:xhtml>Description</h:xhtml></documentation>'
                    '<addData><data name="layout"/></addData></body>'),
            l5x(rll("Main", "Custom(Instance1, Flag)"), extra=aoi("Out := FALSE;")),
        ]
        for source in safe_cases:
            with self.subTest(source=source):
                result = verify.check_bmc_formal_safety(source, [INV], max_scans=2)
                self.assertEqual(result["verdict"], "PASS", result)
        for source in (
            l5x(st("Main", "IF TRUE THEN Flag := TRUE; END_IF;")),
            plcopen(pst("Flag := TRUE;")),
            l5x(rll("Main", "JSR(Sub)") + st("Sub", "Flag := TRUE;"), main="Main"),
        ):
            with self.subTest(source=source):
                program = compile_plc(source)
                result = check_invariant(program, INV, max_scans=2, k_induction=True)
                self.assertEqual(result.status, "SAT")
                self.assertTrue(replay_trace(program, INV, result.trace))

    def test_manual_ir_and_unresolved_calls(self):
        self.assert_unknown(PLCProgram("Test", "l5x", {}, (), "0" * 64))
        source = l5x(rll("Main", "XIO(Flag)OTE(Heartbeat)JSR(Sub)") + st("Sub", "Flag := TRUE;"), main="Main")
        program = compile_plc(source, resolve_jsr=False)
        # Even a caller compiling without inlining must not obtain a safety proof.
        self.assertTrue(any(type(s).__name__ == "JsrStmt" for s in program.statements))
        self.assert_unknown(program)

        incomplete = compile_plc(l5x(st("Main", "Flag := TRUE;") +
                                     '<Routine Name="Hidden" Type="FBD"><FBDContent/></Routine>'))
        self.assertFalse(verify_candidate_trace(incomplete, INV, [{}]))
        self.assert_unknown(incomplete)

    def test_c5_without_invariants_does_not_hide_incomplete_logic(self):
        result = verify.check_bmc_formal_safety(l5x(""), [])
        self.assertEqual(result["verdict"], "ADVISORY")
        self.assertIn("UNKNOWN", "\n".join(result["evidence"]))
