"""Adversarial & soundness tests for Rockwell NOP, GT, array tags, and based numeric literals.

Synthetic test cases (not customer exports) covering:
- RLL NOP (no-op preserving surrounding rung logic; NOP-only fails closed to UNKNOWN)
- RLL GT (greater-than comparison with fixed-width signed/unsigned integer semantics)
- Rockwell based numeric literals (2#, 8#, 10#, 16# with underscores) in tags, RLL, ST, and invariants
- Rockwell scalar array tags (1D/2D Decorated & L5K initializers, aliasing, AOI local arrays)
- 100% solver-independent concrete witness replay on every vulnerable case
- Randomized tag/identifier invariance (12 variants)
- Fail-closed negative controls (dynamic indexing, out-of-bounds indexing, unmodeled tag types in logic, invalid based literals)
"""
from __future__ import annotations

import random
import unittest

import verify
from bmc.invariants import SafetyInvariant
from bmc.ir import compile_l5x, compile_plc, parse_rll_rung
from bmc.solver import check_invariant, replay_trace
from bmc.st_parser import parse_st_expr, parse_st_program
from parsers.common import ParseError, parse_based_int, parse_scalar


def _l5x_doc(
    *,
    tags_xml: str = "",
    routines_xml: str = "",
    aoi_xml: str = "",
    udt_xml: str = "",
    ctrl_name: str = "TestCtrl",
    prog_name: str = "MainProgram",
    main_routine: str = "Main",
) -> str:
    return (
        f'<RSLogix5000Content>'
        f'<Controller Name="{ctrl_name}">'
        f'{udt_xml}'
        f'<Tags>{tags_xml}</Tags>'
        f'{aoi_xml}'
        f'<Programs><Program Name="{prog_name}" MainRoutineName="{main_routine}">'
        f'<Routines>{routines_xml}</Routines>'
        f'</Program></Programs>'
        f'</Controller></RSLogix5000Content>'
    )


def _rll_routine(name: str, rungs: list[str]) -> str:
    body = "".join(
        f'<Rung Number="{i}" Type="N"><Text><![CDATA[{r}]]></Text></Rung>'
        for i, r in enumerate(rungs)
    )
    return f'<Routine Name="{name}" Type="RLL"><RLLContent>{body}</RLLContent></Routine>'


def _st_routine(name: str, lines: list[str]) -> str:
    body = "".join(
        f'<Line Number="{i}"><![CDATA[{ln}]]></Line>'
        for i, ln in enumerate(lines)
    )
    return f'<Routine Name="{name}" Type="ST"><STContent>{body}</STContent></Routine>'


class TestBasedNumericLiterals(unittest.TestCase):
    def test_parse_based_int_valid(self) -> None:
        self.assertEqual(parse_based_int("2#0000_0001"), 1)
        self.assertEqual(parse_based_int("2#1010_0101"), 0b10100101)
        self.assertEqual(parse_based_int("8#00_000_002_322"), 1234)
        self.assertEqual(parse_based_int("10#1_024"), 1024)
        self.assertEqual(parse_based_int("16#FF"), 255)
        self.assertEqual(parse_based_int("16#0000_0064"), 100)
        self.assertEqual(parse_based_int("-16#10"), -16)
        self.assertEqual(parse_scalar("8#00_000_002_322"), 1234)
        self.assertEqual(parse_scalar("2#0000_0000_0000_0001"), 1)
        self.assertEqual(parse_scalar("16#00_FF"), 255)

    def test_parse_based_int_invalid_fail_closed(self) -> None:
        self.assertIsNone(parse_based_int("2#102"))
        self.assertIsNone(parse_based_int("8#89"))
        self.assertIsNone(parse_based_int("16#ZZ"))
        self.assertIsNone(parse_based_int("16#"))
        with self.assertRaises(ParseError):
            parse_rll_rung("GT(X, 2#102)OTE(Y);")
        with self.assertRaises(ParseError):
            parse_st_expr("X > 8#89")

    def test_based_literals_in_tags_rll_st_and_signed_wrap(self) -> None:
        tags = (
            '<Tag Name="OctVal" DataType="DINT"><Data Format="Decorated">'
            '<DataValue DataType="DINT" Radix="Octal" Value="8#00_000_002_322"/></Data></Tag>'
            '<Tag Name="NegHex" DataType="DINT"><Data Format="Decorated">'
            '<DataValue DataType="DINT" Radix="Hex" Value="16#FFFF_FFFF"/></Data></Tag>'
            '<Tag Name="BinFlag" DataType="SINT"><Data Format="Decorated">'
            '<DataValue DataType="SINT" Radix="Binary" Value="2#1000_0000"/></Data></Tag>'
            '<Tag Name="Alarm" DataType="BOOL"><Data><DataValue Value="0"/></Data></Tag>'
        )
        src = _l5x_doc(
            tags_xml=tags,
            routines_xml=_rll_routine("Main", [
                "EQU(OctVal,1234)EQU(NegHex,-1)EQU(BinFlag,-128)OTE(Alarm);",
            ]),
        )
        prog = compile_l5x(src)
        self.assertEqual(prog.variables["OctVal"].initial, 1234)
        self.assertEqual(prog.variables["NegHex"].initial, -1)
        self.assertEqual(prog.variables["BinFlag"].initial, -128)

        inv_vul = SafetyInvariant(
            id="BASED_VUL", attack_class="INTERLOCK_BYPASS",
            description="Alarm stays false", expression="NOT Alarm",
        )
        res = check_invariant(prog, inv_vul, max_scans=2)
        self.assertEqual(res.verdict, "VULNERABLE")
        self.assertTrue(replay_trace(prog, inv_vul, res.trace))

    def test_based_literals_in_st_and_invariant(self) -> None:
        tags = (
            '<Tag Name="Sensor" DataType="INT" Usage="Input"><Description>[INPUT][0..300]</Description></Tag>'
            '<Tag Name="Trip" DataType="BOOL"><Data><DataValue Value="0"/></Data></Tag>'
        )
        src = _l5x_doc(
            tags_xml=tags,
            routines_xml=_st_routine("Main", [
                "IF Sensor > 16#00_FF THEN Trip := TRUE; ELSE Trip := FALSE; END_IF;",
            ]),
        )
        prog = compile_l5x(src)
        inv = SafetyInvariant(
            id="HEX_INV", attack_class="SETPOINT_TAMPERING",
            description="Trip only when sensor > 255",
            expression="NOT (Trip AND Sensor <= 16#FF)",
        )
        res_safe = check_invariant(prog, inv, max_scans=3, k_induction=True)
        self.assertIn(res_safe.verdict, ("SAFE_BOUNDED", "SAFE_INDUCTIVE"))

        inv_vul = SafetyInvariant(
            id="HEX_VUL", attack_class="SETPOINT_TAMPERING",
            description="Trip never asserts",
            expression="NOT Trip",
        )
        res_vul = check_invariant(prog, inv_vul, max_scans=2)
        self.assertEqual(res_vul.verdict, "VULNERABLE")
        self.assertTrue(replay_trace(prog, inv_vul, res_vul.trace))


class TestRllNopAndGt(unittest.TestCase):
    def test_nop_preserves_surrounding_rung_logic(self) -> None:
        tags = (
            '<Tag Name="Fault" DataType="BOOL" Usage="Input"/>'
            '<Tag Name="ValveOpen" DataType="BOOL"><Data><DataValue Value="0"/></Data></Tag>'
        )
        # Vulnerable: NOP in series must NOT drop XIC(Fault) or OTE(ValveOpen)
        src_vul = _l5x_doc(
            tags_xml=tags,
            routines_xml=_rll_routine("Main", [
                "NOP();",
                "XIC(Fault)NOP()OTE(ValveOpen);",
            ]),
        )
        prog_vul = compile_l5x(src_vul)
        inv = SafetyInvariant(
            id="NOP_INV", attack_class="INTERLOCK_BYPASS",
            description="Valve stays closed on fault",
            expression="NOT (Fault AND ValveOpen)",
        )
        res = check_invariant(prog_vul, inv, max_scans=2)
        self.assertEqual(res.verdict, "VULNERABLE")
        self.assertTrue(replay_trace(prog_vul, inv, res.trace))

        # Safe: XIO(Fault) with NOP preserves safety interlock
        src_safe = _l5x_doc(
            tags_xml=tags,
            routines_xml=_rll_routine("Main", [
                "NOP();",
                "XIO(Fault)NOP()OTE(ValveOpen);",
            ]),
        )
        prog_safe = compile_l5x(src_safe)
        res_safe = check_invariant(prog_safe, inv, max_scans=3, k_induction=True)
        self.assertIn(res_safe.verdict, ("SAFE_BOUNDED", "SAFE_INDUCTIVE"))

    def test_nop_only_controller_fails_closed_unknown(self) -> None:
        src = _l5x_doc(
            tags_xml='<Tag Name="Flag" DataType="BOOL"><Data><DataValue Value="0"/></Data></Tag>',
            routines_xml=_rll_routine("Main", ["NOP();", "NOP();"]),
        )
        prog = compile_l5x(src)
        inv = SafetyInvariant(
            id="NOP_ONLY", attack_class="INTERLOCK_BYPASS",
            description="Flag stays false", expression="NOT Flag",
        )
        res = check_invariant(prog, inv, max_scans=2)
        self.assertEqual((res.status, res.verdict), ("UNKNOWN", "UNKNOWN"))
        verdict = verify.check_bmc_formal_safety(src, [inv], max_scans=2, adaptive=False)
        self.assertEqual(verdict["verdict"], "ADVISORY")

    def test_nop_with_operand_rejected(self) -> None:
        with self.assertRaises(ParseError):
            parse_rll_rung("NOP(Foo);")

    def test_gt_boundary_and_signed_overflow(self) -> None:
        tags = (
            '<Tag Name="Temp" DataType="INT" Usage="Input"><Description>[INPUT][0..100]</Description></Tag>'
            '<Tag Name="Limit" DataType="INT"><Data><DataValue Value="100"/></Data></Tag>'
            '<Tag Name="OverTemp" DataType="BOOL"><Data><DataValue Value="0"/></Data></Tag>'
        )
        # Safe: Temp <= 100, so GT(Temp, Limit) is strictly False even at boundary Temp == 100
        src_safe = _l5x_doc(
            tags_xml=tags,
            routines_xml=_rll_routine("Main", ["GT(Temp,Limit)OTE(OverTemp);"]),
        )
        prog_safe = compile_l5x(src_safe)
        inv = SafetyInvariant(
            id="GT_BOUND", attack_class="SETPOINT_TAMPERING",
            description="OverTemp never fires when Temp <= 100",
            expression="NOT OverTemp",
        )
        res_safe = check_invariant(prog_safe, inv, max_scans=3, k_induction=True)
        self.assertIn(res_safe.verdict, ("SAFE_BOUNDED", "SAFE_INDUCTIVE"))

        # Vulnerable: Temp in [0..101] -> Temp == 101 triggers GT(Temp, 100)
        src_vul = src_safe.replace("[0..100]", "[0..101]")
        prog_vul = compile_l5x(src_vul)
        res_vul = check_invariant(prog_vul, inv, max_scans=2)
        self.assertEqual(res_vul.verdict, "VULNERABLE")
        self.assertTrue(replay_trace(prog_vul, inv, res_vul.trace))

    def test_gt_with_sint_signed_wraparound(self) -> None:
        # SINT 126 -> +1 = 127 (> 0) -> +1 = -128 (NOT > 0)!
        tags = (
            '<Tag Name="Cnt" DataType="SINT"><Data><DataValue Value="126"/></Data></Tag>'
            '<Tag Name="Positive" DataType="BOOL"><Data><DataValue Value="1"/></Data></Tag>'
        )
        src = _l5x_doc(
            tags_xml=tags,
            routines_xml=_rll_routine("Main", [
                "ADD(Cnt,1,Cnt);",
                "GT(Cnt,0)OTE(Positive);",
            ]),
        )
        prog = compile_l5x(src)
        inv = SafetyInvariant(
            id="SINT_GT_WRAP", attack_class="ARITHMETIC_OVERFLOW",
            description="Positive remains true", expression="Positive",
        )
        res = check_invariant(prog, inv, max_scans=3)
        self.assertEqual(res.verdict, "VULNERABLE")
        self.assertEqual(res.violation_scan, 1)
        self.assertTrue(replay_trace(prog, inv, res.trace))


class TestRockwellArrayTagsAndFailClosed(unittest.TestCase):
    def test_decorated_and_l5k_array_initializers_rll_and_st(self) -> None:
        tags = (
            '<Tag Name="Limits" DataType="DINT" Dimensions="3">'
            '<Data Format="L5K">[10,20,30]</Data>'
            '<Data Format="Decorated"><Array DataType="DINT" Dimensions="3">'
            '<Element Index="[0]" Value="16#0A"/>'
            '<Element Index="[1]" Value="8#24"/>'
            '<Element Index="[2]" Value="30"/>'
            '</Array></Data></Tag>'
            '<Tag Name="Reading" DataType="DINT" Usage="Input"><Description>[INPUT][0..50]</Description></Tag>'
            '<Tag Name="Tripped" DataType="BOOL"><Data><DataValue Value="0"/></Data></Tag>'
        )
        src = _l5x_doc(
            tags_xml=tags,
            routines_xml=_rll_routine("Main", [
                "GT(Reading,Limits[1])OTE(Tripped);",
            ]),
        )
        prog = compile_l5x(src)
        self.assertEqual(prog.variables["Limits[0]"].initial, 10)
        self.assertEqual(prog.variables["Limits[1]"].initial, 20)
        self.assertEqual(prog.variables["Limits[2]"].initial, 30)

        inv = SafetyInvariant(
            id="ARR_INV", attack_class="SETPOINT_TAMPERING",
            description="Tripped never asserts", expression="NOT Tripped",
        )
        res = check_invariant(prog, inv, max_scans=2)
        self.assertEqual(res.verdict, "VULNERABLE")
        self.assertTrue(replay_trace(prog, inv, res.trace))

    def test_2d_array_and_st_indexing(self) -> None:
        tags = (
            '<Tag Name="Grid" DataType="INT" Dimensions="2,2">'
            '<Data Format="Decorated"><Array DataType="INT" Dimensions="2,2">'
            '<Element Index="[0,0]" Value="1"/>'
            '<Element Index="[0,1]" Value="2"/>'
            '<Element Index="[1,0]" Value="3"/>'
            '<Element Index="[1,1]" Value="99"/>'
            '</Array></Data></Tag>'
            '<Tag Name="Alarm" DataType="BOOL"><Data><DataValue Value="0"/></Data></Tag>'
        )
        src = _l5x_doc(
            tags_xml=tags,
            routines_xml=_st_routine("Main", [
                "IF Grid[1,1] > 50 THEN Alarm := TRUE; END_IF;",
            ]),
        )
        prog = compile_l5x(src)
        inv = SafetyInvariant(
            id="ARR2D_INV", attack_class="INTERLOCK_BYPASS",
            description="Alarm stays false", expression="NOT Alarm",
        )
        res = check_invariant(prog, inv, max_scans=2)
        self.assertEqual(res.verdict, "VULNERABLE")
        self.assertTrue(replay_trace(prog, inv, res.trace))

    def test_array_alias_rewriting(self) -> None:
        tags = (
            '<Tag Name="BaseArr" DataType="DINT" Dimensions="3">'
            '<Data Format="L5K">[5,15,25]</Data></Tag>'
            '<Tag Name="AliasArr" AliasFor="BaseArr"/>'
            '<Tag Name="Hit" DataType="BOOL"><Data><DataValue Value="0"/></Data></Tag>'
        )
        src = _l5x_doc(
            tags_xml=tags,
            routines_xml=_rll_routine("Main", ["GT(AliasArr[1],10)OTE(Hit);"]),
        )
        prog = compile_l5x(src)
        inv = SafetyInvariant(
            id="ALIAS_ARR", attack_class="INTERLOCK_BYPASS",
            description="Hit stays false", expression="NOT Hit",
        )
        res = check_invariant(prog, inv, max_scans=2)
        self.assertEqual(res.verdict, "VULNERABLE")
        self.assertTrue(replay_trace(prog, inv, res.trace))

    def test_aoi_with_local_array_and_unused_string_tag(self) -> None:
        aoi = (
            '<AddOnInstructionDefinitions><AddOnInstructionDefinition Name="ArrCheck">'
            '<Parameters>'
            '<Parameter Name="InVal" DataType="DINT" Usage="Input"/>'
            '<Parameter Name="Trip" DataType="BOOL" Usage="Output"/>'
            '</Parameters>'
            '<LocalTags>'
            '<LocalTag Name="Buf" DataType="DINT" Dimensions="3">'
            '<DefaultData Format="L5K">[0,10,20]</DefaultData>'
            '<DefaultData Format="Decorated"><Array DataType="DINT" Dimensions="3">'
            '<Element Index="[0]" Value="0"/><Element Index="[1]" Value="10"/><Element Index="[2]" Value="20"/>'
            '</Array></DefaultData></LocalTag>'
            '<LocalTag Name="Label" DataType="STRING">'
            '''<DefaultData Format="L5K">[0,'$00$00$00$00']</DefaultData>'''
            '''<DefaultData Format="String">''</DefaultData></LocalTag>'''
            '</LocalTags>'
            '<Routines>'
            + _rll_routine("Logic", ["MOV(InVal,Buf[0]);", "GT(Buf[0],Buf[1])OTE(Trip);"])
            + '</Routines></AddOnInstructionDefinition></AddOnInstructionDefinitions>'
        )
        tags = (
            '<Tag Name="Sensor" DataType="DINT" Usage="Input"><Description>[INPUT][0..25]</Description></Tag>'
            '<Tag Name="OutTrip" DataType="BOOL"><Data><DataValue Value="0"/></Data></Tag>'
        )
        src = _l5x_doc(
            tags_xml=tags,
            aoi_xml=aoi,
            routines_xml=_rll_routine("Main", ["ArrCheck(Inst1,Sensor,OutTrip);"]),
        )
        prog = compile_l5x(src)
        inv = SafetyInvariant(
            id="AOI_ARR", attack_class="SETPOINT_TAMPERING",
            description="OutTrip never asserts", expression="NOT OutTrip",
        )
        res = check_invariant(prog, inv, max_scans=2)
        self.assertEqual(res.verdict, "VULNERABLE")
        self.assertTrue(replay_trace(prog, inv, res.trace))

    def test_fail_closed_dynamic_array_index(self) -> None:
        with self.assertRaises(ParseError):
            parse_rll_rung("GT(Arr[Idx], 10)OTE(Trip);")
        with self.assertRaises(ParseError):
            parse_rll_rung("MOV(1, Arr[Idx]);")
        with self.assertRaises(ParseError):
            parse_st_program("Arr[Idx] := 1;")
        with self.assertRaises(ParseError):
            parse_st_expr("Arr[i + 1] > 0")

    def test_fail_closed_out_of_bounds_array_index(self) -> None:
        tags = (
            '<Tag Name="Arr" DataType="DINT" Dimensions="3"><Data Format="L5K">[1,2,3]</Data></Tag>'
            '<Tag Name="Flag" DataType="BOOL"><Data><DataValue Value="0"/></Data></Tag>'
        )
        src = _l5x_doc(
            tags_xml=tags,
            routines_xml=_rll_routine("Main", ["GT(Arr[3],0)OTE(Flag);"]),
        )
        with self.assertRaises(ParseError):
            compile_l5x(src)

    def test_fail_closed_unmodeled_tag_type_referenced_in_logic(self) -> None:
        tags = (
            '<Tag Name="Msg" DataType="STRING">'
            '''<Data Format="L5K">[0,'$00$00']</Data></Tag>'''
            '<Tag Name="Flag" DataType="BOOL"><Data><DataValue Value="0"/></Data></Tag>'
        )
        # Referenced in logic -> MUST fail closed to UNKNOWN
        src_ref = _l5x_doc(
            tags_xml=tags,
            routines_xml=_rll_routine("Main", ["EQU(Msg,0)OTE(Flag);"]),
        )
        prog_ref = compile_l5x(src_ref)
        inv = SafetyInvariant(
            id="UNM_REF", attack_class="INTERLOCK_BYPASS",
            description="Flag stays false", expression="NOT Flag",
        )
        res_ref = check_invariant(prog_ref, inv, max_scans=2)
        self.assertEqual((res_ref.status, res_ref.verdict), ("UNKNOWN", "UNKNOWN"))

        # Unreferenced STRING/DT tag -> does NOT block unrelated modeled logic
        tags_unused = tags + (
            '<Tag Name="Ts" DataType="DT"><Data Format="Decorated">'
            '<DataValue DataType="DT" Radix="Date/Time" Value="DT#1970-01-01-00:00:00.000_000Z"/>'
            '</Data></Tag>'
        )
        src_unref = _l5x_doc(
            tags_xml=tags_unused,
            routines_xml=_rll_routine("Main", ["OTE(Flag);"]),
        )
        prog_unref = compile_l5x(src_unref)
        res_unref = check_invariant(prog_unref, inv, max_scans=2)
        self.assertEqual(res_unref.verdict, "VULNERABLE")
        self.assertTrue(replay_trace(prog_unref, inv, res_unref.trace))

    def test_randomized_identifier_invariance_12_variants(self) -> None:
        rng = random.Random(20270101)
        for idx in range(12):
            suf = f"_{idx}_{rng.randint(1000, 9999)}"
            arr_n = f"RegBank{suf}"
            inp_n = f"ProcIn{suf}"
            out_n = f"TripOut{suf}"
            rt_n = f"RungMain{suf}"
            ctrl_n = f"PlcNode{suf}"

            tags = (
                f'<Tag Name="{arr_n}" DataType="DINT" Dimensions="4">'
                f'<Data Format="Decorated"><Array DataType="DINT" Dimensions="4">'
                f'<Element Index="[0]" Value="16#00_10"/>'
                f'<Element Index="[1]" Value="8#00_040"/>'
                f'<Element Index="[2]" Value="2#0011_0010"/>'
                f'<Element Index="[3]" Value="100"/>'
                f'</Array></Data></Tag>'
                f'<Tag Name="{inp_n}" DataType="DINT" Usage="Input"><Description>[INPUT][0..60]</Description></Tag>'
                f'<Tag Name="{out_n}" DataType="BOOL"><Data><DataValue Value="0"/></Data></Tag>'
            )
            # Vulnerable variant: inp_n can reach 60 > arr_n[2] (50)
            src_vul = _l5x_doc(
                tags_xml=tags,
                routines_xml=_rll_routine(rt_n, [
                    "NOP();",
                    f"GT({inp_n},{arr_n}[2])NOP()OTE({out_n});",
                ]),
                ctrl_name=ctrl_n,
                main_routine=rt_n,
            )
            prog_vul = compile_l5x(src_vul)
            inv = SafetyInvariant(
                id=f"RAND_VUL_{idx}", attack_class="SETPOINT_TAMPERING",
                description="TripOut stays false", expression=f"NOT {out_n}",
            )
            res_vul = check_invariant(prog_vul, inv, max_scans=2)
            self.assertEqual(res_vul.verdict, "VULNERABLE", f"variant {idx} failed")
            self.assertTrue(replay_trace(prog_vul, inv, res_vul.trace))

            # Safe variant: inp_n <= 60, arr_n[3] == 100 -> GT(inp_n, arr_n[3]) always False
            src_safe = _l5x_doc(
                tags_xml=tags,
                routines_xml=_rll_routine(rt_n, [
                    "NOP();",
                    f"GT({inp_n},{arr_n}[3])NOP()OTE({out_n});",
                ]),
                ctrl_name=ctrl_n,
                main_routine=rt_n,
            )
            prog_safe = compile_l5x(src_safe)
            res_safe = check_invariant(prog_safe, inv, max_scans=3, k_induction=True)
            self.assertIn(res_safe.verdict, ("SAFE_BOUNDED", "SAFE_INDUCTIVE"), f"safe variant {idx} failed")


if __name__ == "__main__":
    unittest.main()
