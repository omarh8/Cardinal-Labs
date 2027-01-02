"""Unit, integration, and concrete replay soundness tests for Cycle 5:
  - IEC 61131-3 / Logix fixed-width integer types and store wraparound
  - truncating integer division and dividend-signed MOD (Z3 and concrete agree)
  - division / MOD by zero reported as a replayable runtime-fault violation,
    including path-guarded divisions in IF/ELSIF and RLL rungs
  - RLL DIV, MOD, CPT, LIM and operand-count validation
  - range lemmas that keep k-induction complete under wraparound
  - full Cycle-5 24-case BMC suite and 8-check stress suite
"""
from __future__ import annotations

import random
import unittest
from dataclasses import replace

import z3

from benchmark.cycle3_gen import _l5x_rll, _l5x_st, _plcopen
from benchmark.cycle5_gen import (
    _ref_mod,
    _ref_tdiv,
    _tag,
    build_cycle5_bmc_suite,
    evaluate_cycle5_bmc,
    evaluate_cycle5_stress,
)
from benchmark.rsi_eval import run_rsi_eval
from bmc import SafetyInvariant, check_invariant, compile_plc, replay_trace, verify_candidate_trace
from bmc.ast_nodes import INT_TYPE_WIDTHS, integer_range, wrap_integer
from bmc.ir import BinExpr, LitExpr, UnaryExpr, VarExpr
from bmc.solver import (
    _eval_expr,
    _eval_expr_concrete,
    _expr_interval,
    _inductive_range_lemmas,
    _wrap_z3,
)
from parsers.common import ParseError


def _inv(expr: str, iid: str = "INV-T") -> SafetyInvariant:
    return SafetyInvariant(iid, "SETPOINT_MANIPULATION", "test", expr)


class IntegerTypeTests(unittest.TestCase):
    def test_integer_range_and_wrap(self):
        self.assertEqual(integer_range(16, True), (-32768, 32767))
        self.assertEqual(integer_range(16, False), (0, 65535))
        self.assertEqual(wrap_integer(32768, 16, True), -32768)
        self.assertEqual(wrap_integer(-1, 16, False), 65535)
        self.assertEqual(wrap_integer(2**31, 32, True), -(2**31))
        self.assertEqual(wrap_integer(300, 8, False), 44)
        self.assertEqual(wrap_integer(-129, 8, True), 127)

    def test_widths_from_plcopen_and_l5x(self):
        xml = _plcopen("W", [(f"V_{t}", t, "0", "") for t in INT_TYPE_WIDTHS], "")
        prog = compile_plc(xml)
        for t, (bits, signed) in INT_TYPE_WIDTHS.items():
            d = prog.variables[f"V_{t}"]
            self.assertEqual((d.int_bits, d.int_signed), (bits, signed), t)
            self.assertEqual(d.int_range(), integer_range(bits, signed))
        l5x = _l5x_st("W", _tag("A", "SINT") + _tag("B", "UDINT") + _tag("C", "REAL") + _tag("D", "BOOL"),
                      ["A := A + 1;", "B := B + 1;", "C := C + 1.0;", "D := NOT D;"])
        p2 = compile_plc(l5x)
        self.assertEqual(p2.variables["A"].int_range(), (-128, 127))
        self.assertEqual(p2.variables["B"].int_range(), (0, 2**32 - 1))
        self.assertIsNone(p2.variables["C"].int_range())
        self.assertIsNone(p2.variables["D"].int_range())

    def test_udt_member_and_aoi_param_widths(self):
        dt = ('<DataType Name="Loop_T"><Members>'
              '<Member Name="Count" DataType="SINT"/><Member Name="Flag" DataType="BOOL"/>'
              '</Members></DataType>')
        aoi = ('<AddOnInstructionDefinition Name="Scale"><Parameters>'
               '<Parameter Name="In" Usage="Input" DataType="INT"/>'
               '<Parameter Name="Out" Usage="Output" DataType="USINT"/>'
               '</Parameters><LocalTags><LocalTag Name="Tmp" DataType="DINT"/></LocalTags>'
               '<Routines><Routine Name="Logic" Type="ST"><STContent>'
               '<Line Number="0"><![CDATA[Tmp := In * 2;]]></Line>'
               '<Line Number="1"><![CDATA[Out := Tmp;]]></Line>'
               '</STContent></Routine></Routines></AddOnInstructionDefinition>')
        xml = _l5x_rll("U", _tag("L1", "Loop_T") + _tag("Raw", "INT", "[INPUT] [0..200]") + _tag("Res", "USINT"),
                       ["Scale(S1,Raw,Res);"], datatypes_xml=dt, aois_xml=aoi)
        prog = compile_plc(xml)
        self.assertEqual(prog.variables["L1.Count"].int_range(), (-128, 127))
        scoped = {k: v for k, v in prog.variables.items() if k.endswith(".Out")}
        self.assertTrue(scoped)
        self.assertTrue(all(v.int_range() == (0, 255) for v in scoped.values()))
        tmp = {k: v for k, v in prog.variables.items() if k.endswith(".Tmp")}
        self.assertTrue(all(v.int_range() == (-(2**31), 2**31 - 1) for v in tmp.values()))
        # Out := Tmp is stored into a USINT, so Res always stays within 0..255.
        res = check_invariant(prog, _inv("Res >= 0 AND Res <= 255"), max_scans=2)
        self.assertEqual(res.status, "UNSAT")

    def test_initial_value_wraps_into_type(self):
        xml = _plcopen("I", [("X", "SINT", "200", "")], "X := X;")
        self.assertEqual(compile_plc(xml).variables["X"].initial, -56)


class DivisionSemanticsTests(unittest.TestCase):
    def test_trunc_div_and_mod_differential(self):
        rng = random.Random(20261231)
        ctx = z3.Context()
        for _ in range(400):
            a = rng.randint(-1000, 1000)
            b = rng.choice([v for v in range(-37, 38) if v != 0])
            for op, ref in (("/", _ref_tdiv), ("MOD", _ref_mod)):
                e = BinExpr(op, LitExpr(a), LitExpr(b))
                self.assertEqual(z3.simplify(_eval_expr(e, {}, ctx)).as_long(), ref(a, b), (op, a, b))
                self.assertEqual(_eval_expr_concrete(e, {}), ref(a, b), (op, a, b))

    def test_division_by_zero_records_fault_and_pins_zero(self):
        ctx = z3.Context()
        for op in ("/", "MOD"):
            faults: list = []
            v = _eval_expr(BinExpr(op, LitExpr(7), LitExpr(0)), {}, ctx, faults=faults)
            self.assertEqual(z3.simplify(v).as_long(), 0)
            self.assertTrue(z3.is_true(z3.simplify(faults[0])))
            cf: list = []
            self.assertEqual(_eval_expr_concrete(BinExpr(op, LitExpr(7), LitExpr(0)), {}, faults=cf), 0)
            self.assertEqual(cf, [True])
        rf: list = []
        self.assertEqual(_eval_expr_concrete(BinExpr("/", LitExpr(1.5), LitExpr(0.0)), {}, faults=rf), 0.0)
        self.assertEqual(rf, [True])

    def test_real_division_unchanged(self):
        self.assertAlmostEqual(_eval_expr_concrete(BinExpr("/", LitExpr(-7.0), LitExpr(2.0)), {}), -3.5)


class WraparoundEncodingTests(unittest.TestCase):
    def test_wrap_modes_match_reference(self):
        rng16 = (-32768, 32767)
        ctx = z3.Context()
        x = z3.Int("x", ctx=ctx)
        cases = [((-100, 100), [5, -7]), ((-40000, 40000), [32768, -32769, 40000, 100]),
                 (None, [10**6, -(10**6), 65536 * 3 + 5])]
        for interval, values in cases:
            term = _wrap_z3(x, rng16, ctx, interval)
            for v in values:
                got = z3.simplify(z3.substitute(term, (x, z3.IntVal(v, ctx=ctx)))).as_long()
                self.assertEqual(got, wrap_integer(v, 16, True), (interval, v))

    def test_expr_interval_is_conservative(self):
        iv = {"a": (0, 10), "b": (-3, 4)}
        e = BinExpr("+", BinExpr("*", VarExpr("a"), VarExpr("b")), UnaryExpr("NEG", LitExpr(2)))
        lo, hi = _expr_interval(e, iv)
        for a in range(0, 11):
            for b in range(-3, 5):
                self.assertTrue(lo <= a * b - 2 <= hi)
        self.assertIsNone(_expr_interval(VarExpr("unknown"), iv))


class BMCIntegrationTests(unittest.TestCase):
    def test_int_scaling_overflow_witness_replays(self):
        xml = _plcopen("S", [("Raw", "INT", "0", "[INPUT] [0..4095]"), ("Scaled", "INT", "0", "")],
                       "Scaled := Raw * 10;")
        prog = compile_plc(xml)
        inv = _inv("Scaled >= 0")
        res = check_invariant(prog, inv, max_scans=4, k_induction=True)
        self.assertEqual(res.status, "SAT")
        self.assertTrue(replay_trace(prog, inv, res.trace))
        raw = res.trace[-1].inputs["Raw"]
        self.assertGreater(raw * 10, 32767)
        self.assertEqual(res.trace[-1].state["Scaled"], wrap_integer(raw * 10, 16, True))

    def test_unsigned_underflow(self):
        xml = _plcopen("U", [("A", "UINT", "0", "[INPUT] [0..10]"), ("B", "UINT", "0", "[INPUT] [0..20]"),
                             ("R", "UINT", "0", "")], "R := A - B;")
        prog = compile_plc(xml)
        inv = _inv("R <= A")
        res = check_invariant(prog, inv, max_scans=2)
        self.assertEqual(res.status, "SAT")
        self.assertTrue(replay_trace(prog, inv, res.trace))
        self.assertGreater(res.trace[-1].state["R"], 60000)

    def test_untyped_ints_keep_unbounded_semantics(self):
        # TIME-like types with no fixed width are still mathematical integers.
        xml = _plcopen("T", [("D", "TIME", "0", "[INPUT] [0..2000000000]"), ("Acc", "TIME", "0", "")],
                       "Acc := Acc + D;")
        prog = compile_plc(xml)
        self.assertIsNone(prog.variables["Acc"].int_range())
        res = check_invariant(prog, _inv("Acc >= 0"), max_scans=3, k_induction=True)
        self.assertEqual(res.verdict, "SAFE_INDUCTIVE")

    def test_div_by_zero_fault_flag_and_replay(self):
        xml = _plcopen("Z", [("V", "INT", "0", "[INPUT] [0..10]"), ("P", "INT", "1", "[INPUT] [0..5]"),
                             ("R", "INT", "0", "")], "R := V / P;")
        prog = compile_plc(xml)
        inv = _inv("R = R")
        res = check_invariant(prog, inv, max_scans=3)
        self.assertEqual(res.status, "SAT")
        step = res.trace[-1]
        self.assertTrue(step.runtime_fault)
        self.assertEqual(step.inputs["P"], 0)
        self.assertFalse(step.invariant_holds)
        self.assertTrue(res.to_dict()["trace"][-1]["runtime_fault"])
        self.assertTrue(replay_trace(prog, inv, res.trace))
        # A trace that hides the fault is rejected by concrete replay.
        hidden = [replace(step, runtime_fault=False)]
        self.assertFalse(replay_trace(prog, inv, hidden))
        # The RLVR oracle accepts a pinned zero divisor as a violation.
        self.assertTrue(verify_candidate_trace(prog, inv, [{"V": 3, "P": 0}]))
        self.assertFalse(verify_candidate_trace(prog, inv, [{"V": 3, "P": 1}]))

    def test_guarded_divisions_not_flagged(self):
        if_guard = _plcopen("G", [("V", "INT", "0", "[INPUT] [0..10]"), ("P", "INT", "1", "[INPUT] [0..5]"),
                                  ("R", "INT", "0", "")], "IF P &lt;&gt; 0 THEN\n  R := V / P;\nEND_IF;")
        elsif_guard = _l5x_st("E", _tag("V", "DINT", "[INPUT] [0..10]") + _tag("P", "DINT", "[INPUT] [0..5]")
                              + _tag("H", "BOOL"),
                              ["IF P = 0 THEN", "  H := FALSE;", "ELSIF V MOD P = 1 THEN", "  H := TRUE;",
                               "END_IF;"])
        unguarded_elsif = _l5x_st("E2", _tag("V", "DINT", "[INPUT] [0..10]") + _tag("P", "DINT", "[INPUT] [0..5]")
                                  + _tag("H", "BOOL"),
                                  ["IF V = 0 THEN", "  H := FALSE;", "ELSIF V MOD P = 1 THEN", "  H := TRUE;",
                                   "END_IF;"])
        rll_guard = _l5x_rll("R", _tag("V", "DINT", "[INPUT] [0..10]") + _tag("P", "DINT", "[INPUT] [0..5]")
                             + _tag("Q", "DINT"), ["NEQ(P,0)DIV(V,P,Q);"])
        inv = _inv("TRUE")
        for xml in (if_guard, elsif_guard, rll_guard):
            res = check_invariant(compile_plc(xml), inv, max_scans=3, k_induction=True)
            self.assertEqual(res.status, "UNSAT")
        prog = compile_plc(unguarded_elsif)
        res = check_invariant(prog, inv, max_scans=3)
        self.assertEqual(res.status, "SAT")
        self.assertNotEqual(res.trace[-1].inputs["V"], 0)
        self.assertTrue(replay_trace(prog, inv, res.trace))

    def test_out_of_type_inputs_rejected(self):
        xml = _plcopen("F", [("X", "SINT", "0", "[INPUT]"), ("Y", "SINT", "0", "")], "Y := X;")
        prog = compile_plc(xml)
        inv = _inv("Y < 100")
        self.assertFalse(verify_candidate_trace(prog, inv, [{"X": 128}]))
        self.assertTrue(verify_candidate_trace(prog, inv, [{"X": 127}]))
        res = check_invariant(prog, inv, max_scans=2)
        self.assertEqual(res.status, "SAT")
        self.assertLessEqual(res.trace[-1].inputs["X"], 127)


class RLLInstructionTests(unittest.TestCase):
    def _prog(self, rungs, extra_tags=""):
        tags = _tag("A", "DINT", "[INPUT] [-20..20]") + _tag("B", "DINT", "[INPUT] [-5..5]") + extra_tags
        return compile_plc(_l5x_rll("R", tags, rungs))

    def test_cpt_with_nested_parentheses(self):
        prog = self._prog(["CPT(S,(A + B) * (2 - A / 3));"], _tag("S", "DINT"))
        inv = _inv("S = (A + B) * (2 - A / 3)")
        self.assertEqual(check_invariant(prog, inv, max_scans=2).status, "UNSAT")

    def test_lim_normal_and_inverted_band(self):
        prog = self._prog(["LIM(-5,A,5)OTE(In1);", "LIM(5,A,-5)OTE(Out1);"],
                          _tag("In1", "BOOL") + _tag("Out1", "BOOL"))
        self.assertEqual(check_invariant(prog, _inv("In1 = (A >= -5 AND A <= 5)"), max_scans=2).status, "UNSAT")
        self.assertEqual(check_invariant(prog, _inv("Out1 = (A >= 5 OR A <= -5)"), max_scans=2).status, "UNSAT")

    def test_mod_rll_sign(self):
        prog = self._prog(["NEQ(B,0)MOD(A,B,M);"], _tag("M", "DINT"))
        inv = _inv("M >= 0")
        res = check_invariant(prog, inv, max_scans=2)
        self.assertEqual(res.status, "SAT")
        self.assertLess(res.trace[-1].inputs["A"], 0)
        self.assertTrue(replay_trace(prog, inv, res.trace))

    def test_operand_count_validation(self):
        for rung in ("DIV(A,B);", "CPT(S);", "LIM(0,A);", "GRT(A)OTE(X);", "MOD(A,B,C,D);"):
            with self.assertRaises(ParseError, msg=rung):
                self._prog([rung], _tag("S", "DINT") + _tag("X", "BOOL") + _tag("C", "DINT") + _tag("D", "DINT"))
        with self.assertRaises(ParseError):
            self._prog(["CPT(S,(A+B);"], _tag("S", "DINT"))


class RangeLemmaTests(unittest.TestCase):
    def test_lemmas_restore_inductive_proof_under_wrap(self):
        xml = _plcopen("L", [("Inc", "BOOL", "false", "[INPUT]"), ("N", "INT", "0", ""), ("Dose", "INT", "0", "")],
                       "IF Inc AND N &lt; 25 THEN\n  N := N + 1;\nEND_IF;\nDose := 10 * N;")
        prog = compile_plc(xml)
        lemmas = _inductive_range_lemmas(prog)
        self.assertIn(("N", ">=", 0), lemmas)
        self.assertIn(("N", "<=", 25), lemmas)
        res = check_invariant(prog, _inv("Dose <= 250"), max_scans=2, k_induction=True)
        self.assertEqual(res.verdict, "SAFE_INDUCTIVE")

    def test_lemmas_drop_non_inductive_candidates(self):
        xml = _plcopen("L2", [("D", "INT", "0", "[INPUT] [0..100]"), ("N", "INT", "0", "")], "N := N + D;")
        lemmas = _inductive_range_lemmas(compile_plc(xml))
        self.assertNotIn(("N", "<=", 100), lemmas)
        self.assertNotIn(("N", ">=", 0), lemmas)  # N can wrap negative

    def test_lemmas_never_certify_a_violated_property(self):
        for case in build_cycle5_bmc_suite():
            if case.expected_status != "SAT":
                continue
            prog = compile_plc(case.xml_source)
            res = check_invariant(prog, case.invariant, max_scans=1, k_induction=True)
            self.assertNotEqual(res.verdict, "SAFE_INDUCTIVE", case.case_id)


class Cycle5SuiteTests(unittest.TestCase):
    def test_suite_shape(self):
        cases = build_cycle5_bmc_suite()
        self.assertEqual(len(cases), 24)
        self.assertEqual(sum(c.expected_status == "SAT" for c in cases), 16)
        self.assertEqual(len({c.case_id for c in cases}), 24)

    def test_bmc_suite_metrics(self):
        m = evaluate_cycle5_bmc()
        self.assertEqual((m["tp"], m["fp"], m["tn"], m["fn"]), (16, 0, 8, 0))
        self.assertEqual(m["errors"], 0)
        self.assertEqual(m["false_inductive_proofs"], 0)
        self.assertEqual((m["witness_verified"], m["witness_total"]), (16, 16))
        self.assertEqual(m["inductive_proofs"], 8)

    def test_stress_suite(self):
        s = evaluate_cycle5_stress()
        self.assertEqual(s["passed"], s["total"])
        self.assertEqual(s["total"], 8)

    def test_rsi_eval_includes_cycle5(self):
        report = run_rsi_eval()
        c5 = report["cycle5_integer_semantics_upgraded"]
        self.assertEqual(c5["recall"], 100.0)
        self.assertEqual(c5["fpr"], 0.0)
        self.assertEqual(report["cycle5_stress_integer_semantics"]["passed"], 8)
        for key in ("hard_adversarial_upgraded", "cycle2_st_jsr_analog_upgraded", "cycle3_fbs_udt_aoi_upgraded"):
            self.assertEqual(report[key]["recall"], 100.0, key)
            self.assertEqual(report[key]["fpr"], 0.0, key)
            self.assertEqual(report[key]["witness_soundness"], 100.0, key)
        self.assertEqual(report["murder_board_60"]["recall"], 100.0)


if __name__ == "__main__":
    unittest.main()
