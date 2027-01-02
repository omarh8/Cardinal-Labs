"""Soundness, determinism, and COI slicing regression tests for hot-path BMC optimizations."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import bmc.solver as solver_mod
from bmc.ast_nodes import AssignStmt, BinExpr, IfStmt, LitExpr, PLCProgram, VarDecl, VarExpr
from bmc.invariants import SafetyInvariant
from bmc.solver import check_invariant, replay_trace


class TestHotPathSoundnessAndDeterminism(unittest.TestCase):
    def test_smt2_bit_exact_determinism_across_reused_and_fresh_contexts(self):
        prog = PLCProgram(
            controller_id="DET-01",
            fmt="L5X",
            source_sha256="a" * 64,
            variables={
                "INC": VarDecl("INC", "BOOL", is_input=True, initial=False),
                "SP": VarDecl("SP", "INT", is_input=False, initial=40, int_bits=16, int_signed=True),
            },
            statements=(
                IfStmt(
                    branches=((VarExpr("INC"), (AssignStmt("SP", BinExpr("+", VarExpr("SP"), LitExpr(15))),)),),
                    else_body=(),
                ),
            ),
        )
        inv = SafetyInvariant(id="INV-DET", attack_class="SETPOINT_TAMPERING", description="SP <= 90", expression="SP <= 90")

        solver_mod._THREAD_LOCAL.z3_ctx = None
        r_fresh = check_invariant(prog, inv, max_scans=8, k_induction=True, adaptive=True)
        r_reused = check_invariant(prog, inv, max_scans=8, k_induction=True, adaptive=True)

        self.assertEqual(r_fresh.status, "SAT")
        self.assertEqual(r_fresh.violation_scan, 3)
        self.assertEqual(r_reused.violation_scan, 3)
        self.assertEqual(r_fresh.smt2_sha256, r_reused.smt2_sha256)
        self.assertEqual(r_fresh.smt2_query, r_reused.smt2_query)
        self.assertTrue(replay_trace(prog, inv, r_fresh.trace))

    def test_coi_slicing_preserves_full_program_witness_replay_and_div_zero_faults(self):
        # 200 dead variables + 1 active safety variable + 1 unrelated div-by-zero fault
        variables: dict[str, VarDecl] = {
            f"DEAD_{i}": VarDecl(f"DEAD_{i}", "INT", is_input=False, initial=i, int_bits=16, int_signed=True)
            for i in range(200)
        }
        variables["DEAD_IN"] = VarDecl("DEAD_IN", "INT", is_input=True, initial=5, min_val=1, max_val=10)
        variables["DENOM"] = VarDecl("DENOM", "INT", is_input=True, initial=1, min_val=0, max_val=5)
        variables["QUOT"] = VarDecl("QUOT", "INT", is_input=False, initial=0, int_bits=16, int_signed=True)
        variables["SAFE_OUT"] = VarDecl("SAFE_OUT", "BOOL", is_input=False, initial=True)

        prog = PLCProgram(
            controller_id="COI-DIV-01",
            fmt="L5X",
            source_sha256="b" * 64,
            variables=variables,
            statements=(
                AssignStmt("DEAD_0", BinExpr("+", VarExpr("DEAD_0"), VarExpr("DEAD_IN"))),
                AssignStmt("QUOT", BinExpr("/", LitExpr(10), VarExpr("DENOM"))),
            ),
        )
        # Invariant only mentions SAFE_OUT (always True), yet DENOM=0 causes a runtime fault!
        inv = SafetyInvariant(id="INV-COI", attack_class="INTERLOCK_BYPASS", description="SAFE_OUT", expression="SAFE_OUT")
        res = check_invariant(prog, inv, max_scans=4, k_induction=True, adaptive=True)

        self.assertEqual(res.status, "SAT")
        self.assertEqual(res.violation_scan, 0)
        self.assertTrue(res.trace[0].runtime_fault)
        # Full-program concrete replay must succeed even though 200 dead vars were sliced out of Z3
        self.assertTrue(replay_trace(prog, inv, res.trace))

    def test_flow_sensitive_interval_propagation_preserves_real_16bit_wraparound(self):
        # Starts near 32767 so +5 MUST wrap to -32764 on scan 0 (must NOT be elided by intervals!)
        prog = PLCProgram(
            controller_id="WRAP-16",
            fmt="L5X",
            source_sha256="c" * 64,
            variables={
                "STEP": VarDecl("STEP", "BOOL", is_input=True, initial=False),
                "CNT": VarDecl("CNT", "INT", is_input=False, initial=32765, int_bits=16, int_signed=True),
            },
            statements=(
                IfStmt(
                    branches=((VarExpr("STEP"), (AssignStmt("CNT", BinExpr("+", VarExpr("CNT"), LitExpr(5))),)),),
                    else_body=(),
                ),
            ),
        )
        inv = SafetyInvariant(id="INV-WRAP", attack_class="SETPOINT_TAMPERING", description="CNT >= 0", expression="CNT >= 0")
        res = check_invariant(prog, inv, max_scans=4, k_induction=True, adaptive=True)

        self.assertEqual(res.status, "SAT")
        self.assertEqual(res.violation_scan, 0)
        self.assertEqual(res.trace[0].state["CNT"], -32766)
        self.assertTrue(replay_trace(prog, inv, res.trace))


if __name__ == "__main__":
    unittest.main()
