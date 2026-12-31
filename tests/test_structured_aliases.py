import unittest

from bmc import SafetyInvariant, check_invariant, compile_plc, replay_trace
from parsers.common import ParseError
from parsers.register_map import verify_register_map


def build(logic, kind="ST", extra="", safety=True):
    desc = "<Description>[SAFETY]</Description>" if safety else ""
    if kind == "ST":
        content = f'<STContent><Line Number="0"><![CDATA[{logic}]]></Line></STContent>'
    else:
        content = f'<RLLContent><Rung Number="0"><Text><![CDATA[{logic}]]></Text></Rung></RLLContent>'
    return f'''<RSLogix5000Content TargetName="T"><Controller Name="T">
<DataTypes>
<DataType Name="Inner"><Members><Member Name="Trip" DataType="BOOL"/></Members></DataType>
<DataType Name="Outer"><Members>
<Member Name="Cfg" DataType="Inner"/><Member Name="Other" DataType="BOOL"/>
</Members></DataType>
</DataTypes>
<Tags>
<Tag Name="Unit" DataType="Outer">{desc}</Tag>
<Tag Name="Unit_Extra" DataType="Outer"/>
<Tag Name="Out" DataType="BOOL"/>
<Tag Name="ZAlias" TagType="Alias" AliasFor="Unit"/>
<Tag Name="Chain" TagType="Alias" AliasFor="ZAlias"/>
<Tag Name="ANested" TagType="Alias" AliasFor="ZAlias.Cfg"/>
<Tag Name="InnerAlias" TagType="Alias" AliasFor="ANested"/>
<Tag Name="Direct" TagType="Alias" AliasFor="Unit.Cfg.Trip"/>
{extra}
</Tags>
<Programs><Program Name="P" MainRoutineName="Main"><Routines>
<Routine Name="Main" Type="{kind}">{content}</Routine>
</Routines></Program></Programs></Controller></RSLogix5000Content>'''


def registers(target, access):
    return {
        "controller_id": "T",
        "protocol": "modbus",
        "registers": [{
            "name": target, "table": "holding_register", "address": 40001,
            "data_type": "INT16", "access": access,
        }],
    }


class StructuredAliasTests(unittest.TestCase):
    def test_structured_alias_writes_are_detected_and_replayed(self):
        cases = [
            ("ST", "Unit.Cfg.Trip := TRUE;"),
            ("ST", "Direct := TRUE;"),
            ("ST", "ZAlias.Cfg.Trip := TRUE;"),
            ("ST", "Chain.Cfg.Trip := TRUE;"),
            ("ST", "ANested.Trip := TRUE;"),
            ("ST", "InnerAlias.Trip := TRUE;"),
            ("ST", "IF TRUE THEN ZAlias.Cfg.Trip := TRUE; END_IF;"),
            ("RLL", "OTL(ZAlias.Cfg.Trip);"),
            ("RLL", "OTL(ANested.Trip);"),
            ("ST", "Unit.Cfg.Trip := TRUE; Out := NOT ZAlias.Cfg.Trip;"),
        ]
        for i, (kind, logic) in enumerate(cases):
            with self.subTest(logic=logic):
                p = compile_plc(build(logic, kind))
                expr = "NOT Unit.Cfg.Trip"
                inv = SafetyInvariant("INV-ALIAS", "INTERLOCK_BYPASS", "Trip remains off", expr)
                r = check_invariant(p, inv, max_scans=2, k_induction=True)
                self.assertEqual(r.status, "SAT")
                self.assertTrue(replay_trace(p, inv, r.trace))

    def test_structured_alias_read(self):
        p = compile_plc(build("Unit.Cfg.Trip := TRUE; Out := ZAlias.Cfg.Trip;"))
        inv = SafetyInvariant("INV-READ", "INTERLOCK_BYPASS", "Output remains off", "NOT Out")
        r = check_invariant(p, inv, max_scans=2, k_induction=True)
        self.assertEqual(r.status, "SAT")
        self.assertTrue(replay_trace(p, inv, r.trace))

    def test_safe_controls(self):
        for logic in (
            "ZAlias.Cfg.Trip := FALSE;",
            "Unit.Cfg.Trip := TRUE; Out := NOT ZAlias.Cfg.Trip;",
            "Unit_Extra.Cfg.Trip := TRUE;",
        ):
            with self.subTest(logic=logic):
                p = compile_plc(build(logic))
                expr = "NOT Out" if "Out" in logic else "NOT Unit.Cfg.Trip"
                inv = SafetyInvariant("INV-SAFE", "INTERLOCK_BYPASS", "Safe control", expr)
                r = check_invariant(p, inv, max_scans=2, k_induction=True)
                self.assertEqual(r.status, "UNSAT")
                self.assertEqual(r.verdict, "SAFE_INDUCTIVE")

    def test_cross_artifact_structured_mappings(self):
        p = compile_plc(build("Out := FALSE;"))
        for target in (
            "Unit.Cfg.Trip", "Direct", "Unit", "Unit.Cfg", "ZAlias",
            "ZAlias.Cfg.Trip", "Chain.Cfg", "ANested", "InnerAlias.Trip",
        ):
            with self.subTest(target=target):
                r = verify_register_map(registers(target, "RW"), plc_program=p)
                self.assertEqual(r["verdict"], "FAIL")
                self.assertIn("CROSS_ARTIFACT_SAFETY_WRITE", [i["code"] for i in r["issues"]])
                ro = verify_register_map(registers(target, "RO"), plc_program=p)
                self.assertEqual(ro["verdict"], "PASS")
        for target in ("Unit_Extra", "Uni", "Unit_Extra.Cfg.Trip"):
            with self.subTest(target=target):
                self.assertEqual(
                    verify_register_map(registers(target, "RW"), plc_program=p)["verdict"],
                    "PASS",
                )
        nonsafety = compile_plc(build("Out := FALSE;", safety=False))
        self.assertEqual(
            verify_register_map(registers("ZAlias", "RW"), plc_program=nonsafety)["verdict"],
            "PASS",
        )

    def test_safety_marking_on_alias_propagates(self):
        extra = '<Tag Name="Marked" TagType="Alias" AliasFor="Unit"><Description>[SAFETY]</Description></Tag>'
        p = compile_plc(build("Out := FALSE;", extra=extra, safety=False))
        for target in ("Marked", "Unit.Cfg.Trip", "ZAlias.Other"):
            with self.subTest(target=target):
                r = verify_register_map(registers(target, "RW"), plc_program=p)
                self.assertEqual(r["verdict"], "FAIL")

    def test_structured_alias_cycle_rejected(self):
        extra = '<Tag Name="LoopA" TagType="Alias" AliasFor="LoopA.Cfg"/>'
        with self.assertRaises(ParseError):
            compile_plc(build("Out := FALSE;", extra=extra))


def aoi_def(name, body, params="", locals_=""):
    return f'''<AddOnInstructionDefinition Name="{name}">
<Parameters>{params}</Parameters><LocalTags>{locals_}</LocalTags>
<Routines><Routine Name="Logic" Type="ST"><STContent><Line Number="0"><![CDATA[{body}]]></Line></STContent></Routine></Routines>
</AddOnInstructionDefinition>'''


def with_aois(xml, *defs):
    return xml.replace(
        "<Programs>",
        "<AddOnInstructionDefinitions>" + "".join(defs) + "</AddOnInstructionDefinitions><Programs>",
    )


class StructuredAliasCrossContextTests(unittest.TestCase):
    def check(self, xml, expression, expected):
        p = compile_plc(xml)
        inv = SafetyInvariant("INV-CONTEXT", "INTERLOCK_BYPASS", "Context", expression)
        r = check_invariant(p, inv, max_scans=2, k_induction=True)
        self.assertEqual(r.status, expected)
        if expected == "SAT":
            self.assertTrue(replay_trace(p, inv, r.trace))
        else:
            self.assertEqual(r.verdict, "SAFE_INDUCTIVE")
        return p

    def test_aoi_bodies_resolve_aliases(self):
        for target in ("Direct", "ZAlias.Cfg.Trip", "Chain.Cfg.Trip", "ANested.Trip"):
            with self.subTest(target=target):
                xml = with_aois(build("Block(I1);"), aoi_def("Block", f"{target} := TRUE;"))
                self.check(xml, "NOT Unit.Cfg.Trip", "SAT")

    def test_nested_aoi_aliases_and_arguments(self):
        for body in (
            "Inner(I2);",
            "Inner(I2, ZAlias.Cfg.Trip);",
            "Inner(I2, Y := ANested.Trip);",
        ):
            with self.subTest(body=body):
                if body == "Inner(I2);":
                    inner = aoi_def("Inner", "Chain.Cfg.Trip := TRUE;")
                else:
                    inner = aoi_def(
                        "Inner", "Y := TRUE;",
                        '<Parameter Name="Y" Usage="Output" DataType="BOOL"/>',
                    )
                xml = with_aois(build("Block(I1);"), aoi_def("Block", body), inner)
                self.check(xml, "NOT Unit.Cfg.Trip", "SAT")

    def test_aoi_local_names_shadow_aliases(self):
        xml = with_aois(
            build("Block(I1);"),
            aoi_def(
                "Block", "ZAlias := TRUE; Direct := TRUE;",
                '<Parameter Name="Direct" Usage="InOut" DataType="BOOL"/>',
                '<LocalTag Name="ZAlias" DataType="BOOL"/>',
            ),
        )
        self.check(xml, "NOT Unit.Cfg.Trip", "UNSAT")

        xml = with_aois(
            build("Block(I1, ZAlias := Unit_Extra.Cfg.Trip);"),
            aoi_def(
                "Block", "Out := ZAlias;",
                '<Parameter Name="ZAlias" Usage="Input" DataType="BOOL"/>',
            ),
        )
        self.check(xml, "NOT Out", "UNSAT")

        xml = with_aois(
            build("Block(I1);"),
            aoi_def("Block", "ZAlias.Cfg.Trip := TRUE;",
                    locals_='<LocalTag Name="ZAlias" DataType="Outer"/>'),
        )
        self.check(xml, "NOT Unit.Cfg.Trip", "UNSAT")

    def test_subroutine_and_program_scoped_aliases(self):
        xml = build("JSR(Sub);", extra="")
        xml = xml.replace(
            '<Tag Name="ZAlias" TagType="Alias" AliasFor="Unit"/>', ""
        ).replace("<Routines>", '<Tags><Tag Name="ZAlias" TagType="Alias" AliasFor="Unit"/></Tags><Routines>')
        sub = '<Routine Name="Sub" Type="ST"><STContent><Line Number="0"><![CDATA[Chain.Cfg.Trip := TRUE;]]></Line></STContent></Routine>'
        xml = xml.replace("</Routines>", sub + "</Routines>")
        self.check(xml, "NOT Unit.Cfg.Trip", "SAT")

    def test_long_mixed_alias_chain(self):
        extra = []
        prev = "Unit"
        for i in range(20):
            name = f"L{i}"
            extra.append(f'<Tag Name="{name}" TagType="Alias" AliasFor="{prev}"/>')
            prev = name
        extra.append('<Tag Name="Leaf" TagType="Alias" AliasFor="L19.Cfg"/>')
        extra.append('<Tag Name="LeafTrip" TagType="Alias" AliasFor="Leaf.Trip"/>')
        for target, read in (("L19.Cfg.Trip", "LeafTrip"), ("LeafTrip", "L7.Cfg.Trip")):
            with self.subTest(target=target):
                p = self.check(
                    build(f"{target} := TRUE; Out := {read};", extra="".join(extra)),
                    "NOT Out", "SAT",
                )
                self.assertFalse(any(k.startswith(("L19.", "L7.", "Leaf")) for k in p.variables))

    def test_undeclared_structure_alias(self):
        extra = '<Tag Name="XAlias" TagType="Alias" AliasFor="External"/>'
        p = self.check(
            build("XAlias.Field := TRUE; Out := External.Field;", extra=extra),
            "NOT Out", "SAT",
        )
        self.assertNotIn("XAlias.Field", p.variables)
        self.assertFalse(p.variables["External.Field"].is_input)
        self.check(
            build("External.Field := TRUE; Out := NOT XAlias.Field;", extra=extra),
            "NOT Out", "UNSAT",
        )

    def test_safety_alias_marks_later_created_variables(self):
        extra = '<Tag Name="MarkedExternal" TagType="Alias" AliasFor="External" Safety="true"/>'
        p = compile_plc(build("External.Field := TRUE;", extra=extra, safety=False))
        self.assertTrue(p.variables["External.Field"].is_safety)
        for target in ("MarkedExternal", "MarkedExternal.Field", "External.Field"):
            with self.subTest(target=target):
                r = verify_register_map(registers(target, "RW"), plc_program=p)
                self.assertIn("CROSS_ARTIFACT_SAFETY_WRITE", [i["code"] for i in r["issues"]])

        marked = '<Tag Name="MarkedAOI" TagType="Alias" AliasFor="I1" Safety="true"/>'
        xml = with_aois(
            build("Block(I1);", extra=marked, safety=False),
            aoi_def("Block", "Flag := TRUE;", locals_='<LocalTag Name="Flag" DataType="BOOL"/>'),
        )
        p = compile_plc(xml)
        self.assertTrue(p.variables["I1.Flag"].is_safety)

    def test_register_bit_members_of_safety_tags(self):
        p = compile_plc(build("Out := FALSE;"))
        for protocol in ("modbus", "dnp3"):
            for field in ("plc_tag", "tag", "name"):
                for target in ("Unit.Cfg.Trip.0", "Direct.0", "ZAlias.Cfg.Trip.1", "CHAIN.CFG.TRIP.2"):
                    with self.subTest(protocol=protocol, field=field, target=target):
                        m = registers("Display", "RW")
                        m["protocol"] = protocol
                        reg = m["registers"][0]
                        reg[field] = target
                        if protocol == "dnp3":
                            reg.pop("table")
                            reg.pop("address")
                            reg["group"] = 12
                            reg["index"] = 0
                        rw = verify_register_map(m, plc_program=p)
                        self.assertIn("CROSS_ARTIFACT_SAFETY_WRITE", [i["code"] for i in rw["issues"]])
                        reg["access"] = "RO"
                        ro = verify_register_map(m, plc_program=p)
                        self.assertEqual(ro["verdict"], "PASS", ro["issues"])

    def test_partial_structure_safety_sibling_control(self):
        xml = build("Out := FALSE;", safety=False)
        xml = xml.replace(
            '<Member Name="Trip" DataType="BOOL"/>',
            '<Member Name="Trip" DataType="BOOL"><Description>[SAFETY]</Description></Member>',
        )
        p = compile_plc(xml)
        for target in ("Unit", "Chain", "ANested", "ZAlias.Cfg.Trip"):
            with self.subTest(target=target):
                self.assertEqual(verify_register_map(registers(target, "W"), plc_program=p)["verdict"], "FAIL")
        for target in ("Unit.Other", "ZAlias.Other", "Chain.Other", "Unit_Extra.Other.0"):
            with self.subTest(target=target):
                self.assertEqual(verify_register_map(registers(target, "W"), plc_program=p)["verdict"], "PASS")
        explicit = '<Tag Name="MarkedOther" TagType="Alias" AliasFor="Unit.Other"/>'
        p2 = compile_plc(xml.replace("</Tags>", explicit + "</Tags>", 1))
        self.assertEqual(verify_register_map(registers("MarkedOther", "RW"), plc_program=p2)["verdict"], "PASS")

    def test_indirect_structured_cycle(self):
        extra = (
            '<Tag Name="CycleA" TagType="Alias" AliasFor="CycleB.Cfg"/>'
            '<Tag Name="CycleB" TagType="Alias" AliasFor="CycleA"/>'
        )
        with self.assertRaises(ParseError):
            compile_plc(build("Out := FALSE;", extra=extra))

    def test_unused_safety_alias_and_explicit_safety_tags(self):
        extra = '<Tag Name="MarkedExternal" TagType="Alias" AliasFor="External" Safety="true"/>'
        p = compile_plc(build("Out := FALSE;", extra=extra, safety=False))
        for target in ("MarkedExternal", "External", "External.0"):
            with self.subTest(target=target):
                rw = verify_register_map(registers(target, "RW"), plc_program=p)
                self.assertIn("CROSS_ARTIFACT_SAFETY_WRITE", [i["code"] for i in rw["issues"]])
                self.assertEqual(verify_register_map(registers(target, "RO"), plc_program=p)["verdict"], "PASS")
        for target in ("Unit", "Unit.Cfg", "Unit.Cfg.Trip"):
            with self.subTest(explicit=target):
                rw = verify_register_map(registers(target, "RW"), plc_safety_tags=["Unit.Cfg.Trip"])
                self.assertIn("CROSS_ARTIFACT_SAFETY_WRITE", [i["code"] for i in rw["issues"]])
        self.assertEqual(
            verify_register_map(registers("Unit_Extra", "RW"), plc_safety_tags=["Unit.Cfg.Trip"])["verdict"],
            "PASS",
        )
