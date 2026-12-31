import json
import unittest

from parsers.register_map import verify_register_map
from verify import check_register_map


class RegisterMapValidationTests(unittest.TestCase):
    def point(self, **changes):
        point = {
            "name": "LEVEL",
            "table": "holding_register",
            "address": 40001,
            "data_type": "FLOAT32",
            "access": "RO",
            "safety": True,
        }
        point.update(changes)
        return point

    def check(self, registers, protocol="modbus"):
        return verify_register_map({"protocol": protocol, "registers": registers})

    def assert_fails(self, report, code):
        self.assertEqual(report["verdict"], "FAIL")
        self.assertIn(code, [i["code"] for i in report["issues"]])

    def test_valid_maps_and_existing_defaults_pass(self):
        valid = [
            {"registers": [self.point()]},
            {"registers": [{"name": "DEFAULT", "address": 40001}]},
            {"registers": [self.point(data_type=" float32 ", access=" ro ")]},
            {"registers": [self.point(eng_min=0, eng_max=100, safety_min=0, safety_max=100)]},
            {"registers": [self.point(safety_min=50, safety_max=50)]},
            {"registers": [
                self.point(),
                self.point(name="NEXT", address=40003, data_type="INT16", safety=False, access="RW"),
            ]},
            {"protocol": "dnp3", "registers": [
                {"name": "DNP", "group": 30, "index": 0, "access": "RO", "safety": True},
            ]},
        ]
        for payload in valid:
            with self.subTest(payload=payload):
                for source in (payload, json.dumps(payload)):
                    report = verify_register_map(source)
                    self.assertEqual(report["verdict"], "PASS", report["issues"])

    def test_unknown_modbus_type_fails(self):
        for dtype in ("FLOAT_32", "STRING", "", None, 32, []):
            with self.subTest(dtype=dtype):
                self.assert_fails(
                    self.check([self.point(data_type=dtype), self.point(name="NEXT", address=40002)]),
                    "UNSUPPORTED_DATA_TYPE",
                )

    def test_unknown_access_fails_for_both_protocols(self):
        for access in ("R/W", "WRITABLE", "", None, 1, []):
            with self.subTest(access=access):
                self.assert_fails(self.check([self.point(access=access)]), "INVALID_ACCESS_MODE")
                self.assert_fails(
                    self.check([{"name": "DNP", "group": 40, "index": 0, "access": access}], "dnp3"),
                    "INVALID_ACCESS_MODE",
                )

    def test_safety_flag_must_be_boolean(self):
        for value in ("false", "true", 0, 1, None):
            with self.subTest(value=value):
                self.assert_fails(self.check([self.point(safety=value)]), "INVALID_SAFETY_FLAG")

    def test_invalid_scaling_values_fail(self):
        fields = ("raw_min", "raw_max", "eng_min", "eng_max", "safety_min", "safety_max")
        for field in fields:
            for value in (float("nan"), float("inf"), float("-inf"), "100", True, [], {}):
                with self.subTest(field=field, value=value):
                    self.assert_fails(self.check([self.point(**{field: value})]), "SCALING_OUT_OF_BOUNDS")

    def test_reversed_safety_limits_fail(self):
        self.assert_fails(
            self.check([self.point(safety_min=100, safety_max=10)]),
            "SCALING_OUT_OF_BOUNDS",
        )

    def test_boolean_addresses_fail(self):
        self.assert_fails(
            self.check([self.point(table="coil", address=True, data_type="BOOL")]),
            "INVALID_ADDRESS_RANGE",
        )
        for group, index in ((True, 0), (0, False)):
            with self.subTest(group=group, index=index):
                self.assert_fails(
                    self.check([{"name": "DNP", "group": group, "index": index}], "dnp3"),
                    "INVALID_ADDRESS_RANGE",
                )

    def test_empty_or_malformed_maps_fail(self):
        payloads = ({}, {"registers": []}, {"registers": None}, {"registers": {}},
                    {"registers": "LEVEL"}, [], None, "text")
        for payload in payloads:
            with self.subTest(payload=payload):
                self.assert_fails(verify_register_map(json.dumps(payload)), "INVALID_REGISTER_MAP")
        for entry in (None, "LEVEL", 1, []):
            with self.subTest(entry=entry):
                self.assert_fails(self.check([entry]), "INVALID_REGISTER_ENTRY")

    def test_unified_check_reports_failure(self):
        report = check_register_map({"registers": [self.point(access="R/W")]})
        self.assertEqual(report["verdict"], "FAIL")
