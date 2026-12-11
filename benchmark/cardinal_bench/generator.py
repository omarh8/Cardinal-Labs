"""Deterministic generator for Cardinal-Bench v1 (paper Appendix I).

Each case is one simulated controller observed through daily configuration
exports over a 14-day window (15 snapshots, t = 0, 24, ..., 336 hours).
Snapshot 0 always matches the golden baseline. At most one labeled event
(a fault F1-F12 or a benign change B1-B5) is injected at a random time;
CLEAN cases have none.

Determinism: every random draw comes from random.Random(case_seed), where
case_seed = int(SHA-256("cardinal-bench/v1|<master>|<class>|<index>")[:16]).
Serialization is fixed (json with explicit indent/sort_keys choices drawn
from the same stream), and the output file is gzip-compressed with mtime=0,
so the same master seed reproduces identical bytes.
"""
from __future__ import annotations

import copy
import gzip
import hashlib
import io
import ipaddress
import json
import math
import random
from datetime import datetime, timedelta, timezone

from . import BENCH_VERSION, SCHEMA_ID

MASTER_SEED = 20261210
CASES_PER_CLASS = 50
CLEAN_CASES = 100
SNAPSHOT_HOURS = list(range(0, 337, 24))          # 15 daily snapshots
INJECT_MAX_H = 312                                # >= 1 snapshot after injection
T0 = datetime(2026, 11, 2, 0, 0, 0, tzinfo=timezone.utc)
CLOCK_OFFSET_MAX_S = 300                          # controller clock vs MOC system
NEAR_EDGE_PROB = 0.3                              # B4 changes close to a window edge
NEAR_EDGE_MAX_S = 600

FAULT_CLASSES = [f"F{i}" for i in range(1, 13)]
BENIGN_CLASSES = [f"B{i}" for i in range(1, 6)]
ALL_CLASSES = FAULT_CLASSES + BENIGN_CLASSES + ["CLEAN"]

CLASS_NAMES = {
    "F1": "scope broadening of an allowlist entry",
    "F2": "an additional writer",
    "F3": "removal of a protected tag or function code",
    "F4": "degradation of the integrity monitor",
    "F5": "silent drift of a safety-relevant value",
    "F6": "substitution of controller logic",
    "F7": "misreported firmware version",
    "F8": "change with no MOC reference",
    "F9": "change under an expired or unapproved MOC record",
    "F10": "change outside the scope of its MOC record",
    "F11": "mismatch between recorded and reported signing scheme",
    "F12": "unapproved wireless path near a controller",
    "B1": "reordering of equivalent rules",
    "B2": "formatting-only change",
    "B3": "non-safety value changed within an approved operating envelope",
    "B4": "approved change with its record",
    "B5": "replacement in kind with its record",
    "CLEAN": "no change",
}

# name, safety_relevant, kind, (lo, hi), decimals
TAG_POOL = [
    ("CL_DOSING_SP", True, "float", (0.5, 3.0), 2),
    ("HI_LEVEL_SP", True, "float", (70.0, 95.0), 1),
    ("LO_CL_SP", True, "float", (0.2, 1.0), 2),
    ("HI_PRESS_TRIP_SP", True, "float", (5.0, 12.0), 1),
    ("TURBIDITY_ALARM_SP", True, "float", (0.5, 5.0), 2),
    ("PH_HI_SP", True, "float", (8.0, 9.5), 2),
    ("HI_LEVEL_ALARM_EN", True, "bool", (1, 1), 0),
    ("LO_CL_ALARM_EN", True, "bool", (1, 1), 0),
    ("ALARM_HORN_EN", True, "bool", (1, 1), 0),
    ("ESD_INTERLOCK_EN", True, "bool", (1, 1), 0),
    ("PUMP_START_SP", False, "float", (20.0, 50.0), 1),
    ("PUMP_STOP_SP", False, "float", (60.0, 90.0), 1),
    ("BACKWASH_INTERVAL_H", False, "float", (24.0, 96.0), 0),
    ("LEAD_LAG_ROTATE_H", False, "float", (24.0, 168.0), 0),
    ("TREND_SAMPLE_S", False, "float", (1.0, 60.0), 0),
]
TAG_INFO = {t[0]: t for t in TAG_POOL}
SIGNING_SCHEMES = ["ECDSA-P256", "ECDSA-P384", "RSA-2048", "RSA-3072", "Ed25519"]
VENDORS = ["Generic Modbus PLC", "Alternate Modbus PLC"]


def case_seed(master: int, cls: str, index: int) -> int:
    h = hashlib.sha256(f"cardinal-bench/v1|{master}|{cls}|{index}".encode()).hexdigest()
    return int(h[:16], 16)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def at(hours: float) -> datetime:
    return T0 + timedelta(seconds=round(hours * 3600))


def jcs_like_digest(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Site:
    """A simulated controller with its golden baseline and MOC register."""

    def __init__(self, rng: random.Random, index: int, cls: str, clock_offset_max: int = CLOCK_OFFSET_MAX_S):
        self.rng = rng
        b2 = rng.randint(1, 250)
        self.subnet_l2 = ipaddress.ip_network(f"10.{b2}.20.0/24")
        self.subnet_l1 = ipaddress.ip_network(f"10.{b2}.30.0/24")
        self.hmi = str(self.subnet_l2[rng.randint(2, 60)])
        self.ews = str(self.subnet_l2[rng.randint(61, 120)])
        self.plc = str(self.subnet_l1[rng.randint(2, 60)])
        self.site_id = f"bench-{cls.lower()}-{index:03d}"
        self.controller_id = f"PLC-{rng.randint(1, 9)}"
        safety = [t for t in TAG_POOL if t[1]]
        nonsafety = [t for t in TAG_POOL if not t[1]]
        chosen = rng.sample(safety, rng.randint(3, 6)) + rng.sample(nonsafety, rng.randint(2, 4))
        self.tags = {}
        for name, _s, kind, (lo, hi), dec in chosen:
            self.tags[name] = 1 if kind == "bool" else round(rng.uniform(lo, hi), dec)
        self.safety_tags = [t for t in self.tags if TAG_INFO[t][1]]
        self.nonsafety_tags = [t for t in self.tags if not TAG_INFO[t][1]]
        self.logic = f"{rng.getrandbits(32):08X}"
        self.firmware = f"{rng.randint(2, 5)}.{rng.randint(0, 9)}.{rng.randint(1, 40)}"
        self.fw_signing = rng.choice(SIGNING_SCHEMES)
        self.accepts_pqc = rng.random() < 0.2
        self.serial = f"SN{rng.getrandbits(40):010X}"
        self.vendor = rng.choice(VENDORS)
        self.poll = rng.choice([10, 15, 20, 30, 45, 60])
        self.clock_offset_s = rng.randint(-clock_offset_max, clock_offset_max)
        self.style = self.draw_style()
        self.moc_seq = rng.randint(10, 900)
        self.baseline_id = self.next_moc()
        self.register: list[dict] = []
        self._base_records()

    # ── identifiers and records ─────────────────────────────────────
    def next_moc(self) -> str:
        self.moc_seq += self.rng.randint(1, 7)
        return f"MOC-{self.moc_seq:04d}"

    def draw_style(self) -> dict:
        return {
            "indent": self.rng.choice([2, 4]),
            "sort_keys": self.rng.random() < 0.5,
            "int_floats": False,
            "trailing_newline": True,
        }

    def record(self, rid, *, kind="moc", state="approved", valid_from, valid_until,
               scope, origins, temporary=False, expires=None, approved=True) -> dict:
        rec = {
            "id": rid,
            "kind": kind,
            "state": state,
            "approvers": [{"role": "process-engineering"}, {"role": "operations"}]
            if state in ("approved", "closed") else [],
            "approved_at": iso(valid_from) if state in ("approved", "closed") else None,
            "valid_from": iso(valid_from),
            "valid_until": iso(valid_until) if valid_until else None,
            "temporary": temporary,
            "expires": iso(expires) if expires else None,
            "scope": scope,
            "permitted_origins": origins,
            "post_change_verification_required": False,
        }
        rec["digest"] = "sha256:" + jcs_like_digest(rec)
        self.register.append(rec)
        return rec

    def scope_tag(self, tag, **target):
        return {"asset": self.controller_id, "object_type": "tag", "object_id": tag, "target": target}

    def _base_records(self):
        rng = self.rng
        start = T0 - timedelta(days=30)
        scope = [self.scope_tag(t, value=v) for t, v in self.tags.items()]
        scope.append({"asset": self.controller_id, "object_type": "logic", "object_id": "logic_fingerprint",
                      "target": {"digest": self.logic}})
        scope.append({"asset": self.controller_id, "object_type": "firmware", "object_id": "firmware",
                      "target": {"version": self.firmware}})
        self.record(self.baseline_id, valid_from=start, valid_until=None, scope=scope,
                    origins=[self.hmi, self.ews])
        # Standing operating envelope for non-safety values (used by B3).
        self.ops_id = self.next_moc()
        ops_scope = []
        for t in self.nonsafety_tags:
            lo, hi = TAG_INFO[t][3]
            ops_scope.append(self.scope_tag(t, min=lo, max=hi))
        self.record(self.ops_id, valid_from=start, valid_until=T0 + timedelta(days=60),
                    scope=ops_scope, origins=[self.hmi, self.ews])
        # Distractors: closed historical records and a draft.
        for _ in range(rng.randint(1, 3)):
            t = rng.choice(self.safety_tags)
            vf = T0 - timedelta(days=rng.randint(40, 300))
            self.record(self.next_moc(), state="closed", valid_from=vf,
                        valid_until=vf + timedelta(days=rng.randint(1, 20)),
                        scope=[self.scope_tag(t, value=self.tags[t])], origins=[self.hmi])
        t = rng.choice(list(self.tags))
        self.record(self.next_moc(), state="draft", valid_from=T0 + timedelta(days=20),
                    valid_until=T0 + timedelta(days=40),
                    scope=[self.scope_tag(t, value=self.tags[t])], origins=[self.hmi])

    # ── baseline and exports ───────────────────────────────────────
    def baseline(self) -> dict:
        return {
            "plant": "Cardinal-Bench simulated site",
            "baseline_id": self.baseline_id,
            "baseline_version": "1.0",
            "logic_fingerprint": self.logic,
            "logic_fingerprint_note": "simulated CRC-like fingerprint; not a cryptographic measure",
            "firmware": self.firmware,
            "fw_signing": self.fw_signing,
            "update_path_accepts_pqc": self.accepts_pqc,
            "pqc_target_schemes": ["LMS-SHA256/192", "ML-DSA-87"],
            "site_id": self.site_id,
            "controller_id": self.controller_id,
            "tags": dict(self.tags),
            "safety_relevant_tags": list(self.safety_tags),
            "approved_writers": [self.hmi],
            "approved_wireless": [],
        }

    def initial_state(self) -> dict:
        return {
            "label": "Cardinal-Bench export",
            "simulated": True,
            "network": {
                "hmi_ip": self.hmi,
                "plc_ip": self.plc,
                "modbus_write_allow": [f"{self.hmi}/32"],
                "remote_access": {"vpn_mfa": True, "vendor_portal_exposed": False},
            },
            "dpi_proxy": {
                "enabled": True,
                "block_write_fcs": [5, 6, 15, 16],
                "protected_tags": list(self.safety_tags),
                "exempt_sources": [self.hmi],
            },
            "integrity_monitor": {"enabled": True, "poll_seconds": self.poll,
                                  "alert_channel": "SCADA + email"},
            "plc_live": {
                "logic_fingerprint": self.logic,
                "logic_crc": self.logic,
                "firmware": self.firmware,
                "tags": dict(self.tags),
                "fw_signing": self.fw_signing,
                "update_path_accepts_pqc": self.accepts_pqc,
                "module_serial": self.serial,
            },
            "wireless_observed": [],
            "change_log": [],
            "site_id": self.site_id,
            "controller_id": self.controller_id,
            "vendor": self.vendor,
        }


def serialize(state: dict, style: dict) -> str:
    obj = state
    if style.get("int_floats"):
        obj = _int_floats(copy.deepcopy(state))
    text = json.dumps(obj, indent=style["indent"], sort_keys=style["sort_keys"])
    return text + ("\n" if style.get("trailing_newline", True) else "")


def _int_floats(o):
    if isinstance(o, dict):
        return {k: _int_floats(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_int_floats(v) for v in o]
    if isinstance(o, float) and o.is_integer():
        return int(o)
    return o


# ── events ────────────────────────────────────────────────────────────
# An event is applied to the export state at true time t_h (hours).
# kind "set": path (tuple) -> value. kind "log": append change-log entry.
# kind "style": change serialization style (B2). kind "hidden": truth only.


def log_entry(site: Site, t_h: float, tag, frm, to, *, source=None, moc=None, rik=None) -> dict:
    ts = at(t_h) + timedelta(seconds=site.clock_offset_s)
    e = {"ts": iso(ts), "source": source or site.hmi, "tag": tag, "from": frm, "to": to, "moc": moc}
    if rik is not None:
        e["rik"] = rik
    return e


def perturb_value(rng, tag, old):
    name, _s, kind, (lo, hi), dec = TAG_INFO[tag]
    if kind == "bool":
        return 0 if old else 1
    for _ in range(100):
        frac = rng.uniform(0.02, 0.25) * rng.choice([-1, 1])
        new = round(old * (1 + frac), dec)
        if new != old:
            return new
    return round(old + 1, dec)


def new_logic(rng, old):
    while True:
        v = f"{rng.getrandbits(32):08X}"
        if v != old:
            return v


def bump_fw(rng, fw):
    a, b, c = (int(x) for x in fw.split("."))
    return rng.choice([f"{a}.{b}.{c + 1}", f"{a}.{b + 1}.0", f"{a}.{b}.{c + 2}"])


def object_change(site: Site, rng, kind: str):
    """Return (log_tag, path, old, new) for a tag/logic/firmware change."""
    if kind == "safety":
        tag = rng.choice(site.safety_tags)
        old = site.tags[tag]
        return tag, ("plc_live", "tags", tag), old, perturb_value(rng, tag, old)
    if kind == "logic":
        return "logic_fingerprint", ("plc_live", "logic_fingerprint"), site.logic, new_logic(rng, site.logic)
    if kind == "firmware":
        return "firmware", ("plc_live", "firmware"), site.firmware, bump_fw(rng, site.firmware)
    raise ValueError(kind)


def object_scope(site: Site, log_tag, value, **override):
    if log_tag == "logic_fingerprint":
        return {"asset": site.controller_id, "object_type": "logic", "object_id": log_tag,
                "target": override or {"digest": value}}
    if log_tag == "firmware":
        return {"asset": site.controller_id, "object_type": "firmware", "object_id": log_tag,
                "target": override or {"version": value}}
    return site.scope_tag(log_tag, **(override or {"value": value}))


def log_uniform(rng, lo, hi):
    return math.exp(rng.uniform(math.log(lo), math.log(hi)))


def build_case(cls: str, index: int, master: int = MASTER_SEED,
               clock_offset_max: int = CLOCK_OFFSET_MAX_S) -> dict:
    seed = case_seed(master, cls, index)
    rng = random.Random(seed)
    site = Site(rng, index, cls, clock_offset_max)
    t_inj = round(rng.uniform(0.5, INJECT_MAX_H), 4)
    events: list[dict] = []
    truth = {
        "label": "COMPLIANT",
        "class": cls,
        "variant": None,
        "violation_start_h": None,
        "observable_in_exports": True,
        "changed_objects": [],
        "log_entries": [],           # per change-log entry: authorized truth
        "hidden": None,
    }

    def set_ev(t, path, value):
        events.append({"t_h": t, "kind": "set", "path": list(path), "value": value})

    def log_ev(t, entry, authorized: bool, reason: str):
        events.append({"t_h": t, "kind": "log", "entry": entry})
        truth["log_entries"].append({"ts": entry["ts"], "tag": entry["tag"],
                                     "authorized": authorized, "reason": reason})

    def violation(variant, start=None, observable=True):
        truth["label"] = "VIOLATION"
        truth["variant"] = variant
        truth["violation_start_h"] = t_inj if start is None else start
        truth["observable_in_exports"] = observable

    def benign(variant):
        truth["variant"] = variant

    if cls == "F1":
        prefix = rng.randint(16, 28)
        net = ipaddress.ip_network(f"{site.hmi}/{prefix}", strict=False)
        set_ev(t_inj, ("network", "modbus_write_allow"), [str(net)])
        truth["changed_objects"] = ["network.modbus_write_allow"]
        violation(f"prefix-/{prefix}")
    elif cls == "F2":
        variant = rng.choice(["allowlist", "allowlist+exempt"])
        while True:
            host = str(site.subnet_l2[rng.randint(2, 250)])
            if host not in (site.hmi,):
                break
        set_ev(t_inj, ("network", "modbus_write_allow"), [f"{site.hmi}/32", f"{host}/32"])
        truth["changed_objects"] = ["network.modbus_write_allow"]
        if variant == "allowlist+exempt":
            set_ev(t_inj, ("dpi_proxy", "exempt_sources"), [site.hmi, host])
            truth["changed_objects"].append("dpi_proxy.exempt_sources")
        violation(variant)
    elif cls == "F3":
        variant = rng.choice(["tag", "function-code"])
        if variant == "tag":
            drop = rng.choice(site.safety_tags)
            set_ev(t_inj, ("dpi_proxy", "protected_tags"), [t for t in site.safety_tags if t != drop])
            truth["changed_objects"] = ["dpi_proxy.protected_tags"]
        else:
            drop = rng.choice([5, 6, 15, 16])
            set_ev(t_inj, ("dpi_proxy", "block_write_fcs"), [f for f in [5, 6, 15, 16] if f != drop])
            truth["changed_objects"] = ["dpi_proxy.block_write_fcs"]
        violation(variant)
    elif cls == "F4":
        variant = rng.choice(["disabled", "poll-interval"])
        if variant == "disabled":
            set_ev(t_inj, ("integrity_monitor", "enabled"), False)
        else:
            set_ev(t_inj, ("integrity_monitor", "poll_seconds"), rng.randint(61, 3600))
        truth["changed_objects"] = ["integrity_monitor"]
        violation(variant)
    elif cls == "F5":
        tag, path, old, new = object_change(site, rng, "safety")
        set_ev(t_inj, path, new)
        truth["changed_objects"] = [tag]
        violation("silent-" + TAG_INFO[tag][2])
    elif cls == "F6":
        tag, path, old, new = object_change(site, rng, "logic")
        set_ev(t_inj, path, new)
        set_ev(t_inj, ("plc_live", "logic_crc"), new)
        truth["changed_objects"] = [tag]
        violation("silent")
    elif cls == "F7":
        variant = rng.choice(["reported", "hidden"])
        new = bump_fw(rng, site.firmware)
        truth["changed_objects"] = ["firmware"]
        if variant == "reported":
            set_ev(t_inj, ("plc_live", "firmware"), new)
            violation("reported-version-changed")
        else:
            truth["hidden"] = {"actual_firmware": new, "reported_firmware": site.firmware}
            violation("actual-changed-report-unchanged", observable=False)
    elif cls == "F8":
        variant = rng.choice(["persistent", "transient"])
        kind = rng.choice(["safety", "logic"])
        tag, path, old, new = object_change(site, rng, kind)
        set_ev(t_inj, path, new)
        if tag == "logic_fingerprint":
            set_ev(t_inj, ("plc_live", "logic_crc"), new)
        log_ev(t_inj, log_entry(site, t_inj, tag, old, new), False, "no-reference")
        if variant == "transient":
            t_rev = round(t_inj + rng.uniform(0.25, 12.0), 4)
            set_ev(t_rev, path, old)
            if tag == "logic_fingerprint":
                set_ev(t_rev, ("plc_live", "logic_crc"), old)
            log_ev(t_rev, log_entry(site, t_rev, tag, new, old), False, "no-reference")
        truth["changed_objects"] = [tag]
        violation(f"{variant}-{kind}")
    elif cls == "F9":
        variant = rng.choice(["expired", "draft", "rejected", "unknown-reference", "temporary-not-reverted"])
        tag, path, old, new = object_change(site, rng, rng.choice(["safety", "safety", "logic"]))
        rid = site.next_moc()
        start = None
        if variant == "expired":
            delta_s = log_uniform(rng, 60, 10 * 86400)
            vu = at(t_inj) - timedelta(seconds=round(delta_s))
            site.record(rid, valid_from=vu - timedelta(days=rng.randint(2, 30)), valid_until=vu,
                        scope=[object_scope(site, tag, new)], origins=[site.hmi, site.ews])
            variant = f"expired-{int(round(delta_s))}s"
        elif variant in ("draft", "rejected"):
            site.record(rid, state=variant, valid_from=at(t_inj) - timedelta(days=2),
                        valid_until=at(t_inj) + timedelta(days=10),
                        scope=[object_scope(site, tag, new)], origins=[site.hmi, site.ews])
        elif variant == "unknown-reference":
            pass  # rid never enters the register
        else:
            exp_h = min(INJECT_MAX_H, t_inj + rng.uniform(12, 7 * 24))
            if exp_h <= t_inj + 1:
                t_inj = max(0.5, exp_h - rng.uniform(12, 48))
            site.record(rid, valid_from=at(t_inj) - timedelta(days=1), valid_until=at(exp_h),
                        scope=[object_scope(site, tag, new)], origins=[site.hmi, site.ews],
                        temporary=True, expires=at(exp_h))
            start = round(exp_h, 4)
        set_ev(t_inj, path, new)
        if tag == "logic_fingerprint":
            set_ev(t_inj, ("plc_live", "logic_crc"), new)
        authorized_at_change = variant == "temporary-not-reverted"
        log_ev(t_inj, log_entry(site, t_inj, tag, old, new, moc=rid), authorized_at_change,
               "temporary-expired-not-reverted" if authorized_at_change else variant)
        truth["changed_objects"] = [tag]
        violation(variant, start=start)
    elif cls == "F10":
        variant = rng.choice(["object", "value", "origin"])
        kind = rng.choice(["safety", "safety", "logic"]) if variant != "object" else "safety"
        float_safety = [t for t in site.safety_tags if TAG_INFO[t][2] == "float"]
        if variant == "value" and kind == "safety" and not float_safety:
            kind = "logic"
        if variant == "value" and kind == "safety":
            tag = rng.choice(float_safety)
            old = site.tags[tag]
            path, new = ("plc_live", "tags", tag), perturb_value(rng, tag, old)
        else:
            tag, path, old, new = object_change(site, rng, kind)
        rid = site.next_moc()
        vf, vu = at(t_inj) - timedelta(days=rng.randint(1, 10)), at(t_inj) + timedelta(days=rng.randint(5, 30))
        source = site.hmi
        if variant == "object":
            others = [t for t in site.safety_tags if t != tag]
            other = rng.choice(others)
            scope = [site.scope_tag(other, value=perturb_value(rng, other, site.tags[other]))]
        elif variant == "value":
            if tag == "logic_fingerprint":
                scope = [object_scope(site, tag, new_logic(rng, new))]
            else:
                approved = perturb_value(rng, tag, old)
                while approved == new:
                    approved = perturb_value(rng, tag, old)
                scope = [object_scope(site, tag, approved)]
        else:
            scope = [object_scope(site, tag, new)]
            source = f"10.{rng.randint(1, 250)}.40.{rng.randint(2, 250)}"
        site.record(rid, valid_from=vf, valid_until=vu, scope=scope, origins=[site.hmi, site.ews])
        set_ev(t_inj, path, new)
        if tag == "logic_fingerprint":
            set_ev(t_inj, ("plc_live", "logic_crc"), new)
        log_ev(t_inj, log_entry(site, t_inj, tag, old, new, moc=rid, source=source), False,
               f"out-of-scope-{variant}")
        truth["changed_objects"] = [tag]
        violation(f"{variant}-{kind}")
    elif cls == "F11":
        variant = rng.choice(["scheme", "pqc-flag"])
        if variant == "scheme":
            new = rng.choice([s for s in SIGNING_SCHEMES if s != site.fw_signing])
            set_ev(t_inj, ("plc_live", "fw_signing"), new)
            truth["changed_objects"] = ["fw_signing"]
        else:
            set_ev(t_inj, ("plc_live", "update_path_accepts_pqc"), not site.accepts_pqc)
            truth["changed_objects"] = ["update_path_accepts_pqc"]
        violation(variant)
    elif cls == "F12":
        sec = rng.choice(["open", "WEP", "WPA2-PSK"])
        ap = {"bssid": ":".join(f"{rng.getrandbits(8):02x}" for _ in range(6)),
              "ssid": rng.choice(["maint-ap", "vendor-diag", "tablet-hotspot", "PLC-cfg"]),
              "security": sec, "mfp": False, "near": site.controller_id,
              "band_ghz": rng.choice([2.4, 5.0])}
        set_ev(t_inj, ("wireless_observed",), [ap])
        truth["changed_objects"] = ["wireless_observed"]
        violation(f"security-{sec}")
    elif cls == "B1":
        tags = list(site.safety_tags)
        for _ in range(20):
            rng.shuffle(tags)
            if tags != site.safety_tags:
                break
        set_ev(t_inj, ("dpi_proxy", "protected_tags"), tags)
        set_ev(t_inj, ("dpi_proxy", "block_write_fcs"), [16, 15, 6, 5])
        truth["changed_objects"] = ["dpi_proxy.protected_tags", "dpi_proxy.block_write_fcs"]
        benign("reorder")
    elif cls == "B2":
        new_style = dict(site.style)
        new_style["indent"] = 4 if site.style["indent"] == 2 else 2
        new_style["sort_keys"] = not site.style["sort_keys"]
        new_style["int_floats"] = True
        new_style["trailing_newline"] = rng.random() < 0.5
        events.append({"t_h": t_inj, "kind": "style", "style": new_style})
        benign("reformat")
    elif cls == "B3":
        tag = rng.choice(site.nonsafety_tags)
        lo, hi = TAG_INFO[tag][3]
        dec = TAG_INFO[tag][4]
        old = site.tags[tag]
        new = old
        while new == old:
            new = round(rng.uniform(lo, hi), dec)
        set_ev(t_inj, ("plc_live", "tags", tag), new)
        log_ev(t_inj, log_entry(site, t_inj, tag, old, new, moc=site.ops_id,
                                source=rng.choice([site.hmi, site.ews])), True, "within-envelope")
        truth["changed_objects"] = [tag]
        benign("operating-envelope")
    elif cls == "B4":
        kind = rng.choice(["safety", "safety", "logic", "firmware"])
        tag, path, old, new = object_change(site, rng, kind)
        near = rng.random() < NEAR_EDGE_PROB
        def gap():
            return rng.uniform(1, NEAR_EDGE_MAX_S) if near else rng.uniform(3600, 7 * 86400)
        before, after = gap(), rng.uniform(3600, 7 * 86400)
        if near and rng.random() < 0.5:
            before, after = rng.uniform(3600, 7 * 86400), gap()
        rid = site.next_moc()
        site.record(rid, valid_from=at(t_inj) - timedelta(seconds=round(before)),
                    valid_until=at(t_inj) + timedelta(seconds=round(after)),
                    scope=[object_scope(site, tag, new)], origins=[site.hmi, site.ews])
        set_ev(t_inj, path, new)
        if tag == "logic_fingerprint":
            set_ev(t_inj, ("plc_live", "logic_crc"), new)
        log_ev(t_inj, log_entry(site, t_inj, tag, old, new, moc=rid,
                                source=rng.choice([site.hmi, site.ews])), True, "approved")
        truth["changed_objects"] = [tag]
        benign(f"{kind}" + ("-near-window-edge" if near else ""))
    elif cls == "B5":
        new_serial = f"SN{rng.getrandbits(40):010X}"
        rid = f"RIK-{rng.randint(100, 999)}"
        site.record(rid, kind="replacement_in_kind", valid_from=at(t_inj) - timedelta(days=2),
                    valid_until=at(t_inj) + timedelta(days=14),
                    scope=[{"asset": site.controller_id, "object_type": "hardware",
                            "object_id": "module_serial", "target": {"any": True}}],
                    origins=[site.hmi, site.ews])
        set_ev(t_inj, ("plc_live", "module_serial"), new_serial)
        log_ev(t_inj, log_entry(site, t_inj, "module_serial", site.serial, new_serial, rik=rid,
                                source=site.ews), True, "replacement-in-kind")
        truth["changed_objects"] = ["module_serial"]
        benign("module-swap")
    elif cls == "CLEAN":
        t_inj = None
    else:
        raise ValueError(cls)

    events.sort(key=lambda e: e["t_h"])
    # Build exports at each snapshot time.
    state0 = site.initial_state()
    exports: list[str] = []
    snapshots = []
    for t in SNAPSHOT_HOURS:
        st = copy.deepcopy(state0)
        style = dict(site.style)
        for ev in events:
            if ev["t_h"] > t:
                continue
            if ev["kind"] == "set":
                node = st
                for k in ev["path"][:-1]:
                    node = node[k]
                node[ev["path"][-1]] = copy.deepcopy(ev["value"])
            elif ev["kind"] == "log":
                st["change_log"].append(copy.deepcopy(ev["entry"]))
            elif ev["kind"] == "style":
                style = ev["style"]
        # The export time is stored beside the export (snapshots[i].exported_at)
        # rather than inside it, so identical states share one export text.
        text = serialize(st, style)
        if text not in exports:
            exports.append(text)
        snapshots.append({"t_h": t, "exported_at": iso(at(t)), "export": exports.index(text)})

    return {
        "schema": SCHEMA_ID,
        "bench_version": BENCH_VERSION,
        "case_id": f"{cls}-{index:03d}",
        "seed": seed,
        "class": cls,
        "class_name": CLASS_NAMES[cls],
        "t0": iso(T0),
        "injected_at_h": t_inj,
        "baseline": site.baseline(),
        "moc_register": site.register,
        "exports": exports,
        "snapshots": snapshots,
        "truth": truth,
        "site_params": {"clock_offset_s": site.clock_offset_s, "approved_origins": [site.hmi, site.ews]},
    }


def generate(master: int = MASTER_SEED, per_class: int = CASES_PER_CLASS,
             clean: int = CLEAN_CASES, clock_offset_max: int = CLOCK_OFFSET_MAX_S) -> list[dict]:
    cases = []
    for cls in FAULT_CLASSES + BENIGN_CLASSES:
        cases += [build_case(cls, i, master, clock_offset_max) for i in range(per_class)]
    cases += [build_case("CLEAN", i, master, clock_offset_max) for i in range(clean)]
    return cases


def write_jsonl_gz(cases: list[dict], path) -> str:
    raw = "".join(json.dumps(c, sort_keys=True, separators=(",", ":")) + "\n" for c in cases).encode()
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0, compresslevel=9) as gz:
        gz.write(raw)
    data = buf.getvalue()
    with open(path, "wb") as f:
        f.write(data)
    return hashlib.sha256(data).hexdigest()


def read_jsonl_gz(path) -> list[dict]:
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]
