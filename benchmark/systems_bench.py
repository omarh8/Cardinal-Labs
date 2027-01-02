"""Reproducible systems latency, fleet scaling, parser, crypto & Merkle profiler.

Measures real local CPU performance across the Cardinal Verifier TCB:
  1. Single-PLC C1-C4 verification latency (p50 / p95 / p99 / p99.9 us, PLCs/sec)
  2. Fleet scaling (N = 10, 100, 1,000, 10,000 PLCs) with wall time & peak memory
  3. Industrial parser throughput (L5X XML, PLCopen XML, SCADA CSV: MB/s & exports/s)
  4. Cryptographic & DSSE budget (JCS, SHA-256, Ed25519, ML-DSA-65 pure-Python)
  5. RFC 6962 Merkle Attestation Log scaling (N = 1,000, 10,000, 50,000 leaves)
  6. Exact non-blank, non-comment TCB line count

Saves machine-readable JSON to benchmark/systems_bench_results.json by default.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import resource
import sys
import time
import tokenize
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import attestation as att
import merkle_log as ml
import verify
from parsers import parse_l5x_state, parse_plcopen_state, parse_scada_csv_state

TCB_FILES = (
    "verify.py",
    "attestation.py",
    "moc.py",
    "merkle_log.py",
    "crypto_policy.py",
    *sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "bmc").glob("*.py")),
    *sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "parsers").glob("*.py")),
)


def _cpu_model() -> str:
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    return platform.processor() or "unknown"


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int(round((pct / 100.0) * (len(sorted_vals) - 1)))
    idx = max(0, min(len(sorted_vals) - 1, idx))
    return sorted_vals[idx]


def _latency_stats_us(samples_ns: list[int]) -> dict[str, float]:
    s = sorted(ns / 1000.0 for ns in samples_ns)
    total_s = sum(samples_ns) / 1e9
    return {
        "iterations": len(s),
        "p50_us": round(_percentile(s, 50.0), 2),
        "p95_us": round(_percentile(s, 95.0), 2),
        "p99_us": round(_percentile(s, 99.0), 2),
        "p999_us": round(_percentile(s, 99.9), 2),
        "mean_us": round((sum(s) / len(s)) if s else 0.0, 2),
        "ops_per_sec": round((len(s) / total_s) if total_s > 0 else 0.0, 1),
    }


def count_tcb_loc() -> dict[str, object]:
    """Count exact non-blank, non-comment code lines using Python tokenize."""
    per_file: dict[str, dict[str, int]] = {}
    total_code = 0
    total_raw = 0
    for rel in TCB_FILES:
        p = ROOT / rel
        src = p.read_text(encoding="utf-8")
        raw_lines = len(src.splitlines())
        code_lines: set[int] = set()
        skip = {
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.COMMENT,
            tokenize.ENDMARKER,
            tokenize.ENCODING,
        }
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type not in skip and tok.string.strip():
                code_lines.add(tok.start[0])
        per_file[rel] = {
            "code_loc": len(code_lines),
            "raw_lines": raw_lines,
            "bytes": p.stat().st_size,
        }
        total_code += len(code_lines)
        total_raw += raw_lines
    return {
        "files": per_file,
        "total_code_loc": total_code,
        "total_raw_lines": total_raw,
    }


def bench_single_plc(iterations: int = 2000) -> dict[str, float]:
    baseline = verify.load_json(ROOT / "configs" / "golden_baseline.json")
    state = verify.load_json(ROOT / "configs" / "state_before.json")
    reg = verify.load_json(ROOT / "configs" / "moc_register.json")
    for _ in range(100):
        verify.run_checks(state, baseline, reg)
    samples: list[int] = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        verify.run_checks(state, baseline, reg)
        samples.append(time.perf_counter_ns() - t0)
    return _latency_stats_us(samples)


def bench_fleet_scaling(sizes: tuple[int, ...] = (10, 100, 1000, 10000)) -> list[dict[str, float]]:
    baseline = verify.load_json(ROOT / "configs" / "golden_baseline.json")
    state = verify.load_json(ROOT / "configs" / "state_before.json")
    reg = verify.load_json(ROOT / "configs" / "moc_register.json")
    rows = []
    for n in sizes:
        # Pass 1: uninstrumented wall-clock timing (no tracemalloc distortion)
        t0 = time.perf_counter()
        pass_count = 0
        for _ in range(n):
            findings = verify.run_checks(state, baseline, reg)
            if all(f["verdict"] in ("PASS", "ADVISORY") for f in findings):
                pass_count += 1
        elapsed_s = time.perf_counter() - t0
        rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
        # Pass 2: separate memory-profiled pass for peak Python heap delta
        tracemalloc.start()
        for _ in range(min(n, 1000)):
            verify.run_checks(state, baseline, reg)
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        rows.append({
            "fleet_size": n,
            "wall_ms": round(elapsed_s * 1000.0, 2),
            "plcs_per_sec": round(n / elapsed_s, 1),
            "us_per_plc": round((elapsed_s / n) * 1e6, 2),
            "tracemalloc_peak_kb": round(peak_bytes / 1024.0, 1),
            "process_peak_rss_mb": round(rss_mb, 2),
            "verified_count": pass_count,
        })
    return rows


def bench_parsers() -> list[dict[str, object]]:
    ex = ROOT / "parsers" / "examples"
    targets = [
        ("L5X XML (Rockwell Studio 5000)", ex / "example_controller_baseline.L5X", parse_l5x_state, 400),
        ("PLCopen XML (IEC 61131-10)", ex / "example_plcopen_baseline.xml", parse_plcopen_state, 400),
        ("SCADA Historian CSV", ex / "example_scada_baseline.csv", parse_scada_csv_state, 800),
    ]
    rows = []
    for label, path, fn, iters in targets:
        text = path.read_text(encoding="utf-8")
        nbytes = len(text.encode('utf-8'))
        for _ in range(20):
            fn(text)
        samples: list[int] = []
        for _ in range(iters):
            t0 = time.perf_counter_ns()
            fn(text)
            samples.append(time.perf_counter_ns() - t0)
        stats = _latency_stats_us(samples)
        total_s = sum(samples) / 1e9
        mb_per_sec = ((nbytes * iters) / (1024.0 * 1024.0)) / total_s
        rows.append({
            "format": label,
            "sample_bytes": nbytes,
            "iterations": iters,
            "p50_us": stats["p50_us"],
            "p99_us": stats["p99_us"],
            "exports_per_sec": stats["ops_per_sec"],
            "throughput_mb_s": round(mb_per_sec, 2),
        })
    return rows


def bench_crypto() -> dict[str, object]:
    att.ensure_demo_keys()
    baseline_path = ROOT / "configs" / "golden_baseline.json"
    state_path = ROOT / "configs" / "state_before.json"
    baseline = verify.load_json(baseline_path)
    state = verify.load_json(state_path)
    findings = verify.run_checks(state, baseline)
    env = att.make_run_attestation(
        run_label="systems-bench",
        baseline_path=baseline_path,
        input_paths=[state_path],
        findings=findings,
        site_id=state["site_id"],
        controller_id=state["controller_id"],
        baseline_id=baseline["baseline_id"],
        baseline_version=str(baseline.get("baseline_version", "1.0")),
    )
    import base64
    body = base64.b64decode(env["payload"])
    statement = json.loads(body.decode('utf-8'))
    pae = att.dsse_pae(att.PAYLOAD_TYPE, body)

    # JCS
    jcs_samples = []
    for _ in range(1000):
        t0 = time.perf_counter_ns()
        att.jcs_dumps(statement)
        jcs_samples.append(time.perf_counter_ns() - t0)

    # SHA-256
    sha_samples = []
    for _ in range(2000):
        t0 = time.perf_counter_ns()
        hashlib.sha256(pae).digest()
        sha_samples.append(time.perf_counter_ns() - t0)

    # Ed25519 (C/OpenSSL via cryptography)
    ed_sk = att.load_ed25519_private()
    ed_pk = att.load_ed25519_public()
    ed_sig = ed_sk.sign(pae)
    ed_sign_samples = []
    for _ in range(500):
        t0 = time.perf_counter_ns()
        ed_sk.sign(pae)
        ed_sign_samples.append(time.perf_counter_ns() - t0)
    ed_ver_samples = []
    for _ in range(500):
        t0 = time.perf_counter_ns()
        ed_pk.verify(ed_sig, pae)
        ed_ver_samples.append(time.perf_counter_ns() - t0)

    # ML-DSA-65 (FIPS 204, dilithium-py==1.5.1 pure-Python backend)
    from dilithium_py.ml_dsa import ML_DSA_65
    ml_sk = att.load_mldsa_private()
    ml_pk = att.load_mldsa_public()
    ml_sig = ML_DSA_65.sign(ml_sk, pae)
    ml_sign_samples = []
    for _ in range(30):
        t0 = time.perf_counter_ns()
        ML_DSA_65.sign(ml_sk, pae)
        ml_sign_samples.append(time.perf_counter_ns() - t0)
    ml_ver_samples = []
    for _ in range(50):
        t0 = time.perf_counter_ns()
        assert ML_DSA_65.verify(ml_pk, pae, ml_sig)
        ml_ver_samples.append(time.perf_counter_ns() - t0)

    # Full hybrid verify_envelope
    hyb_samples = []
    for _ in range(50):
        t0 = time.perf_counter_ns()
        att.verify_envelope(env, ed25519_public=ed_pk, mldsa_public=ml_pk)
        hyb_samples.append(time.perf_counter_ns() - t0)

    return {
        "statement_jcs_bytes": len(body),
        "dsse_pae_bytes": len(pae),
        "jcs_canonicalize": _latency_stats_us(jcs_samples),
        "sha256_pae": _latency_stats_us(sha_samples),
        "ed25519_sign": {**_latency_stats_us(ed_sign_samples), "sig_bytes": len(ed_sig), "pubkey_bytes": 32, "backend": "cryptography/OpenSSL (C)"},
        "ed25519_verify": {**_latency_stats_us(ed_ver_samples), "sig_bytes": len(ed_sig), "pubkey_bytes": 32, "backend": "cryptography/OpenSSL (C)"},
        "mldsa65_sign": {**_latency_stats_us(ml_sign_samples), "sig_bytes": len(ml_sig), "pubkey_bytes": len(ml_pk), "backend": "dilithium-py==1.5.1 (pure Python)"},
        "mldsa65_verify": {**_latency_stats_us(ml_ver_samples), "sig_bytes": len(ml_sig), "pubkey_bytes": len(ml_pk), "backend": "dilithium-py==1.5.1 (pure Python)"},
        "hybrid_verify_envelope": _latency_stats_us(hyb_samples),
    }


def bench_merkle(sizes: tuple[int, ...] = (1000, 10000, 50000)) -> list[dict[str, object]]:
    rows = []
    for n in sizes:
        leaves = [f"cardinal-dsse-envelope-leaf-{i:08d}".encode("ascii") for i in range(n)]
        t0 = time.perf_counter()
        tree = ml.MerkleTree.from_leaves(leaves)
        build_ms = (time.perf_counter() - t0) * 1000.0

        idx = n // 2
        proof = tree.inclusion_proof(idx)
        inc_samples = []
        for _ in range(1000):
            t1 = time.perf_counter_ns()
            assert ml.verify_inclusion(leaves[idx], idx, n, proof, tree.root)
            inc_samples.append(time.perf_counter_ns() - t1)

        old_n = n // 2
        old_tree = ml.MerkleTree.from_leaves(leaves[:old_n])
        cproof = tree.consistency_proof(old_n)
        con_samples = []
        for _ in range(1000):
            t2 = time.perf_counter_ns()
            assert ml.verify_consistency(old_n, n, old_tree.root, tree.root, cproof)
            con_samples.append(time.perf_counter_ns() - t2)

        inc_stats = _latency_stats_us(inc_samples)
        con_stats = _latency_stats_us(con_samples)
        rows.append({
            "leaves": n,
            "build_ms": round(build_ms, 2),
            "inclusion_hashes": len(proof),
            "inclusion_bytes": len(proof) * 32,
            "inclusion_p50_us": inc_stats["p50_us"],
            "inclusion_p99_us": inc_stats["p99_us"],
            "consistency_old_size": old_n,
            "consistency_hashes": len(cproof),
            "consistency_bytes": len(cproof) * 32,
            "consistency_p50_us": con_stats["p50_us"],
            "consistency_p99_us": con_stats["p99_us"],
        })
    return rows


def run_all() -> dict[str, object]:
    return {
        "schema": "cardinal-systems-bench-v1",
        "verifier_version": att.VERIFIER_VERSION,
        "measured_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "cpu_model": _cpu_model(),
            "logical_cpus": os.cpu_count(),
            "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "python_version": platform.python_version(),
        },
        "tcb_loc": count_tcb_loc(),
        "single_plc_c1_c4": bench_single_plc(),
        "fleet_scaling": bench_fleet_scaling(),
        "parsers": bench_parsers(),
        "crypto_budget": bench_crypto(),
        "merkle_log": bench_merkle(),
    }


def render_markdown(res: dict[str, object]) -> str:
    env = res["environment"]
    tcb = res["tcb_loc"]
    sp = res["single_plc_c1_c4"]
    cb = res["crypto_budget"]
    lines = [
        f"# Cardinal Verifier Systems Benchmark ({res['verifier_version']})",
        "",
        f"- **Measured:** `{res['measured_at_utc']}`",
        f"- **CPU:** `{env['cpu_model']}` ({env['logical_cpus']} logical cores)",
        f"- **OS / Python:** `{env['os']}` · Python `{env['python_version']}`",
        f"- **Offline Verification TCB:** `{tcb['total_code_loc']}` non-blank, non-comment LOC across {len(tcb['files'])} files",
        "",
        "## 1. Single-PLC C1-C4 Verification",
        "| Metric | Value |",
        "|---|---:|",
        f"| p50 latency | {sp['p50_us']} us |",
        f"| p95 latency | {sp['p95_us']} us |",
        f"| p99 latency | {sp['p99_us']} us |",
        f"| p99.9 latency | {sp['p999_us']} us |",
        f"| Throughput | {sp['ops_per_sec']:,.1f} PLCs/sec |",
        "",
        "## 2. Fleet Scaling (O(N))",
        "| Fleet Size (N) | Wall Time (ms) | Throughput (PLCs/sec) | us / PLC | Peak Heap (KB) | Peak RSS (MB) |",
        "|---:|---:|---:|---:|---:|---:|",
    ]
    for r in res["fleet_scaling"]:
        lines.append(
            f"| {r['fleet_size']:,} | {r['wall_ms']:.2f} | {r['plcs_per_sec']:,.1f} | {r['us_per_plc']:.2f} | {r['tracemalloc_peak_kb']:.1f} | {r['process_peak_rss_mb']:.2f} |"
        )
    lines += ["", "## 3. Industrial Export Parser Throughput", "| Format | Sample (B) | p50 (us) | p99 (us) | Exports/sec | Throughput (MB/s) |", "|---|---:|---:|---:|---:|---:|"]
    for r in res["parsers"]:
        lines.append(
            f"| {r['format']} | {r['sample_bytes']:,} | {r['p50_us']:.2f} | {r['p99_us']:.2f} | {r['exports_per_sec']:,.1f} | {r['throughput_mb_s']:.2f} |"
        )
    lines += ["", "## 4. Cryptographic & DSSE Budget", "| Operation | Backend | Sig/Out Size | p50 (us) | p99 (us) |", "|---|---|---:|---:|---:|"]
    lines.append(f"| RFC 8785 JCS | rfc8785 (Python) | {cb['statement_jcs_bytes']} B | {cb['jcs_canonicalize']['p50_us']:.2f} | {cb['jcs_canonicalize']['p99_us']:.2f} |")
    lines.append(f"| SHA-256 (PAE) | hashlib/OpenSSL | 32 B | {cb['sha256_pae']['p50_us']:.2f} | {cb['sha256_pae']['p99_us']:.2f} |")
    lines.append(f"| Ed25519 sign | {cb['ed25519_sign']['backend']} | {cb['ed25519_sign']['sig_bytes']} B | {cb['ed25519_sign']['p50_us']:.2f} | {cb['ed25519_sign']['p99_us']:.2f} |")
    lines.append(f"| Ed25519 verify | {cb['ed25519_verify']['backend']} | {cb['ed25519_verify']['sig_bytes']} B | {cb['ed25519_verify']['p50_us']:.2f} | {cb['ed25519_verify']['p99_us']:.2f} |")
    lines.append(f"| ML-DSA-65 sign | {cb['mldsa65_sign']['backend']} | {cb['mldsa65_sign']['sig_bytes']:,} B | {cb['mldsa65_sign']['p50_us']:,.1f} | {cb['mldsa65_sign']['p99_us']:,.1f} |")
    lines.append(f"| ML-DSA-65 verify | {cb['mldsa65_verify']['backend']} | {cb['mldsa65_verify']['sig_bytes']:,} B | {cb['mldsa65_verify']['p50_us']:,.1f} | {cb['mldsa65_verify']['p99_us']:,.1f} |")
    lines.append(f"| Hybrid verify_envelope | Ed25519 AND ML-DSA-65 | 3,373 B sigs | {cb['hybrid_verify_envelope']['p50_us']:,.1f} | {cb['hybrid_verify_envelope']['p99_us']:,.1f} |")
    lines += ["", "## 5. RFC 6962 Merkle Attestation Log", "| Leaves (N) | Build (ms) | Incl. Proof (B) | Incl. Verify p50 (us) | Cons. Proof (B) | Cons. Verify p50 (us) |", "|---:|---:|---:|---:|---:|---:|"]
    for r in res["merkle_log"]:
        lines.append(
            f"| {r['leaves']:,} | {r['build_ms']:.2f} | {r['inclusion_bytes']} B ({r['inclusion_hashes']}h) | {r['inclusion_p50_us']:.2f} | {r['consistency_bytes']} B ({r['consistency_hashes']}h) | {r['consistency_p50_us']:.2f} |"
        )
    lines += ["", "## 6. Offline Verification TCB LOC", "| File | Code LOC | Raw Lines | Bytes |", "|---|---:|---:|---:|"]
    for fname, meta in tcb["files"].items():
        lines.append(f"| `{fname}` | {meta['code_loc']} | {meta['raw_lines']} | {meta['bytes']:,} |")
    lines.append(f"| **Total TCB** | **{tcb['total_code_loc']}** | **{tcb['total_raw_lines']}** | — |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cardinal Verifier systems profiler")
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "benchmark" / "systems_bench_results.json",
        help="Output JSON path (default: benchmark/systems_bench_results.json)",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON instead of Markdown")
    args = parser.parse_args(argv)
    res = run_all()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(render_markdown(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
