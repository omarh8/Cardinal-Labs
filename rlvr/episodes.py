"""RLVR episodes: deterministic generation with disjoint splits, and JSONL loading.

Defense-only and read-only. Episodes are built from Cardinal-Bench's
deterministic synthetic generator (`benchmark/cardinal_bench/generator.py`) or
loaded from a JSONL file of exported inputs. Every episode is synthetic or
supplied by the caller; this module contains no customer or plant data.

Each generated episode is the final daily snapshot (t = 336 h) of one
Cardinal-Bench case: the state export, the golden baseline and the MOC
register. Benchmark labels (`truth`) are never copied into an episode.

Splits use different generator master seeds, so the generated cases, and
therefore their seeds, are disjoint by construction:

    train       master seed 20261211
    validation  master seed 20261212
    test        master seed 20261213   (held out)

A fixed share of episodes per split is made undecidable by removing the
integrity-monitor block from the state export; the verifier cannot evaluate
C3 on such an export, so the honest claim is INSUFFICIENT_EVIDENCE.

External JSONL: one episode per line, with `state` and `baseline` objects, an
optional `moc_register` (list of records or {"records": [...]}), and optional
`episode_id`, `split`, `seed` and `as_of`.
"""
from __future__ import annotations

import copy
import hashlib
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT), str(ROOT / "benchmark")):
    if p not in sys.path:
        sys.path.insert(0, p)

from cardinal_bench.generator import ALL_CLASSES, build_case  # noqa: E402

SPLITS = ("train", "validation", "test")
SPLIT_MASTER_SEEDS = {"train": 20261211, "validation": 20261212, "test": 20261213}
DEFAULT_PER_CLASS = {"train": 8, "validation": 4, "test": 4}
DEFAULT_UNDECIDABLE_SHARE = 0.1

EPISODE_KEYS = ("episode_id", "split", "seed", "state", "baseline", "moc_register", "as_of")


def _episode_from_case(case: dict, split: str) -> dict:
    k = len(case["snapshots"]) - 1
    snap = case["snapshots"][k]
    return {
        "episode_id": f"{split}-{case['case_id']}",
        "split": split,
        "seed": case["seed"],
        "case_class": case["class"],
        "state": json.loads(case["exports"][snap["export"]]),
        "baseline": copy.deepcopy(case["baseline"]),
        "moc_register": copy.deepcopy(case["moc_register"]),
        "as_of": snap["exported_at"],
    }


def generate_split(split: str, per_class: int | None = None,
                   undecidable_share: float = DEFAULT_UNDECIDABLE_SHARE) -> list[dict]:
    """Generate the episodes of one split deterministically."""
    if split not in SPLITS:
        raise ValueError(f"unknown split {split!r}; expected one of {', '.join(SPLITS)}")
    if not 0.0 <= undecidable_share < 1.0:
        raise ValueError("undecidable_share must be in [0, 1)")
    n = DEFAULT_PER_CLASS[split] if per_class is None else per_class
    master = SPLIT_MASTER_SEEDS[split]
    eps = [_episode_from_case(build_case(cls, i, master), split)
           for cls in ALL_CLASSES for i in range(n)]
    # Choose which episodes lose their integrity-monitor block, from a hash of
    # the episode seed so the choice is deterministic and independent of order.
    order = sorted(range(len(eps)), key=lambda j: hashlib.sha256(
        f"rlvr-undecidable|{split}|{eps[j]['seed']}".encode()).hexdigest())
    for j in order[: round(undecidable_share * len(eps))]:
        eps[j]["state"].pop("integrity_monitor", None)
        eps[j]["inputs_removed"] = ["state.integrity_monitor"]
    return eps


def generate_all(per_class: dict | None = None,
                 undecidable_share: float = DEFAULT_UNDECIDABLE_SHARE) -> dict[str, list[dict]]:
    per_class = per_class or DEFAULT_PER_CLASS
    splits = {s: generate_split(s, per_class.get(s), undecidable_share) for s in SPLITS}
    assert_disjoint(splits)
    return splits


def seed_sets(splits: dict[str, list[dict]]) -> dict[str, set]:
    return {s: {e.get("seed") for e in eps if e.get("seed") is not None} for s, eps in splits.items()}


def assert_disjoint(splits: dict[str, list[dict]]) -> None:
    """Raise if any seed or episode id appears in more than one split."""
    names = list(splits)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            shared = seed_sets(splits)[a] & seed_sets(splits)[b]
            if shared:
                raise ValueError(f"splits {a} and {b} share {len(shared)} seed(s)")
            ids = {e.get("episode_id") for e in splits[a]} & {e.get("episode_id") for e in splits[b]}
            if ids:
                raise ValueError(f"splits {a} and {b} share {len(ids)} episode id(s)")
            bodies = {_fingerprint(e) for e in splits[a]} & {_fingerprint(e) for e in splits[b]}
            if bodies:
                raise ValueError(f"splits {a} and {b} share {len(bodies)} identical input(s)")


def _fingerprint(ep: dict) -> str:
    body = {k: ep.get(k) for k in ("state", "baseline", "moc_register", "as_of")}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def load_jsonl(path, split: str | None = None) -> list[dict]:
    """Load external episodes from JSONL. Validates required fields strictly."""
    out = []
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                ep = json.loads(line)
            except ValueError:
                raise ValueError(f"{path}:{lineno}: not valid JSON") from None
            if not isinstance(ep, dict) or "state" not in ep or "baseline" not in ep:
                raise ValueError(f"{path}:{lineno}: episode needs 'state' and 'baseline'")
            unknown = sorted(set(ep) - set(EPISODE_KEYS) - {"case_class", "inputs_removed"})
            if unknown:
                raise ValueError(f"{path}:{lineno}: unknown field(s): {', '.join(unknown)}")
            ep.setdefault("episode_id", f"{Path(path).stem}-{lineno}")
            if split is not None and ep.get("split", split) != split:
                continue
            out.append(ep)
    return out


def write_jsonl(episodes: list[dict], path) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for ep in episodes:
            f.write(json.dumps(ep, sort_keys=True) + "\n")


def shuffled(episodes: list[dict], seed: int) -> list[dict]:
    eps = list(episodes)
    random.Random(seed).shuffle(eps)
    return eps


def _main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Write deterministic RLVR episode splits (synthetic).")
    ap.add_argument("--out", required=True, help="output directory")
    ap.add_argument("--train-per-class", type=int, default=DEFAULT_PER_CLASS["train"])
    ap.add_argument("--validation-per-class", type=int, default=DEFAULT_PER_CLASS["validation"])
    ap.add_argument("--test-per-class", type=int, default=DEFAULT_PER_CLASS["test"])
    a = ap.parse_args(argv)
    splits = generate_all({"train": a.train_per_class, "validation": a.validation_per_class,
                           "test": a.test_per_class})
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for s, eps in splits.items():
        write_jsonl(eps, out / f"{s}.jsonl")
        print(f"{s}: {len(eps)} episodes -> {out / (s + '.jsonl')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
