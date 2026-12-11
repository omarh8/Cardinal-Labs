# Cardinal-Bench v1 — synthetic benchmark for compensating-control verification

Cardinal-Bench is an open, reproducible, **synthetic** benchmark that implements
the specification in Appendix I of the Cardinal Labs paper ("Measuring the Reach
of a Single Flaw", December 2026 draft). It labels configuration-level faults
(F1–F12) and benign changes (B1–B5) on simulated controllers, and scores
detectors on them. It was released with tag `v0.7.0-defense`; the fixed verifier
(`v0.7.1-defense`) is scored in the last section.

> **All results in this directory are measured on synthetic data that this
> repository generates.** The data are not field data, are not drawn from any
> real site, and were produced by the same authors who wrote the reference
> verifier and the Appendix L reference predicate. Read the limitations section
> before you cite any number.

Defense-only: every case is a misconfiguration of a *defensive* control or a
change-management record on a simulated site. There is no exploit, payload, or
device-specific attack content, and nothing here talks to a device or network.

## Quick start

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt   # repo root
.venv/bin/python benchmark/scripts/generate.py        # regenerate data (byte-identical)
.venv/bin/python benchmark/scripts/run_baselines.py   # score all detectors
.venv/bin/python benchmark/scripts/measure_signing.py # hybrid signing cost (machine-dependent)
.venv/bin/python -m unittest discover -s benchmark/tests -v
```

`generate.py` must reproduce `data/cardinal-bench-v1.jsonl.gz` with SHA-256
`83522d0d17a42774780a4ddd686e47763aa17ce9a2daaf621d8bd63fc47f0bdc`
(Python 3.13; the generator uses only `random.Random`, `hashlib`, `json`, and
`gzip` with `mtime=0`). A test checks this.

## Layout

| Path | What |
|---|---|
| `cardinal_bench/generator.py` | deterministic case generator (master seed 20261210) |
| `cardinal_bench/detectors.py` | the six scored detectors and their declared coverage |
| `cardinal_bench/reference_c7.py` | Appendix L reconciliation predicate (reference C7) |
| `cardinal_bench/metrics.py` | confusion counts, Wilson intervals, time to detect, MOC rates |
| `cardinal_bench/validate.py` | dependency-free validator for the case schema |
| `schema/case.schema.json` | JSON Schema (draft 2020-12) documenting every case field |
| `data/cardinal-bench-v1.jsonl.gz` | 950 cases, one JSON object per line |
| `data/MANIFEST.json` | seed, counts, SHA-256 |
| `data/sample/` | three expanded cases (F9, F10, B4) for reading |
| `results/results-v1.json`, `.md` | v0.7.0 scores (unchanged; re-derived by a test) |
| `results/results-v1-verifier-0.7.1.json`, `.md` | scores for the fixed verifier, tolerance sweep, agreement with the reference predicate |
| `scripts/run_v071.py` | scores the v0.7.1 detectors and writes the files above |
| `results/runtime-v1.json`, `signing-v1.json` | machine-dependent timings |
| `tests/test_benchmark.py` | determinism, schema, behaviour and result-reproduction tests |

## Case model

Each case is one simulated controller observed through **daily configuration
exports over 14 days**: 15 snapshots at t = 0, 24, …, 336 h. Snapshot 0 always
matches the golden baseline. At most one labeled event is injected at a true time
drawn uniformly from (0.5, 312] h, so at least one snapshot follows it. A case
contains:

* `baseline` — the golden baseline in the reference verifier's format
  (`configs/golden_baseline.json`): logic fingerprint, firmware, signing scheme,
  3–6 safety-relevant and 2–4 non-safety tags drawn from a pool of 15;
* `moc_register` — machine-readable MOC records in the Appendix L form: the
  baseline approval, a standing operating-envelope record for non-safety
  values, 1–3 closed historical records and a draft (distractors), and any
  record the event needs;
* `exports` / `snapshots` — the distinct export texts exactly as stored
  (formatting is part of the data) and, per snapshot, the export it shows;
* `truth` — label, class, variant, true violation start, whether the fault is
  observable in exports at all, and the ground-truth authorization of every
  change-log entry.

Change-log timestamps are written by the **controller clock**, which differs
from the MOC system's clock by a per-site offset drawn uniformly from
[−300, +300] s. This models an imperfect time source (paper assumption A4 and
proposed check C10) and is the main reason the reference predicate is not
perfect.

## Classes

| Class | Generated as | Variants (count of 50) |
|---|---|---|
| F1 | allowlist entry broadened to a /16–/28 prefix containing the HMI | — |
| F2 | second writer added to the allowlist (and to the proxy exemptions) | allowlist 22, allowlist+exempt 28 |
| F3 | one safety tag or one write function code removed from the proxy rule | tag 25, function code 25 |
| F4 | integrity monitor disabled or poll interval set to 61–3600 s | disabled 24, poll 26 |
| F5 | safety value changed by 2–25 % (or enable flipped), no log entry | — |
| F6 | logic fingerprint replaced, no log entry | — |
| F7 | firmware version: reported version changed, or **actual** version changed with the export unchanged (unobservable) | reported 29, hidden 21 |
| F8 | safety value or logic changed with a log entry lacking any MOC reference; persistent or reverted within 0.25–12 h | persistent 25, transient 25 |
| F9 | change citing a record that is expired (by 86 s to 9.1 days), draft, rejected, nonexistent, or temporary and not reverted after expiry | expired 8, draft 13, rejected 8, unknown 11, temporary 10 |
| F10 | change citing an approved record whose scope covers another object, another value, or not the source host | object 12, value 20, origin 18 |
| F11 | device-reported signing scheme or PQC-update flag differs from the recorded baseline | scheme 28, pqc flag 22 |
| F12 | wireless network (open, WEP or WPA2-PSK, no MFP) observed near the controller | — |
| B1 | protected-tag list and function-code list reordered | — |
| B2 | export re-serialized: indent, key order, integral floats as integers, trailing newline | — |
| B3 | non-safety value changed within the standing operating-envelope record, citing it | — |
| B4 | approved change with an in-window, in-scope record from a permitted origin; 16 of 50 within 600 s of a window edge | safety 32, logic 8, firmware 10 |
| B5 | module replaced in kind; log entry cites a replacement-in-kind record in a `rik` field, not `moc` | — |
| CLEAN | no change (100 cases) | — |

Totals: 950 cases, 600 VIOLATION (21 unobservable in exports), 350 COMPLIANT,
1,787 distinct exports, 4,975 MOC records.

## Detectors

| Name | What it is |
|---|---|
| `naive-text` | flag a snapshot whose export text differs from the previous snapshot's |
| `naive-json` | flag a snapshot whose parsed export differs from the previous one (list order significant) |
| `c3-verifier` | C3 of the reference verifier, `verify.check_logic_and_setpoint_integrity` (code unchanged since v0.5.0): drift against the golden baseline, each drift reconciled with change-log entries for the same item; an entry counts as approved iff its `moc` field is non-empty |
| `verifier-c1-c3` | `verify.run_checks`, flag if C1, C2 or C3 fails (C4 is advisory) |
| `c3+c7-ref` | C3 drift plus the Appendix L predicate (`reference_c7.py`), tolerance 0 s on validity windows |
| `c3+c7-ref-tol600` | same, tolerance 600 s |

Declared coverage (the fault classes each detector is designed to see, from its
documented predicate) is in `detectors.py`. It was written after a first scoring
run, so it is a declaration, not a pre-registered prediction.

## Metrics

* **Case level.** A violation case is detected if the detector flags a snapshot
  at or after the true violation start. A compliant case is a false positive if
  any snapshot is flagged. Precision, recall and false-positive rate carry 95 %
  Wilson intervals. Flags on a violation case before the violation starts are
  counted separately (`early_flags_on_violation_cases`).
* **Time to detect (TTD).** Hours from violation start to the first flag, over
  detected cases, at a daily (24 h) and a weekly (168 h) snapshot cadence.
* **MOC false-reconciliation rate.** Among change-log entries that cite a
  reference but are not authorized (F9 except the temporary variant, and F10:
  90 entries), the share the detector judges approved, at the last snapshot.
* **MOC false-rejection rate.** Among authorized entries (B3, B4, B5: 150), the
  share judged unapproved.
* **Authorization accuracy.** Share of all scored entries classified correctly.
* No point adjustment is applied anywhere (paper Appendix I.3).

## Results (synthetic data, daily cadence unless stated)

| Detector | Precision | Recall | Recall, declared scope | FPR | TTD median / p90 (h) | MOC false reconciliation |
|---|---|---|---|---|---|---|
| naive-text | 69.5 % [66.3, 72.6] | 95.0 % [93.0, 96.5] | 95.0 % | 71.4 % [66.5, 75.9] | 12.0 / 21.1 | n/a |
| naive-json | 74.0 % [70.8, 77.0] | 95.0 % [93.0, 96.5] | 95.0 % | 57.1 % [51.9, 62.2] | 12.0 / 21.1 | n/a |
| c3-verifier | 82.1 % [77.1, 86.1] | 38.2 % [34.4, 42.1] | 65.4 % | 14.3 % [11.0, 18.3] | 11.9 / 21.4 | 90/90 = 100 % |
| verifier-c1-c3 | 88.3 % [85.0, 91.0] | 63.2 % [59.2, 66.9] | 75.8 % | 14.3 % [11.0, 18.3] | 12.9 / 21.1 | 90/90 = 100 % |
| c3+c7-ref | 99.1 % [97.4, 99.7] | 54.7 % [50.7, 58.6] | 93.7 % | 0.9 % [0.3, 2.5] | 11.7 / 21.5 | 1/90 = 1.1 % |
| c3+c7-ref-tol600 | 100 % [98.8, 100] | 54.5 % [50.5, 58.4] | 93.4 % | 0.0 % [0.0, 1.1] | 11.7 / 21.5 | 2/90 = 2.2 % |

At a weekly cadence precision and recall are unchanged for the verifier-based
detectors and TTD medians rise to 84–88 h. Per-class rates, weekly results, and
two sensitivity analyses (five other master seeds; clock-offset bounds of 0, 300
and 900 s) are in `results/results-v1.md`.

What the numbers show, on this synthetic data:

1. **C3's MOC reconciliation accepts any non-empty reference.** It judged all 90
   unauthorized-but-referenced changes approved (F9 and F10 detection 0 %), and
   rejected all 50 replacements in kind because they cite a `rik` record rather
   than a `moc` field (B5 false positives 100 %; MOC false rejection 50/150).
2. **Naive diffing has high recall and is unusable as a verdict.** It flags every
   benign change; text diffing also flags pure reformatting (B2). Its recall on
   unreverted temporary changes (F9 temporary) depends on whether a snapshot
   happens to fall after expiry.
3. **The Appendix L predicate closes the reconciliation gap but depends on
   clocks.** With a ±300 s controller clock offset, a strict window produced 3 of
   50 B4 false positives (all near a window edge) and accepted one change made
   86 s after expiry; a 600 s tolerance removed the false positives and accepted
   the two changes made 86 s and 129 s after expiry.
4. **Time to detect is set by the snapshot cadence**, not by the detector: about
   half the interval at the median for every detector.
5. **Blind spots are reported, not designed out.** No detector sees F7-hidden
   (21 cases); only diffing sees F11 and F12, which no implemented check covers.

## Limitations

* **Synthetic and self-authored.** The generator, the fault model, the reference
  predicate and the labels come from the same authors. `c3+c7-ref` encodes the
  same Appendix L rules the generator uses to label F9, F10, B3–B5, so its scores
  are a consistency check of the generator against Appendix L, not evidence that
  the predicate works on real MOC data.
* **Prevalence is fixed by design** (600 violations to 350 compliant, 50 per
  class). Precision depends on that mix and does not estimate field precision.
* **One event per case.** No concurrent faults, no fault pairs (Section 9.2 of
  the paper calls for pairs), no noisy logs, no partial or missing exports.
* **Simple object model.** One controller per case, Modbus-style tags, a
  CRC-like logic fingerprint, a single change log, and exports that are always
  complete and well formed. Real vendor exports, free-text MOC scopes, emergency
  changes and post-change verification runs are not modeled.
* **Trusted inputs.** Faults that alter what a device reports (F7-hidden) are
  invisible by construction; the benchmark cannot evaluate device-rooted
  evidence.
* **Timing.** `runtime-v1.json` and `signing-v1.json` are single-machine,
  pure-Python measurements and should not be read as representative of other
  hardware or optimized implementations.

## Citing

Cite the tag: Cardinal Labs, *Cardinal-Bench v1*, in Cardinal Verifier
`v0.7.0-defense`, https://github.com/omarh8/Cardinal-Labs/tree/v0.7.0-defense/benchmark.

## Fixed verifier (v0.7.1-defense)

Finding 1 above led to a fix: C3 now resolves each MOC reference in the case's
`moc_register` (see the repository README, "C3 MOC reconciliation fix"). The
v0.7.0 data and result files are unchanged; the v0.7.1 scores are in
`results/results-v1-verifier-0.7.1.{json,md}`, produced by
`python3 benchmark/scripts/run_v071.py`. The detectors `c3-verifier` and
`verifier-c1-c3` above still score the v0.7.0 C3 (`verify.check_logic_and_setpoint_integrity_v070`).
New detectors: `c3-v0.7.1` and `verifier-c1-c3-v0.7.1` (default 600 s clock
tolerance) and the same with `-tol0`.

| Detector (daily) | Precision | Recall | FPR | MOC false reconciliation | MOC false rejection |
|---|---|---|---|---|---|
| c3-verifier (v0.7.0) | 82.1 % [77.1, 86.1] | 38.2 % [34.4, 42.1] | 14.3 % [11.0, 18.3] | 90/90 = 100 % [95.9, 100] | 50/150 = 33.3 % [26.3, 41.2] |
| c3-v0.7.1 | 100 % [98.8, 100] | 54.5 % [50.5, 58.4] | 0.0 % [0.0, 1.1] | 2/90 = 2.2 % [0.6, 7.7] | 0/150 = 0.0 % [0.0, 2.5] |
| c3-v0.7.1-tol0 | 99.1 % [97.4, 99.7] | 54.7 % [50.7, 58.6] | 0.9 % [0.3, 2.5] | 1/90 = 1.1 % [0.2, 6.0] | 3/150 = 2.0 % [0.7, 5.7] |
| verifier-c1-c3 (v0.7.0) | 88.3 % [85.0, 91.0] | 63.2 % [59.2, 66.9] | 14.3 % [11.0, 18.3] | 90/90 = 100 % [95.9, 100] | 50/150 = 33.3 % [26.3, 41.2] |
| verifier-c1-c3-v0.7.1 | 100 % [99.2, 100] | 79.5 % [76.1, 82.5] | 0.0 % [0.0, 1.1] | 2/90 = 2.2 % [0.6, 7.7] | 0/150 = 0.0 % [0.0, 2.5] |
| verifier-c1-c3-v0.7.1-tol0 | 99.4 % [98.2, 99.8] | 79.7 % [76.3, 82.7] | 0.9 % [0.3, 2.5] | 1/90 = 1.1 % [0.2, 6.0] | 3/150 = 2.0 % [0.7, 5.7] |

Weekly cadence gives the same precision and recall. Clock tolerances of 300 to
600 s score identically (2/90, 0/150); 900 s and above add one more false
reconciliation. The two remaining false reconciliations at the default are F9
changes made 86 s and 129 s after the cited record expired, inside the 600 s
tolerance. At 0 s the three false rejections are B4 changes within the
controller-clock offset of a window edge.

**These are consistency results, not independent evidence.** The shipped C3
(`moc.py`) makes exactly the same 325 entry-level decisions as the Appendix L
reference predicate on this data, at both tolerances. The generator, the labels,
the reference predicate and the fix were written by the same authors, and the
generator never creates a tampered register record or an approval dated after
the change, so the extra checks in `moc.py` are not exercised here (they are
covered by `tests/test_moc.py`). Recall is still bounded by what C3 can see:
F7-hidden, F11 and F12 are outside its scope.
