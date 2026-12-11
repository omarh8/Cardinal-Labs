# Changelog

## v0.7.1-defense — 2026-12-10

### Fixed
- **C3 MOC reconciliation** (flaw found by Cardinal-Bench, recorded under
  v0.7.0): a change was treated as approved whenever the log entry's `moc` field
  was non-empty. C3 now resolves the reference in a MOC register and requires an
  approved, sealed record of the right kind whose window (with a configurable
  clock tolerance, default 600 s) contains the change, whose scope covers the
  same asset and object and admits the new value, and which permits the source
  host. Replacements in kind cited in a `rik` field are reconciled against
  `replacement_in_kind` records. Temporary records that expired with their value
  still live fail. Every unreconciled entry or drift carries a reason code.
  With no register supplied, referenced changes fail closed.
- On Cardinal-Bench v1 (synthetic, daily cadence): MOC false reconciliation
  90/90 → 2/90 (1/90 with 0 s tolerance), false rejection 50/150 → 0/150
  (3/150 with 0 s tolerance); C3-only precision 82.1% → 100%, false-positive rate
  14.3% → 0.0%. Details in `benchmark/results/results-v1-verifier-0.7.1.md`.

### Added
- `moc.py` (reconciliation and register sealing: `python3 moc.py seal|check FILE`),
  `configs/moc_register.json` (simulated demo register), `verify.py --moc-register
  --moc-tolerance`, and the register as an attestation subject for CLI runs.
- `tests/test_moc.py`: 28 unit tests (empty, unknown and forged references, wrong
  asset, object, value and origin, outside the window, unapproved states, wrong
  kind, expired temporary records, tolerance edges, fail-closed behaviour).
- `benchmark/scripts/run_v071.py` and `benchmark/results/results-v1-verifier-0.7.1.*`:
  fixed-verifier results with a tolerance sweep and entry-level agreement with
  the Appendix L reference predicate. Five tests in `benchmark/tests`.

### Changed
- `VERIFIER_VERSION` → `0.7.1-defense`. `run_checks(state, baseline,
  moc_register=None, *, tolerance_s=None, as_of=None)`. The C3 evidence text and
  `weekly_report` gain fields (`entries`, `moc_reasons`, register and tolerance).
  The attestation format is unchanged; the test vectors and the spec's TV-1
  digests were regenerated because the signed C3 evidence changed.
- The v0.7.0 C3 is kept as `check_logic_and_setpoint_integrity_v070` (and
  `run_checks_v070`) solely to reproduce the v0.7.0 benchmark rows; the two
  benchmark tests that pinned the old behaviour now call it and also assert the
  new behaviour. `run_baselines.py` still regenerates the v0.7.0 result files
  byte for byte. v0.7.0 data and results are untouched.

### Known limitations
- Two F9 cases (changes made 86 s and 129 s after a record expired) are still
  reconciled at the default tolerance; a 0 s tolerance trades them for three
  false rejections of valid changes near window edges.
- The seal detects edits to a register record; it does not authenticate the
  register. Benchmark agreement with the reference predicate is not independent
  validation (same authors, same rules).

## v0.7.0-defense — 2026-12-10

### Added
- **Cardinal-Bench v1** (`benchmark/`): deterministic generator for the
  paper's Appendix I benchmark (fault classes F1–F12, benign classes B1–B5,
  clean cases), 950 cases with fixed master seed 20261210, JSON Schema for
  cases, dependency-free validator, six detectors (naive text and JSON diff,
  verifier C3, verifier C1–C3, Appendix L reference reconciliation with 0 s
  and 600 s window tolerance), metrics (precision, recall, FPR with Wilson
  intervals, time to detect at daily and weekly cadence, MOC false
  reconciliation and false rejection), seed and clock-offset sensitivity,
  signing-cost measurement, tests and README. Synthetic data only.
- **Predicate specification** (`spec/cardinal-verification-predicate-v1.md`)
  and 13 **test vectors** (`spec/test-vectors/`) generated and checked with
  this verifier using test-only keys derived from published seeds.

### Changed
- `VERIFIER_VERSION` → `0.7.0-defense`. No change to check logic
  (`verify.py` is unchanged since v0.5.0) or to the attestation format.

### Findings recorded (synthetic benchmark)
- C3's MOC reconciliation treats any non-empty `moc` field as approval: it
  does not resolve the reference, check record state, validity window, scope,
  target value or origin, and it rejects replacements in kind recorded outside
  the `moc` field. Documented as a known limitation; a fix is left to a later
  release so that the benchmark measures the released behaviour.

## v0.6.1-defense — 2026-12-10

### Fixed
- `./demo` Step 2/5 header said "two changes on the controller" but lists
  three (PUMP_STOP_SP approved via MOC-0042; HI_LEVEL_SP and the PLC logic
  fingerprint unapproved). Now: "three changes on the controller
  (simulated): one approved, two not". Docstrings corrected to match.
  HTML report, README and walkthrough already described three changes.

### Added
- Test that the Step 2/5 header count equals the changes actually listed
  (and the approved/unapproved split matches the change log).

### Changed
- Social videos (`scripts/render_social_videos.py`): no static title card;
  terminal typing starts at 0:00 with the hook question as the caption.
  Vertical cut: terminal fills the 1080×1920 frame, 32-column demo, 56px
  mono (was 38px), captions overlaid at the top.
- `docs/demo-story.gif` regenerated.

## v0.6.0-defense — 2026-12-10

### Added
- **`./demo` — one-command narrated story** (`cardinal_demo.py`) on simulated
  lab data: golden baseline → a week of changes (one approved via MOC-0042,
  two unapproved) → C3 detects and reconciles against the MOC log →
  hybrid-signed (Ed25519 AND ML-DSA-65) in-toto record → three tamper
  attempts rejected (forged PASS, stripped post-quantum signature, edited
  input snapshot). Writes `reports/demo/demo_report.html`; exit code 0 only
  if the story holds.
- Flags for recording: `--video` (one beat per screen), `--width N`
  (word-wrap that keeps ANSI colors, for vertical video), `--timeline`
  (beat timestamps), `--pace`, `--fast`, `--no-color`, `--json`.
- `scripts/render_social_videos.py` — renders captioned landscape
  (1920×1080) and vertical (1080×1920) MP4s plus `.srt` captions from the
  same run on a virtual clock (Pillow + ffmpeg).
- `docs/demo-story.gif`; unit tests in `tests/test_demo.py` (story data,
  tamper rejection, end-to-end, color/width/video modes).

### Changed
- `VERIFIER_VERSION` → `0.6.0-defense`. README leads with `./demo`.

### Unchanged
- Defense-only, read-only, simulated data; no device sessions or network
  traffic. Pinned hybrid AND verification, DSSE PAE, JCS, freshness checks.

## v0.5.1-defense — 2026-12-08

### Added
- Sample weekly C3 drift / MOC report PDF (`docs/sample-weekly-drift-report.pdf`)
  generated from simulated Site B (unapproved drifts), plus regenerator
  `scripts/generate_sample_weekly_report.py`.
- Terminal walkthrough GIF/MP4 (~40s): C3 → C2 → C1 → C4 → hybrid attestation
  (`docs/demo-walkthrough.gif`, `.mp4`, `.tape`; `scripts/demo_walkthrough_clip.sh`).
- README and `docs/WALKTHROUGH.md` link both artifacts near the top / Docs.

### Unchanged
- Defense-only, read-only demo; hybrid Ed25519 AND ML-DSA-65 attestations;
  C3 weekly headline from v0.5.0.


## v0.5.0-defense — 2026-12-08

### Headline
- **C3 weekly drift / MOC report is now the lead** of the demo (console,
  HTML/PDF report, docs). Answers: *did anything change that nobody approved?*
- C2 stays in the same weekly run; C1 supporting; C4 annual advisory.
- README and `docs/WALKTHROUGH.md` lead with C3; mention NERC CIP-010 /
  process-safety MOC as framing only (no compliance or customer claims).

### Unchanged
- Hybrid attestation: DSSE PAE, in-toto v1, RFC 8785 JCS, verifier-pinned
  Ed25519 AND ML-DSA-65, freshness (nonce / issuedAt / expires).
- Negative attestation tests still reject downgrade and tamper cases.
- Definitive fleet coverage still counts PASS/FAIL only (ADVISORY excluded).

## v0.4.0-defense — 2026-12-08

- Pinned hybrid AND policy; DSSE PAE; RFC 8785 JCS; freshness; nested demo
  keys with 0600 privates; predicateType under github.com/omarh8/Cardinal-Labs.

## v0.3.0-defense

- Dual Ed25519 + ML-DSA-65 signatures (dilithium-py).

## v0.2.0-defense

- Initial public defense-only verifier release (Apache-2.0).
