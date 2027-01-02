<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/cardinal-logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/brand/cardinal-logo-light.svg">
  <img alt="Cardinal Labs" src="assets/brand/cardinal-logo-light.svg" width="260">
</picture>

# Cardinal Labs — Cardinal Verifier (defense-only, read-only)

**Cardinal Labs** — Apache License 2.0 · [`v0.12.0-defense`](https://github.com/omarh8/Cardinal-Labs/releases/tag/v0.12.0-defense)

## Verify this repository with one command

Anyone can independently check what this repository ships from a fresh
checkout. This command creates a clean virtual environment, installs the
dependencies and `pytest`, runs the full test suite and then runs the 60-case
Z3 benchmark on CPU:

```bash
git clone https://github.com/omarh8/Cardinal-Labs && cd Cardinal-Labs && python3 -m venv .v && .v/bin/pip install -r requirements.txt pytest && .v/bin/pytest -q && .v/bin/python benchmark/murder_board.py
```

Expected result on `main`: **249/249 tests passing** (225 in `tests/` and 24 in
`benchmark/tests/`), plus 281/281 subtests passing, and 60/60 self-authored
synthetic cases matching their
expected Z3 verdicts. The 60-case result is a deterministic checker
consistency check, not a trained-model or field result (see
[Z3 bounded model checking](#z3-multi-scan-bounded-model-checking-bmc)).
The Z3 checker and the Modbus/DNP3 register-map verifier are included in the
`v0.12.0-defense` tag. Use `main` for the latest changes. The
systems profiler is separate: `.v/bin/python benchmark/systems_bench.py`.

Full documentation: [cardinallab.io/docs](https://cardinallab.io/docs) ·
[Core Research Agenda](https://cardinallab.io/docs#research-agenda) ·
[Quickstart](https://cardinallab.io/docs#quickstart) ·
[Reference](https://cardinallab.io/reference)

## Core research agenda

Cardinal Labs organizes its technical research into nine programs, in this
order:

1. **Evaluation, verification and formal methods.**
2. **Proprietary data generation.**
3. **Foundation model pretraining and supervised learning.**
4. **Reinforcement learning and RLVR.**
5. **Distribution-shift robustness.**
6. **Simulation and self-play.**
7. **Continual learning.**
8. **Recursive self-improvement.**
9. **Meta-learning.**

The important relationship between them is one feedback loop, which is a
central technical research ambition for Cardinal Labs:

> **Verification establishes the reward. RL learns from the reward. Self-play generates harder problems. Evaluation determines whether the model actually improved.**

Cardinal Labs invests seriously in **reinforcement learning and RLVR
research as a first-class core research pillar from day one**, rather than
treating RL as merely a later feature. The RLVR reward environment in
[`rlvr/`](rlvr/README.md) is the shipped starting point of that pillar: it
turns deterministic verifier verdicts into `+1` / `-1` / `0` rewards (the Z3
reward also has a configurable `+0.25` partial credit, described below). It is
harness code only; no RLVR-trained weights are shipped or claimed.

This agenda is a research direction, not a result. The compact 8B
owned-weight cybersecurity foundation model is **in development and not yet
trained**. All nine programs are **defense-only and read-only**: they work on
exported state and simulated environments and never write to or command live
controllers.

### Apache-2.0 is trust distribution, not the moat

This repository is released under Apache-2.0 so that operators, auditors and
researchers can inspect the verifier, rerun it and verify its signed findings
offline. That openness is how Cardinal distributes trust. It is not the moat.

The compounding moat is the nine-program research flywheel: proprietary
synthetic and hardware-bench data, deterministic formal-verification rewards,
day-one RLVR, and read-only self-play, with evaluation gating every claimed
improvement.

## Mission

Cardinal Labs is an applied frontier research lab. Our goal is to build a
**from-scratch, full-stack cybersecurity foundation model** that reasons across:

- **Enterprise and workplace** systems
- **Cloud** infrastructure
- **Identity** (human, machine and agentic)
- **Autonomous SOC and root-cause analysis**
- **AI and code security**
- **Critical infrastructure** (OT/ICS, 5G, IoT)

The design principle is *one shared representation, one training loop, many
deterministic verifiers*: model outputs are checked by programs that can be
audited, rather than being trusted because they sound plausible. The model is
meant for **defense only** and is **read-only** by design: it works on exported
configuration, logs and state, and never writes to or sends commands to real
devices, networks or production systems.

## Where this repository fits

This repository is the **first beachhead**: the open-source, defense-only,
read-only **deterministic OT/ICS verifier** (`v0.12.0-defense`). It does four
things to exported controller state: **Export, Compare, Reconcile, Attest**.
It compares a simulated plant's exported state to an approved baseline,
reconciles each difference against the management-of-change (MOC) register,
and seals the run as a hybrid **Ed25519 + ML-DSA-65** signed attestation.

It is the piece of the plan that exists today, and it is meant to serve as:

1. **A ground-truth verification engine.** Its verdicts come from explicit
   predicates and a signed, reproducible record, not from a model's opinion.
2. **A reward oracle for verifiable-reward training (RLVR).** The intended
   scoring is `+1` when a claim is verified, `-1` when it is refuted and
   `0` when it cannot be verified. Unverifiable claims are never rewarded.

### Status — what exists and what does not

| Item | Status |
|---|---|
| OT/ICS verifier (C1–C4 checks, MOC reconciliation, attestation) | **Implemented and shipped** in this repository (`v0.12.0-defense`) |
| Z3 multi-scan bounded model checker ([`bmc/`](bmc/)) and 60-case synthetic suite | **Implemented and shipped** in this repository (`v0.12.0-defense`) as optional Check C5. Checks supplied safety invariants over multiple scan cycles, including IEC 61131-3 function blocks, L5X UDTs and AOIs, and whole-structure aliases. Introduced in `v0.12.0-defense`: IEC 61131-3 fixed-width integer semantics (wraparound, truncating division, MOD sign, division-by-zero faults) and fail-closed PLC coverage (`ADVISORY` with solver verdict `UNKNOWN` for empty exports or unsupported/unmodeled PLC routines). On `main` (unreleased): Rockwell ladder `NOP()` and `GT`, constant-indexed array tags, and based numeric literals |
| Modbus/DNP3 register-map verifier ([`parsers/register_map.py`](parsers/register_map.py)) | **Implemented and shipped** in this repository (`v0.12.0-defense`) as optional Check C6, including cross-artifact checks between PLC programs and Modbus/DNP3 register maps |
| Cryptographic migration readiness ([`crypto_policy.py`](crypto_policy.py)) | **Implemented and shipped** in this repository (`v0.12.0-defense`) as part of advisory Check C4, including signing-metadata provenance and a read-only migration inventory |
| Cardinal-Bench synthetic benchmark | **Implemented** (see limits below) |
| `+1` / `-1` / `0` reward interface | **Implemented** as the RLVR reward environment in [`rlvr/`](rlvr/README.md), backed by the shipped verifier; includes a CPU loop smoke test and a GPU-ready GRPO training and ablation harness |
| Cybersecurity foundation model | **In design and development. Not yet trained.** No weights, checkpoints or model results exist or are claimed |
| Verifiers for enterprise, cloud, identity, SOC/RCA and AI/code security | **Planned.** None are implemented |

This repository contains **no trained model, no weights and no model results**; `rlvr/` ships open harness code only. Nothing here
claims customers, field deployments, partnerships or compliance
certification.

### Honest limits of the current code

- **The benchmark data is synthetic.** Cardinal-Bench results say nothing
  about real plants.
- **The reference checker shares authors with the verifier.** Agreement between
  the shipped C3 and the benchmark's reference predicate is a consistency
  check between two implementations written by the same authors, not
  independent validation.
- **MOC reconciliation fails closed without a register.** With no register
  supplied, every referenced change is treated as unreconciled
  (`no-moc-register-supplied`).
- **2 of 90 unauthorized-but-referenced changes are still falsely reconciled**
  on Cardinal-Bench: changes made 86 s and 129 s after the record's expiry,
  which fall inside the default 600 s clock tolerance.
- **Controller-logic variable matching is case-sensitive**, whereas register-map
  checks are case-insensitive.
- **Integer semantics are modelled at the store, not per operation.**
  Declared `SINT`…`LINT`, `USINT`…`ULINT` and `BYTE`…`LWORD` variables wrap
  when assigned; intermediate results are exact integers, so an intermediate
  overflow that is later divided or compared is not modelled. Function-block
  accumulators (`TON`/`CTU` `ACC`, `CV`) and types without a fixed width
  (for example `TIME`) stay unbounded, and REAL-to-integer conversion does
  not model vendor rounding. A reachable division or `MOD` by zero is reported
  as a violation of every invariant, whatever the vendor's fault handling.
- **The 60-case Z3 suite is self-authored and synthetic.** Each case supplies
  its own safety invariant, and "safe" means no violation within 8 scan
  cycles. No model is involved in the Z3 row.

---

## Technology moat

The long-term moat Cardinal Labs is building is the combination of an owned,
full-stack, **defense-only** cybersecurity foundation model and
**deterministic, read-only verification** whose verdicts anyone can recheck,
with each layer reinforcing the others. As AI makes finding and exploiting
weaknesses cheaper and more automated, and as security features become easy
to copy, the scarce asset is **trust that a defense actually holds**.
Cardinal's answer is to make that trust checkable: evidence a third party can
verify, rather than a vendor's word.

The model **proposes**; the verifier **decides**.

| Mechanism | How the design carries it |
|---|---|
| **From obscurity to verifiable state** | If defenses can no longer rely on attackers not finding a weakness, what stays checkable is the state of the defended system: whether approved logic, setpoints, permissions and controls still hold. The verifier decides such questions from read-only exports (C1–C4, reconciled against the MOC register) and never touches the running system. |
| **Verified compensating controls** | Where a patch cannot be applied without disrupting essential services, evidence that a compensating control holds in a specific deployed configuration becomes the substitute. |
| **Trust as checkable evidence** | Each run is sealed as a hybrid **Ed25519 + ML-DSA-65** attestation that a third party can verify offline with the open verifier. The signature binds the input digests, the verdicts and the verifier version and, for model-assisted runs, the model version. Over time, repeated runs build a verifiable evidence history. |
| **Continuous checking, gated by the verifier** | Against constant automated attack, checking must also run repeatedly and automatically. The model may propose many claims, but only claims the verifier confirms can reach a signed report, so throughput does not trade against the correctness of reported findings. The read-only boundary keeps every output a finding for a human to act on. |
| **A defensive training signal** | The intended reward comes from defensive checks of state (`+1` verified, `-1` refuted, `0` unverifiable), not from generating attacks. Because the same code gates reports and supplies rewards, the model's skill is tied to checks an outside party can rerun. |
| **A dedicated model** | A model trained from scratch on a shared security representation, with deterministic verifiers as its reward oracle, and OT/ICS as the first and hardest domain. |
| **Coverage of every weakness** | A defender must cover every weakness, so coverage depends on systematic, extensible checks: check catalogs, read-only vendor adapters that map each vendor's exports into one representation, and a library of de-identified drift patterns. |

**Honest limits.** This is a design, not a result. Only the OT/ICS verifier
(`v0.12.0-defense`), the Z3 bounded model checker (`bmc/`), the hybrid
attestation format, the RLVR reward environment and harness (`rlvr/`) and the
scoping exist. The
model, the synthetic data factories, the vendor
adapters, the drift library and the verifiers for other domains are not
built. The verifier has run on simulated data only.

### How this compares

- **Dedicated frontier cybersecurity models.** OpenAI's **GPT-6 Cyber** and
  Google's **Gemini Titanium** (announced December 16, 2026) are dedicated
  cybersecurity models trained separately from general models. Their
  published scope spans tasks such as vulnerability discovery, and for
  Titanium also patching and security operations; Titanium is available to
  approved partners. Cardinal shares the premise of specialization but
  differs in objective and acceptance rule: defense-only, read-only
  verification across six domains, and a model output is a finding only if a
  deterministic verifier confirms it. Cardinal has not been evaluated against
  either model or on their benchmarks.
- **Frontier AI security evaluation labs.** **Irregular** evaluates other
  organizations' frontier models. Its defensive evaluation (December 17,
  2026) scored each attempt with "code that checks the security outcome
  directly" and reported that no model passed more than 32% of its gateway
  hardening attempts and the best model solved 47% of its vulnerability
  remediation attempts. Cardinal shares that commitment to scoring defensive
  outcomes with code, but differs in purpose: an evaluation harness scores a
  model inside a constructed environment, while this verifier decides whether
  a specific claim about a specific system's exported state holds and seals
  the verdict. Cardinal is building its own model rather than evaluating
  other organizations' models. Irregular's results are Irregular's, not
  Cardinal's.

Naming these organizations does not imply any relationship with Cardinal
Labs.

### Why not a frontier cyber API?

Google's **Gemini Titanium** (December 2026) and OpenAI's **GPT-6 Cyber**
(November 2026) are frontier cybersecurity models offered as gated,
cloud-hosted APIs. Titanium is priced at $6 per million input tokens and $30
per million output tokens and is available to approved partners through
Google's Fairwind Beacon tier; GPT-6 Cyber is rated Critical and offered
through OpenAI's Daybreak Red tier. Cardinal does not compete with them on
general-purpose vulnerability hunting, and does not compete with platform
vendors such as Palo Alto Networks, CrowdStrike, Fortinet, Zscaler,
SentinelOne, Claroty or Wiz on alert dashboards and agent visibility. Its
positioning rests on three structural differences:

| Pillar | Frontier cyber APIs and platforms built on them | Cardinal's design |
|---|---|---|
| **1. Sovereign, air-gapped deployment** | Closed, gated, cloud-hosted services. Operators that cannot send live controller logic, OT configurations or operational state to a third-party cloud cannot use them there. | The open verifier and parsers run locally from the command line today. An owned, compact 8B model paired with the verifier is **designed** to run completely on premises, including air-gapped sites. The 8B weights and an air-gapped deployment package are **in development, not shipped**. |
| **2. Deterministic, read-only proof with trained abstention** | Probabilistic model output, oriented toward finding and validating vulnerabilities. | The verifier decides questions about exported state from explicit predicates, never writes to or commands the monitored system, and seals each run as a hybrid Ed25519 + ML-DSA-65 attestation a third party can verify offline. The model is meant to be trained with verifiable rewards (`+1` / `-1` / `0`) so that it abstains when evidence is missing, and only verifier-confirmed claims reach a signed report. The verifier and reward environment are **shipped**; the abstention-trained model is **not trained**. |
| **3. Zero-token pre-filtering and owned weights** | Usage is billed per token (Titanium: $6 input / $30 output per million), which is costly for continuous checks over large volumes of security telemetry. | `verify.py` and the L5X, PLCopen and SCADA CSV parsers are **designed** to settle most routine checks at zero tokens before any model inference, with owned weights for the slice that needs reasoning. The share filtered is a design target, not a measured production result. |

**Shipped today:** the OT/ICS verifier (`v0.12.0-defense`), the Z3 bounded
model checker (`bmc/`), the Modbus/DNP3 register-map verifier, the hybrid
attestation format, the industrial export parsers, Cardinal-Bench and the
adversarial benchmark, and the RLVR reward environment and harness.
**In development:** the owned 8B weights and an air-gapped deployment
package. This comparison is positioning, not a benchmark result: Cardinal has
not been evaluated against Gemini Titanium, GPT-6 Cyber or any platform
vendor's product. The open/proprietary split below is unchanged.

### Open and proprietary boundary

| Open source (Apache-2.0) | Proprietary (not in this repository) |
|---|---|
| Deterministic verifier (`verify.py`) and Z3 bounded model checker (`bmc/`) | Model weights and training pipeline |
| RLVR reward environment and training/ablation harness (`rlvr/`) | Trained RLVR/SFT weights, checkpoints, training runs and model evaluations |
| Check definitions | Synthetic data factories |
| Ed25519 + ML-DSA-65 cryptographic attestation format | Vendor adapters, drift library, fleet management, reporting |

Customer data stays with the customer.

### Where engineers can run it

The open verifier is meant to run where security and OT/ICS engineers already
work: the **command line** (the CLI in this repository), **GitHub Actions and
CI** pipelines, **Slack** workflows, and **hacker and security communities**.
Any such use stays defense-only and read-only, on sanitized or synthetic
inputs. Today this repository ships the command-line verifier; the GitHub
Action and Slack integrations are planned, not shipped.

## Cardinal Verifier (defense-only lab prototype)

**Headline check — C3 weekly drift / MOC:** did anything change on the PLC
that nobody approved?

This **defense-only, read-only** prototype compares a **simulated** plant's
exported controller state to an approved golden baseline, reconciles every
difference with the management-of-change (MOC) log, and packages the run as a
hybrid-signed [in-toto](https://in-toto.io/)-style attestation.

It is aimed at research and evaluation for **OT/ICS** across **critical
infrastructure** (energy, utilities, data centers). The weekly C3 report is
the same *kind* of question operators already ask when they maintain
configuration baselines under programs such as **NERC CIP-010** baseline
monitoring and **process-safety MOC**. This repository does **not** claim
customers, field deployments, or compliance certification.

> Illustrative lab model. No real operator, device, or network is contacted.

## One-command demo (new in v0.6.0)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
./demo            # ~40s narrated story: baseline → change → detect → attest → tamper
./demo --fast     # same story, no pauses
```

1. **Baseline** — a simulated PLC snapshot matches approved baseline `MOC-0001` (C3 PASS).
2. **Change** — a simulated week later: one approved setpoint change (`MOC-0042`),
   plus an unapproved setpoint change and an unapproved logic change (no MOC).
3. **Detect** — C3 reconciles every drift against the MOC log: 2 unapproved, 1 approved.
4. **Attest** — the run is sealed as an in-toto v1 record, signed Ed25519 **AND** ML-DSA-65.
5. **Tamper** — a forged "PASS", a stripped post-quantum signature and an edited
   input snapshot are all **rejected**.

Writes `reports/demo/demo_report.html`. Exit code is 0 only if the story holds
(week 0 PASS, week 1 C3 FAIL, 3/3 tamper attempts rejected). Flags: `--width N`
(narrow terminals), `--video` (one beat per screen), `--timeline t.json`
(beat timestamps), `--no-color`, `--json`. Tests: `python3 -m unittest discover -s tests`.

![Narrated demo (~48s)](docs/demo-story.gif)

Captioned social cuts (landscape 1920×1080 and vertical 1080×1920, with
`.srt` captions) are rendered from the same run with
`python3 scripts/render_social_videos.py --out <dir>` (Pillow + ffmpeg;
deterministic virtual clock, no screen recorder needed).

## Cardinal-Bench: synthetic benchmark (new in v0.7.0)

[`benchmark/`](benchmark/README.md) is an open, reproducible **synthetic**
benchmark for compensating-control verification: 950 labeled cases (fault
classes F1–F12, benign classes B1–B5, clean), fixed seeds, a documented case
schema, six scored detectors (naive diffs, this verifier's C3 and C1–C3, and a
reference Appendix-L MOC reconciliation), and tests that regenerate the data
byte-for-byte and re-derive every committed number.

```bash
.venv/bin/python benchmark/scripts/generate.py && .venv/bin/python benchmark/scripts/run_baselines.py
.venv/bin/python -m unittest discover -s benchmark/tests -v
```

Headline, on synthetic data only: the C3 reconciliation released in v0.7.0
accepted any non-empty MOC reference, so it judged all 90
unauthorized-but-referenced changes approved (and rejected 50 of 150 authorized
ones); the reference reconciliation judged 1 of 90 approved, with residual
errors traced to controller clock offset. **v0.7.1 fixed C3** (next section).
See the benchmark README for the full results and limitations.

## C3 MOC reconciliation fix (introduced in v0.7.1)

Cardinal-Bench showed that C3 in releases before v0.7.1 treated a change as approved
whenever the change-log entry's `moc` field was non-empty. From v0.7.1 a change
is reconciled only when it resolves to a real record in a machine-readable MOC
register ([`moc.py`](moc.py), `configs/moc_register.json` for the demo):

| Must hold | Reason code when it does not |
|---|---|
| the cited record exists and its seal (`digest`) still matches its content | `unknown-reference`, `record-digest-mismatch` |
| record state is `approved`, has an approver, and was approved no later than the change | `record-not-approved`, `record-has-no-approver`, `approved-after-change` |
| `moc` cites a `moc` record, `rik` a replacement-in-kind record | `reference-resolves-to-wrong-record-kind` |
| the change time is inside the validity window (clock tolerance on both edges) | `outside-validity-window` |
| same asset, same object, and a scope target that admits the new value | `asset-not-in-scope`, `object-not-in-scope`, `value-not-admitted-by-scope-target` |
| the source host is a permitted origin | `source-not-a-permitted-origin` |
| a temporary record has not expired while its value is still live | `temporary-record-expired-value-still-live` |

An entry with no reference fails with `no-reference`; with no register at all,
every referenced entry fails closed (`no-moc-register-supplied`). A drift is
reconciled only if the latest log entry for that object was approved and left it
at its live value. The weekly report prints the reason for every unreconciled
entry and drift.

```bash
python3 verify.py --moc-register configs/moc_register.json --moc-tolerance 600
```

`--moc-tolerance` (seconds, default **600**) is the allowed controller-versus-MOC
clock difference. On Cardinal-Bench 300 to 600 s scored identically (2/90 false
reconciliation, 0/150 false rejection); 600 s is the default because it is the
value the v0.7.0 benchmark reported and leaves headroom over the ±300 s offset
the generator draws. Library use: `verify.run_checks(state, baseline, register,
tolerance_s=..., as_of=...)`. The register may also travel in
`state["moc_register"]`.

**How this differs from the benchmark's reference predicate**
(`benchmark/cardinal_bench/reference_c7.py`). The shipped check is separate code
(`moc.py`), takes no labels from the benchmark and is scored on the same data.
It adds checks the reference does not make: the record seal, an approver on the
record, approval no later than the change, `moc`/`rik` kind matching in both
directions, and fail-closed handling of a missing register or unparseable
timestamp. It reports machine-readable reasons, and it reconciles a drift
against the *latest* log entry for the object (the reference uses the latest
entry whose new value equals the live value). It does **not** call the reference
code. **Caveat:** on Cardinal-Bench the two make identical decisions on all
325 entries, because the generator's records never exercise those extra checks.
That agreement is a consistency check between two implementations written by the
same authors against the same Appendix L rules, not independent validation; the
extra checks are covered by unit tests (`tests/test_moc.py`) instead. The seal
detects edits to a record, it does not authenticate the register: a register
must come from the MOC system over a trusted path.

The v0.7.0 C3 remains in `verify.py` as `check_logic_and_setpoint_integrity_v070`
only so the v0.7.0 benchmark rows stay reproducible; `run_checks` does not use
it. Results for the fixed verifier are in
`benchmark/results/results-v1-verifier-0.7.1.{json,md}`, next to the unchanged
v0.7.0 files.

## RLVR reward environment and training harness (`rlvr/`)

[`rlvr/`](rlvr/README.md) wires the shipped verifier into a deterministic
reward for reinforcement learning with verifiable rewards. A model reads an
episode's exported state, golden baseline and MOC register and answers with a
structured claim (`PASS`, `FAIL` with the failing checks, or the abstention
`INSUFFICIENT_EVIDENCE`). The environment runs `verify.run_checks` and returns
`+1` (verified verdict and grounded evidence), `-1` (refuted, hallucinated
evidence or invalid format) or `0` (abstention), with a diagnostic breakdown.

```bash
python3 -m rlvr.smoke_train          # CPU smoke test of the reward loop (seconds)
python3 -m unittest discover -s tests -v
```

The CPU smoke test trains a tiny tabular policy to verify that episodes,
parsing, rewards, policy updates and held-out evaluation work end to end. It
is **CPU loop verification, not a trained language model**. GPU training of an
open-weight 7B–8B model uses `rlvr/train_grpo.py` (TRL GRPO) and
`rlvr/eval_ablation.py` (base vs SFT vs RLVR), with ready-to-run cloud scripts
in `rlvr/cloud/runpod_start.sh` (RunPod) and `rlvr/cloud/modal_train.py` (Modal)
and GPU dependencies kept in `rlvr/requirements-gpu.txt`. **The public repository ships the harness, not
trained weights**: no RLVR or SFT training run, checkpoint or model
evaluation is included or claimed. Generated episodes are synthetic
Cardinal-Bench cases.

## Z3 multi-scan bounded model checking (`bmc/`)

[`bmc/`](bmc/) integrates directly into `verify.py` as Check **C5** (`check_bmc_formal_safety`, `verify_unified`, `--bmc-program` / `--bmc-invariant`) alongside Check **C6** (`check_register_map`, `--register-map` for Modbus/DNP3 register-map safety and integrity), sealing C1–C6 findings into a single hybrid Ed25519 + ML-DSA-65 attestation. It reads exported files only.

| Module | What it does |
|---|---|
| `bmc/st_parser.py` & `bmc/ir.py` | Compiles Rockwell L5X (IEC 61131-3 Structured Text & ladder with `CASE`, `ABS`/`MIN`/`MAX`/`LIMIT`/`SEL`/`PREV`, standard function blocks `SR`/`RS`/`TON`/`TOF`/`TP`/`R_TRIG`/`F_TRIG`/`CTU`/`CTD`/`CTUD`, ladder `ADD`/`SUB`/`MUL`/`DIV`/`MOD`/`CPT`, compares and `LIM`, multi-routine `JSR` call-graph inlining, UDT dotted member paths & `<AddOnInstructionDefinition>` AOI expansion with cycle checks, transitive `AliasFor` chains including chained whole-structure and nested UDT aliases, controller/program `<Tags>`) and PLCopen XML (Structured Text, nested `<xhtml>`, POU-local vars) into a scan-cycle IR using the XXE-safe XML parser |
| `bmc/invariants.py` | Defines a supplied `SafetyInvariant` and five fault classes |
| `bmc/solver.py` | Incremental single-context Z3 BMC with sound k-induction (`SAFE_INDUCTIVE`), adaptive bound deepening (`k` up to 24), `PREV(var)` multi-scan rate-of-change invariants, and solver-independent concrete Python witness replay (`replay_trace`) |
| `parsers/register_map.py` | Read-only Modbus/DNP3 register-map verifier (C6) detecting overlapping register ranges, writable safety-interlock points, cross-artifact PLC `[SAFETY]` tag writable exposure, out-of-bounds scaling, and invalid configs/address/access modes |
| `bmc/attest.py` | Seals BMC results, with SHA-256 digests of the program and SMT-LIB2 query, in the hybrid Ed25519 + ML-DSA-65 attestation |

**Introduced in `v0.12.0-defense` (Cycle 5): IEC 61131-3 / Logix integer semantics.**

- **Fixed-width types:** `SINT`/`INT`/`DINT`/`LINT`, `USINT`/`UINT`/`UDINT`/`ULINT`
  and `BYTE`/`WORD`/`DWORD`/`LWORD` carry their width and signedness from
  L5X tags, UDT members, AOI parameters and local tags, and PLCopen variables.
  Stores wrap (two's complement or unsigned), inputs and k-induction
  pre-states are limited to the type's range, and initial values are wrapped.
- **Division:** integer `/` truncates toward zero and `MOD` takes the sign of
  the dividend, in both the Z3 encoding and the concrete replay.
- **Division by zero:** an executed integer or REAL division or `MOD` by zero
  sets a per-scan runtime-fault flag (`ScanStep.runtime_fault`) under its exact
  path condition, so divisions guarded by `IF`/`ELSIF` or a rung condition are
  not flagged. A fault counts as a violation and is replayed concretely.
- **Ladder:** `DIV`, `MOD`, `CPT` (nested parentheses) and `LIM` (including
  the inverted band), with operand-count checks.
- **Witness checks:** `replay_trace` and `verify_candidate_trace` reject inputs
  outside the declared type.
- **k-induction:** range lemmas (`x >= k`, `x <= k`) for fixed-width state
  variables are inferred Houdini-style (hold initially, jointly preserved by
  one scan) and assumed on induction states. This keeps proofs that wraparound
  would otherwise block, such as a counter clamped at 25.

**Fail-closed PLC coverage in `v0.12.0-defense`.** C5 returns `ADVISORY` with
solver verdict `UNKNOWN`, instead of `PASS`, for empty exports or unsupported or
unmodeled PLC routines (including SFC, FBD, and protected or unmodeled AOIs).

**New on `main` (unreleased): Rockwell L5X coverage.** C5 also supports ladder
`NOP()` and `GT`, Rockwell array tags with constant indices, and based numeric
literals (`2#`, `8#`, `10#`, `16#`). Dynamic and out-of-bounds array indices and
invalid based numeric literals are rejected.

**Introduced in `v0.10.0-defense` (Cycle 3).**

- **IEC 61131-3 function blocks:** bistable latches `SR`/`RS`, off-delay and pulse
  timers `TOF`/`TP`, edge detectors `R_TRIG`/`F_TRIG`, and counters `CTD`/`CTUD`
  (alongside the existing `TON` and `CTU`).
- **L5X user-defined types and Add-On Instructions:** UDT member access through
  dotted paths and AOI expansion, with rejection of recursive AOIs.
- **Whole-structure alias resolution:** resolves chained aliases to entire
  structures and nested UDTs across Structured Text, ladder logic, subroutines,
  and AOI bodies, preserving local shadowing, propagating safety markings, and
  rejecting circular aliases.
- **Cross-artifact Check C6:** when both `--bmc-program` and `--register-map` are
  supplied, C6 detects writable Modbus/DNP3 mappings to PLC `[SAFETY]` tags.
  This includes enclosing structures containing safety tags, their aliases, and
  individual bits of safety tags.

The 7,586-LOC trusted computing base describes `main`, including `bmc/` and `parsers/`. The historical December 21, 2026 figure of 33.37 µs covers only the original C1–C4 verification path.

**60-case suite** (`benchmark/adversarial_bmc_suite.py`, run by
`benchmark/murder_board.py`): 60 self-authored synthetic PLC cases (30 L5X,
30 PLCopen; 12 per fault class), each with its safety invariant supplied. Z3
finds a counterexample in all 36 faulty cases and none within 8 scan cycles in
the 24 safe controls. This 60/60 result is a deterministic checker consistency
check. It is not a trained-model result or a field result. Latency depends on
the machine. Frontier-API and local-model rows are skipped unless you opt in
with `--frontier` or `--local-model`.

**Hard adversarial & parser stress suite** (`benchmark/adversarial_gen.py`, run by
`benchmark/rsi_eval.py`): 24 harder synthetic PLC cases (deep multi-cycle faults
violating at scans 9–18, L5X `AliasFor` shadow writes/interlocks, program-scoped
tags, inverted E-stop polarity, deadband/scale drift) plus 8 parser stress cases
(XXE, circular aliases, program/POU-local tags, nested XHTML, duplicate CSV headers
and NUL bytes). Compares baseline (`k=8`, no alias resolution) against the upgraded
verifier and independently replays every SAT counterexample via `replay_trace`.
`benchmark/cycle2_gen.py` adds 24 Structured Text (`CASE`/`LIMIT`/`SEL`/`ABS`),
multi-routine `JSR`, analog/PID integrator windup, and `PREV()` rate-of-change
cases plus 8 JSR cycle/target and Modbus/DNP3 register-map stress checks.
`benchmark/cycle3_gen.py` adds 24 IEC 61131-3 function-block (`SR`/`RS`/`TOF`/`TP`/
`R_TRIG`/`F_TRIG`/`CTD`/`CTUD`), L5X UDT dotted-tag, and nested AOI cases plus 8
cross-artifact PLC-to-register-map, recursive AOI, and register-map validation
stress checks. `benchmark/cycle5_gen.py` adds 24 integer-semantics cases (10
wraparound, 6 truncating division and `MOD` sign, 8 division by zero including
guarded divisions; 16 faulty, 8 safe) plus 8 semantic stress checks. Measured
on the commit before Cycle 5: recall 0/16, 2/8 false positives, 5 compile
errors, 11 faulty cases wrongly proved `SAFE_INDUCTIVE`, 2/3 witnesses replayed,
0/8 stress checks. After: 16/16 recall, 0/8 false positives, 16/16 witnesses
replayed, 8/8 stress checks (run all suites together with
`.v/bin/python benchmark/rsi_eval.py`).

**Z3 reward and self-play harness.** `rlvr/self_play.py` generates synthetic
PLC episodes in three difficulty tiers and labels each with Z3.
`rlvr/z3_reward.py` scores a candidate answer: `+1` for a correct verdict (on
a faulty case, with the right class and a trace Z3 confirms), `-1` for a wrong
verdict or a wrong class with an invalid trace, and `0` for abstention or
unparseable output. By default a correct verdict and class without a valid
trace earns `+0.25`; `--strict-binary` sets that to `0`.

```bash
.v/bin/python -m rlvr.run_selfplay_grpo --dry-run-cpu   # generation and scoring only, no training
```

## Adversarial benchmark (`benchmark/adversarial_eval.py`)

On Cardinal-Bench v1 (85,500 synthetic snapshots), the shipped C3 check and the
Appendix L reference predicate (`reference_c7.py`) agreed on every snapshot.
`benchmark/adversarial_eval.py` adds 24 separately crafted synthetic OT/ICS
cases targeting failure modes that `verify.py` + `moc.py` enforce and
`reference_c7.py` omits or mishandles (tampered post-seal MOC digests, missing
approvers, retroactive approvals, `moc` citing an RIK record, truthy
non-boolean targets, unlogged rollbacks to an earlier approved value, mixed
timezone-offset sorting, malformed timestamps, C1/C2 cross-control gaps, and
partial-export abstention):

```bash
python3 benchmark/adversarial_eval.py
```

- **C3+MOC apples-to-apples (13 cases):** `verify.py` C3 scores **13/13** vs.
  `reference_c7.py` **2/13** (9 false `PASS`, 2 unhandled `ValueError` crashes).
- **All 24 cases (including C1/C2, compliant controls, shared limits, abstention):**
  `verify.py` Full + RLVR Oracle scores **22/24** vs. `reference_c7.py` **4/24**.
- **Calibration & honest limits:** both score **2/2** on compliant controls
  (0% false positives) and both miss **2/2** known shared limits (a change 90 s
  past window expiry inside the default 600 s clock tolerance, and an
  unobservable hidden firmware spoof).

## Cryptographic migration readiness (Check C4)

**New in `v0.11.0-defense` (Cycle 4).** Advisory Check C4 uses
[`crypto_policy.py`](crypto_policy.py) to match algorithm names independently of
case, whitespace and punctuation (for example, `ed25519` and `EC DSA P-256`)
and assign a migration tier:

| Tier | Meaning |
|---|---|
| `URGENT` | DSA, deprecated finite-field Diffie-Hellman groups (such as IKE groups 22–24), and pairing-based ECC |
| `ACCELERATED` | Prime-field elliptic curves other than P-384 / P-521, such as ECDSA P-256 and Ed25519 |
| `LONG_TERM` | Quantum-vulnerable algorithms not on the accelerated list, such as RSA and ECDSA / ECDH P-384 and P-521 |
| `POST_QUANTUM` | Standardized post-quantum signatures, such as ML-DSA, SLH-DSA, LMS / HSS and XMSS |
| `UNKNOWN` | Missing or unrecognized names, or hybrid schemes without a stated combiner policy; never reported as post-quantum safe |

- **Hybrid schemes:** a hybrid such as `Ed25519+ML-DSA-65` is evaluated according
  to its combiner policy. Under `require_both`, both components must validate;
  under `accept_either`, either component is sufficient.
- **Strict booleans:** `update_path_accepts_pqc` accepts real booleans, integers
  0/1 and unambiguous boolean strings. The string `"false"` is treated as false,
  and malformed values are treated as unknown.
- **Provenance:** C4 records where the signing scheme and update-path flag came
  from: `observed` (recorded in the exported state), `baseline_fallback`
  (missing from that state and reused from the approved baseline, with a
  warning), or `default_unknown` (not observed). These fields, the migration
  tier and the warnings are sealed in the signed attestation.
- **Read-only inventory:** `build_crypto_inventory` in [`verify.py`](verify.py)
  groups exported assets by migration tier.

C4 remains **advisory**: its migration tiers are not PLC safety verdicts.

**Cycle-4 crypto-readiness suite** (`benchmark/cycle4_gen.py`): 127 frozen
synthetic cases covering Check C4, parser defaults, the migration inventory and
hybrid attestation. This release passes **127/127**, with **0% missed risks**
(0/60) and **0% false warnings** (0/15 post-quantum-safe controls), and handles
13/13 unknown or missing algorithms. It is reported separately from the BMC
metrics by:

```bash
.v/bin/python benchmark/rsi_eval.py
```

## Open-standard industrial export parsers (`parsers/`)

Stdlib-only, strictly read-only parsers map three standard industrial export
formats into Cardinal's canonical verification schema so `verify.py` runs on
non-simulator formats (XXE / `DOCTYPE` / `ENTITY` declarations are rejected):

- **Rockwell Studio 5000 L5X XML** (`parsers/l5x.py`)
- **PLCopen IEC 61131-10 XML** (`parsers/plcopen.py`)
- **SCADA / ICS historian telemetry CSV** (`parsers/scada_csv.py`, wide and long layouts)

```bash
python3 -m parsers.verify_export --format l5x \
    --baseline parsers/examples/example_controller_baseline.L5X \
    --state parsers/examples/example_controller_drifted.L5X
```

When L5X, PLCopen or SCADA CSV imports have no observed signing metadata, the
parsers now record the firmware-signing scheme as `unknown` with
`default_unknown` provenance instead of assuming `ECDSA-P256`. The default
migration targets in both the parsers and `verify.py` are `LMS-SHA256/192` and
`ML-DSA-65`.

Files under `parsers/examples/` are small, synthetic **example / reference-format
fixtures** only — never real customer or plant data.

## Predicate specification and test vectors (new in v0.7.0)

[`spec/cardinal-verification-predicate-v1.md`](spec/cardinal-verification-predicate-v1.md)
specifies the in-toto predicate, DSSE profile, JCS canonicalization, hybrid
Ed25519 AND ML-DSA-65 policy and verification procedure.
[`spec/test-vectors/`](spec/test-vectors/) holds 13 vectors produced and checked
by this verifier with **test-only** keys derived from published seeds.
In `v0.11.0-defense`, the vectors were regenerated because the signed statement
now includes C4's advisory migration and provenance fields. All accept/reject
outcomes are unchanged, and attestations issued by earlier releases still
verify.

## Earlier walkthrough

![Demo walkthrough (~40s)](docs/demo-walkthrough.gif)

[Sample weekly C3 drift report (PDF)](docs/sample-weekly-drift-report.pdf) —
Site B integrity-gap run, simulated lab data. Regenerate with
`python3 scripts/generate_sample_weekly_report.py`. Walkthrough clip:
`./scripts/demo_walkthrough_clip.sh` (recorded via `docs/demo-walkthrough.tape`).


## What runs (demo order)

| Order | ID | Check | Cadence |
|------:|----|--------|---------|
| 1 | **C3** | Logic & setpoint integrity vs golden baseline + MOC reconciliation | **Weekly headline** |
| 2 | **C2** | Protocol write-blocking (Modbus FC 5/6/15/16 on safety tags) | Same weekly run |
| 3 | C1 | Network write allowlist | Supporting |
| 4 | C4 | Firmware-signing readiness (PQC migration flag) | **Annual advisory** |

C3 lists each drift (logic fingerprint, firmware, setpoints), states whether
a valid approved MOC record covers it, and flags anything unapproved.

## Purpose

AI finds flaws faster than many plants can patch. Compensating controls and
approved baselines are what operators actually live with. This prototype asks:

> Given these exported inputs and this approved baseline, do the controls
> still meet these predicates — and did anything change without an MOC?

## Post-quantum signatures

Every attestation envelope is dual-signed over **DSSE PAE** of an
**RFC 8785 JCS** body:

| Algorithm | Role | Library |
|-----------|------|---------|
| **Ed25519** | Classical | `cryptography` |
| **ML-DSA-65** (FIPS 204) | Post-quantum | `dilithium-py==1.5.1` |

**Verifier-pinned hybrid AND** (unsigned `signaturePolicy` is ignored for
acceptance). predicateType:
`https://github.com/omarh8/Cardinal-Labs/attestation/v1`.
Canonicalization: `rfc8785==0.1.4`. Freshness: signed `nonce`, `issuedAt`,
`expires`. Demo keys under `keys/ed25519/` and `keys/mldsa65/` (0600
privates), runtime-generated, never committed.

Attestation verification rejects non-canonical base64 (including embedded
whitespace and nonzero unused trailing bits) in signatures and embedded keys.
Malformed attestation entries raise `AttestationError` instead of causing an
unhandled error. Both the trusted Ed25519 and ML-DSA-65 signatures must validate
over the same payload.

## Threat model (summary)

- **In scope:** unapproved PLC logic/setpoint drift vs MOC; misconfigured
  write-blocking or allowlists; advisory PQC firmware-signing posture.
- **Assumed inputs:** exported configs and a controller-state snapshot you
  already have. No PLC sessions, scanning, or traffic injection.
- **Out of scope:** exploits, attack replay, live process interaction.
- **Claim limit:** attestations speak only to predicates at a stated time
  for stated input digests — not “the site is secure.”

## Requirements

```text
cryptography>=42,<47
dilithium-py==1.5.1
rfc8785==0.1.4
z3-solver>=4.13,<6
```

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
./run_demo.sh
```

## Quickstart

```bash
./run_demo.sh
# or:
python3 verify.py
python3 verify.py --fleet
python3 attestation.py verify reports/attestations/run1_as_found.intoto.json
```

Toy model addressing: HMI `10.10.20.5` · PLC `10.10.30.10` · baseline `MOC-0001`.

## Outputs

| Path | Contents |
|------|----------|
| Console | **C3 weekly drift/MOC report first**, then C2/C1/C4 |
| `reports/demo/demo_report.html` | `./demo` story report: drifts vs MOC, checks, hybrid signatures, tamper tests |
| `reports/verification_report.{html,pdf,png}` | C3-led report + matrix + hybrid attestation section |
| `reports/fleet/fleet_summary.*` | Multi-site summary (definitive PASS/FAIL coverage) |
| `reports/attestations/*.intoto.json` | in-toto v1, Ed25519 + ML-DSA-65 |

## Docs

- [docs/SYSTEMS_ARCHITECTURE.md](docs/SYSTEMS_ARCHITECTURE.md) — TCB LOC breakdown (`7,586` code LOC on `main`), DSSE/Merkle byte layouts, failure modes, and measured benchmarks (`33.37 µs` p50 single-PLC `C1–C4`, `38,705.8 PLCs/sec` at `N=10,000`)
- [merkle_log.py](merkle_log.py) — RFC 6962 SHA-256 Merkle attestation log (`0x00`/`0x01` domain-separated, `448 B` inclusion proof & `12.40 µs` p50 verify at `N=10,000`)
- [benchmark/systems_bench.py](benchmark/systems_bench.py) — reproducible latency, fleet scaling, parser MB/s, and Ed25519/ML-DSA-65 crypto budget profiler ([results](benchmark/systems_bench_results.json))
- [tests/test_determinism_fuzz.py](tests/test_determinism_fuzz.py) & [spec/canonical_vectors.json](spec/canonical_vectors.json) — golden RFC 8785 JCS / DSSE PAE vectors, 200-case key-order invariance fuzzing, 1-bit tamper soundness, XXE hardening, and zero-network guard (part of the `249/249` passing tests on `main`)
- [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) — short operator-facing walkthrough (C3 first)
- [docs/sample-weekly-drift-report.pdf](docs/sample-weekly-drift-report.pdf) — sample weekly C3 report (Site B)
- [docs/demo-story.gif](docs/demo-story.gif) — `./demo` narrated story (baseline → change → detect → attest → tamper)
- [docs/demo-walkthrough.gif](docs/demo-walkthrough.gif) — terminal walkthrough (~40s; [mp4](docs/demo-walkthrough.mp4))
- [CHANGELOG.md](CHANGELOG.md)
- [SECURITY.md](SECURITY.md) — report issues to **omar@cardinallab.io**

## Limitations

- Simulated plant/firmware only; no hardware-in-the-loop.
- No attacker tooling; read-only exported inputs.
- Demo signing keys only — not a production trust root.
- No sales, pricing, customers, or compliance certification claims.

## License

Copyright 2026-2027 Cardinal Labs. Apache License 2.0. See [LICENSE](LICENSE).
