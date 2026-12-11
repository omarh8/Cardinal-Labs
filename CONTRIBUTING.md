# Contributing

Thanks for your interest in Cardinal Verifier. Please read
[`AGENTS.md`](AGENTS.md) first; its rules apply to everyone.

1. Set up: `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt`
2. Make a small, focused change on a branch.
3. Run the full test suite and the demo:
   ```bash
   .venv/bin/python -m unittest discover -s tests
   .venv/bin/python -m unittest discover -s benchmark/tests
   ./run_demo.sh
   ```
4. Open a pull request against `main` describing what changed and why. CI
   (tests on Python 3.11–3.13) and the gitleaks secret scan must pass.

Contributions must stay defense-only and read-only: no offensive tooling and
no code that writes to PLCs, devices or networks. Never include secrets,
credentials or real plant or customer data.

By contributing you agree that your contribution is licensed under the
Apache License 2.0 (see [`LICENSE`](LICENSE)).
