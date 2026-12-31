# Contributing to Mewtwo

Thanks for wanting to help. Bug reports, new checks, fewer false positives, docs and tests are all welcome.

## Getting set up

```bash
git clone https://github.com/MithunSreeram/Mewtwo.git && cd Mewtwo
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q            # everything runs against the local vulnerable lab on 127.0.0.1
```

The Rust parts are optional. If you touch `rust/`, also run:

```bash
cd rust && cargo fmt --all --check && cargo clippy --all-targets -- -D warnings && cargo test
```

## Where to start

- Issues labelled [good first issue](https://github.com/MithunSreeram/Mewtwo/labels/good%20first%20issue)
  are small and well scoped.
- `docs/01-architecture.md` is the map: `cli.py` is the front door, `guard.py` is the scope guard,
  `storage/` is the only code that talks to the database, and `modules/` holds one folder per pipeline
  stage (recon, surface, plan, hunt, authz, findings, report, ...).

## Ground rules

- **Every request goes through the scope guard.** New code that talks to a target must get its client from
  `mewtwo.guard.client()`, never build its own `httpx`/`requests` client. This is the one rule that is never bent.
- **Non-destructive only.** Checks prove a bug exists; they never exploit it. Don't weaken the
  destructive-payload denylist, the rate limiter or the request budgets.
- **Test against the lab.** A new check gets a route in `tests/lab/app.py` that it must find, and ideally
  a look-alike route it must *not* report. False positives matter as much as hits.
- **No network in tests** beyond `127.0.0.1`.
- Keep the AI optional: the core toolkit must keep working with no API key.

## Pull requests

1. Branch from `main` and keep the change focused.
2. Add or update tests, and make sure `pytest -q` passes.
3. Add a line to the top section of `CHANGELOG.md`.
4. In the PR description, say what changed and how you tested it.

CI runs the Python tests on 3.10 and 3.12 (with and without the Rust parts), Rust fmt/clippy/tests, and a
short fuzz run.

## Reporting bugs

Open an issue with what you ran, what you expected and what happened (the relevant lines of
`mewtwo requests` or `requests.jsonl` help). For security issues in Mewtwo itself, see
[RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE).
