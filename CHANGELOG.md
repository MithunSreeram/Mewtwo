# Changelog

## 0.3.0 — scope guard (27 Nov 2026)
### Added
- `mewtwo/guard.py`: every request to a target goes through one transport that checks scope, applies the program's
  rate limit and headers, and logs to `<workspace>/requests.jsonl` (sent / blocked / dry-run). Redirects are checked too.
- Scope rules: `example.com`, `*.example.com`, `example.com:8443`, `example.com/api/*`, `https://example.com`. Out-of-scope
  rules always win. No in-scope rules = nothing is allowed.
- `mewtwo --dry-run <command>`: nothing is sent; the log shows what would have been.
- `mewtwo program set --rate 2 --header 'X-Bug-Bounty: handle' --exclude-vuln ... --notes ...` and `program show`.
- `mewtwo scope check <url>` (which rule decides) and `mewtwo requests` (request log summary).
- Passive OSINT sources (crt.sh, HackerTarget, Wayback) use a separate client that can only reach those hosts.
- Port scans only run on hosts fully in scope, and never in dry-run.
- Test that fails if any module builds its own httpx client.

### Changed
- `recon run` refuses to start without in-scope rules (it used to invent `*.domain` on its own).

## 0.2.0 — it runs (27 Nov 2026)
First step of the hunter-first redesign (`docs/REDESIGN.md`).

### Fixed
- `pip install -e .` failed: `pyproject.toml` pointed at a build backend that doesn't exist (`setuptools.backends.legacy`); now `setuptools.build_meta`.
- `mewtwo init` crashed on every fresh install (`no such column: root_domain`): the column is now part of the schema, and v0.1 databases get it added when opened.
- **Scope safety:** `recon run -d <domain>` ignored the domain and recon'd a name derived from the workspace (e.g. "HackerOne Example" -> `hackerone.example`). Recon now uses only the domain you pass (or the one saved at `init`), and stops with an error if there is none.
- Crawler and JS analysis only tried `https://`; they now fall back to `http://`.

### Added
- `tests/lab/app.py`: a deliberately vulnerable local app (127.0.0.1 only) with one known case per route. Run it by hand with `python -m tests.lab.app`.
- pytest suite covering init, recon scope, and the full pipeline (crawl -> surface -> hunt -> findings) against the lab.
  Known gaps for v0.4 are marked `xfail(strict=True)`: XSS false positives on an HTML-escaped page and a JSON API, and missed path traversal.
- GitHub Actions workflow running the tests on Python 3.10 and 3.12.
