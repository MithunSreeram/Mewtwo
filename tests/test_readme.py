"""Keep the README version badge in sync with pyproject.toml."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _read_project_version() -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        match = re.search(
            r'^\[project\]\s.*?^version\s*=\s*"([^"]+)"',
            text,
            flags=re.MULTILINE | re.DOTALL,
        )
        assert match is not None, "Could not find [project].version in pyproject.toml"
        return match.group(1)

    data = tomllib.loads(text)
    return data["project"]["version"]


def test_readme_version_badge_matches_pyproject() -> None:
    pyproject_version = _read_project_version()
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    match = re.search(r"img\.shields\.io/badge/version-([^-]+)-", readme)
    assert match is not None, "Could not find version badge in README.md"
    badge_version = match.group(1)
    assert badge_version == pyproject_version, (
        f"README version badge ({badge_version}) does not match "
        f"pyproject.toml ({pyproject_version})"
    )
