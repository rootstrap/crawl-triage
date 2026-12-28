# Contributing to crawl-triage

Thanks for helping. Bug reports, missing crawler signatures, new log formats and better rules are all welcome.

## Ground rules

- **Read-only and defensive.** crawl-triage reads logs and writes reports and rule files. It must never apply firewall or server changes, send traffic to crawlers, or add tarpits or poisoning. Network use stays limited to `--verify-dns` and `update-ranges`.
- **Standard library only at runtime.** Python 3.9+, no runtime dependencies. pytest, ruff and mypy are development tools only.
- **No network in tests.** Use fixture logs under `tests/fixtures/` and stub DNS (see `tests/test_identify.py`).
- Keep the code small, typed and readable, and add tests for any behaviour you change.

## Development setup

```sh
git clone https://github.com/rootstrap/crawl-triage
cd crawl-triage
python3 -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Checks

CI runs these on every pull request. Please run them locally first:

```sh
ruff check .
ruff format --check .        # or `ruff format .` to fix
mypy                         # strict, covers src/ and tests/
pytest
```

Golden files (`tests/golden/`, `docs/sample-report.md`) pin the exact output of the reports and rules. After an intentional output change, regenerate them and review the diff:

```sh
CRAWLTRIAGE_UPDATE_GOLDEN=1 pytest
git diff tests/golden docs
```

## Adding a crawler

Crawler families live in `src/crawltriage/data/signatures.json` (User-Agent patterns, category, owner, verification DNS domains) and published IP ranges in `src/crawltriage/data/ranges.json`. Please link the owner's documentation in the pull request and add a fixture line plus a test.

## Pull requests

- One topic per pull request, with a clear description of what changed and how you tested it.
- Update `README.md` and `CHANGELOG.md` (under "Unreleased") for user-visible changes.

## Releasing (maintainers)

1. Bump `version` in `pyproject.toml` and `__version__` in `src/crawltriage/__init__.py` (a test checks they match), reinstall with `pip install -e .`, and move the "Unreleased" changelog entries under the new version.
2. Merge to `main`, then tag and push: `git tag v0.1.0 && git push origin v0.1.0`.
3. The release workflow runs the tests, checks that the tag matches the package version, builds the sdist and wheel and attaches them to a GitHub release.
