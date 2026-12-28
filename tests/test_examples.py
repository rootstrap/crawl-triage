"""Tests for the files under examples/ and docs/sample-report.md, plus README invariants.

Regenerate docs/sample-report.md after an intentional output change with::

    CRAWLTRIAGE_UPDATE_GOLDEN=1 pytest tests/test_examples.py
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from crawltriage.cli import main
from crawltriage.parse import ParseStats, iter_records

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
LOGS = ["access.log", "access.log.1.gz", "caddy-access.json"]
SAMPLE = ROOT / "docs" / "sample-report.md"
MARKER = "<!-- generated: everything below is the command's output -->\n"
ATTRIBUTION = (
    "Created using [Rootshift](https://rootshift.ai), by [Rootstrap](https://www.rootstrap.com)."
)


def run(capsys: pytest.CaptureFixture[str], tmp_path: Path, *args: str) -> tuple[int, str, str]:
    code = main([*args, "--cache-dir", str(tmp_path / "cache")])
    out, err = capsys.readouterr()
    return code, out, err


@pytest.mark.parametrize("name", LOGS)
def test_example_logs_parse_cleanly(name: str) -> None:
    stats = ParseStats()
    records = list(iter_records([str(EXAMPLES / name)], stats=stats))
    assert records
    assert stats.unparseable == 0
    assert stats.parsed == len(records)


def test_sample_report_is_up_to_date(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    logs = [str(EXAMPLES / name) for name in LOGS]
    code, out, _ = run(capsys, tmp_path, "report", *logs, "--output", "markdown")
    assert code == 0
    text = SAMPLE.read_text(encoding="utf-8")
    assert MARKER in text
    head = text.split(MARKER, 1)[0]
    if os.environ.get("CRAWLTRIAGE_UPDATE_GOLDEN"):
        SAMPLE.write_bytes((head + MARKER + "\n" + out).encode("utf-8"))  # LF on every OS
        text = SAMPLE.read_text(encoding="utf-8")
    assert text.split(MARKER, 1)[1] == "\n" + out


def test_example_allowlist_is_honoured(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    logs = [str(EXAMPLES / name) for name in LOGS]
    allow = str(EXAMPLES / "allowlist.txt")
    code, out, err = run(capsys, tmp_path, "rules", *logs, "--allowlist", allow)
    assert code == 0, err
    assert "REVIEW BEFORE APPLYING" in out
    assert "57.141.6.0/24" in out
    assert '"~*facebookexternalhit" 0;  # allowlist' in out
    assert "192.0.2.0/24 1;  # allowlist" in out


def test_cron_example_fails_on_bot_share(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    log = str(EXAMPLES / "access.log")
    code, _, _ = run(
        capsys, tmp_path, "report", log, "--category", "ai-training", "--fail-on", "30%"
    )
    assert code == 1
    code, _, _ = run(capsys, tmp_path, "report", log, "--fail-on", "95%")
    assert code == 0


def test_readme_keeps_attribution_under_title() -> None:
    lines = (ROOT / "README.md").read_text(encoding="utf-8").splitlines()
    assert lines[0] == "# crawl-triage"
    assert lines[1] == ""
    assert lines[2] == ATTRIBUTION
