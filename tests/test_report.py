"""Tests for crawltriage.report: report building, renderers (golden files), CLI and exit codes.

Regenerate the golden files after an intentional output change with::

    CRAWLTRIAGE_UPDATE_GOLDEN=1 pytest tests/test_report.py
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import pytest

from crawltriage import identify, report
from crawltriage.cli import main, with_default_command
from crawltriage.identify import FLAG_HEAVY_UNKNOWN, FLAG_SPOOFED, FLAG_SWARM, Analyzer, Verifier
from crawltriage.parse import iter_records
from crawltriage.ranges import load_ranges
from crawltriage.report import Filters, build_report

FIXTURES = Path(__file__).parent / "fixtures"
GOLDEN = Path(__file__).parent / "golden"
LOG = str(FIXTURES / "identify.log")
SUFFIX = {"table": "txt", "json": "json", "csv": "csv", "markdown": "md"}


@pytest.fixture(scope="module")
def analyzer() -> Analyzer:
    ranges = load_ranges(Path("/nonexistent-crawltriage-cache"))
    an = Analyzer(identify.load_signatures(), Verifier(ranges))
    return an.add_all(iter_records([LOG]))


def run(capsys: pytest.CaptureFixture[str], tmp_path: Path, *args: str) -> tuple[int, str, str]:
    code = main([*args, "--cache-dir", str(tmp_path)])
    out, err = capsys.readouterr()
    return code, out, err


# --------------------------------------------------------------------------- golden outputs


@pytest.mark.parametrize("output", report.OUTPUTS)
def test_golden_output(capsys: pytest.CaptureFixture[str], tmp_path: Path, output: str) -> None:
    code, out, err = run(capsys, tmp_path, LOG, "--output", output)
    assert code == 0
    assert "197 parsed" in err
    golden = GOLDEN / f"report.{SUFFIX[output]}"
    if os.environ.get("CRAWLTRIAGE_UPDATE_GOLDEN"):
        golden.parent.mkdir(exist_ok=True)
        golden.write_text(out, encoding="utf-8", newline="\n")
    assert out == golden.read_text(encoding="utf-8")


def test_golden_filtered_markdown(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    args = ["--category", "ai-training", "--category", "spoofed", "--top", "2", "--fail-on", "30%"]
    code, out, _ = run(capsys, tmp_path, "report", LOG, "-o", "markdown", *args)
    assert code == 1
    golden = GOLDEN / "report-filtered.md"
    if os.environ.get("CRAWLTRIAGE_UPDATE_GOLDEN"):
        golden.write_text(out, encoding="utf-8", newline="\n")
    assert out == golden.read_text(encoding="utf-8")


def test_output_is_ascii(analyzer: Analyzer) -> None:
    doc = build_report(analyzer)
    for output in report.OUTPUTS:
        assert report.render(doc, output).isascii()


# --------------------------------------------------------------------------- report content


def test_json_schema_keys_are_stable(analyzer: Analyzer) -> None:
    doc = build_report(analyzer, Filters(top=0))
    assert list(doc) == [
        "schema_version",
        "total_requests",
        "skipped_non_ip",
        "bot_requests",
        "bot_share",
        "selected_requests",
        "selected_share",
        "filters",
        "options",
        "fail_on",
        "categories",
        "families",
        "subnets",
        "spoofed",
        "swarms",
    ]
    assert doc["schema_version"] == 1
    assert [c["category"] for c in doc["categories"]] == list(report.REPORT_CATEGORIES)
    assert set(doc["categories"][0]) == {"category", "requests", "share"}
    assert set(doc["families"][0]) == {
        "family",
        "owner",
        "category",
        "requests",
        "share",
        "ips",
        "subnets",
        "verification",
        "spoofed_requests",
        "hint",
    }
    assert set(doc["subnets"][0]) == {
        "subnet",
        "label",
        "categories",
        "flags",
        "requests",
        "share",
        "ips",
        "peak_rpm",
        "share_3xx",
        "share_4xx",
        "families",
        "top_paths",
        "first_seen",
        "last_seen",
        "hint",
    }
    assert set(doc["spoofed"][0]) == {
        "family",
        "owner",
        "category",
        "requests",
        "share",
        "ips",
        "hint",
    }
    assert set(doc["swarms"][0]) == {
        "kind",
        "key",
        "pattern",
        "requests",
        "share",
        "ips",
        "subnets",
        "peak_rpm",
        "hint",
    }


def test_totals_and_category_shares(analyzer: Analyzer) -> None:
    doc = build_report(analyzer)
    cats = {c["category"]: c["requests"] for c in doc["categories"]}
    # 60 meta + 1 GPTBot + 1 Bytespider; the spoofed Googlebot is not counted as search.
    assert cats["ai-training"] == 62
    assert cats["search"] == 2  # genuine Googlebot + YandexBot
    assert cats["spoofed"] == 1
    # 40 browser requests in the swarm subnet + 30 on the IP-rotating pattern, no overlap.
    assert cats["swarm"] == 70
    assert doc["bot_requests"] == sum(cats.values()) == 196  # one human visitor
    assert doc["selected_requests"] == 196
    assert doc["bot_share"] == round(196 / 197, 4)


def test_human_only_subnets_are_not_listed(analyzer: Analyzer) -> None:
    subnets = [s["subnet"] for s in build_report(analyzer, Filters(top=0))["subnets"]]
    assert subnets[:4] == ["192.0.2.0/24", "57.141.6.0/24", "198.51.100.0/24", "203.0.113.0/24"]
    assert "100.64.7.0/24" not in subnets  # covered by the cross-subnet swarm row instead


def test_spoofed_and_swarm_rows(analyzer: Analyzer) -> None:
    doc = build_report(analyzer)
    assert doc["spoofed"] == [
        {
            "family": "Googlebot",
            "owner": "Google",
            "category": "search",
            "requests": 1,
            "share": round(1 / 197, 4),
            "ips": ["203.0.113.5"],
            "hint": report.spoofed_hint("Googlebot"),
        }
    ]
    swarms = [(s["kind"], s["key"], s["requests"]) for s in doc["swarms"]]
    assert swarms == [("subnet", "198.51.100.0/24", 40), ("pattern", "/repo/tree/*", 30)]


def test_filters_limit_rows_but_not_totals(analyzer: Analyzer) -> None:
    full = build_report(analyzer, Filters(top=0))
    top = build_report(analyzer, Filters(top=2, min_requests=2))
    assert [f["family"] for f in top["families"]] == ["meta-externalagent", "unknown-bot"]
    assert all(s["requests"] >= 2 for s in top["subnets"])
    assert top["spoofed"] == []  # one request, below --min-requests
    assert top["categories"] == full["categories"]
    assert top["total_requests"] == full["total_requests"] == 197


def test_category_filter(analyzer: Analyzer) -> None:
    doc = build_report(analyzer, Filters(top=0, categories=("ai-training",)))
    assert {f["category"] for f in doc["families"]} == {"ai-training"}
    assert all("ai-training" in s["categories"] for s in doc["subnets"])
    assert doc["spoofed"] == [] and doc["swarms"] == []
    assert doc["selected_requests"] == 62
    assert doc["bot_requests"] == 196
    assert doc["filters"]["categories"] == ["ai-training"]

    swarm = build_report(analyzer, Filters(categories=("swarm",)))
    assert swarm["families"] == []
    assert [s["subnet"] for s in swarm["subnets"]] == ["198.51.100.0/24"]
    assert swarm["selected_requests"] == 70


def test_fail_on_uses_unrounded_selected_share(analyzer: Analyzer) -> None:
    def exceeded(share: float, *cats: str) -> bool:
        fail_on = build_report(analyzer, Filters(categories=cats, fail_on=share))["fail_on"]
        assert fail_on is not None and fail_on["threshold"] == share
        return bool(fail_on["exceeded"])

    assert exceeded(0.5)
    assert not exceeded(1.0)
    assert exceeded(0.3, "ai-training")  # 62/197 = 31.5%
    assert not exceeded(62 / 197, "ai-training")  # strictly greater
    assert build_report(analyzer)["fail_on"] is None


def test_empty_input(tmp_path: Path) -> None:
    ranges = load_ranges(tmp_path)
    doc = build_report(Analyzer(identify.load_signatures(), Verifier(ranges)), Filters(fail_on=0.0))
    assert (doc["total_requests"], doc["bot_requests"], doc["bot_share"]) == (0, 0, 0.0)
    assert doc["fail_on"] == {"threshold": 0.0, "exceeded": False}
    assert "(none)" in report.render_table(doc)


# --------------------------------------------------------------------------- hints


def test_family_hints() -> None:
    assert "robots.txt" in report.family_hint("ai-training")
    assert "keep it" in report.family_hint("search")
    assert "block" not in report.family_hint("search").lower()
    assert report.family_hint("nope") == report.family_hint("unknown-bot")
    assert "2 spoofed IP(s)" in report.family_hint("search", spoofed_ips=2)


@pytest.mark.parametrize(
    ("flags", "label", "category", "expected"),
    [
        ([FLAG_SPOOFED, FLAG_SWARM], "Googlebot", "search", "spoofed IPs"),
        ([FLAG_SWARM], "mixed/unknown", None, "scraper swarm"),
        ([FLAG_HEAVY_UNKNOWN], "mixed/unknown", None, "Heavy unidentified"),
        ([], "Googlebot", "search", "prefer rate limits"),
        ([], "meta-externalagent", "ai-training", "block by User-Agent"),
        ([], "mixed/unknown", None, "review the top paths"),
    ],
)
def test_subnet_hints(flags: list[str], label: str, category: str | None, expected: str) -> None:
    assert expected in report.subnet_hint(flags, label, category)


def test_swarm_hints() -> None:
    assert "instead of blocking IPs" in report.swarm_hint("pattern", "/x/*", 30)
    assert "/x/*" in report.swarm_hint("subnet", "/x/*", 1)


# --------------------------------------------------------------------------- rendering


def test_markdown_and_table_escape_log_derived_text(analyzer: Analyzer) -> None:
    doc = build_report(analyzer)
    doc["swarms"][0]["pattern"] = "/a|b\x1b[31m"
    md = report.render_markdown(doc)
    assert "/a\\|b?[31m" in md
    assert "\x1b" not in report.render_table(doc)
    assert "\x1b" not in report.render_csv(doc)


def test_csv_has_fixed_columns(analyzer: Analyzer) -> None:
    lines = report.render_csv(build_report(analyzer, Filters(fail_on=0.5))).splitlines()
    assert lines[0] == ",".join(report.CSV_COLUMNS)
    assert "summary,fail_on,,,0.5,,,,exceeded," in lines


@pytest.mark.parametrize(
    ("value", "share"), [("0.5", 0.5), ("50%", 0.5), (" 12.5% ", 0.125), ("0", 0.0), ("1", 1.0)]
)
def test_parse_share(value: str, share: float) -> None:
    assert report.parse_share(value) == share


@pytest.mark.parametrize("value", ["50", "-0.1", "101%", "half", "%"])
def test_parse_share_rejects(value: str) -> None:
    with pytest.raises(argparse.ArgumentTypeError):
        report.parse_share(value)


# --------------------------------------------------------------------------- CLI


def test_report_is_the_default_command(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, explicit, _ = run(capsys, tmp_path, "report", LOG, "-o", "json")
    assert code == 0
    code, implicit, _ = run(capsys, tmp_path, "-o", "json", LOG)
    assert code == 0
    assert implicit == explicit
    assert json.loads(implicit)["total_requests"] == 197


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        ([], []),
        (["--version"], ["--version"]),
        (["--no-such-flag"], ["--no-such-flag"]),
        (["parse", "x.log"], ["parse", "x.log"]),
        (["x.log"], ["report", "x.log"]),
        (["-"], ["report", "-"]),
        (["--top", "3", "x.log"], ["report", "--top", "3", "x.log"]),
    ],
)
def test_with_default_command(argv: list[str], expected: list[str]) -> None:
    assert with_default_command(argv) == expected


def test_fail_on_exit_codes(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, out, err = run(capsys, tmp_path, LOG, "--fail-on", "50%")
    assert code == 1
    assert "EXCEEDED" in out
    assert "exceed --fail-on 50.0%" in err
    code, out, _ = run(capsys, tmp_path, LOG, "--category", "ai-training", "--fail-on", "0.5")
    assert code == 0
    assert "--fail-on 50.0%: ok" in out


def test_usage_errors_exit_2(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    for bad in (["--fail-on", "150%"], ["--top", "-1"], ["--category", "nope"], ["-o", "xml"]):
        with pytest.raises(SystemExit) as exc:
            main(["report", LOG, *bad])
        assert exc.value.code == 2
    capsys.readouterr()
    code, _, err = run(capsys, tmp_path, str(tmp_path / "missing.log"))
    assert code == 2
    assert "no such file" in err


def test_report_help_mentions_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["report", "--help"])
    out = capsys.readouterr().out
    assert "--fail-on" in out and "Exit status" in out
