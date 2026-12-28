"""Tests for crawltriage.rules: selection, CIDR collapsing, allowlists, renderers and CLI.

Regenerate the golden files after an intentional output change with::

    CRAWLTRIAGE_UPDATE_GOLDEN=1 pytest tests/test_rules.py
"""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path

import pytest

from crawltriage import identify, rules
from crawltriage.cli import main
from crawltriage.identify import Analyzer, Options, Verifier
from crawltriage.parse import iter_records
from crawltriage.ranges import load_ranges
from crawltriage.rules import NetworkRule, Selection, build_plan, collapse, exclude, validate

FIXTURES = Path(__file__).parent / "fixtures"
GOLDEN = Path(__file__).parent / "golden" / "rules"
LOG = str(FIXTURES / "identify.log")
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


def analyze(path: str, options: Options = identify.DEFAULT_OPTIONS) -> Analyzer:
    ranges = load_ranges(Path("/nonexistent-crawltriage-cache"))
    analyzer = Analyzer(identify.load_signatures(), Verifier(ranges), options)
    return analyzer.add_all(iter_records([path]))


# The fixture's 60-request unknown-bot subnet is below the default heavy threshold (100).
HEAVY_AT_50 = Options(heavy_min_requests=50)


@pytest.fixture(scope="module")
def analyzer() -> Analyzer:
    return analyze(LOG)


def write_log(tmp_path: Path, rows: list[tuple[str, str, int]]) -> str:
    """Combined log lines from (ip, user agent, status) rows, one second apart."""
    path = tmp_path / "access.log"
    lines = [
        f'{ip} - - [25/Dec/2026:15:00:{i % 60:02d} +0000] "GET /p/{i} HTTP/1.1" {status} 10 '
        f'"-" "{ua}"'
        for i, (ip, ua, status) in enumerate(rows)
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def nets(plan: rules.Plan) -> list[str]:
    return [str(r.network) for r in plan.networks]


def run(capsys: pytest.CaptureFixture[str], tmp_path: Path, *args: str) -> tuple[int, str, str]:
    code = main(["rules", *args, "--cache-dir", str(tmp_path / "cache")])
    out, err = capsys.readouterr()
    return code, out, err


def check_golden(name: str, out: str) -> None:
    golden = GOLDEN / name
    if os.environ.get("CRAWLTRIAGE_UPDATE_GOLDEN"):
        golden.parent.mkdir(parents=True, exist_ok=True)
        golden.write_bytes(out.encode("utf-8"))  # LF on every OS
    assert out == golden.read_text(encoding="utf-8")


# --------------------------------------------------------------------------- golden outputs


@pytest.mark.parametrize("target", rules.TARGETS)
def test_golden_default(capsys: pytest.CaptureFixture[str], tmp_path: Path, target: str) -> None:
    code, out, err = run(capsys, tmp_path, LOG, "--target", target)
    assert code == 0
    assert "197 parsed" in err
    assert validate(target, out) == []
    check_golden(rules.FILENAMES[target], out)


@pytest.mark.parametrize("target", rules.TARGETS)
def test_golden_allowlist_and_spoofed(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, target: str
) -> None:
    allow = tmp_path / "allow.txt"
    allow.write_text("# mine\n198.51.100.7\n2001:db8::/32  # office\nBytespider\n", "utf-8")
    args = ["--allowlist", str(allow), "--block-categories", "ai-training,spoofed,swarm"]
    code, out, _ = run(capsys, tmp_path, LOG, "--target", target, *args, "--min-requests", "2")
    assert code == 0
    assert validate(target, out) == []
    check_golden(f"allowlist-{rules.FILENAMES[target]}", out)


def test_every_target_has_review_header_and_is_ascii(analyzer: Analyzer) -> None:
    plan = build_plan(analyzer)
    for target in rules.TARGETS:
        text = rules.render(plan, target)
        assert "REVIEW BEFORE APPLYING. crawltriage never applies rules itself." in text
        assert text.isascii()


# --------------------------------------------------------------------------- selection


def test_default_selection(analyzer: Analyzer) -> None:
    plan = build_plan(analyzer)
    assert [a.family for a in plan.agents] == ["meta-externalagent", "Bytespider", "GPTBot"]
    assert plan.robots == ["meta-externalagent", "Bytespider", "GPTBot"]
    assert "57.141.6.0/24" in nets(plan)  # the Meta subnet from the thread
    # 60 python-requests hits: mostly unknown-bot but not a heavy subnet, so no CIDR.
    assert "192.0.2.0/24" not in nets(plan)
    # Named families with a single request do not cost their whole /24 either.
    assert "110.249.201.0/24" not in nets(plan)
    assert "132.196.86.0/24" not in nets(plan)
    assert "198.51.100.0/24" in nets(plan)  # browser-UA swarm subnet
    assert not any(n.startswith("66.249.") or n.startswith("203.0.113.") for n in nets(plan))
    assert any("/repo/tree/*" in note for note in plan.notes)  # rotating swarm: no CIDRs


def test_unknown_bot_patterns_never_become_ua_rules(analyzer: Analyzer) -> None:
    plan = build_plan(analyze(LOG, HEAVY_AT_50), Selection(categories=("unknown-bot",)))
    assert plan.agents == []
    assert nets(plan) == ["192.0.2.0/24"]
    assert plan.networks[0].comment.startswith("heavy unknown subnet")


def test_one_generic_bot_request_blocks_no_subnet(tmp_path: Path) -> None:
    log = write_log(tmp_path, [("203.0.113.5", "FooBot/1.0 (+https://foo.example)", 200)])
    assert build_plan(analyze(log)).networks == []
    # Even with the subnet floor lowered, "mostly unknown-bot" alone is not enough.
    assert build_plan(analyze(log), Selection(min_subnet_requests=0)).networks == []


def test_unknown_bot_subnet_needs_heavy_flag(tmp_path: Path) -> None:
    log = write_log(tmp_path, [("192.0.2.9", "python-requests/2.31", 200)] * 20)
    assert build_plan(analyze(log, Options(heavy_min_requests=21))).networks == []
    assert nets(build_plan(analyze(log, Options(heavy_min_requests=20)))) == ["192.0.2.0/24"]


def test_min_subnet_requests_floor(analyzer: Analyzer) -> None:
    sel = Selection(min_subnet_requests=1)
    assert {"110.249.201.0/24", "132.196.86.0/24"} <= set(nets(build_plan(analyzer, sel)))
    sel = Selection(min_subnet_requests=61)
    assert nets(build_plan(analyzer, sel)) == []
    # Spoofed single addresses are governed by --min-requests, not the subnet floor.
    sel = Selection(categories=("spoofed",), min_subnet_requests=1000)
    assert nets(build_plan(analyzer, sel)) == ["203.0.113.5/32"]


def test_spoofed_ips_blocked_by_address_only(analyzer: Analyzer) -> None:
    plan = build_plan(analyzer, Selection(categories=("spoofed",)))
    assert nets(plan) == ["203.0.113.5/32"]
    assert plan.agents == []  # a Googlebot UA rule would block the real one


def test_verified_search_engines_never_blocked_by_default(analyzer: Analyzer) -> None:
    plan = build_plan(analyzer, Selection(categories=("ai-training", "unknown-bot", "seo")))
    assert all(a.category != "search" for a in plan.agents)
    assert "Googlebot" in rules.render_fail2ban(plan)  # ignored by the burst jail


def test_search_blocked_when_explicitly_asked(analyzer: Analyzer) -> None:
    plan = build_plan(analyzer, Selection(categories=("search",), min_subnet_requests=1))
    assert {a.family for a in plan.agents} == {"Googlebot", "YandexBot"}
    assert "66.249.66.0/24" in nets(plan)
    by_family = build_plan(analyzer, Selection(categories=(), families=("YandexBot",)))
    assert [a.family for a in by_family.agents] == ["YandexBot"]


def test_unverified_googlebot_is_not_protected(tmp_path: Path) -> None:
    rows = [("192.0.2.9", "python-requests/2.31", 200)] * 10 + [("192.0.2.200", GOOGLEBOT, 200)]
    analyzer = analyze(write_log(tmp_path, rows), Options(heavy_min_requests=10))
    plan = build_plan(analyzer, Selection(categories=("unknown-bot",)))
    # Googlebot from 192.0.2.200 is not verified (outside Google's ranges), so it is
    # not protected; a verified one is protected in the test below.
    assert nets(plan) == ["192.0.2.0/24"]


def test_verified_search_subnet_is_protected(tmp_path: Path) -> None:
    rows = [("66.249.66.1", GOOGLEBOT, 200)] + [("66.249.66.9", "curl/8.0", 200)] * 10
    analyzer = analyze(write_log(tmp_path, rows), Options(heavy_min_requests=10))
    plan = build_plan(analyzer, Selection(categories=("unknown-bot",)))
    blocked = [r.network for r in plan.networks]
    assert blocked  # the unknown bot's subnet is blocked ...
    google = ipaddress.ip_address("66.249.66.1")
    assert not any(google in n for n in blocked)  # ... minus the verified Googlebot IP


def test_min_requests_and_min_share(analyzer: Analyzer) -> None:
    plan = build_plan(analyzer, Selection(min_requests=50))
    assert [a.family for a in plan.agents] == ["meta-externalagent"]
    assert nets(plan) == ["57.141.6.0/24"]
    plan = build_plan(analyzer, Selection(min_share=0.25))
    assert nets(plan) == ["57.141.6.0/24"]


def test_block_family_adds_to_categories(analyzer: Analyzer) -> None:
    sel = Selection(categories=(), families=("GPTBot",), min_subnet_requests=1)
    plan = build_plan(analyzer, sel)
    assert [a.family for a in plan.agents] == ["GPTBot"]
    assert nets(plan) == ["132.196.86.0/24"]


def test_allowlisted_family_and_networks(analyzer: Analyzer) -> None:
    sel = Selection(
        allow_networks=(ipaddress.ip_network("57.141.6.0/23"),),
        allow_agents=("^gptbot$",),
    )
    plan = build_plan(analyzer, sel)
    assert "GPTBot" not in [a.family for a in plan.agents]
    assert "132.196.86.0/24" not in nets(plan)  # the GPTBot-only subnet
    assert "57.141.6.0/24" not in nets(plan)


def test_empty_selection_blocks_nothing(analyzer: Analyzer) -> None:
    plan = build_plan(analyzer, Selection(categories=("monitoring",)))
    assert plan.empty
    for target in rules.TARGETS:
        text = rules.render(plan, target)
        assert "nothing to block" in text
        assert "(?:)" not in text
        assert "elements" not in text
        assert "return 444" not in text


# --------------------------------------------------------------------------- CIDRs


def rule(net: str, reason: str = "r") -> NetworkRule:
    return NetworkRule(ipaddress.ip_network(net), (reason,))


def test_collapse_adjacent_and_mixed_versions() -> None:
    out = collapse(
        [
            rule("198.51.101.0/24", "b"),
            rule("2001:db8::/48"),
            rule("198.51.100.0/24", "a"),
            rule("198.51.100.7/32", "a"),
            rule("203.0.113.0/24"),
        ]
    )
    assert [(str(r.network), r.reasons) for r in out] == [
        ("198.51.100.0/23", ("b", "a")),
        ("203.0.113.0/24", ("r",)),
        ("2001:db8::/48", ("r",)),
    ]


def test_collapse_keeps_unaligned_neighbours_apart() -> None:
    out = collapse([rule("198.51.101.0/24"), rule("198.51.102.0/24")])
    assert [str(r.network) for r in out] == ["198.51.101.0/24", "198.51.102.0/24"]


def test_exclude_both_directions() -> None:
    inner = exclude([rule("198.51.100.0/24")], [ipaddress.ip_network("198.51.100.128/25")])
    assert [str(r.network) for r in inner] == ["198.51.100.0/25"]
    outer = exclude([rule("198.51.100.0/24")], [ipaddress.ip_network("198.51.0.0/16")])
    assert outer == []
    other = exclude([rule("198.51.100.0/24")], [ipaddress.ip_network("2001:db8::/32")])
    assert [str(r.network) for r in other] == ["198.51.100.0/24"]


# --------------------------------------------------------------------------- validation


def test_validate_catches_broken_structure() -> None:
    header = "# REVIEW BEFORE APPLYING\n"
    assert validate("nginx", header + "map $a $b {\n  default 0\n") == [
        "1 unclosed '{'",
        "line 3: statement not terminated",
    ]
    assert validate("nginx", header + 'map $a $b {\n  "~*{x" 1;\n}\n') == []  # quoted brace
    assert validate("nftables", header + "set s {\nelements = {\n1.2.3.0/33\n}\n}\n") == [
        "line 4: not a network: '1.2.3.0/33'"
    ]
    assert validate("nftables", header + "elements = { }\n") == ["empty set"]
    assert validate("ufw", header + "ufw allow from 1.2.3.4\n") == [
        "line 2: unexpected ufw command"
    ]
    assert validate("fail2ban", header + "failregex = <HOST> GPTBot\n") == [
        "line 2: failregex not anchored with ^<HOST>"
    ]
    assert validate("apache", header + "<RequireAll>\n") == ["unbalanced <RequireAll>"]
    assert validate("robots", header + "Allow: /x\n") == ["line 2: not a robots.txt directive"]
    assert validate("caddy", "x {\n}\n") == ["missing review header"]


def test_unsafe_patterns_are_skipped() -> None:
    assert rules.safe_pattern("GPTBot")
    assert rules.safe_pattern(r"Yandex(?:Bot)?/")
    assert not rules.safe_pattern('a"b')
    assert not rules.safe_pattern("a`b")
    assert not rules.safe_pattern("trailing\\")
    assert not rules.safe_pattern("café")


def test_comments_are_sanitized() -> None:
    assert rules.clean("a\nb\x1b") == "a?b?"


# --------------------------------------------------------------------------- CLI


def test_out_dir_writes_one_file_per_target(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    out_dir = tmp_path / "out"
    code, out, err = run(capsys, tmp_path, LOG, "--out-dir", str(out_dir))
    assert code == 0
    assert out == ""
    assert sorted(p.name for p in out_dir.iterdir()) == sorted(rules.FILENAMES.values())
    nginx = (out_dir / "crawltriage-nginx.conf").read_bytes()
    assert b"\r\n" not in nginx
    assert nginx.decode() == (GOLDEN / "crawltriage-nginx.conf").read_text("utf-8")
    assert err.count("wrote ") == len(rules.TARGETS)


def test_stdout_concatenates_selected_targets(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    code, out, _ = run(capsys, tmp_path, LOG, "--target", "ufw", "--target", "robots")
    assert code == 0
    assert out.count("REVIEW BEFORE APPLYING") == 2
    assert "ufw prepend deny from 57.141.6.0/24" in out
    assert "User-agent: meta-externalagent" in out


def test_bad_allowlist_is_a_usage_error(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    allow = tmp_path / "allow.txt"
    allow.write_text("ok-bot\n(unclosed\n", "utf-8")
    code, _, err = run(capsys, tmp_path, LOG, "--allowlist", str(allow))
    assert code == 2
    assert "allow.txt:2: bad pattern" in err
    code, _, err = run(capsys, tmp_path, LOG, "--allowlist", str(tmp_path / "missing.txt"))
    assert code == 2
    assert "cannot read allowlist" in err


def test_unknown_category_rejected(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exc:
        run(capsys, tmp_path, LOG, "--block-categories", "ai-training,nope")
    assert exc.value.code == 2
    assert "unknown categories nope" in capsys.readouterr().err


def test_load_allowlist(tmp_path: Path) -> None:
    allow = tmp_path / "allow.txt"
    allow.write_text("# c\n\n192.0.2.1\n10.0.0.0/8 # lan\nMy Monitor/1\n", "utf-8")
    networks, agents = rules.load_allowlist(allow)
    assert [str(n) for n in networks] == ["192.0.2.1/32", "10.0.0.0/8"]
    assert agents == ("My Monitor/1",)
    allow.write_text('bad"quote\n', "utf-8")
    with pytest.raises(rules.AllowlistError, match="quotes"):
        rules.load_allowlist(allow)


def test_burst_filter_ignores_304() -> None:
    plan = build_plan(analyze(LOG))
    lines = rules.render_fail2ban(plan).splitlines()
    line = next(x for x in lines if x.startswith("failregex") and rules.F2B_BURST_STATUS in x)
    regex = re.compile(line.split(" = ", 1)[1].replace("<HOST>", r"(?P<host>\S+)"))
    log = '192.0.2.1 - - [25/Dec/2026:15:00:00 +0000] "GET / HTTP/1.1" {} 10 "-" "x"'
    assert regex.match(log.format(301))
    assert regex.match(log.format(404))
    assert not regex.match(log.format(304))
    assert not regex.match(log.format(200))


def test_burst_jail_only_with_swarm_or_unknown_selected(analyzer: Analyzer) -> None:
    assert "[crawltriage-burst]" in rules.render_fail2ban(build_plan(analyzer))
    plan = build_plan(analyzer, Selection(categories=("ai-training",)))
    text = rules.render_fail2ban(plan)
    assert "[crawltriage-ua]" in text
    assert "[crawltriage-burst]" not in text
    empty = rules.render_fail2ban(build_plan(analyzer, Selection(categories=("monitoring",))))
    assert "[crawltriage" not in empty


def test_robots_uses_product_tokens(tmp_path: Path) -> None:
    rows = [
        ("192.0.2.1", "Mozilla/5.0 (compatible; SiteAuditBot/0.97)", 200),
        ("192.0.2.2", "Mozilla/5.0 (compatible; YandexBot/3.0)", 200),
        ("192.0.2.3", "Mozilla/5.0 (compatible; Claude-SearchBot/1.0)", 200),
    ]
    sel = Selection(categories=("seo", "ai-assistant", "search"))
    plan = build_plan(analyze(write_log(tmp_path, rows)), sel)
    # Every literal product token of the family; YandexBot has none.
    assert plan.robots == [
        "Claude-User",
        "Claude-SearchBot",
        "SemrushBot",
        "SiteAuditBot",
        "SplitSignalBot",
    ]


def test_unknown_block_family_is_a_usage_error(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    code, _, err = run(capsys, tmp_path, LOG, "--block-family", "gptbot")
    assert code == 2
    assert "unknown --block-family gptbot" in err


def test_apache_ip_block_keeps_existing_authorization(analyzer: Analyzer) -> None:
    text = rules.render(build_plan(analyzer), "apache")
    location = text[text.index('<Location "/">') :]
    # Without AuthMerging And, the <Location> would replace inherited Require rules
    # (Basic Auth, the stock "Require all denied" for .ht* files, ...).
    assert location.splitlines()[1].strip() == "AuthMerging And"
    broken = text.replace("    AuthMerging And\n", "")
    assert any("AuthMerging" in p for p in validate("apache", broken))


def test_min_subnet_requests_option(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, out, _ = run(capsys, tmp_path, LOG, "--target", "nftables", "--min-subnet-requests", "1")
    assert code == 0
    assert "110.249.201.0/24" in out
    assert "min-subnet-requests=1 " in out
