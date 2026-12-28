"""Tests for crawltriage.identify: signatures, verification (stubbed DNS) and clustering."""

from __future__ import annotations

import ipaddress
import json
import socket
import time
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from crawltriage import identify
from crawltriage.cli import main
from crawltriage.identify import (
    FLAG_HEAVY_UNKNOWN,
    FLAG_SPOOFED,
    FLAG_SWARM,
    SPOOFED,
    UNVERIFIED,
    VERIFIED_DNS,
    VERIFIED_RANGE,
    Analyzer,
    DnsResolver,
    Options,
    Verifier,
)
from crawltriage.parse import Record, iter_records
from crawltriage.ranges import bundled_sources, load_ranges

FIXTURES = Path(__file__).parent / "fixtures"
UTC = timezone.utc
SIGS = identify.load_signatures()

REQUIRED_FAMILIES = (
    "GPTBot",
    "OAI-SearchBot",
    "ChatGPT-User",
    "ClaudeBot",
    "anthropic-ai",
    "meta-externalagent",
    "facebookexternalhit",
    "Bytespider",
    "Amazonbot",
    "Applebot",
    "PerplexityBot",
    "CCBot",
    "Google-Extended",
    "Googlebot",
    "Bingbot",
    "YandexBot",
    "Baiduspider",
    "PetalBot",
    "AhrefsBot",
    "SemrushBot",
    "DotBot",
    "MJ12bot",
    "DataForSeoBot",
    "ImagesiftBot",
    "Diffbot",
    "Timpibot",
)

CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


@pytest.fixture(scope="module")
def ranges_data() -> Any:
    return load_ranges(Path("/nonexistent-crawltriage-cache"))


def ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return ipaddress.ip_address(text)


class StubDns:
    """Fake resolver tables; counts calls so caching can be checked."""

    def __init__(
        self,
        ptr: dict[str, Sequence[str] | BaseException],
        addrs: dict[str, Sequence[str] | BaseException] | None = None,
    ) -> None:
        self.ptr = ptr
        self.addrs = addrs or {}
        self.calls: list[str] = []

    def reverse(self, address: str) -> Sequence[str]:
        self.calls.append(f"PTR {address}")
        value = self.ptr.get(address, socket.herror(1, "Unknown host"))
        if isinstance(value, BaseException):
            raise value
        return value

    def forward(self, host: str) -> Iterable[str]:
        self.calls.append(f"A {host}")
        value = self.addrs.get(host, socket.gaierror(socket.EAI_NONAME, "not found"))
        if isinstance(value, BaseException):
            raise value
        return value

    def resolver(self, timeout: float = 1.0) -> DnsResolver:
        return DnsResolver(timeout=timeout, reverse=self.reverse, forward=self.forward)


# --------------------------------------------------------------------------- signatures


def test_bundled_signatures_cover_required_families() -> None:
    names = [f.name for f in SIGS.families]
    assert set(REQUIRED_FAMILIES) <= set(names)
    assert len(names) == len(set(names))
    assert {f.category for f in SIGS.families} == set(identify.CATEGORIES)
    assert SIGS.families[-1].name == "unknown-bot"  # catch-all must stay last


def test_signature_range_sources_exist() -> None:
    sources = bundled_sources()
    for family in SIGS.families:
        assert set(family.ranges) <= sources.keys(), family.name
    assert SIGS.get("meta-externalagent").ranges == ("meta-as32934",)


@pytest.mark.parametrize(
    ("ua", "expected"),
    [
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; "
            "+https://openai.com/gptbot)",
            "GPTBot",
        ),
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0; "
            "+https://openai.com/searchbot",
            "OAI-SearchBot",
        ),
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; "
            "+https://openai.com/bot",
            "ChatGPT-User",
        ),
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; "
            "+claudebot@anthropic.com)",
            "ClaudeBot",
        ),
        ("anthropic-ai", "anthropic-ai"),
        (
            "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/"
            "crawler)",
            "meta-externalagent",
        ),
        (
            "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
            "facebookexternalhit",
        ),
        (
            "Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile "
            "Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)",
            "Bytespider",
        ),
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amazonbot/0.1; "
            "+https://developer.amazon.com/support/amazonbot) Chrome/119.0.6045.214 Safari/537.36",
            "Amazonbot",
        ),
        (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like "
            "Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/"
            "applebot)",
            "Applebot",
        ),
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; "
            "+https://perplexity.ai/perplexitybot)",
            "PerplexityBot",
        ),
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0; "
            "+https://perplexity.ai/perplexity-user)",
            "Perplexity-User",
        ),
        ("CCBot/2.0 (https://commoncrawl.org/faq/)", "CCBot"),
        ("Google-Extended", "Google-Extended"),
        ("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Googlebot"),
        (
            "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, "
            "like Gecko) Chrome/131.0.6778.69 Mobile Safari/537.36 (compatible; Googlebot/2.1; "
            "+http://www.google.com/bot.html)",
            "Googlebot",
        ),
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; "
            "+http://www.bing.com/bingbot.htm) Chrome/116.0.1938.76 Safari/537.36",
            "Bingbot",
        ),
        ("Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)", "YandexBot"),
        (
            "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)",
            "Baiduspider",
        ),
        (
            "Mozilla/5.0 (Linux; Android 7.0;) AppleWebKit/537.36 (KHTML, like Gecko) Mobile "
            "Safari/537.36 (compatible; PetalBot;+https://webmaster.petalsearch.com/site/petalbot)",
            "PetalBot",
        ),
        ("Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)", "AhrefsBot"),
        (
            "Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)",
            "SemrushBot",
        ),
        (
            "Mozilla/5.0 (compatible; DotBot/1.2; +https://opensiteexplorer.org/dotbot; "
            "help@moz.com)",
            "DotBot",
        ),
        ("Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)", "MJ12bot"),
        (
            "Mozilla/5.0 (compatible; DataForSeoBot/1.0; +https://dataforseo.com/dataforseo-bot)",
            "DataForSeoBot",
        ),
        ("Mozilla/5.0 (compatible; ImagesiftBot; +imagesift.com)", "ImagesiftBot"),
        ("Mozilla/5.0 (compatible; Diffbot/0.1; +https://www.diffbot.com)", "Diffbot"),
        ("Timpibot/0.8 (+http://www.timpi.io)", "Timpibot"),
        (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/116.0.1938.76 Safari/537.36 Edg/116.0.1938.76 BingPreview/1.0b",
            "Bing-other",
        ),
        (
            "Mozilla/5.0 (compatible; FeedFetcher-Google; +http://www.google.com/feedfetcher.html)",
            "Googlebot",
        ),
        ("python-requests/2.32.3", "unknown-bot"),
        ("curl/8.5.0", "unknown-bot"),
        ("Mozilla/5.0 (compatible; SomeNewCrawler/1.0)", "unknown-bot"),
    ],
)
def test_user_agent_families(ua: str, expected: str) -> None:
    family = SIGS.match(ua)
    assert family is not None
    assert family.name == expected


def test_browsers_and_missing_ua_have_no_family() -> None:
    assert SIGS.match(CHROME) is None
    assert SIGS.match(None) is None
    assert identify.is_browser_ua(CHROME)
    assert not identify.is_browser_ua("curl/8.5.0")


@pytest.mark.parametrize(
    ("doc", "message"),
    [
        ({}, "'families' list"),
        ({"families": [{"category": "seo", "patterns": ["x"]}]}, "without a name"),
        ({"families": [{"name": "X", "category": "evil", "patterns": ["x"]}]}, "category"),
        ({"families": [{"name": "X", "category": "seo", "patterns": []}]}, "no patterns"),
        ({"families": [{"name": "X", "category": "seo", "patterns": "x"}]}, "list of strings"),
    ],
)
def test_signature_validation(doc: Any, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        identify.parse_signatures(doc)


# --------------------------------------------------------------------------- verification


def test_verify_by_published_ranges(ranges_data: Any) -> None:
    verifier = Verifier(ranges_data)
    assert verifier.verify(SIGS.get("GPTBot"), ip("132.196.86.5")) == VERIFIED_RANGE
    assert verifier.verify(SIGS.get("Googlebot"), ip("66.249.66.1")) == VERIFIED_RANGE
    assert verifier.verify(SIGS.get("Bingbot"), ip("157.55.39.10")) == VERIFIED_RANGE
    assert verifier.verify(SIGS.get("meta-externalagent"), ip("57.141.6.10")) == VERIFIED_RANGE
    assert verifier.verify(SIGS.get("facebookexternalhit"), ip("2a03:2880:f800:1::1")) == (
        VERIFIED_RANGE
    )


def test_out_of_range_claim_is_spoofed_and_no_method_is_unverified(ranges_data: Any) -> None:
    verifier = Verifier(ranges_data)
    assert verifier.verify(SIGS.get("Googlebot"), ip("203.0.113.5")) == SPOOFED
    assert verifier.verify(SIGS.get("meta-externalagent"), ip("198.51.100.1")) == SPOOFED
    # No published ranges and no DNS verification: never called spoofed.
    assert verifier.verify(SIGS.get("Bytespider"), ip("110.249.201.3")) == UNVERIFIED
    assert verifier.verify(SIGS.get("ClaudeBot"), ip("203.0.113.5")) == UNVERIFIED
    # DNS-only family without --verify-dns stays unverified.
    assert verifier.verify(SIGS.get("YandexBot"), ip("5.255.231.7")) == UNVERIFIED


def test_verify_by_forward_confirmed_reverse_dns(ranges_data: Any) -> None:
    dns = StubDns(
        {"5.255.231.7": ["5-255-231-7.spider.yandex.com."]},
        {"5-255-231-7.spider.yandex.com": ["5.255.231.7"]},
    )
    with dns.resolver() as resolver:
        verifier = Verifier(ranges_data, resolver)
        yandex = SIGS.get("YandexBot")
        assert verifier.verify(yandex, ip("5.255.231.7")) == VERIFIED_DNS
        assert verifier.verify(yandex, ip("5.255.231.7")) == VERIFIED_DNS
    assert dns.calls == ["PTR 5.255.231.7", "A 5-255-231-7.spider.yandex.com"]  # cached


def test_dns_can_verify_a_ranged_family_outside_the_snapshot(ranges_data: Any) -> None:
    dns = StubDns(
        {"192.0.2.66": ["crawl-192-0-2-66.googlebot.com"]},
        {"crawl-192-0-2-66.googlebot.com": ["192.0.2.66", "2001:db8::66"]},
    )
    with dns.resolver() as resolver:
        assert Verifier(ranges_data, resolver).verify(SIGS.get("Googlebot"), ip("192.0.2.66")) == (
            VERIFIED_DNS
        )


@pytest.mark.parametrize(
    ("ptr", "addrs", "expected"),
    [
        ({"5.255.231.7": ["evilyandex.com"]}, {}, SPOOFED),  # suffix on a label boundary only
        ({"5.255.231.7": ["host.example.net"]}, {}, SPOOFED),
        ({}, {}, SPOOFED),  # no PTR record at all
        (  # PTR claims Yandex but does not resolve back
            {"5.255.231.7": ["fake.yandex.ru"]},
            {"fake.yandex.ru": ["198.51.100.9"]},
            SPOOFED,
        ),
        ({"5.255.231.7": OSError("network unreachable")}, {}, UNVERIFIED),
        ({"5.255.231.7": socket.herror(2, "Host name lookup failure")}, {}, UNVERIFIED),
        ({"5.255.231.7": socket.herror(4, "No address associated with name")}, {}, SPOOFED),
        ({"5.255.231.7": socket.gaierror(socket.EAI_AGAIN, "try again")}, {}, UNVERIFIED),
        (  # forward lookup failed: inconclusive
            {"5.255.231.7": ["x.yandex.net"]},
            {"x.yandex.net": socket.gaierror(socket.EAI_AGAIN, "try again")},
            UNVERIFIED,
        ),
    ],
)
def test_dns_refutations_and_errors(
    ranges_data: Any,
    ptr: dict[str, Sequence[str] | BaseException],
    addrs: dict[str, Sequence[str] | BaseException],
    expected: str,
) -> None:
    with StubDns(ptr, addrs).resolver() as resolver:
        verifier = Verifier(ranges_data, resolver)
        assert verifier.verify(SIGS.get("YandexBot"), ip("5.255.231.7")) == expected


def test_dns_timeout_is_unverified_and_counted(ranges_data: Any) -> None:
    def slow(address: str) -> Sequence[str]:
        time.sleep(0.5)
        return ["x.yandex.ru"]

    resolver = DnsResolver(timeout=0.05, reverse=slow, forward=lambda h: [])
    try:
        verifier = Verifier(ranges_data, resolver)
        assert verifier.verify(SIGS.get("YandexBot"), ip("5.255.231.7")) == UNVERIFIED
        assert (resolver.lookups, resolver.errors) == (1, 1)
    finally:
        resolver.close()


def test_google_cloud_vm_ptr_does_not_verify_googlebot(ranges_data: Any) -> None:
    host = "9.113.0.203.bc.googleusercontent.com"
    with StubDns({"203.0.113.9": [host]}, {host: ["203.0.113.9"]}).resolver() as resolver:
        verifier = Verifier(ranges_data, resolver)
        assert verifier.verify(SIGS.get("Googlebot"), ip("203.0.113.9")) == SPOOFED


def test_dns_timeout_still_spoofed_when_outside_published_ranges(ranges_data: Any) -> None:
    with StubDns({"203.0.113.5": OSError("timeout")}).resolver() as resolver:
        verifier = Verifier(ranges_data, resolver)
        assert verifier.verify(SIGS.get("Googlebot"), ip("203.0.113.5")) == SPOOFED


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("crawl.googlebot.com", True),
        ("googlebot.com.", True),
        ("CRAWL.GOOGLEBOT.COM", True),
        ("evilgooglebot.com", False),
        ("googlebot.com.evil.net", False),
    ],
)
def test_domain_matches(host: str, expected: bool) -> None:
    assert identify.domain_matches(host, ["googlebot.com"]) is expected


# --------------------------------------------------------------------------- clustering


@pytest.mark.parametrize(
    ("address", "options", "expected"),
    [
        ("57.141.6.10", Options(), "57.141.6.0/24"),
        ("2a03:2880:f800:1::1", Options(), "2a03:2880:f800::/48"),
        ("57.141.6.10", Options(ipv4_prefix=16), "57.141.0.0/16"),
        ("2a03:2880:f800:1::1", Options(ipv6_prefix=64), "2a03:2880:f800:1::/64"),
    ],
)
def test_subnet_of(address: str, options: Options, expected: str) -> None:
    assert identify.subnet_of(ip(address), options) == expected


def test_options_reject_bad_prefixes() -> None:
    with pytest.raises(ValueError):
        Options(ipv4_prefix=33)
    with pytest.raises(ValueError):
        Options(ipv6_prefix=-1)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/repo/commit/0a1b2c3d4e?x=1", "/repo/commit/*"),
        ("/user/42", "/user/*"),
        ("/", "/"),
        ("/index.html", "/index.html"),
        ("/repo/blame/main/README.md", "/repo/blame/*"),
        (None, "-"),
    ],
)
def test_path_pattern(path: str | None, expected: str) -> None:
    assert identify.path_pattern(path) == expected


@pytest.fixture(scope="module")
def report(ranges_data: Any) -> dict[str, Any]:
    analyzer = Analyzer(SIGS, Verifier(ranges_data), Options(heavy_min_requests=50))
    analyzer.add_all(iter_records([str(FIXTURES / "identify.log")]))
    data: dict[str, Any] = analyzer.to_dict()
    return data


def cluster(report: dict[str, Any], subnet: str) -> dict[str, Any]:
    found: dict[str, Any] = next(c for c in report["clusters"] if c["subnet"] == subnet)
    return found


def test_report_totals_and_ordering(report: dict[str, Any]) -> None:
    assert report["total_requests"] == 197
    subnets = [c["subnet"] for c in report["clusters"]]
    assert subnets[:3] == ["192.0.2.0/24", "57.141.6.0/24", "198.51.100.0/24"]
    assert "2a03:2880:f800::/48" in subnets
    assert sum(c["requests"] for c in report["clusters"]) == 197


def test_meta_cluster_stats(report: dict[str, Any]) -> None:
    meta = cluster(report, "57.141.6.0/24")
    assert meta["label"] == "meta-externalagent"
    assert meta["flags"] == []
    assert (meta["requests"], meta["ips"], meta["bytes"]) == (60, 4, 60 * 4096)
    assert meta["share"] == round(60 / 197, 4)
    assert meta["status_mix"] == {"2xx": 40, "3xx": 20}
    assert (meta["share_3xx"], meta["share_4xx"]) == (round(20 / 60, 4), 0.0)
    assert meta["peak_rpm"] == 30  # one request every 2 seconds
    assert meta["first_seen"] == datetime(2026, 12, 25, 15, 0, tzinfo=UTC).isoformat()
    assert meta["last_seen"] == datetime(2026, 12, 25, 15, 1, 58, tzinfo=UTC).isoformat()
    assert len(meta["top_paths"]) == 5
    assert meta["verification"] == {"meta-externalagent": {VERIFIED_RANGE: 4}}


def test_browser_swarm_is_flagged(report: dict[str, Any]) -> None:
    swarm = cluster(report, "198.51.100.0/24")
    assert swarm["flags"] == [FLAG_SWARM]
    assert (swarm["ips"], swarm["peak_rpm"], swarm["browser_requests"]) == (6, 40, 40)
    assert swarm["top_browser_pattern"] == "/repo/blame/*"
    assert swarm["label"] == "mixed/unknown"


def test_ip_rotating_swarm_across_subnets_is_flagged(report: dict[str, Any]) -> None:
    assert [s["pattern"] for s in report["swarms"]] == ["/repo/tree/*"]
    swarm = report["swarms"][0]
    assert swarm["flags"] == [FLAG_SWARM]
    assert (swarm["requests"], swarm["ips"], swarm["subnets"], swarm["peak_rpm"]) == (
        30,
        30,
        30,
        30,
    )
    assert len(swarm["top_subnets"]) == 10
    # Each /24 alone holds one request, so no single cluster is flagged.
    assert cluster(report, "100.64.7.0/24")["flags"] == []


def test_heavy_unknown_subnet_needs_enough_requests(ranges_data: Any) -> None:
    analyzer = Analyzer(SIGS, Verifier(ranges_data))  # default heavy_min_requests=100
    data = analyzer.add_all(iter_records([str(FIXTURES / "identify.log")])).to_dict()
    assert cluster(data, "192.0.2.0/24")["flags"] == []


def test_heavy_unknown_subnet_is_flagged(report: dict[str, Any]) -> None:
    unknown = cluster(report, "192.0.2.0/24")
    assert unknown["flags"] == [FLAG_HEAVY_UNKNOWN]
    assert unknown["share_4xx"] == 1.0
    assert unknown["top_paths"] == [["/wp-login.php", 60]]  # query strings dropped


def test_spoofed_and_human_traffic(report: dict[str, Any]) -> None:
    mixed = cluster(report, "203.0.113.0/24")
    assert mixed["flags"] == [FLAG_SPOOFED]  # one human visitor is not a swarm
    assert mixed["verification"] == {"Googlebot": {SPOOFED: 1}}
    families = {f["family"]: f for f in report["families"]}
    assert families["Googlebot"]["verification"] == {VERIFIED_RANGE: 1, SPOOFED: 1}
    assert families["Googlebot"]["spoofed_ips"] == ["203.0.113.5"]
    assert families["GPTBot"]["verification"] == {VERIFIED_RANGE: 1}
    assert families["Bytespider"]["verification"] == {UNVERIFIED: 1}
    assert families["meta-externalagent"]["category"] == "ai-training"
    assert families["meta-externalagent"]["owner"] == "Meta"


def test_thresholds_are_configurable(ranges_data: Any) -> None:
    options = Options(swarm_min_ips=10, swarm_global_min_ips=31, heavy_min_requests=1000)
    analyzer = Analyzer(SIGS, Verifier(ranges_data), options)
    data = analyzer.add_all(iter_records([str(FIXTURES / "identify.log")])).to_dict()
    assert cluster(data, "198.51.100.0/24")["flags"] == []
    assert cluster(data, "192.0.2.0/24")["flags"] == []
    assert data["swarms"] == []


def test_cluster_paths_are_capped(ranges_data: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(identify, "_MAX_PATHS", 3)
    analyzer = Analyzer(SIGS, Verifier(ranges_data))
    ts = datetime(2026, 12, 25, tzinfo=UTC)
    for n in range(6):
        rec = Record(ts, "192.0.2.1", "GET", f"/p{n}", 200, 1, None, CHROME, None, "combined")
        analyzer.add(rec)
    paths = analyzer.clusters["192.0.2.0/24"].paths
    assert paths == {"/p0": 1, "/p1": 1, "/p2": 1, "(other)": 3}


def test_non_ip_clients_are_skipped(ranges_data: Any) -> None:
    analyzer = Analyzer(SIGS, Verifier(ranges_data))
    ts = datetime(2026, 12, 25, tzinfo=UTC)
    analyzer.add(Record(ts, "unix:/run/sock", "GET", "/", 200, 1, None, None, None, "combined"))
    assert (analyzer.total, analyzer.skipped, analyzer.clusters) == (0, 1, {})


# --------------------------------------------------------------------------- CLI


def test_cli_identify(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    log = str(FIXTURES / "identify.log")
    assert main(["identify", log, "--top", "2", "--cache-dir", str(tmp_path)]) == 0
    out, err = capsys.readouterr()
    data = json.loads(out)
    assert [c["subnet"] for c in data["clusters"]] == ["192.0.2.0/24", "57.141.6.0/24"]
    assert "197 parsed" in err
    assert "DNS" not in err


def test_cli_identify_custom_prefix(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    args = ["identify", str(FIXTURES / "identify.log"), "--ipv4-prefix", "16"]
    assert main([*args, "--cache-dir", str(tmp_path)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["options"]["ipv4_prefix"] == 16
    assert "57.141.0.0/16" in {c["subnet"] for c in data["clusters"]}


def test_cli_identify_verify_dns_uses_resolver(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    dns = StubDns(
        {"5.255.231.7": ["spider-5-255-231-7.yandex.com"]},
        {"spider-5-255-231-7.yandex.com": ["5.255.231.7"]},
    )
    monkeypatch.setattr(identify, "_system_reverse", dns.reverse)
    monkeypatch.setattr(identify, "_system_forward", dns.forward)
    log = str(FIXTURES / "identify.log")
    assert main(["identify", log, "--verify-dns", "--cache-dir", str(tmp_path)]) == 0
    out, err = capsys.readouterr()
    families = {f["family"]: f for f in json.loads(out)["families"]}
    assert families["YandexBot"]["verification"] == {VERIFIED_DNS: 1}
    assert families["Googlebot"]["verification"] == {VERIFIED_RANGE: 1, SPOOFED: 1}
    assert "DNS lookups" in err
    assert "PTR 203.0.113.5" in dns.calls  # out-of-range Googlebot was checked via DNS


def test_cli_identify_bad_signature_file(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    bad = tmp_path / "sigs.json"
    bad.write_text('{"families": [{"name": "X", "category": "nope", "patterns": ["x"]}]}')
    assert main(["identify", str(FIXTURES / "identify.log"), "--signatures", str(bad)]) == 2
    assert "unknown category" in capsys.readouterr().err


def test_cli_identify_missing_log(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert main(["identify", str(tmp_path / "missing.log")]) == 2
    assert "no such file" in capsys.readouterr().err
