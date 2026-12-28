"""Tests for crawltriage.ranges: bundled data, the cache and update-ranges (no network)."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any

import pytest

from crawltriage import ranges
from crawltriage.cli import main
from crawltriage.ranges import RangeDataError, bundled_sources, load_ranges, update_ranges

GPTBOT_URL = "https://openai.com/gptbot.json"


def doc(*prefixes: str) -> bytes:
    items = [{"ipv6Prefix" if ":" in p else "ipv4Prefix": p} for p in prefixes]
    return json.dumps({"creationTime": "2026-12-28T00:00:00", "prefixes": items}).encode()


def test_bundled_sources_are_valid_and_https() -> None:
    sources = bundled_sources()
    for name in (
        "googlebot",
        "bingbot",
        "openai-gptbot",
        "openai-searchbot",
        "openai-chatgpt-user",
        "applebot",
        "perplexitybot",
        "meta-as32934",
    ):
        assert sources[name].networks, name
    for source in sources.values():
        assert source.url is None or source.url.startswith("https://")
    assert sources["meta-as32934"].url is None  # shipped as data only


def test_meta_prefixes_cover_the_reported_crawler() -> None:
    rs = load_ranges(Path("/nonexistent-crawltriage-cache"))
    assert rs.contains(["meta-as32934"], ipaddress.ip_address("57.141.6.10"))
    assert rs.contains(["meta-as32934"], ipaddress.ip_address("2a03:2880:f800:1::1"))
    assert not rs.contains(["meta-as32934"], ipaddress.ip_address("192.0.2.1"))
    assert not rs.contains(["no-such-source"], ipaddress.ip_address("57.141.6.10"))


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ([], "'prefixes' list"),
        ({"prefixes": []}, "no prefixes"),
        ({"prefixes": [{"ipv4Prefix": "300.1.1.0/24"}]}, "invalid prefix"),
        ({"prefixes": [{"other": "x"}]}, "invalid prefix entry"),
    ],
)
def test_parse_prefixes_rejects_bad_documents(data: Any, message: str) -> None:
    with pytest.raises(RangeDataError, match=message):
        ranges.parse_prefixes(data)


def test_parse_prefixes_accepts_plain_strings_and_host_bits() -> None:
    nets = ranges.parse_prefixes({"prefixes": ["192.0.2.7/24", {"ipv6Prefix": "2001:db8::/32"}]})
    assert [str(n) for n in nets] == ["192.0.2.0/24", "2001:db8::/32"]


def test_update_writes_cache_and_load_prefers_it(tmp_path: Path) -> None:
    fetched: list[str] = []

    def fetch(url: str) -> bytes:
        fetched.append(url)
        return doc("192.0.2.0/24", "2001:db8::/32")

    messages: list[str] = []
    updated, failed = update_ranges(
        tmp_path, only=["openai-gptbot"], fetch=fetch, log=messages.append
    )
    assert (updated, failed, fetched) == (["openai-gptbot"], [], [GPTBOT_URL])
    assert "2 prefixes" in messages[0]
    cached = json.loads((tmp_path / "ranges.json").read_text("utf-8"))
    assert cached["sources"]["openai-gptbot"]["updated"] == "2026-12-28T00:00:00"
    rs = load_ranges(tmp_path)
    assert rs.contains(["openai-gptbot"], ipaddress.ip_address("192.0.2.9"))
    assert not rs.contains(["openai-gptbot"], ipaddress.ip_address("132.196.86.5"))
    assert rs.sources["googlebot"].networks == bundled_sources()["googlebot"].networks


def test_update_skips_meta_and_keeps_old_data_on_failure(tmp_path: Path) -> None:
    update_ranges(tmp_path, only=["bingbot"], fetch=lambda url: doc("192.0.2.0/24"), log=print)

    def flaky(url: str) -> bytes:
        if "bing" in url:
            raise OSError("connection reset")
        if "gptbot" in url:
            return b"<html>not json</html>"
        return doc("198.51.100.0/24")

    messages: list[str] = []
    updated, failed = update_ranges(tmp_path, fetch=flaky, log=messages.append)
    assert set(failed) == {"bingbot", "openai-gptbot"}
    assert "meta-as32934" not in updated + failed
    assert "googlebot" in updated
    assert any("bingbot: FAILED (connection reset)" in m for m in messages)
    rs = load_ranges(tmp_path)
    assert rs.contains(["bingbot"], ipaddress.ip_address("192.0.2.1"))  # previous download kept
    assert rs.sources["openai-gptbot"].networks == bundled_sources()["openai-gptbot"].networks


def test_update_with_nothing_fetched_writes_nothing(tmp_path: Path) -> None:
    def broken(url: str) -> bytes:
        raise OSError("offline")

    updated, failed = update_ranges(tmp_path, only=["applebot"], fetch=broken, log=print)
    assert (updated, failed) == ([], ["applebot"])
    assert not (tmp_path / "ranges.json").exists()


def test_update_rejects_unknown_sources(tmp_path: Path) -> None:
    with pytest.raises(RangeDataError, match="unknown source"):
        update_ranges(tmp_path, only=["nope"], fetch=lambda url: b"", log=print)


def test_corrupt_cache_is_ignored_with_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "ranges.json").write_text("{broken", encoding="utf-8")
    rs = load_ranges(tmp_path)
    assert rs.sources.keys() == bundled_sources().keys()
    assert "ignoring" in capsys.readouterr().err


def test_default_cache_dir_env_override(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(ranges.CACHE_ENV, str(tmp_path))
    assert ranges.default_cache_dir() == tmp_path
    monkeypatch.delenv(ranges.CACHE_ENV)
    assert ranges.default_cache_dir().name == "crawltriage"


class FakeResponse:
    def __init__(self, body: bytes) -> None:
        self.body = body

    def read(self, limit: int) -> bytes:
        return self.body[:limit]

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


def test_fetch_url_sends_generic_user_agent_and_caps_size(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_urlopen(request: Any, timeout: float) -> FakeResponse:
        seen["ua"] = request.get_header("User-agent")
        seen["timeout"] = timeout
        return FakeResponse(doc("192.0.2.0/24"))

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    assert json.loads(ranges.fetch_url(GPTBOT_URL))["prefixes"]
    assert seen == {"ua": ranges.USER_AGENT, "timeout": ranges.FETCH_TIMEOUT}

    monkeypatch.setattr(ranges, "MAX_DOWNLOAD", 10)
    with pytest.raises(RangeDataError, match="larger than"):
        ranges.fetch_url(GPTBOT_URL)
    with pytest.raises(RangeDataError, match="non-HTTPS"):
        ranges.fetch_url("http://example.com/x.json")


def test_cli_update_ranges(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(ranges, "fetch_url", lambda url: doc("192.0.2.0/24"))
    assert main(["update-ranges", "applebot", "ccbot", "--cache-dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "applebot: 1 prefixes" in out
    assert str(tmp_path / "ranges.json") in out
    assert main(["update-ranges", "bogus", "--cache-dir", str(tmp_path)]) == 2
    assert "unknown source" in capsys.readouterr().err


def test_cli_update_ranges_reports_failures(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def offline(url: str) -> bytes:
        raise OSError("offline")

    monkeypatch.setattr(ranges, "fetch_url", offline)
    monkeypatch.setenv(ranges.CACHE_ENV, str(tmp_path))
    assert main(["update-ranges", "applebot"]) == 1
    assert not (tmp_path / "ranges.json").exists()
