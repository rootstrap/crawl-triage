"""Tests for crawltriage.parse: every supported format, inputs, filters and the CLI."""

from __future__ import annotations

import gzip
import io
import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from crawltriage import parse
from crawltriage.cli import main
from crawltriage.parse import ParseStats, Record, iter_records

FIXTURES = Path(__file__).parent / "fixtures"
UTC = timezone.utc


def load(name: str, **kwargs: Any) -> tuple[list[Record], ParseStats]:
    stats = ParseStats()
    records = list(iter_records([str(FIXTURES / name)], stats=stats, **kwargs))
    return records, stats


# --------------------------------------------------------------------------- formats


def test_nginx_combined() -> None:
    records, stats = load("nginx_combined.log")
    assert (stats.lines, stats.parsed, stats.unparseable) == (7, 5, 2)
    first = records[0]
    assert first == Record(
        timestamp=datetime(2026, 12, 25, 15, 12, 0, tzinfo=UTC),
        client_ip="57.141.6.10",
        method="GET",
        path="/repo/commit/abc123",
        status=200,
        bytes=5120,
        referrer=None,
        user_agent="meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
        host=None,
        log_format="combined",
    )
    assert first.timestamp.tzinfo is not None


def test_nginx_ipv6_offset_dash_bytes_and_escaped_quotes() -> None:
    records, _ = load("nginx_combined.log")
    rec = records[2]
    assert rec.client_ip == "2a03:2880:f800:1::1"
    assert rec.timestamp == datetime(2026, 12, 25, 15, 12, 2, tzinfo=UTC)
    assert rec.timestamp.utcoffset() == timedelta(hours=1)
    assert (rec.method, rec.status, rec.bytes) == ("HEAD", 301, 0)
    assert rec.referrer == 'https://example.org/a?q=\\"x\\"'


def test_nginx_garbage_request_line_is_a_record_without_method() -> None:
    records, _ = load("nginx_combined.log")
    rec = records[4]
    assert (rec.client_ip, rec.status, rec.method, rec.path) == ("192.0.2.1", 400, None, None)
    assert rec.user_agent is None


def test_unparseable_lines_are_counted_with_examples() -> None:
    _, stats = load("nginx_combined.log")
    assert stats.unparseable == 2
    assert stats.examples[0].endswith(":6: this line is not an access log entry")
    assert ":7: " in stats.examples[1]  # day 32 is an invalid date


def test_forwarded_ip_only_when_requested() -> None:
    records, _ = load("nginx_combined.log")
    assert records[3].client_ip == "10.0.0.2"
    records, _ = load("nginx_combined.log", real_ip_field="X-Forwarded-For")
    assert records[3].client_ip == "198.51.100.7"  # right-most entry
    assert records[0].client_ip == "57.141.6.10"  # no forwarded field: falls back to peer


def test_apache_common() -> None:
    records, stats = load("apache_common.log")
    assert (stats.parsed, stats.unparseable) == (2, 1)
    assert records[0].log_format == "common"
    assert records[0].timestamp == datetime(2026, 12, 25, 4, 59, 59, tzinfo=UTC)
    assert records[0].user_agent is None and records[0].referrer is None
    assert records[1].client_ip == "198.51.100.5"  # IPv4-mapped IPv6 unwrapped
    assert (records[1].status, records[1].bytes) == (304, 0)


def test_apache_vhost_combined() -> None:
    records, stats = load("apache_vhost_combined.log")
    assert stats.unparseable == 0
    assert [(r.host, r.client_ip) for r in records] == [
        ("git.example.org", "57.141.6.20"),
        ("www.example.org", "2001:db8::7"),
    ]
    assert records[1].user_agent == "GPTBot/1.2 (+https://openai.com/gptbot)"


def test_caddy_json() -> None:
    records, stats = load("caddy.log")
    # startup "tls" line and a truncated JSON line are counted, not fatal
    assert (stats.parsed, stats.unparseable) == (3, 2)
    first, second, third = records
    assert first.timestamp == datetime(2026, 12, 25, 15, 12, 0, tzinfo=UTC)
    assert (first.client_ip, first.host, first.path) == (
        "57.141.6.30",
        "git.example.org",
        "/repo/tree/main?page=3",
    )
    assert (first.user_agent, first.bytes, first.log_format) == (
        "meta-externalagent/1.1",
        20480,
        "caddy",
    )
    assert second.client_ip == "2001:db8::30"
    assert (second.host, second.user_agent, second.referrer) == (
        "example.org",
        "curl/8.5.0",
        "https://example.com/",
    )
    assert third.client_ip == "2001:db8::31"  # legacy remote_addr "[v6]:port"
    assert third.timestamp == datetime(2026, 12, 25, 15, 12, 2, 123456, tzinfo=UTC)
    assert (third.status, third.user_agent) == (201, None)


def test_caddy_real_ip_header() -> None:
    records, _ = load("caddy.log", real_ip_field="x-forwarded-for")
    assert records[1].client_ip == "10.0.0.1"
    assert records[0].client_ip == "57.141.6.30"


def test_traefik_json() -> None:
    records, stats = load("traefik.log")
    assert (stats.parsed, stats.unparseable) == (2, 2)
    first, second = records
    assert first.timestamp == datetime(2026, 12, 25, 15, 12, 0, 123456, tzinfo=UTC)
    assert (first.client_ip, first.method, first.path, first.status, first.bytes) == (
        "57.141.6.40",
        "GET",
        "/repo/raw/main/big.bin",
        200,
        4096,
    )
    assert (first.user_agent, first.referrer, first.host) == (
        "meta-externalagent/1.1",
        "https://facebook.com/",
        "git.example.org",
    )
    # Traefik drops headers by default: no UA/referrer, host from RequestAddr
    assert (second.client_ip, second.status, second.user_agent, second.host) == (
        "2001:db8::40",
        404,
        None,
        "example.org",
    )
    forwarded, _ = load("traefik.log", real_ip_field="X-Forwarded-For")
    assert forwarded[0].client_ip == "198.51.100.77"


def test_forced_format_rejects_other_formats() -> None:
    _, stats = load("caddy.log", fmt="combined")
    assert stats.parsed == 0
    _, stats = load("traefik.log", fmt="traefik")
    assert stats.parsed == 2
    _, stats = load("nginx_combined.log", fmt="caddy")
    assert stats.parsed == 0


def test_custom_regex() -> None:
    regex = parse.compile_custom_regex(
        r"^(?P<timestamp>\S+) (?P<client_ip>\S+) (?P<host>\S+) (?P<request>\"[^\"]*\"|\S+ \S+)"
        r" (?P<status>\d+) (?P<bytes>\d+) ua=(?P<user_agent>.*)$"
    )
    line_parser = parse.make_line_parser(regex=regex)
    rec = line_parser(
        "2026-12-25T15:12:00Z 2001:db8::9 git.example.org GET /x 200 10 ua=Bytespider"
    )
    assert rec is not None
    assert (rec.client_ip, rec.method, rec.path, rec.status, rec.user_agent) == (
        "2001:db8::9",
        "GET",
        "/x",
        200,
        "Bytespider",
    )
    assert rec.timestamp == datetime(2026, 12, 25, 15, 12, tzinfo=UTC)
    assert line_parser("nope") is None


@pytest.mark.parametrize(
    ("request_line", "expected"),
    [
        ("GET /a HTTP/1.1", ("GET", "/a")),
        ("GET /a b HTTP/1.1", ("GET", "/a b")),
        ("GET /", ("GET", "/")),
        ("-", (None, None)),
        ("\\x16\\x03\\x01", (None, None)),
    ],
)
def test_split_request(request_line: str, expected: tuple[str | None, str | None]) -> None:
    assert parse._split_request(request_line) == expected


@pytest.mark.parametrize(
    ("pattern", "message"),
    [("(?P<client_ip>", "invalid regex"), (r"(?P<client_ip>\S+)", "timestamp, status")],
)
def test_custom_regex_validation(pattern: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse.compile_custom_regex(pattern)


# --------------------------------------------------------------------------- inputs


def test_auto_detects_mixed_formats_across_files() -> None:
    stats = ParseStats()
    names = ["nginx_combined.log", "caddy.log", "traefik.log", "apache_vhost_combined.log"]
    records = list(iter_records([str(FIXTURES / n) for n in names], stats=stats))
    assert {r.log_format for r in records} == {"combined", "caddy", "traefik"}
    assert stats.parsed == 5 + 3 + 2 + 2


def test_gzip_and_glob(tmp_path: Path) -> None:
    shutil.copy(FIXTURES / "apache_vhost_combined.log", tmp_path / "access.log")
    with gzip.open(tmp_path / "access.log.1.gz", "wb") as gz:
        gz.write((FIXTURES / "caddy.log").read_bytes())
    paths = parse.expand_inputs([str(tmp_path / "access.log*")])
    assert [Path(p).name for p in paths] == ["access.log", "access.log.1.gz"]
    stats = ParseStats()
    assert len(list(iter_records(paths, stats=stats))) == 5


def test_stdin_is_streamed_and_left_open() -> None:
    stdin = io.BytesIO((FIXTURES / "traefik.log").read_bytes())
    records = list(iter_records(["-"], stdin=stdin))
    assert len(records) == 2
    assert not stdin.closed


def test_invalid_utf8_and_crlf() -> None:
    data = b'192.0.2.5 - - [25/Dec/2026:15:12:00 +0000] "GET /\xff HTTP/1.1" 200 1 "-" "x\xfe"\r\n'
    records = list(iter_records(["-"], stdin=io.BytesIO(data)))
    assert records[0].path == "/�"
    assert records[0].user_agent == "x�"


def test_records_are_streamed_lazily() -> None:
    lines = (
        b'192.0.2.5 - - [25/Dec/2026:15:12:00 +0000] "GET / HTTP/1.1" 200 1\n' for _ in iter(int, 1)
    )

    class Endless(io.RawIOBase):
        def readable(self) -> bool:
            return True

        def readinto(self, buf: Any) -> int:
            chunk = next(lines)
            buf[: len(chunk)] = chunk
            return len(chunk)

    it = iter_records(["-"], stdin=io.BufferedReader(Endless()))
    assert next(it).status == 200
    assert next(it).status == 200


@pytest.mark.parametrize("spec", ["does-not-exist.log", "nothing-*.log"])
def test_missing_inputs_raise(spec: str, tmp_path: Path) -> None:
    with pytest.raises(parse.InputError):
        parse.expand_inputs([str(tmp_path / spec)])


# --------------------------------------------------------------------------- time


NOW = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("24h", datetime(2026, 12, 27, 12, 0, tzinfo=UTC)),
        ("7d", datetime(2026, 12, 21, 12, 0, tzinfo=UTC)),
        ("30m", datetime(2026, 12, 28, 11, 30, tzinfo=UTC)),
        ("2w", datetime(2026, 12, 14, 12, 0, tzinfo=UTC)),
        ("2026-12-25", datetime(2026, 12, 25, tzinfo=UTC)),
        ("2026-12-25T15:12", datetime(2026, 12, 25, 15, 12, tzinfo=UTC)),
        ("2026-12-25T15:12:00Z", datetime(2026, 12, 25, 15, 12, tzinfo=UTC)),
        ("2026-12-25 16:12:00+01:00", datetime(2026, 12, 25, 15, 12, tzinfo=UTC)),
    ],
)
def test_parse_time_spec(spec: str, expected: datetime) -> None:
    result = parse.parse_time_spec(spec, now=NOW)
    assert result == expected
    assert result.tzinfo is not None


@pytest.mark.parametrize("spec", ["yesterday", "24x", "2026-13-01", ""])
def test_parse_time_spec_invalid(spec: str) -> None:
    with pytest.raises(ValueError):
        parse.parse_time_spec(spec, now=NOW)


def test_since_until_filter() -> None:
    since = datetime(2026, 12, 25, 15, 12, 1, tzinfo=UTC)
    until = datetime(2026, 12, 25, 15, 12, 3, tzinfo=UTC)
    records, stats = load("nginx_combined.log", since=since, until=until)
    assert [r.timestamp for r in records] == [since, since + timedelta(seconds=1)]
    assert (stats.parsed, stats.filtered, stats.unparseable) == (2, 3, 2)


# --------------------------------------------------------------------------- CLI


def test_cli_parse_outputs_json_lines(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["parse", str(FIXTURES / "caddy.log"), "--since", "2026-12-25T15:12:01Z"])
    assert code == 0
    out, err = capsys.readouterr()
    rows = [json.loads(line) for line in out.splitlines()]
    assert [r["client_ip"] for r in rows] == ["2001:db8::30", "2001:db8::31"]
    assert rows[1]["timestamp"] == "2026-12-25T15:12:02.123456+00:00"
    assert "5 lines, 2 parsed, 1 outside time range, 2 unparseable" in err


def test_cli_parse_missing_file(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert main(["parse", str(tmp_path / "missing.log")]) == 2
    assert "no such file" in capsys.readouterr().err


@pytest.mark.parametrize(
    "args",
    [
        ["--since", "yesterday"],
        ["--format", "iis"],
        ["--regex", r"(?P<client_ip>\S+)"],
        ["--regex", r"(?P<client_ip>\S+) (?P<timestamp>\S+) (?P<status>\d+)", "--format", "caddy"],
    ],
)
def test_cli_parse_rejects_bad_options(args: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["parse", str(FIXTURES / "caddy.log"), *args])
    assert exc.value.code == 2
    assert "error" in capsys.readouterr().err
