"""Stream and normalize web server access log lines.

Supported formats (auto-detected per line unless forced):

* ``combined`` / ``common``: nginx and Apache combined/common log format, with an
  optional leading virtual host (Apache ``vhost_combined``, ``%v:%p``) and optional
  trailing fields (nginx's stock ``main`` format appends ``"$http_x_forwarded_for"``).
* ``caddy``: Caddy's JSON access log (``http.log.access``).
* ``traefik``: Traefik's JSON access log.
* a custom regular expression with named groups (see :func:`compile_custom_regex`).

Everything is streamed line by line, so memory use does not depend on log size.
"""

from __future__ import annotations

import argparse
import glob
import gzip
import io
import ipaddress
import json
import os
import re
import sys
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import IO, Any, Callable, Optional

FORMATS = ("auto", "combined", "common", "caddy", "traefik")
CUSTOM_REQUIRED_GROUPS = ("client_ip", "timestamp", "status")
CUSTOM_OPTIONAL_GROUPS = (
    "method",
    "path",
    "request",
    "bytes",
    "referrer",
    "user_agent",
    "host",
    "forwarded_for",
)
MAX_EXAMPLES = 5


class InputError(Exception):
    """An input path could not be found or opened."""


@dataclass(frozen=True)
class Record:
    """One normalized access log entry."""

    timestamp: datetime  # always timezone-aware
    client_ip: str
    method: str | None  # None when the request line was not "METHOD path PROTO"
    path: str | None
    status: int
    bytes: int
    referrer: str | None
    user_agent: str | None
    host: str | None
    log_format: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        return data


@dataclass
class ParseStats:
    """Counters for a parsing run; unparseable lines are counted, never fatal."""

    lines: int = 0
    parsed: int = 0
    unparseable: int = 0
    filtered: int = 0
    examples: list[str] = field(default_factory=list)  # "source:lineno: text"

    def summary(self) -> str:
        return (
            f"{self.lines} lines, {self.parsed} parsed, {self.filtered} outside time range, "
            f"{self.unparseable} unparseable"
        )


# --------------------------------------------------------------------------- helpers

_MONTHS = {
    m: i
    for i, m in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
    )
}
_CLF_TIME_RE = re.compile(
    r"(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s*([+-])(\d{2}):?(\d{2})$"
)
_ISO_RE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?)?"
    r"\s*(Z|z|[+-]\d{2}:?\d{2})?$"
)
_RELATIVE_RE = re.compile(r"(\d+(?:\.\d+)?)\s*([smhdw])$", re.IGNORECASE)
_RELATIVE_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def _tz(sign: str, hours: str, minutes: str) -> timezone:
    delta = timedelta(hours=int(hours), minutes=int(minutes))
    return timezone(-delta if sign == "-" else delta)


def _micro(fraction: str | None) -> int:
    return int((fraction or "0")[:6].ljust(6, "0"))


def parse_clf_time(value: str) -> datetime | None:
    """Parse ``25/Dec/2026:15:12:00 +0000`` (locale-independent)."""
    m = _CLF_TIME_RE.match(value.strip())
    if not m or m.group(2).title() not in _MONTHS:
        return None
    day, mon, year, hh, mm, ss, frac, sign, tzh, tzm = m.groups()
    try:
        return datetime(
            int(year),
            _MONTHS[mon.title()],
            int(day),
            int(hh),
            int(mm),
            int(ss),
            _micro(frac),
            tzinfo=_tz(sign, tzh, tzm),
        )
    except ValueError:
        return None


def parse_iso_time(value: str, default_tz: timezone = timezone.utc) -> datetime | None:
    """Parse an ISO 8601 date or datetime, including ``Z`` and nanosecond fractions.

    Values without an offset are interpreted in ``default_tz`` (UTC by default).
    """
    m = _ISO_RE.match(value.strip())
    if not m:
        return None
    year, mon, day, hh, mm, ss, frac, offset = m.groups()
    tz: timezone = default_tz
    if offset and offset not in ("Z", "z"):
        off = offset.replace(":", "")
        tz = _tz(off[0], off[1:3], off[3:5])
    elif offset:
        tz = timezone.utc
    try:
        return datetime(
            int(year),
            int(mon),
            int(day),
            int(hh or 0),
            int(mm or 0),
            int(ss or 0),
            _micro(frac),
            tzinfo=tz,
        )
    except ValueError:
        return None


def _parse_epoch(value: Any) -> datetime | None:
    try:
        return datetime.fromtimestamp(float(value), timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _parse_any_time(value: Any) -> datetime | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _parse_epoch(value)
    if not isinstance(value, str):
        return None
    return parse_clf_time(value) or parse_iso_time(value) or _parse_epoch(value)


def parse_time_spec(value: str, now: datetime | None = None) -> datetime:
    """Parse a ``--since``/``--until`` value.

    Accepts a relative age (``90s``, ``30m``, ``24h``, ``7d``, ``2w``: that long before
    ``now``) or an ISO 8601 date/datetime. Values without a UTC offset are taken as UTC.
    """
    text = value.strip()
    rel = _RELATIVE_RE.match(text)
    if rel:
        seconds = float(rel.group(1)) * _RELATIVE_UNITS[rel.group(2).lower()]
        return (now or datetime.now(timezone.utc)) - timedelta(seconds=seconds)
    parsed = parse_iso_time(text)
    if parsed is None:
        raise ValueError(f"invalid time {value!r}: use ISO 8601 (2026-12-25T15:00) or 24h/7d")
    return parsed


def normalize_ip(value: str | None) -> str | None:
    """Return a canonical IP string from ``ip``, ``ip:port``, ``[v6]:port`` or ``v6%zone``.

    IPv4-mapped IPv6 addresses are unwrapped. Returns None if no IP can be extracted.
    """
    if not value:
        return None
    text = value.strip()
    if text.startswith("["):
        text = text[1 : text.find("]")] if "]" in text else text[1:]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    text = text.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    return str(ip)


def ip_from_forwarded(value: str | None) -> str | None:
    """Pick the client IP from an ``X-Forwarded-For``-style list.

    Uses the right-most valid address: the one appended by the proxy closest to the
    server, which a client cannot forge (entries further left can be spoofed).
    """
    if not value:
        return None
    for part in reversed(value.split(",")):
        ip = normalize_ip(part)
        if ip:
            return ip
    return None


def _dash_none(value: str | None) -> str | None:
    return None if value in (None, "", "-") else value


def _to_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if text in ("", "-"):
            return 0
        if text.isdigit():
            return int(text)
    return None


def _split_request(request: str | None) -> tuple[str | None, str | None]:
    """Split "METHOD path PROTO"; paths with unescaped spaces are kept whole."""
    parts = (request or "").split()
    if len(parts) >= 3 and parts[-1].startswith("HTTP/"):
        parts = parts[:-1]
    if len(parts) >= 2 and parts[0].isalpha() and parts[0].isupper():
        return parts[0], " ".join(parts[1:])
    return None, None


def _strip_port(host: str | None) -> str | None:
    host = _dash_none(host)
    if host is None:
        return None
    if host.startswith("["):
        return host[1 : host.find("]")] if "]" in host else host
    if host.count(":") == 1:
        return host.split(":", 1)[0]
    return host


# --------------------------------------------------------------------------- parsers

LineParser = Callable[[str, bool], Optional[Record]]

_QUOTED = r'"((?:[^"\\]|\\.)*)"'
_CLF_RE = re.compile(
    r"^(?:(?P<vhost>\S+)\s+)?(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+"
    rf"{_QUOTED.replace('(', '(?P<request>', 1)}\s+(?P<status>\d{{3}})\s+(?P<bytes>\d+|-)"
    rf"(?:\s+{_QUOTED.replace('(', '(?P<referrer>', 1)}\s+{_QUOTED.replace('(', '(?P<ua>', 1)}"
    rf"(?:\s+{_QUOTED.replace('(', '(?P<xff>', 1)})?)?"
    r"(?:\s.*)?$"
)


def parse_clf(line: str, real_ip: bool = False) -> Record | None:
    """Parse one nginx/Apache combined or common log line.

    With ``real_ip``, the client IP comes from the quoted field right after the user
    agent (nginx ``main`` format's ``$http_x_forwarded_for``) when it holds a valid IP.
    """
    m = _CLF_RE.match(line)
    if not m:
        return None
    ts = parse_clf_time(m.group("time"))
    if ts is None:
        return None
    peer = m.group("ip")
    client = (ip_from_forwarded(m.group("xff")) if real_ip else None) or normalize_ip(peer) or peer
    method, path = _split_request(m.group("request"))
    return Record(
        timestamp=ts,
        client_ip=client,
        method=method,
        path=path,
        status=int(m.group("status")),
        bytes=_to_int(m.group("bytes")) or 0,
        referrer=_dash_none(m.group("referrer")),
        user_agent=_dash_none(m.group("ua")),
        host=_strip_port(m.group("vhost")),
        log_format="combined" if m.group("ua") is not None else "common",
    )


def _header(headers: Any, name: str) -> str | None:
    """Case-insensitive lookup in Caddy's ``{"Name": ["value", ...]}`` headers."""
    if not isinstance(headers, dict):
        return None
    wanted = name.lower()
    for key, value in headers.items():
        if str(key).lower() == wanted:
            if isinstance(value, list):
                return ", ".join(str(v) for v in value) or None
            return str(value)
    return None


def parse_caddy(line: str | dict[str, Any], real_ip_field: str | None = None) -> Record | None:
    """Parse one Caddy JSON access log line (``ts`` as epoch float or ISO string)."""
    data = line if isinstance(line, dict) else _load_json(line)
    request = data.get("request") if data else None
    if not data or not isinstance(request, dict):
        return None
    ts = _parse_any_time(data.get("ts"))
    status = _to_int(data.get("status"))
    peer = normalize_ip(request.get("remote_ip")) or normalize_ip(request.get("remote_addr"))
    if ts is None or status is None or peer is None:
        return None
    headers = request.get("headers")
    client = (ip_from_forwarded(_header(headers, real_ip_field)) if real_ip_field else None) or peer
    method = request.get("method")
    uri = request.get("uri")
    host = request.get("host")
    return Record(
        timestamp=ts,
        client_ip=client,
        method=method if isinstance(method, str) else None,
        path=uri if isinstance(uri, str) else None,
        status=status,
        bytes=_to_int(data.get("size")) or 0,
        referrer=_header(headers, "Referer"),
        user_agent=_header(headers, "User-Agent"),
        host=_strip_port(host) if isinstance(host, str) else None,
        log_format="caddy",
    )


def _traefik_header(data: dict[str, Any], name: str) -> str | None:
    wanted = f"request_{name}".lower()
    for key, value in data.items():
        if key.lower() == wanted and isinstance(value, str):
            return value or None
    return None


def parse_traefik(line: str | dict[str, Any], real_ip_field: str | None = None) -> Record | None:
    """Parse one Traefik JSON access log line.

    Traefik drops request headers by default, so user agent and referrer are only
    present when ``accessLog.fields.headers`` keeps them (``request_User-Agent``).
    """
    data = line if isinstance(line, dict) else _load_json(line)
    if not data or ("RequestMethod" not in data and "DownstreamStatus" not in data):
        return None
    ts = None
    for key in ("StartUTC", "StartLocal", "time"):
        if key in data:
            ts = _parse_any_time(data[key])
            if ts:
                break
    status = _to_int(data.get("DownstreamStatus", data.get("OriginStatus")))
    peer = normalize_ip(data.get("ClientHost")) or normalize_ip(data.get("ClientAddr"))
    if ts is None or status is None or peer is None:
        return None
    client = (
        ip_from_forwarded(_traefik_header(data, real_ip_field)) if real_ip_field else None
    ) or peer
    method = data.get("RequestMethod")
    path = data.get("RequestPath")
    host = data.get("RequestHost") or data.get("RequestAddr")
    return Record(
        timestamp=ts,
        client_ip=client,
        method=method if isinstance(method, str) and method else None,
        path=path if isinstance(path, str) and path else None,
        status=status,
        bytes=_to_int(data.get("DownstreamContentSize")) or 0,
        referrer=_traefik_header(data, "Referer"),
        user_agent=_traefik_header(data, "User-Agent"),
        host=_strip_port(host) if isinstance(host, str) else None,
        log_format="traefik",
    )


def _load_json(line: str) -> dict[str, Any] | None:
    try:
        data = json.loads(line)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def compile_custom_regex(pattern: str) -> re.Pattern[str]:
    """Compile a user regex, checking it has the required named groups.

    Required groups: ``client_ip``, ``timestamp`` (CLF, ISO 8601 or epoch seconds) and
    ``status``. Optional: ``method``, ``path`` (or ``request`` = "METHOD path PROTO"),
    ``bytes``, ``referrer``, ``user_agent``, ``host``, ``forwarded_for``.
    """
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc
    missing = [g for g in CUSTOM_REQUIRED_GROUPS if g not in compiled.groupindex]
    if missing:
        raise ValueError(f"regex is missing named group(s): {', '.join(missing)}")
    return compiled


def make_regex_parser(compiled: re.Pattern[str]) -> LineParser:
    """Build a line parser from a regex validated by :func:`compile_custom_regex`."""

    def parse(line: str, real_ip: bool = False) -> Record | None:
        m = compiled.search(line)
        if not m:
            return None
        groups = {k: v for k, v in m.groupdict().items() if v is not None}
        ts = _parse_any_time(groups.get("timestamp"))
        status = _to_int(groups.get("status"))
        peer = groups.get("client_ip", "")
        if ts is None or not status or not peer:
            return None
        client = (
            ip_from_forwarded(groups.get("forwarded_for")) if real_ip else None
        ) or normalize_ip(peer)
        method, path = groups.get("method"), groups.get("path")
        if method is None and path is None:
            method, path = _split_request(groups.get("request"))
        return Record(
            timestamp=ts,
            client_ip=client or peer,
            method=_dash_none(method),
            path=_dash_none(path),
            status=status,
            bytes=_to_int(groups.get("bytes")) or 0,
            referrer=_dash_none(groups.get("referrer")),
            user_agent=_dash_none(groups.get("user_agent")),
            host=_strip_port(groups.get("host")),
            log_format="regex",
        )

    return parse


def make_line_parser(
    fmt: str = "auto",
    *,
    regex: re.Pattern[str] | None = None,
    real_ip_field: str | None = None,
) -> Callable[[str], Record | None]:
    """Return a function mapping one log line to a :class:`Record` (or None)."""
    if regex is not None:
        custom = make_regex_parser(regex)
        return lambda line: custom(line, real_ip_field is not None)
    if fmt in ("combined", "common"):
        return lambda line: parse_clf(line, real_ip_field is not None)
    if fmt == "caddy":
        return lambda line: parse_caddy(line, real_ip_field)
    if fmt == "traefik":
        return lambda line: parse_traefik(line, real_ip_field)
    if fmt != "auto":
        raise ValueError(f"unknown format {fmt!r}")

    def auto(line: str) -> Record | None:
        if line.lstrip().startswith("{"):
            data = _load_json(line)
            if data is None:
                return None
            if isinstance(data.get("request"), dict):
                return parse_caddy(data, real_ip_field)
            return parse_traefik(data, real_ip_field)
        return parse_clf(line, real_ip_field is not None)

    return auto


# --------------------------------------------------------------------------- inputs


def expand_inputs(specs: Iterable[str]) -> list[str]:
    """Expand globs (also on Windows, where the shell does not) and check paths exist.

    ``-`` means standard input. Raises :class:`InputError` for missing files or globs
    that match nothing.
    """
    paths: list[str] = []
    for spec in specs:
        if spec == "-" or os.path.isfile(spec):
            paths.append(spec)
        elif glob.has_magic(spec):
            matches = sorted(p for p in glob.glob(spec) if os.path.isfile(p))
            if not matches:
                raise InputError(f"no files match {spec!r}")
            paths.extend(matches)
        else:
            raise InputError(f"no such file: {spec!r}")
    return paths


def _open_text(path: str) -> IO[str]:
    try:
        with open(path, "rb") as fh:
            is_gzip = fh.read(2) == b"\x1f\x8b"
        if is_gzip:
            return gzip.open(path, "rt", encoding="utf-8", errors="replace")
        return open(path, encoding="utf-8", errors="replace")
    except OSError as exc:
        raise InputError(f"cannot open {path!r}: {exc.strerror or exc}") from exc


def _numbered(path: str, fh: Iterable[str]) -> Iterator[tuple[str, int, str]]:
    try:
        for lineno, line in enumerate(fh, 1):
            yield path, lineno, line.rstrip("\r\n")
    except (OSError, EOFError) as exc:
        raise InputError(f"error reading {path!r}: {exc}") from exc


def iter_lines(
    paths: Iterable[str], stdin: IO[bytes] | None = None
) -> Iterator[tuple[str, int, str]]:
    """Yield ``(source, line_number, line)`` for every line, one at a time.

    Gzip files are detected by their magic bytes; ``-`` reads (uncompressed) stdin.
    Invalid UTF-8 is replaced rather than failing the run.
    """
    for path in paths:
        if path == "-":
            raw = stdin if stdin is not None else sys.stdin.buffer
            wrapper = io.TextIOWrapper(raw, encoding="utf-8", errors="replace")
            try:
                yield from _numbered(path, wrapper)
            finally:
                wrapper.detach()  # leave the caller's stdin open
        else:
            with _open_text(path) as fh:
                yield from _numbered(path, fh)


def iter_records(
    paths: Iterable[str],
    *,
    fmt: str = "auto",
    regex: re.Pattern[str] | None = None,
    real_ip_field: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    stats: ParseStats | None = None,
    stdin: IO[bytes] | None = None,
) -> Iterator[Record]:
    """Stream normalized records from ``paths``, keeping ``since <= timestamp < until``.

    Blank lines are skipped; lines that do not parse are counted in ``stats``.
    """
    stats = stats if stats is not None else ParseStats()
    parse_line = make_line_parser(fmt, regex=regex, real_ip_field=real_ip_field)
    for source, lineno, line in iter_lines(paths, stdin):
        if not line.strip():
            continue
        stats.lines += 1
        record = parse_line(line)
        if record is None:
            stats.unparseable += 1
            if len(stats.examples) < MAX_EXAMPLES:
                stats.examples.append(f"{source}:{lineno}: {line[:200]}")
            continue
        if (since is not None and record.timestamp < since) or (
            until is not None and record.timestamp >= until
        ):
            stats.filtered += 1
            continue
        stats.parsed += 1
        yield record


# --------------------------------------------------------------------------- CLI glue


def _time_arg(value: str) -> datetime:
    try:
        return parse_time_spec(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _regex_arg(value: str) -> re.Pattern[str]:
    try:
        return compile_custom_regex(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """Add the shared log input/parsing options to ``parser``."""
    parser.add_argument(
        "logs",
        nargs="+",
        metavar="LOG",
        help="access log files, globs (quoted) or .gz files; '-' reads standard input",
    )
    parser.add_argument(
        "--format",
        choices=FORMATS,
        default="auto",
        help="force a log format instead of auto-detecting each line (default: auto)",
    )
    parser.add_argument(
        "--regex",
        type=_regex_arg,
        metavar="PATTERN",
        help="custom regex with named groups client_ip, timestamp, status and optionally "
        "method, path or request, bytes, referrer, user_agent, host, forwarded_for "
        "(cannot be combined with --format)",
    )
    parser.add_argument(
        "--real-ip-field",
        metavar="HEADER",
        help="take the client IP from this forwarded header (e.g. X-Forwarded-For; right-most "
        "valid entry) instead of the connecting peer. Combined logs use the quoted field after "
        "the user agent; --regex uses the forwarded_for group",
    )
    parser.add_argument(
        "--since",
        type=_time_arg,
        metavar="TIME",
        help="only entries at or after TIME: ISO 8601 (UTC if no offset) or relative (24h, 7d)",
    )
    parser.add_argument(
        "--until",
        type=_time_arg,
        metavar="TIME",
        help="only entries before TIME: ISO 8601 (UTC if no offset) or relative (1h, 2d)",
    )


def records_from_args(
    args: argparse.Namespace, stats: ParseStats, stdin: IO[bytes] | None = None
) -> Iterator[Record]:
    """Build the record stream from options added by :func:`add_arguments`."""
    return iter_records(
        expand_inputs(args.logs),
        fmt=args.format,
        regex=args.regex,
        real_ip_field=args.real_ip_field,
        since=args.since,
        until=args.until,
        stats=stats,
        stdin=stdin,
    )
