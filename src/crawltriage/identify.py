"""Identify crawler families, verify their IPs and cluster traffic by subnet.

* :class:`Signatures` matches a User-Agent against the bundled ``data/signatures.json``.
* :class:`Verifier` decides, per (family, IP), whether the claim is ``verified-by-range``,
  ``verified-by-dns``, ``unverified`` or ``spoofed``.
* :class:`Analyzer` aggregates records by IPv4 /24 and IPv6 /48 (configurable) in a
  single streaming pass and flags heavy unknown subnets and browser-UA scraper swarms,
  both inside one subnet and spread across many (IP-rotating swarms).

Nothing here sends traffic anywhere; the only optional network use is DNS lookups in
:class:`DnsResolver`, which is off unless the caller creates one (``--verify-dns``).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import re
import socket
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Any, Callable

from crawltriage.parse import Record
from crawltriage.ranges import Address, RangeSet

CATEGORIES = (
    "ai-training",
    "ai-assistant",
    "search",
    "social-preview",
    "seo",
    "monitoring",
    "unknown-bot",
)
VERIFIED_RANGE = "verified-by-range"
VERIFIED_DNS = "verified-by-dns"
UNVERIFIED = "unverified"
SPOOFED = "spoofed"
VERIFICATIONS = (VERIFIED_RANGE, VERIFIED_DNS, UNVERIFIED, SPOOFED)

FLAG_HEAVY_UNKNOWN = "heavy unknown subnet"
FLAG_SWARM = "suspected scraper swarm"
FLAG_SPOOFED = "spoofed crawler"

_BROWSER_RE = re.compile(r"^Mozilla/5\.0 \(.*\b(?:Chrome|Firefox|Safari|Edg|OPR)/")
_ID_SEGMENT_RE = re.compile(r"^(?:\d+|[0-9a-fA-F]{7,}|[0-9a-fA-F-]{32,36})$")
_MAX_UA_CACHE = 10_000
_MAX_PATHS = 5_000  # distinct paths tracked per cluster; the rest count as "(other)"
# h_errno values meaning "no such PTR record" (HOST_NOT_FOUND, NO_DATA, and their Windows
# WSA equivalents); anything else (TRY_AGAIN, NO_RECOVERY, ...) is a lookup failure.
_HERR_NOT_FOUND = frozenset({1, 4, 11001, 11004})


# --------------------------------------------------------------------------- signatures


@dataclass(frozen=True)
class Family:
    """A crawler family from the signature file."""

    name: str
    owner: str | None
    category: str
    patterns: tuple[re.Pattern[str], ...]
    ranges: tuple[str, ...] = ()
    dns: tuple[str, ...] = ()
    url: str | None = None

    def matches(self, user_agent: str) -> bool:
        return any(p.search(user_agent) for p in self.patterns)


class Signatures:
    """Ordered crawler families; the first family whose pattern matches wins."""

    def __init__(self, families: Sequence[Family]) -> None:
        self.families = tuple(families)
        self._cache: dict[str, Family | None] = {}

    def match(self, user_agent: str | None) -> Family | None:
        if not user_agent:
            return None
        if user_agent in self._cache:
            return self._cache[user_agent]
        found = next((f for f in self.families if f.matches(user_agent)), None)
        if len(self._cache) < _MAX_UA_CACHE:
            self._cache[user_agent] = found
        return found

    def get(self, name: str) -> Family:
        return next(f for f in self.families if f.name == name)


def _str_list(entry: dict[str, Any], key: str) -> tuple[str, ...]:
    value = entry.get(key) or []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"{entry.get('name')!r}: {key!r} must be a list of strings")
    return tuple(value)


def parse_signatures(doc: Any) -> Signatures:
    """Build :class:`Signatures` from a decoded signature document, validating it."""
    if not isinstance(doc, dict) or not isinstance(doc.get("families"), list):
        raise ValueError("expected an object with a 'families' list")
    families = []
    for entry in doc["families"]:
        name = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not name:
            raise ValueError(f"family without a name: {entry!r}")
        if entry.get("category") not in CATEGORIES:
            raise ValueError(f"{name!r}: unknown category {entry.get('category')!r}")
        patterns = _str_list(entry, "patterns")
        if not patterns:
            raise ValueError(f"{name!r}: no patterns")
        families.append(
            Family(
                name=name,
                owner=entry.get("owner"),
                category=entry["category"],
                patterns=tuple(re.compile(p, re.IGNORECASE) for p in patterns),
                ranges=_str_list(entry, "ranges"),
                dns=tuple(d.lower().strip(".") for d in _str_list(entry, "dns")),
                url=entry.get("url"),
            )
        )
    return Signatures(families)


def load_signatures(path: Path | None = None) -> Signatures:
    """Load the bundled signature file, or ``path`` if given."""
    if path is None:
        res = resources.files("crawltriage").joinpath("data").joinpath("signatures.json")
        text = res.read_text("utf-8")
    else:
        text = path.read_text("utf-8")
    return parse_signatures(json.loads(text))


def is_browser_ua(user_agent: str | None) -> bool:
    """True for a typical desktop/mobile browser User-Agent."""
    return bool(user_agent and _BROWSER_RE.search(user_agent))


# --------------------------------------------------------------------------- verification

ReverseLookup = Callable[[str], Sequence[str]]
ForwardLookup = Callable[[str], Iterable[str]]


def _system_reverse(ip: str) -> list[str]:
    host, aliases, _ = socket.gethostbyaddr(ip)
    return [host, *aliases]


def _system_forward(host: str) -> list[str]:
    return [str(info[4][0]) for info in socket.getaddrinfo(host, None)]


def domain_matches(host: str, suffixes: Iterable[str]) -> bool:
    """True if ``host`` is one of ``suffixes`` or a subdomain of one (label boundary)."""
    name = host.lower().rstrip(".")
    return any(name == s or name.endswith("." + s) for s in suffixes)


class DnsResolver:
    """Forward-confirmed reverse DNS with per-lookup timeouts and an in-memory cache.

    ``reverse`` and ``forward`` default to the system resolver; tests inject stubs.
    The stdlib resolver calls have no timeout argument, so each one runs in a worker
    thread and is abandoned (counted as an error) after ``timeout`` seconds.
    """

    def __init__(
        self,
        timeout: float = 2.0,
        reverse: ReverseLookup | None = None,
        forward: ForwardLookup | None = None,
        workers: int = 4,
    ) -> None:
        self.timeout = timeout
        self._reverse = reverse or _system_reverse
        self._forward = forward or _system_forward
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
        self._ptr: dict[str, tuple[str, ...] | None] = {}
        self._addrs: dict[str, frozenset[str] | None] = {}
        self.lookups = 0
        self.errors = 0

    def close(self) -> None:
        self._pool.shutdown(wait=False)

    def __enter__(self) -> DnsResolver:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _call(self, func: Callable[[str], Iterable[str]], arg: str) -> tuple[str, ...] | None:
        """Run a lookup: names on success, () if not found, None on error/timeout."""
        self.lookups += 1
        future = self._pool.submit(lambda: tuple(func(arg)))
        try:
            return future.result(timeout=self.timeout)
        except socket.herror as exc:
            if exc.errno in _HERR_NOT_FOUND:
                return ()
            self.errors += 1
            return None
        except socket.gaierror as exc:
            if exc.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", None)):
                return ()
            self.errors += 1
            return None
        except (concurrent.futures.TimeoutError, OSError, UnicodeError):
            self.errors += 1
            return None

    def reverse(self, ip: str) -> tuple[str, ...] | None:
        if ip not in self._ptr:
            self._ptr[ip] = self._call(self._reverse, ip)
        return self._ptr[ip]

    def forward(self, host: str) -> frozenset[str] | None:
        key = host.lower().rstrip(".")
        if key not in self._addrs:
            names = self._call(self._forward, key)
            self._addrs[key] = None if names is None else frozenset(_canonical(n) for n in names)
        return self._addrs[key]

    def confirm(self, ip: str, suffixes: Iterable[str]) -> bool | None:
        """True if a PTR name under ``suffixes`` resolves back to ``ip``.

        False when DNS answered and refutes the claim (no PTR, PTR in another domain,
        or the name does not resolve back); None when a lookup failed or timed out.
        """
        names = self.reverse(ip)
        if names is None:
            return None
        candidates = [n for n in names if domain_matches(n, suffixes)]
        if not candidates:
            return False
        inconclusive = False
        wanted = _canonical(ip)
        for name in candidates:
            addrs = self.forward(name)
            if addrs is None:
                inconclusive = True
            elif wanted in addrs:
                return True
        return None if inconclusive else False


def _canonical(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip.split("%", 1)[0]))
    except ValueError:
        return ip


class Verifier:
    """Decide and cache the verification status of a (family, IP) pair.

    * In one of the family's published ranges: ``verified-by-range``.
    * Otherwise, with DNS enabled and documented domains: forward-confirmed reverse
      DNS gives ``verified-by-dns``; a refuting answer gives ``spoofed``.
    * A family with published ranges that the IP is outside of: ``spoofed`` (unless
      DNS confirmed it above).
    * Everything else, including DNS errors and timeouts: ``unverified``.
    """

    def __init__(self, ranges: RangeSet, dns: DnsResolver | None = None) -> None:
        self.ranges = ranges
        self.dns = dns
        self._cache: dict[tuple[str, str], str] = {}

    def verify(self, family: Family, ip: Address) -> str:
        key = (family.name, str(ip))
        if key not in self._cache:
            self._cache[key] = self._decide(family, ip)
        return self._cache[key]

    def _decide(self, family: Family, ip: Address) -> str:
        if family.ranges and self.ranges.contains(family.ranges, ip):
            return VERIFIED_RANGE
        if self.dns is not None and family.dns:
            confirmed = self.dns.confirm(str(ip), family.dns)
            if confirmed:
                return VERIFIED_DNS
            if confirmed is False:
                return SPOOFED
        return SPOOFED if family.ranges else UNVERIFIED


# --------------------------------------------------------------------------- clustering


@dataclass(frozen=True)
class Options:
    """Clustering prefix lengths and flagging thresholds."""

    ipv4_prefix: int = 24
    ipv6_prefix: int = 48
    top_paths: int = 5
    heavy_share: float = 0.10  # cluster share of all requests
    heavy_min_requests: int = 100
    swarm_min_ips: int = 5  # distinct browser-UA IPs in the subnet
    swarm_min_rpm: int = 30  # requests in the busiest minute
    swarm_browser_share: float = 0.8
    swarm_path_share: float = 0.5  # share of browser requests on the top path pattern
    swarm_global_min_ips: int = 20  # distinct IPs on one path pattern across all subnets

    def __post_init__(self) -> None:
        if not 0 <= self.ipv4_prefix <= 32 or not 0 <= self.ipv6_prefix <= 128:
            raise ValueError("prefix lengths must be 0-32 (IPv4) and 0-128 (IPv6)")


DEFAULT_OPTIONS = Options()


def subnet_of(ip: Address, options: Options = DEFAULT_OPTIONS) -> str:
    """The cluster key for ``ip``: its /24 (IPv4) or /48 (IPv6) network by default."""
    prefix = options.ipv4_prefix if ip.version == 4 else options.ipv6_prefix
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def path_pattern(path: str | None) -> str:
    """Collapse a path to a pattern: query dropped, ids/hashes -> ``*``, depth <= 2.

    ``/repo/commit/0a1b2c3d?x=1`` -> ``/repo/commit/*``; ``/user/42`` -> ``/user/*``.
    """
    if not path:
        return "-"
    segments = path.split("?", 1)[0].split("#", 1)[0].strip("/").split("/")
    parts = ["*" if _ID_SEGMENT_RE.match(s) else s for s in segments[:2]]
    if len(segments) > 2:
        parts.append("*")
    return "/" + "/".join(parts)


@dataclass
class Cluster:
    """Running totals for one subnet."""

    subnet: str
    requests: int = 0
    bytes: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    ips: set[str] = field(default_factory=set)
    statuses: Counter[str] = field(default_factory=Counter)  # "2xx", "3xx", ...
    minutes: Counter[int] = field(default_factory=Counter)  # epoch minute -> requests
    paths: Counter[str] = field(default_factory=Counter)
    families: Counter[str] = field(default_factory=Counter)
    verification: dict[tuple[str, str], str] = field(default_factory=dict)  # (family, ip)
    unknown_requests: int = 0  # no family, unknown-bot or spoofed
    browser_requests: int = 0
    browser_ips: set[str] = field(default_factory=set)
    browser_patterns: Counter[str] = field(default_factory=Counter)

    def add(self, record: Record, family: Family | None, status: str | None) -> None:
        self.requests += 1
        self.bytes += record.bytes
        ts = record.timestamp
        if self.first_seen is None or ts < self.first_seen:
            self.first_seen = ts
        if self.last_seen is None or ts > self.last_seen:
            self.last_seen = ts
        self.ips.add(record.client_ip)
        self.statuses[f"{record.status // 100}xx"] += 1
        self.minutes[int(ts.timestamp() // 60)] += 1
        path = (record.path or "-").split("?", 1)[0]
        self.paths[path if path in self.paths or len(self.paths) < _MAX_PATHS else "(other)"] += 1
        if family is not None:
            self.families[family.name] += 1
            if status is not None:
                self.verification[(family.name, record.client_ip)] = status
        if family is None or family.category == "unknown-bot" or status == SPOOFED:
            self.unknown_requests += 1
        if family is None and is_browser_ua(record.user_agent):
            self.browser_requests += 1
            self.browser_ips.add(record.client_ip)
            self.browser_patterns[path_pattern(record.path)] += 1

    @property
    def peak_rpm(self) -> int:
        return max(self.minutes.values(), default=0)

    def share(self, status_class: str) -> float:
        return self.statuses[status_class] / self.requests if self.requests else 0.0

    def verification_counts(self) -> dict[str, dict[str, int]]:
        """``{family: {verification: number of IPs}}``."""
        out: dict[str, dict[str, int]] = {}
        for (family, _ip), status in sorted(self.verification.items()):
            counts = out.setdefault(family, {})
            counts[status] = counts.get(status, 0) + 1
        return out

    def flags(self, total: int, options: Options) -> list[str]:
        flags = []
        if (
            self.requests >= options.heavy_min_requests
            and total
            and self.requests / total >= options.heavy_share
            and self.unknown_requests * 2 >= self.requests
        ):
            flags.append(FLAG_HEAVY_UNKNOWN)
        top_pattern = self.browser_patterns.most_common(1)
        if (
            top_pattern
            and len(self.browser_ips) >= options.swarm_min_ips
            and self.peak_rpm >= options.swarm_min_rpm
            and self.browser_requests >= options.swarm_browser_share * self.requests
            and top_pattern[0][1] >= options.swarm_path_share * self.browser_requests
        ):
            flags.append(FLAG_SWARM)
        if SPOOFED in self.verification.values():
            flags.append(FLAG_SPOOFED)
        return flags

    def to_dict(self, total: int, options: Options) -> dict[str, Any]:
        top = self.families.most_common(1)
        top_pattern = self.browser_patterns.most_common(1)
        return {
            "subnet": self.subnet,
            "label": top[0][0] if top and top[0][1] * 2 >= self.requests else "mixed/unknown",
            "flags": self.flags(total, options),
            "requests": self.requests,
            "share": round(self.requests / total, 4) if total else 0.0,
            "bytes": self.bytes,
            "ips": len(self.ips),
            "peak_rpm": self.peak_rpm,
            "status_mix": dict(sorted(self.statuses.items())),
            "share_3xx": round(self.share("3xx"), 4),
            "share_4xx": round(self.share("4xx"), 4),
            "top_paths": [[p, n] for p, n in self.paths.most_common(options.top_paths)],
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "families": dict(self.families.most_common()),
            "verification": self.verification_counts(),
            "browser_requests": self.browser_requests,
            "top_browser_pattern": top_pattern[0][0] if top_pattern else None,
        }


@dataclass
class FamilyTotals:
    """Totals for one crawler family across all subnets."""

    family: Family
    requests: int = 0
    bytes: int = 0
    subnets: set[str] = field(default_factory=set)
    verification: dict[str, str] = field(default_factory=dict)  # ip -> status
    status_requests: Counter[str] = field(default_factory=Counter)  # status -> requests

    def to_dict(self, total: int) -> dict[str, Any]:
        counts = Counter(self.verification.values())
        return {
            "family": self.family.name,
            "owner": self.family.owner,
            "category": self.family.category,
            "requests": self.requests,
            "share": round(self.requests / total, 4) if total else 0.0,
            "bytes": self.bytes,
            "ips": len(self.verification),
            "subnets": len(self.subnets),
            "verification": {v: counts[v] for v in VERIFICATIONS if counts[v]},
            "spoofed_ips": sorted(ip for ip, s in self.verification.items() if s == SPOOFED),
        }


@dataclass
class PatternTotals:
    """Browser-UA requests (no crawler family) on one path pattern, across all subnets."""

    pattern: str
    requests: int = 0
    ips: set[str] = field(default_factory=set)
    subnets: Counter[str] = field(default_factory=Counter)
    minutes: Counter[int] = field(default_factory=Counter)

    @property
    def peak_rpm(self) -> int:
        return max(self.minutes.values(), default=0)

    def is_swarm(self, options: Options) -> bool:
        return (
            len(self.ips) >= options.swarm_global_min_ips and self.peak_rpm >= options.swarm_min_rpm
        )

    def to_dict(self, total: int) -> dict[str, Any]:
        return {
            "pattern": self.pattern,
            "flags": [FLAG_SWARM],
            "requests": self.requests,
            "share": round(self.requests / total, 4) if total else 0.0,
            "ips": len(self.ips),
            "subnets": len(self.subnets),
            "peak_rpm": self.peak_rpm,
            "top_subnets": [[s, n] for s, n in self.subnets.most_common(10)],
        }


class Analyzer:
    """Single-pass aggregation of records into families and subnet clusters."""

    def __init__(
        self, signatures: Signatures, verifier: Verifier, options: Options = DEFAULT_OPTIONS
    ) -> None:
        self.signatures = signatures
        self.verifier = verifier
        self.options = options
        self.total = 0
        self.skipped = 0  # records whose client is not an IP address
        self.clusters: dict[str, Cluster] = {}
        self.families: dict[str, FamilyTotals] = {}
        self.patterns: dict[str, PatternTotals] = {}

    def add(self, record: Record) -> None:
        try:
            ip = ipaddress.ip_address(record.client_ip)
        except ValueError:
            self.skipped += 1
            return
        self.total += 1
        family = self.signatures.match(record.user_agent)
        status = self.verifier.verify(family, ip) if family is not None else None
        subnet = subnet_of(ip, self.options)
        cluster = self.clusters.get(subnet)
        if cluster is None:
            cluster = self.clusters[subnet] = Cluster(subnet)
        cluster.add(record, family, status)
        if family is not None and status is not None:
            totals = self.families.get(family.name)
            if totals is None:
                totals = self.families[family.name] = FamilyTotals(family)
            totals.requests += 1
            totals.bytes += record.bytes
            totals.subnets.add(subnet)
            totals.verification[record.client_ip] = status
            totals.status_requests[status] += 1
        elif family is None and is_browser_ua(record.user_agent):
            pattern = path_pattern(record.path)
            ptotals = self.patterns.get(pattern)
            if ptotals is None:
                ptotals = self.patterns[pattern] = PatternTotals(pattern)
            ptotals.requests += 1
            ptotals.ips.add(record.client_ip)
            ptotals.subnets[subnet] += 1
            ptotals.minutes[int(record.timestamp.timestamp() // 60)] += 1

    def add_all(self, records: Iterable[Record]) -> Analyzer:
        for record in records:
            self.add(record)
        return self

    def to_dict(self) -> dict[str, Any]:
        """The full report as JSON-ready data, busiest families and subnets first."""
        families = sorted(self.families.values(), key=lambda f: (-f.requests, f.family.name))
        clusters = sorted(self.clusters.values(), key=lambda c: (-c.requests, c.subnet))
        swarms = sorted(
            (p for p in self.patterns.values() if p.is_swarm(self.options)),
            key=lambda p: (-p.requests, p.pattern),
        )
        return {
            "total_requests": self.total,
            "skipped_non_ip": self.skipped,
            "options": {
                "ipv4_prefix": self.options.ipv4_prefix,
                "ipv6_prefix": self.options.ipv6_prefix,
            },
            "families": [f.to_dict(self.total) for f in families],
            "clusters": [c.to_dict(self.total, self.options) for c in clusters],
            "swarms": [p.to_dict(self.total) for p in swarms],
        }


# --------------------------------------------------------------------------- CLI glue


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """Analysis options shared by ``identify`` and ``report`` (on top of the parse options)."""
    parser.add_argument(
        "--verify-dns",
        action="store_true",
        help="also verify crawler IPs by reverse DNS + forward confirmation (network lookups)",
    )
    parser.add_argument(
        "--dns-timeout",
        type=float,
        default=2.0,
        metavar="SECONDS",
        help="timeout per DNS lookup with --verify-dns (default: 2)",
    )
    parser.add_argument(
        "--ipv4-prefix", type=int, default=24, metavar="N", help="IPv4 cluster size (default: 24)"
    )
    parser.add_argument(
        "--ipv6-prefix", type=int, default=48, metavar="N", help="IPv6 cluster size (default: 48)"
    )
    parser.add_argument(
        "--signatures",
        type=Path,
        metavar="FILE",
        help="use this signature JSON file instead of the bundled one",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        metavar="DIR",
        help="directory holding ranges.json from update-ranges (default: the user cache dir)",
    )
