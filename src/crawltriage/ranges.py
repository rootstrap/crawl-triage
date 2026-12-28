"""Published crawler IP ranges: bundled snapshots, a user cache and ``update-ranges``.

The bundled ``data/ranges.json`` maps a source name (``googlebot``, ``openai-gptbot``,
``meta-as32934``, ...) to the official URL it came from and its prefixes. Running
``crawltriage update-ranges`` downloads the sources that have a URL into a cache file
that takes precedence over the bundled snapshot. Sources without a URL (Meta's AS32934
prefixes, which Meta does not publish as JSON) are only ever shipped as data.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import tempfile
import urllib.request
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, Callable, Union

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
Address = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

CACHE_ENV = "CRAWLTRIAGE_CACHE_DIR"
CACHE_FILE = "ranges.json"
USER_AGENT = "crawltriage-update-ranges (+https://github.com/rootstrap/crawl-triage)"
FETCH_TIMEOUT = 20.0
MAX_DOWNLOAD = 5 * 1024 * 1024


class RangeDataError(Exception):
    """A range file or download could not be read or validated."""


@dataclass(frozen=True)
class RangeSource:
    """One published list of prefixes."""

    name: str
    url: str | None
    updated: str | None
    networks: tuple[Network, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "updated": self.updated,
            "prefixes": [str(n) for n in self.networks],
        }


@dataclass
class RangeSet:
    """All known sources, with membership checks by source name."""

    sources: dict[str, RangeSource] = field(default_factory=dict)

    def contains(self, names: Iterable[str], ip: Address) -> bool:
        """True if ``ip`` is inside any prefix of the named sources."""
        for name in names:
            source = self.sources.get(name)
            if source and any(ip in net for net in source.networks if net.version == ip.version):
                return True
        return False


def default_cache_dir() -> Path:
    """Per-user cache dir: ``$CRAWLTRIAGE_CACHE_DIR`` or the platform's usual location."""
    override = os.environ.get(CACHE_ENV)
    if override:
        return Path(override)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "crawltriage"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "crawltriage"
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "crawltriage"


def parse_prefixes(data: Any) -> tuple[Network, ...]:
    """Validate a ``{"prefixes": [{"ipv4Prefix": ...} | {"ipv6Prefix": ...} | "cidr"]}`` doc.

    This is the format Google, Bing, OpenAI, Apple, Perplexity and Common Crawl publish.
    """
    if not isinstance(data, dict) or not isinstance(data.get("prefixes"), list):
        raise RangeDataError("expected an object with a 'prefixes' list")
    networks: list[Network] = []
    for item in data["prefixes"]:
        value = item.get("ipv4Prefix") or item.get("ipv6Prefix") if isinstance(item, dict) else item
        if not isinstance(value, str):
            raise RangeDataError(f"invalid prefix entry: {item!r}")
        try:
            networks.append(ipaddress.ip_network(value.strip(), strict=False))
        except ValueError as exc:
            raise RangeDataError(f"invalid prefix {value!r}") from exc
    if not networks:
        raise RangeDataError("no prefixes")
    return tuple(networks)


def _sources_from_doc(doc: Any) -> dict[str, RangeSource]:
    if not isinstance(doc, dict) or not isinstance(doc.get("sources"), dict):
        raise RangeDataError("expected an object with a 'sources' mapping")
    sources = {}
    for name, entry in doc["sources"].items():
        if not isinstance(entry, dict):
            raise RangeDataError(f"source {name!r}: expected an object")
        try:
            networks = parse_prefixes(entry)
        except RangeDataError as exc:
            raise RangeDataError(f"source {name!r}: {exc}") from exc
        sources[name] = RangeSource(name, entry.get("url"), entry.get("updated"), networks)
    return sources


def bundled_sources() -> dict[str, RangeSource]:
    """The range snapshot shipped inside the package."""
    text = (
        resources.files("crawltriage").joinpath("data").joinpath("ranges.json").read_text("utf-8")
    )
    return _sources_from_doc(json.loads(text))


def load_ranges(cache_dir: Path | None = None) -> RangeSet:
    """Bundled ranges, overridden per source by a valid cache file if one exists."""
    sources = bundled_sources()
    path = (cache_dir if cache_dir is not None else default_cache_dir()) / CACHE_FILE
    if path.is_file():
        try:
            cached = _sources_from_doc(json.loads(path.read_text("utf-8")))
        except (OSError, ValueError, RangeDataError) as exc:
            print(f"crawltriage: warning: ignoring {path}: {exc}", file=sys.stderr)
        else:
            sources.update(cached)
    return RangeSet(sources)


# --------------------------------------------------------------------------- update

Fetcher = Callable[[str], bytes]


def fetch_url(url: str) -> bytes:
    """Download ``url`` (HTTPS only) with a timeout and a size cap."""
    if not url.startswith("https://"):
        raise RangeDataError(f"refusing non-HTTPS URL {url!r}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT) as response:
        body: bytes = response.read(MAX_DOWNLOAD + 1)
    if len(body) > MAX_DOWNLOAD:
        raise RangeDataError(f"{url} is larger than {MAX_DOWNLOAD} bytes")
    return body


def update_ranges(
    cache_dir: Path,
    *,
    only: Iterable[str] | None = None,
    fetch: Fetcher | None = None,
    log: Callable[[str], None] = print,
) -> tuple[list[str], list[str]]:
    """Refresh downloadable sources into ``cache_dir/ranges.json``.

    Each source is validated before it is kept; a failed download leaves the previous
    data for that source in place. Returns ``(updated, failed)`` source names.
    """
    fetch = fetch or fetch_url
    bundled = bundled_sources()
    wanted = set(only) if only else None
    if wanted:
        unknown = wanted - bundled.keys()
        if unknown:
            raise RangeDataError(f"unknown source(s): {', '.join(sorted(unknown))}")
    path = cache_dir / CACHE_FILE
    existing: Mapping[str, RangeSource] = {}
    if path.is_file():
        try:
            existing = _sources_from_doc(json.loads(path.read_text("utf-8")))
        except (OSError, ValueError, RangeDataError):
            existing = {}
    result = dict(existing)
    updated: list[str] = []
    failed: list[str] = []
    for name, source in bundled.items():
        if source.url is None or (wanted is not None and name not in wanted):
            continue
        try:
            doc = json.loads(fetch(source.url).decode("utf-8"))
            networks = parse_prefixes(doc)
        except Exception as exc:  # network, decoding and validation errors alike
            failed.append(name)
            log(f"{name}: FAILED ({exc})")
            continue
        stamp = doc.get("creationTime") if isinstance(doc.get("creationTime"), str) else None
        result[name] = RangeSource(name, source.url, stamp, networks)
        updated.append(name)
        log(f"{name}: {len(networks)} prefixes from {source.url}")
    if updated:
        _write_atomic(path, {"version": 1, "sources": {n: s.to_dict() for n, s in result.items()}})
    return updated, failed


def _write_atomic(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".ranges-", suffix=".json", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=1)
            fh.write("\n")
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """Options for ``crawltriage update-ranges``."""
    parser.add_argument(
        "sources",
        nargs="*",
        metavar="SOURCE",
        help="only refresh these sources (default: every source with an official URL)",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        metavar="DIR",
        help=f"where to write {CACHE_FILE} (default: ${CACHE_ENV} or the user cache dir)",
    )
