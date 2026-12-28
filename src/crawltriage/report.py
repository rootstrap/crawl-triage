"""Turn an :class:`~crawltriage.identify.Analyzer` into a report and render it.

:func:`build_report` produces the stable JSON document described in
``docs/report-schema.md``; :func:`render` formats it as a terminal table, JSON, CSV
or Markdown. Display filters (``top``, ``min_requests``, ``categories``) only choose
which rows are listed; the totals and category shares always cover every request.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from crawltriage.identify import (
    CATEGORIES,
    FLAG_HEAVY_UNKNOWN,
    FLAG_SPOOFED,
    FLAG_SWARM,
    SPOOFED,
    UNVERIFIED,
    VERIFIED_DNS,
    VERIFIED_RANGE,
    Analyzer,
)

SCHEMA_VERSION = 1
SPOOFED_CATEGORY = "spoofed"
SWARM_CATEGORY = "swarm"
REPORT_CATEGORIES = (*CATEGORIES, SPOOFED_CATEGORY, SWARM_CATEGORY)
OUTPUTS = ("table", "json", "csv", "markdown")
CSV_COLUMNS = (
    "section",
    "name",
    "category",
    "requests",
    "share",
    "ips",
    "subnets",
    "flags",
    "detail",
    "hint",
)
_GENTLE = ("search", "social-preview", "monitoring")  # rate-limit rather than block
_NUMERIC = frozenset({"REQUESTS", "SHARE", "IPS", "SUBNETS", "PEAK/MIN"})
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

FAMILY_HINTS = {
    "ai-training": "Block by User-Agent in your web server and disallow it in robots.txt.",
    "ai-assistant": "Fetches pages for user prompts; block by User-Agent if unwanted.",
    "search": "Search engine; keep it to stay findable, or slow it in its webmaster tools.",
    "social-preview": "Link previews; usually harmless, rate-limit it if bursts hurt.",
    "seo": "SEO crawler; safe to block by User-Agent or disallow in robots.txt.",
    "monitoring": "Monitoring bot; keep it if it is yours, otherwise block by User-Agent.",
    "unknown-bot": "Generic bot User-Agent; block or rate-limit it by User-Agent.",
}


@dataclass(frozen=True)
class Filters:
    """Which rows to list, and the optional ``--fail-on`` threshold (a 0-1 share)."""

    top: int = 10  # rows per section; 0 = all
    min_requests: int = 1
    categories: tuple[str, ...] = ()  # empty = every category
    fail_on: float | None = None


# --------------------------------------------------------------------------- hints


def family_hint(category: str, spoofed_ips: int = 0) -> str:
    """What to do about a crawler family (genuine traffic), plus spoofers of its UA."""
    hint = FAMILY_HINTS.get(category, FAMILY_HINTS["unknown-bot"])
    if spoofed_ips:
        hint += f" {spoofed_ips} spoofed IP(s) fake this UA: block those IPs (see spoofed)."
    return hint


def subnet_hint(flags: Sequence[str], label: str, label_category: str | None) -> str:
    """What to do about one subnet, from its flags and dominant family."""
    if FLAG_SPOOFED in flags:
        return "Spoofed crawler UA from here: block the spoofed IPs, or the subnet if it persists."
    if FLAG_SWARM in flags:
        return "Browser-UA scraper swarm: block or rate-limit this subnet."
    if FLAG_HEAVY_UNKNOWN in flags:
        return "Heavy unidentified traffic: check the top paths, then rate-limit or block it."
    if label_category in _GENTLE:
        return f"Mostly {label}; prefer rate limits over blocking."
    if label_category is not None:
        return f"Mostly {label}: block by User-Agent, or drop this subnet at the firewall."
    return "Mixed traffic; review the top paths before blocking."


def spoofed_hint(family: str) -> str:
    return f"Not really {family}: block these IPs; the genuine crawler is unaffected."


def swarm_hint(kind: str, pattern: str | None, subnets: int) -> str:
    if kind == "pattern":
        return (
            f"IPs rotate across {subnets} subnets: rate-limit or challenge {pattern} "
            "instead of blocking IPs."
        )
    return f"Block or rate-limit this subnet; {pattern} is the main target."


# --------------------------------------------------------------------------- building


def _share(part: int, total: int) -> float:
    return round(part / total, 4) if total else 0.0


def _keep(rows: list[dict[str, Any]], filters: Filters) -> list[dict[str, Any]]:
    rows = [r for r in rows if r["requests"] >= filters.min_requests]
    return rows[: filters.top] if filters.top > 0 else rows


def build_report(analyzer: Analyzer, filters: Filters | None = None) -> dict[str, Any]:
    """The report document (see ``docs/report-schema.md``)."""
    filters = filters or Filters()
    total = analyzer.total
    options = analyzer.options
    selected = set(filters.categories or REPORT_CATEGORIES)
    categories_of = {f.name: f.category for f in analyzer.signatures.families}

    # Requests per category; spoofed requests are not the family they claim to be.
    per_category: Counter[str] = Counter()
    for totals in analyzer.families.values():
        spoofed = totals.status_requests[SPOOFED]
        per_category[totals.family.category] += totals.requests - spoofed
        per_category[SPOOFED_CATEGORY] += spoofed

    # Browser-UA swarm requests: cross-subnet patterns, plus swarm-flagged subnets'
    # browser requests not already counted in one of those patterns.
    patterns = sorted(
        (p for p in analyzer.patterns.values() if p.is_swarm(options)),
        key=lambda p: (-p.requests, p.pattern),
    )
    clusters = sorted(analyzer.clusters.values(), key=lambda c: (-c.requests, c.subnet))
    swarm_rows: list[dict[str, Any]] = []
    for p in patterns:
        per_category[SWARM_CATEGORY] += p.requests
        swarm_rows.append(
            {
                "kind": "pattern",
                "key": p.pattern,
                "pattern": p.pattern,
                "requests": p.requests,
                "share": _share(p.requests, total),
                "ips": len(p.ips),
                "subnets": len(p.subnets),
                "peak_rpm": p.peak_rpm,
                "hint": swarm_hint("pattern", p.pattern, len(p.subnets)),
            }
        )

    subnet_rows: list[dict[str, Any]] = []
    for cluster in clusters:
        data = cluster.to_dict(total, options)
        flags: list[str] = data["flags"]
        if FLAG_SWARM in flags:
            covered = sum(p.subnets[cluster.subnet] for p in patterns)
            per_category[SWARM_CATEGORY] += cluster.browser_requests - covered
            pattern = data["top_browser_pattern"]
            swarm_rows.append(
                {
                    "kind": "subnet",
                    "key": cluster.subnet,
                    "pattern": pattern,
                    "requests": cluster.browser_requests,
                    "share": _share(cluster.browser_requests, total),
                    "ips": len(cluster.browser_ips),
                    "subnets": 1,
                    "peak_rpm": cluster.peak_rpm,
                    "hint": swarm_hint("subnet", pattern, 1),
                }
            )
        cats = {categories_of.get(name, "unknown-bot") for name in cluster.families}
        if FLAG_SPOOFED in flags:
            cats.add(SPOOFED_CATEGORY)
        if FLAG_SWARM in flags:
            cats.add(SWARM_CATEGORY)
        if FLAG_HEAVY_UNKNOWN in flags:
            cats.add("unknown-bot")
        if not cats & selected:
            continue  # human-only traffic, or filtered out
        label = data["label"]
        subnet_rows.append(
            {
                "subnet": cluster.subnet,
                "label": label,
                "categories": sorted(cats),
                "flags": flags,
                "requests": cluster.requests,
                "share": data["share"],
                "ips": data["ips"],
                "peak_rpm": data["peak_rpm"],
                "share_3xx": data["share_3xx"],
                "share_4xx": data["share_4xx"],
                "families": data["families"],
                "top_paths": data["top_paths"],
                "first_seen": data["first_seen"],
                "last_seen": data["last_seen"],
                "hint": subnet_hint(flags, label, categories_of.get(label)),
            }
        )

    family_rows: list[dict[str, Any]] = []
    spoofed_rows: list[dict[str, Any]] = []
    for totals in sorted(analyzer.families.values(), key=lambda f: (-f.requests, f.family.name)):
        fam = totals.family
        spoofed_ips = sorted(ip for ip, s in totals.verification.items() if s == SPOOFED)
        counts = Counter(totals.verification.values())
        if fam.category in selected or (spoofed_ips and SPOOFED_CATEGORY in selected):
            family_rows.append(
                {
                    "family": fam.name,
                    "owner": fam.owner,
                    "category": fam.category,
                    "requests": totals.requests,
                    "share": _share(totals.requests, total),
                    "ips": len(totals.verification),
                    "subnets": len(totals.subnets),
                    "verification": {
                        v: counts[v]
                        for v in (VERIFIED_RANGE, VERIFIED_DNS, UNVERIFIED, SPOOFED)
                        if counts[v]
                    },
                    "spoofed_requests": totals.status_requests[SPOOFED],
                    "hint": family_hint(fam.category, len(spoofed_ips)),
                }
            )
        if spoofed_ips and SPOOFED_CATEGORY in selected:
            requests = totals.status_requests[SPOOFED]
            spoofed_rows.append(
                {
                    "family": fam.name,
                    "owner": fam.owner,
                    "category": fam.category,
                    "requests": requests,
                    "share": _share(requests, total),
                    "ips": spoofed_ips,
                    "hint": spoofed_hint(fam.name),
                }
            )
    spoofed_rows.sort(key=lambda r: (-r["requests"], r["family"]))
    swarm_rows.sort(key=lambda r: (-r["requests"], r["kind"], r["key"]))
    if SWARM_CATEGORY not in selected:
        swarm_rows = []

    bot_requests = sum(per_category.values())
    selected_requests = sum(per_category[c] for c in selected)
    fail_on = None
    if filters.fail_on is not None:
        exceeded = bool(total) and selected_requests / total > filters.fail_on
        fail_on = {"threshold": filters.fail_on, "exceeded": exceeded}
    return {
        "schema_version": SCHEMA_VERSION,
        "total_requests": total,
        "skipped_non_ip": analyzer.skipped,
        "bot_requests": bot_requests,
        "bot_share": _share(bot_requests, total),
        "selected_requests": selected_requests,
        "selected_share": _share(selected_requests, total),
        "filters": {
            "top": filters.top,
            "min_requests": filters.min_requests,
            "categories": [c for c in REPORT_CATEGORIES if c in filters.categories],
        },
        "options": {"ipv4_prefix": options.ipv4_prefix, "ipv6_prefix": options.ipv6_prefix},
        "fail_on": fail_on,
        "categories": [
            {"category": c, "requests": per_category[c], "share": _share(per_category[c], total)}
            for c in REPORT_CATEGORIES
        ],
        "families": _keep(family_rows, filters),
        "subnets": _keep(subnet_rows, filters),
        "spoofed": _keep(spoofed_rows, filters),
        "swarms": _keep(swarm_rows, filters),
    }


# --------------------------------------------------------------------------- rendering


def _clean(value: object) -> str:
    """Printable single-line text (log-derived strings may hold control characters)."""
    return _CONTROL_RE.sub("?", "" if value is None else str(value))


def _pct(share: float) -> str:
    return f"{share * 100:.1f}%"


def _verification_text(counts: dict[str, int]) -> str:
    verified = counts.get(VERIFIED_RANGE, 0) + counts.get(VERIFIED_DNS, 0)
    parts = [("verified", verified), ("unverified", counts.get(UNVERIFIED, 0))]
    parts.append(("spoofed", counts.get(SPOOFED, 0)))
    return ", ".join(f"{name} {n}" for name, n in parts if n) or "-"


def _headline(report: dict[str, Any]) -> str:
    total = report["total_requests"]
    text = f"{total} requests, {report['bot_requests']} ({_pct(report['bot_share'])}) from bots"
    if report["filters"]["categories"]:
        cats = ", ".join(report["filters"]["categories"])
        text += f"; {report['selected_requests']} ({_pct(report['selected_share'])}) in {cats}"
    return text


def _fail_text(report: dict[str, Any]) -> str | None:
    fail_on = report["fail_on"]
    if fail_on is None:
        return None
    verdict = "EXCEEDED" if fail_on["exceeded"] else "ok"
    return f"--fail-on {_pct(fail_on['threshold'])}: {verdict}"


def _sections(report: dict[str, Any]) -> list[tuple[str, list[str], list[list[str]]]]:
    """(title, header, rows) for the human-readable formats."""
    cats = [
        [c["category"], str(c["requests"]), _pct(c["share"])]
        for c in report["categories"]
        if c["requests"]
    ]
    families = [
        [
            f["family"],
            f["category"],
            str(f["requests"]),
            _pct(f["share"]),
            str(f["ips"]),
            _verification_text(f["verification"]),
            f["hint"],
        ]
        for f in report["families"]
    ]
    subnets = [
        [
            s["subnet"],
            s["label"],
            str(s["requests"]),
            _pct(s["share"]),
            str(s["ips"]),
            str(s["peak_rpm"]),
            ", ".join(s["flags"]) or "-",
            s["hint"],
        ]
        for s in report["subnets"]
    ]
    spoofed = [
        [s["family"], str(s["requests"]), " ".join(s["ips"]), s["hint"]] for s in report["spoofed"]
    ]
    swarms = [
        [
            s["key"] if s["kind"] == "subnet" else "(many)",
            s["pattern"] or "-",
            str(s["requests"]),
            str(s["ips"]),
            str(s["subnets"]),
            str(s["peak_rpm"]),
            s["hint"],
        ]
        for s in report["swarms"]
    ]
    return [
        ("Bot share by category", ["CATEGORY", "REQUESTS", "SHARE"], cats),
        (
            "Top crawler families",
            ["FAMILY", "CATEGORY", "REQUESTS", "SHARE", "IPS", "VERIFICATION", "WHAT TO DO"],
            families,
        ),
        (
            "Top offending subnets",
            ["SUBNET", "LABEL", "REQUESTS", "SHARE", "IPS", "PEAK/MIN", "FLAGS", "WHAT TO DO"],
            subnets,
        ),
        ("Spoofed user agents", ["CLAIMS", "REQUESTS", "SPOOFED IPS", "WHAT TO DO"], spoofed),
        (
            "Suspected scraper swarms",
            ["SUBNET", "PATH PATTERN", "REQUESTS", "IPS", "SUBNETS", "PEAK/MIN", "WHAT TO DO"],
            swarms,
        ),
    ]


def render_table(report: dict[str, Any]) -> str:
    lines = [f"crawltriage report: {_headline(report)}"]
    fail = _fail_text(report)
    if fail:
        lines.append(fail)
    for title, header, rows in _sections(report):
        lines += ["", title]
        if not rows:
            lines.append("  (none)")
            continue
        cells = [header, *[[_clean(c) for c in row] for row in rows]]
        widths = [max(len(row[i]) for row in cells) for i in range(len(header) - 1)]
        for row in cells:
            padded = [
                c.rjust(w) if h in _NUMERIC else c.ljust(w) for c, w, h in zip(row, widths, header)
            ]
            lines.append(("  " + "  ".join([*padded, row[-1]])).rstrip())
    return "\n".join(lines) + "\n"


def _md_cell(value: str) -> str:
    return _clean(value).replace("\\", "\\\\").replace("|", "\\|") or " "


def render_markdown(report: dict[str, Any]) -> str:
    lines = ["# crawltriage report", "", f"{_headline(report)}."]
    fail = _fail_text(report)
    if fail:
        lines += ["", f"`{fail}`"]
    for title, header, rows in _sections(report):
        lines += ["", f"## {title}", ""]
        if not rows:
            lines.append("None.")
            continue
        lines.append("| " + " | ".join(header) + " |")
        lines.append("|" + "|".join("---" for _ in header) + "|")
        lines += ["| " + " | ".join(_md_cell(c) for c in row) + " |" for row in rows]
    return "\n".join(lines) + "\n"


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2) + "\n"


def _csv_rows(report: dict[str, Any]) -> Iterable[list[object]]:
    yield [
        "summary",
        "total_requests",
        "",
        report["total_requests"],
        1.0 if report["total_requests"] else 0.0,
    ]
    yield ["summary", "bot_requests", "", report["bot_requests"], report["bot_share"]]
    yield [
        "summary",
        "selected_requests",
        ";".join(report["filters"]["categories"]),
        report["selected_requests"],
        report["selected_share"],
    ]
    if report["fail_on"] is not None:
        verdict = "exceeded" if report["fail_on"]["exceeded"] else "ok"
        yield ["summary", "fail_on", "", "", report["fail_on"]["threshold"], "", "", "", verdict]
    for c in report["categories"]:
        yield ["category", c["category"], c["category"], c["requests"], c["share"]]
    for f in report["families"]:
        detail = _verification_text(f["verification"])
        yield [
            "family",
            f["family"],
            f["category"],
            f["requests"],
            f["share"],
            f["ips"],
            f["subnets"],
            "",
            detail,
            f["hint"],
        ]
    for s in report["subnets"]:
        yield [
            "subnet",
            s["subnet"],
            ";".join(s["categories"]),
            s["requests"],
            s["share"],
            s["ips"],
            1,
            ";".join(s["flags"]),
            s["label"],
            s["hint"],
        ]
    for s in report["spoofed"]:
        yield [
            "spoofed",
            s["family"],
            s["category"],
            s["requests"],
            s["share"],
            len(s["ips"]),
            "",
            FLAG_SPOOFED,
            " ".join(s["ips"]),
            s["hint"],
        ]
    for s in report["swarms"]:
        yield [
            "swarm",
            s["key"],
            SWARM_CATEGORY,
            s["requests"],
            s["share"],
            s["ips"],
            s["subnets"],
            FLAG_SWARM,
            s["pattern"] or "",
            s["hint"],
        ]


def render_csv(report: dict[str, Any]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for row in _csv_rows(report):
        cells = [_clean(c) for c in row]
        writer.writerow(cells + [""] * (len(CSV_COLUMNS) - len(cells)))
    return out.getvalue()


RENDERERS = {
    "table": render_table,
    "json": render_json,
    "csv": render_csv,
    "markdown": render_markdown,
}


def render(report: dict[str, Any], output: str = "table") -> str:
    return RENDERERS[output](report)


# --------------------------------------------------------------------------- CLI glue


def parse_share(value: str) -> float:
    """``--fail-on`` value: a fraction (``0.5``) or a percentage (``50%``), 0-100%."""
    text = value.strip()
    try:
        share = float(text[:-1]) / 100 if text.endswith("%") else float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a share: {value!r} (use 0.5 or 50%)") from None
    if not 0 <= share <= 1:
        raise argparse.ArgumentTypeError(f"share must be between 0 and 1 (0-100%): {value!r}")
    return share


def _non_negative(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        number = -1
    if number < 0:
        raise argparse.ArgumentTypeError(f"expected a non-negative integer: {value!r}")
    return number


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """Options for ``crawltriage report`` (on top of the parse and analysis options)."""
    parser.add_argument(
        "-o",
        "--output",
        choices=OUTPUTS,
        default="table",
        help="output format (default: table)",
    )
    parser.add_argument(
        "--top",
        type=_non_negative,
        default=10,
        metavar="N",
        help="rows per section (default: 10; 0 = all)",
    )
    parser.add_argument(
        "--min-requests",
        type=_non_negative,
        default=1,
        metavar="N",
        help="hide rows with fewer than N requests (default: 1)",
    )
    parser.add_argument(
        "--category",
        action="append",
        choices=REPORT_CATEGORIES,
        default=[],
        help="only list this category (repeatable); also what --fail-on measures",
    )
    parser.add_argument(
        "--fail-on",
        type=parse_share,
        metavar="SHARE",
        help="exit with status 1 if bots (or the --category selection) exceed SHARE of all "
        "requests, e.g. 0.5 or 50%%",
    )


def filters_from_args(args: argparse.Namespace) -> Filters:
    return Filters(
        top=args.top,
        min_requests=args.min_requests,
        categories=tuple(args.category),
        fail_on=args.fail_on,
    )
