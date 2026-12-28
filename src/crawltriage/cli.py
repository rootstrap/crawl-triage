"""Command-line entry point for ``crawltriage``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence

from crawltriage import __version__, identify, parse, ranges, report, rules

DESCRIPTION = (
    "Read your web server access logs, find out which AI, social and SEO crawlers "
    "(and spoofed or swarming scrapers) are hammering your server, and get "
    "ready-to-paste block rules. Read-only: crawltriage never changes your firewall "
    "or server configuration."
)
EPILOG = (
    "With no COMMAND, 'report' is assumed: 'crawltriage access.log' is the same as "
    "'crawltriage report access.log'."
)
COMMANDS = ("report", "parse", "identify", "rules", "update-ranges")
TOP_LEVEL_FLAGS = ("-h", "--help", "--version")


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser."""
    parser = argparse.ArgumentParser(prog="crawltriage", description=DESCRIPTION, epilog=EPILOG)
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    report_cmd = commands.add_parser(
        "report",
        help="summarize bot traffic with a 'what to do' hint per row (default command)",
        description="Summarize who is hitting your server: total requests, bot share by "
        "category, top crawler families and subnets, spoofed user agents and suspected "
        "scraper swarms, each with a 'what to do' hint. Exit status: 0 ok, 1 --fail-on "
        "threshold exceeded, 2 usage or input error.",
    )
    parse.add_arguments(report_cmd)
    identify.add_arguments(report_cmd)
    report.add_arguments(report_cmd)
    parse_cmd = commands.add_parser(
        "parse",
        help="print normalized access log records as JSON lines",
        description="Parse access logs and print one normalized JSON record per line. "
        "A summary (including unparseable lines) goes to standard error.",
    )
    parse.add_arguments(parse_cmd)
    identify_cmd = commands.add_parser(
        "identify",
        help="identify crawler families, verify their IPs and cluster traffic by subnet",
        description="Identify crawler families from the User-Agent, verify each (family, IP) "
        "against published IP ranges (and optionally DNS), cluster requests by subnet and "
        "flag heavy unknown subnets, spoofed crawlers and browser-UA scraper swarms. "
        "Prints a JSON report.",
    )
    parse.add_arguments(identify_cmd)
    identify.add_arguments(identify_cmd)
    identify_cmd.add_argument(
        "--top", type=int, default=0, metavar="N", help="only show the N busiest clusters"
    )
    rules_cmd = commands.add_parser(
        "rules",
        help="generate ready-to-paste block rules (nginx, Caddy, Apache, nftables, ufw, ...)",
        description="Generate commented block rules for nginx, Caddy, Apache, nftables, ufw, "
        "fail2ban and robots.txt from the analysis. Verified search engines are never "
        "blocked unless you select them explicitly. crawltriage never applies the rules: "
        "review them, then paste them into your configuration yourself.",
    )
    parse.add_arguments(rules_cmd)
    identify.add_arguments(rules_cmd)
    rules.add_arguments(rules_cmd)
    update_cmd = commands.add_parser(
        "update-ranges",
        help="refresh published crawler IP ranges from the official URLs",
        description="Download the crawler IP range JSON files their owners publish into "
        "the user cache dir, where identify picks them up instead of the bundled snapshot.",
    )
    ranges.add_arguments(update_cmd)
    return parser


def run_parse(args: argparse.Namespace) -> int:
    """Stream records as JSON lines to stdout and a summary to stderr."""
    stats = parse.ParseStats()
    try:
        for record in parse.records_from_args(args, stats):
            sys.stdout.write(json.dumps(record.to_dict()) + "\n")
    except parse.InputError as exc:
        print(f"crawltriage: error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:  # e.g. piped into `head`
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())  # avoid a second error when Python flushes
        return 0
    print(f"crawltriage: {stats.summary()}", file=sys.stderr)
    for example in stats.examples:
        print(f"  unparseable: {example}", file=sys.stderr)
    return 0


def analyze(args: argparse.Namespace) -> identify.Analyzer | None:
    """Run the identify analysis for ``args``; print errors and return None on failure.

    The parse summary (and DNS counters) go to standard error.
    """
    stats = parse.ParseStats()
    try:
        options = identify.Options(ipv4_prefix=args.ipv4_prefix, ipv6_prefix=args.ipv6_prefix)
        signatures = identify.load_signatures(args.signatures)
    except (OSError, ValueError) as exc:
        print(f"crawltriage: error: {exc}", file=sys.stderr)
        return None
    resolver = identify.DnsResolver(timeout=args.dns_timeout) if args.verify_dns else None
    verifier = identify.Verifier(ranges.load_ranges(args.cache_dir), resolver)
    analyzer = identify.Analyzer(signatures, verifier, options)
    try:
        analyzer.add_all(parse.records_from_args(args, stats))
    except parse.InputError as exc:
        print(f"crawltriage: error: {exc}", file=sys.stderr)
        return None
    finally:
        if resolver is not None:
            resolver.close()
    print(f"crawltriage: {stats.summary()}", file=sys.stderr)
    if resolver is not None:
        print(
            f"crawltriage: {resolver.lookups} DNS lookups, {resolver.errors} failed or timed out",
            file=sys.stderr,
        )
    return analyzer


def run_identify(args: argparse.Namespace) -> int:
    """Print the identification and clustering report as JSON."""
    analyzer = analyze(args)
    if analyzer is None:
        return 2
    data = analyzer.to_dict()
    if args.top > 0:
        data["clusters"] = data["clusters"][: args.top]
    print(json.dumps(data, indent=2))
    return 0


def run_report(args: argparse.Namespace) -> int:
    """Print the report; exit 1 if the --fail-on threshold is exceeded."""
    analyzer = analyze(args)
    if analyzer is None:
        return 2
    doc = report.build_report(analyzer, report.filters_from_args(args))
    sys.stdout.write(report.render(doc, args.output))
    fail_on = doc["fail_on"]
    if fail_on is not None and fail_on["exceeded"]:
        print(
            f"crawltriage: {doc['selected_share']:.1%} of requests exceed "
            f"--fail-on {fail_on['threshold']:.1%}",
            file=sys.stderr,
        )
        return 1
    return 0


def run_rules(args: argparse.Namespace) -> int:
    """Print the rules for each target, or write one file per target to --out-dir."""
    try:
        selection = rules.selection_from_args(args)
    except rules.AllowlistError as exc:
        print(f"crawltriage: error: {exc}", file=sys.stderr)
        return 2
    analyzer = analyze(args)
    if analyzer is None:
        return 2
    known = {f.name for f in analyzer.signatures.families}
    unknown = [name for name in selection.families if name not in known]
    if unknown:
        print(
            f"crawltriage: error: unknown --block-family {', '.join(unknown)} "
            "(family names are case-sensitive, see the report)",
            file=sys.stderr,
        )
        return 2
    plan = rules.build_plan(analyzer, selection)
    try:
        texts = {t: rules.render(plan, t) for t in dict.fromkeys(args.target or rules.TARGETS)}
    except ValueError as exc:
        print(f"crawltriage: error: {exc}", file=sys.stderr)
        return 2
    if args.out_dir is None:
        sys.stdout.write("\n".join(texts.values()))
        return 0
    try:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        for target, text in texts.items():
            path = args.out_dir / rules.FILENAMES[target]
            with path.open("w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            print(f"wrote {path}", file=sys.stderr)
    except OSError as exc:
        print(f"crawltriage: error: {exc}", file=sys.stderr)
        return 2
    return 0


def with_default_command(argv: Sequence[str]) -> list[str]:
    """Insert ``report`` when no command is given but log arguments are."""
    args = list(argv)
    if not args or args[0] in COMMANDS or args[0] in TOP_LEVEL_FLAGS:
        return args
    if any(a == "-" or not a.startswith("-") for a in args):
        return ["report", *args]
    return args


def run_update_ranges(args: argparse.Namespace) -> int:
    """Refresh downloadable range sources into the cache dir."""
    cache_dir = args.cache_dir or ranges.default_cache_dir()
    try:
        updated, failed = ranges.update_ranges(cache_dir, only=args.sources)
    except (OSError, ranges.RangeDataError) as exc:
        print(f"crawltriage: error: {exc}", file=sys.stderr)
        return 2
    if updated:
        print(f"wrote {cache_dir / ranges.CACHE_FILE}")
    return 1 if failed else 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(with_default_command(sys.argv[1:] if argv is None else argv))
    uses_logs = args.command in ("parse", "identify", "report", "rules")
    if uses_logs and args.regex is not None and args.format != "auto":
        parser.error("--regex cannot be combined with --format")
    if args.command == "report":
        return run_report(args)
    if args.command == "parse":
        return run_parse(args)
    if args.command == "identify":
        return run_identify(args)
    if args.command == "rules":
        return run_rules(args)
    if args.command == "update-ranges":
        return run_update_ranges(args)
    parser.print_help()
    return 0
