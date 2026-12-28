"""Command-line entry point for ``crawltriage``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence

from crawltriage import __version__, identify, parse, ranges

DESCRIPTION = (
    "Read your web server access logs, find out which AI, social and SEO crawlers "
    "(and spoofed or swarming scrapers) are hammering your server, and get "
    "ready-to-paste block rules. Read-only: crawltriage never changes your firewall "
    "or server configuration."
)


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser."""
    parser = argparse.ArgumentParser(prog="crawltriage", description=DESCRIPTION)
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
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


def run_identify(args: argparse.Namespace) -> int:
    """Print the identification and clustering report as JSON."""
    stats = parse.ParseStats()
    try:
        options = identify.Options(ipv4_prefix=args.ipv4_prefix, ipv6_prefix=args.ipv6_prefix)
        signatures = identify.load_signatures(args.signatures)
    except (OSError, ValueError) as exc:
        print(f"crawltriage: error: {exc}", file=sys.stderr)
        return 2
    resolver = identify.DnsResolver(timeout=args.dns_timeout) if args.verify_dns else None
    verifier = identify.Verifier(ranges.load_ranges(args.cache_dir), resolver)
    analyzer = identify.Analyzer(signatures, verifier, options)
    try:
        analyzer.add_all(parse.records_from_args(args, stats))
    except parse.InputError as exc:
        print(f"crawltriage: error: {exc}", file=sys.stderr)
        return 2
    finally:
        if resolver is not None:
            resolver.close()
    report = analyzer.to_dict()
    if args.top > 0:
        report["clusters"] = report["clusters"][: args.top]
    print(json.dumps(report, indent=2))
    print(f"crawltriage: {stats.summary()}", file=sys.stderr)
    if resolver is not None:
        print(
            f"crawltriage: {resolver.lookups} DNS lookups, {resolver.errors} failed or timed out",
            file=sys.stderr,
        )
    return 0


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
    args = parser.parse_args(argv)
    if args.command == "parse":
        if args.regex is not None and args.format != "auto":
            parser.error("--regex cannot be combined with --format")
        return run_parse(args)
    if args.command == "identify":
        if args.regex is not None and args.format != "auto":
            parser.error("--regex cannot be combined with --format")
        return run_identify(args)
    if args.command == "update-ranges":
        return run_update_ranges(args)
    parser.print_help()
    return 0
