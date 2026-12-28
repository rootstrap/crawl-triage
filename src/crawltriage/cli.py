"""Command-line entry point for ``crawltriage``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence

from crawltriage import __version__, parse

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


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "parse":
        if args.regex is not None and args.format != "auto":
            parser.error("--regex cannot be combined with --format")
        return run_parse(args)
    parser.print_help()
    return 0
