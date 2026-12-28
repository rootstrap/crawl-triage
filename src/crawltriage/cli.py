"""Command-line entry point for ``crawltriage``."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from crawltriage import __version__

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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    parser.parse_args(argv)
    parser.print_help()
    return 0
