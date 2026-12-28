# Changelog

All notable changes to this project are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/). The JSON report has its own schema version, documented in [docs/report-schema.md](docs/report-schema.md).

## [Unreleased]

## [0.1.0] - 2026-12-28

First release.

### Added

- `crawltriage parse`: streams nginx/Apache combined and common logs (with an optional vhost prefix), Caddy JSON and Traefik JSON access logs. It reads plain, `.gz`, globbed and stdin inputs, detects the format per line (or takes `--format`/`--regex`), filters with `--since`/`--until` and takes the client address from a header with `--real-ip-field`. Unparseable lines are counted, never fatal.
- `crawltriage identify`: matches User-Agents against a bundled signature file and checks each IP against the published ranges of Google, Bing, OpenAI, Apple, Perplexity, Common Crawl and Meta's AS32934. `--verify-dns` adds reverse and forward DNS checks. Each (family, IP) pair is reported as verified, spoofed or unverified. Traffic is clustered by /24 and /48, and heavy unknown subnets, spoofed crawlers and browser-UA scraper swarms are flagged.
- `crawltriage update-ranges`: downloads the officially published crawler IP range files into the user cache.
- `crawltriage report` (the default command): bot share by category, top families and subnets, spoofed UAs and swarms, each with a "what to do" hint. Output as a terminal table, JSON (versioned schema), CSV or Markdown. `--fail-on` makes it exit 1 for cron and CI.
- `crawltriage rules`: commented, ready-to-paste block rules for nginx, Caddy, Apache, nftables, ufw, fail2ban and robots.txt. Rules are selected by category, family, request thresholds and an allowlist, and crawltriage never applies them.
- README with examples, example logs and an allowlist in `examples/`, a sample report in `docs/`, and CONTRIBUTING and SECURITY guides.
- CI on Linux, macOS and Windows with Python 3.9 to 3.13, and a release workflow that tests, builds and attaches the sdist and wheel to the GitHub release for `v*` tags.

[Unreleased]: https://github.com/rootstrap/crawl-triage/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rootstrap/crawl-triage/releases/tag/v0.1.0
