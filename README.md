# crawl-triage

Created using [Rootshift](https://rootshift.ai), by [Rootstrap](https://www.rootstrap.com).

Read your web server access logs, find out which AI, social and SEO crawlers (and spoofed or swarming scrapers) are hammering your small self-hosted server, and get ready-to-paste block rules for nginx, Caddy, Apache, nftables, ufw and fail2ban.

Work in progress, built in the open with Rootshift. Inspired by [this !selfhosted thread](https://lemmy.world/post/56184658).

## Report

```sh
crawltriage /var/log/nginx/access.log* --since 24h          # same as: crawltriage report ...
crawltriage report access.log -o markdown --top 5 > bots.md
crawltriage report access.log --category ai-training --fail-on 30%   # exit 1 if exceeded
```

`crawltriage report` is the default command. It prints:

- total requests and the share from bots, by category (spoofed and swarm traffic are counted separately)
- the top crawler families and offending subnets
- spoofed user agents and suspected scraper swarms

Every row has a short "what to do" hint. The command takes the same input and analysis options as `identify`, plus:

- `--output table|json|csv|markdown` (`-o`)
- `--top N` rows per section (default 10, `0` = all)
- `--min-requests N`
- `--category CAT`, repeatable: one of the signature categories, `spoofed` or `swarm`

Totals and category shares always cover all requests; the filters only pick rows. For cron or CI, `--fail-on SHARE` (`0.5` or `50%`) exits with status 1 when bots exceed that share of requests (or the `--category` selection does, if you pass one). Status 2 means a usage or input error. The JSON output has a stable, versioned schema: see [docs/report-schema.md](docs/report-schema.md).

## Block rules

```sh
crawltriage rules /var/log/nginx/access.log* --since 24h --out-dir ./rules
crawltriage rules access.log --target nginx --target nftables --min-requests 50
crawltriage rules access.log --block-categories ai-training,spoofed --allowlist allow.txt
```

`crawltriage rules` turns the analysis into ready-to-paste, commented rules. Each target starts with a header that says the rules were generated and need review. crawltriage never applies them. The targets are:

- **nginx**: a `map` on `$http_user_agent` plus `geo` blocks for the CIDRs, returning 444
- **Caddy**: a snippet with `header_regexp` and `remote_ip` matchers that `abort`
- **Apache**: `mod_rewrite` conditions for User-Agents, `Require not ip` for CIDRs (with `AuthMerging And`, so your existing `Require` rules such as Basic Auth still apply)
- **nftables**: its own `inet crawltriage` table with interval sets
- **ufw**: `ufw prepend deny` commands
- **fail2ban**: a UA filter, a 3xx/4xx burst filter and their jails, in one file with a heading per file to save
- **robots.txt**: a `Disallow: /` block for well-behaved crawlers

By default the rules go to stdout. `--out-dir DIR` writes one file per target instead, and `--target` (repeatable) picks targets.

What gets blocked:

- `--block-categories` takes a comma-separated list. It defaults to `ai-training,unknown-bot,swarm`; `spoofed`, `search` and the other report categories also work.
- `--block-family NAME` adds individual families.
- `--min-requests N` and `--min-share SHARE` skip small families and subnets.
- `--min-subnet-requests N` (default 10) is the least traffic a whole subnet must send before it gets a CIDR rule, so a handful of hits never firewalls a /24.
- Named families are blocked by User-Agent and listed in robots.txt.
- Subnets mostly used by a selected named family are blocked by CIDR, as are subnets the report flags as heavy unknown-bot subnets or scraper swarms. A subnet that is merely "mostly unknown-bot" (one uptime checker, say) is not blocked. Spoofed crawler IPs get single addresses. Adjacent CIDRs are collapsed.
- Generic unknown-bot UA patterns are never turned into UA rules, because they would also match real search engines.
- Rotating swarms that spread over many subnets are listed as notes; the fail2ban burst jail covers them instead.
- Verified search engines are never blocked unless you ask for `search` or the family explicitly.

`--allowlist FILE` lists things that are never blocked, one per line, with `#` for comments:

- An IP or CIDR is carved out of every blocked network and exempt from the UA rules.
- Any other line is a case-insensitive regex. It drops crawler families whose name it matches, and is added as an exception to the web server and fail2ban UA rules.

## Parsing logs

```sh
crawltriage parse /var/log/nginx/access.log* --since 24h > records.jsonl
zcat old.log.gz | crawltriage parse - --format combined
```

`crawltriage parse` streams nginx/Apache combined and common logs (with an optional vhost prefix), Caddy JSON and Traefik JSON access logs. Plain, `.gz`, globbed and stdin (`-`) inputs all work. The format is detected per line, or you can force one with `--format` or supply your own `--regex` with named groups. It prints one normalized JSON record per line and a summary on stderr, including a count of unparseable lines. `--since`/`--until` take ISO 8601 times (UTC when no offset is given) or relative ages such as `24h` and `7d`. The client IP is the connecting peer unless you pass `--real-ip-field X-Forwarded-For`, which takes the right-most valid address in that header.

## Identifying crawlers and subnets

```sh
crawltriage identify /var/log/nginx/access.log* --since 24h > report.json
crawltriage identify access.log --verify-dns --ipv4-prefix 16
crawltriage update-ranges   # optional: refresh published crawler IP ranges
```

`crawltriage identify` reads the same inputs and options as `parse`. It matches each User-Agent against a bundled, data-driven signature file (`src/crawltriage/data/signatures.json`). The file covers OpenAI, Anthropic, Meta, ByteDance, Amazon, Apple, Perplexity, Common Crawl, Google, Bing, Yandex, Baidu, Petal, Ahrefs, Semrush, Moz, Majestic, DataForSEO and others. Each family has a category (`ai-training`, `ai-assistant`, `search`, `social-preview`, `seo`, `monitoring`, `unknown-bot`) and an owner. The command prints a JSON report.

**Verification.** Every (family, IP) pair gets one of four results:

- `verified-by-range`: the IP is in the owner's published ranges. Snapshots for Googlebot, Bingbot, GPTBot/OAI-SearchBot/ChatGPT-User, Applebot, Perplexity and CCBot are bundled, plus Meta's AS32934 prefixes.
- `verified-by-dns`: with `--verify-dns`, the reverse DNS name is in a domain the owner documents and resolves forward to the same IP. Lookups time out (`--dns-timeout`) and are cached.
- `spoofed`: the UA claims a family whose ranges or DNS do not match the IP.
- `unverified`: the owner publishes no way to check, or DNS timed out.

**Clusters.** Requests are grouped by IPv4 /24 and IPv6 /48 (configurable with `--ipv4-prefix` and `--ipv6-prefix`). Each cluster reports:

- requests, share of total and bytes
- distinct IPs and peak requests per minute
- status mix (with 3xx/4xx share)
- top paths, first/last seen
- families present and their verification counts

Clusters are flagged as `heavy unknown subnet`, `spoofed crawler` or `suspected scraper swarm`. A swarm is many browser-UA IPs in one subnet hitting the same path pattern at a high rate. Browser-UA swarms that rotate IPs across many networks are also reported in a top-level `swarms` list (many IPs on one path pattern at a high rate, across all subnets).

**Updating ranges.** `crawltriage update-ranges [SOURCE...]` downloads the official range JSON files into your user cache dir (`--cache-dir` or `$CRAWLTRIAGE_CACHE_DIR` to override); `identify` then prefers them over the bundled snapshot. Meta does not publish a JSON list, so its prefixes ship as data only.

Network use is limited to these two opt-in commands/flags. Nothing is ever sent to the crawlers.
