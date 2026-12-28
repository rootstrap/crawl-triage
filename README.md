# crawl-triage

Created using [Rootshift](https://rootshift.ai), by [Rootstrap](https://www.rootstrap.com).

Read your web server access logs, find out which AI, social and SEO crawlers (and spoofed or swarming scrapers) are hammering your small self-hosted server, and get ready-to-paste block rules for nginx, Caddy, Apache, nftables, ufw and fail2ban.

## Why

AI training crawlers, link-preview bots and scraper swarms now send enough traffic to saturate small self-hosted servers: a Raspberry Pi running a git forge, a personal blog, a home wiki. Each one walks every commit, blame and tree page it can find. The [!selfhosted thread](https://lemmy.world/post/56184658) that inspired this tool, "Facebook is slamming my tiny server", describes a Pi git server overwhelmed by Meta's `meta-externalagent` crawler from `57.141.6.0/24`. The replies trade ad-hoc fixes: nginx User-Agent rules returning 444, dropping the /24 in nftables or ufw, fail2ban on bursts of 301s, CrowdSec, Anubis. They also point out that AI scraper swarms spoof User-Agents and rotate IPs.

crawl-triage turns that into one read-only command. It reads the access logs you already have and tells you:

- which crawler families and subnets send your traffic, and what share of it
- whether a crawler is genuine: its IP is checked against the owner's published ranges, or against reverse and forward DNS with `--verify-dns`
- which "Googlebots" are fakes, and which browser-UA swarms are scraping one path pattern
- what to do about each, as rule files for the stack you already run

It is pure Python (3.9+, standard library only), works offline and installs in seconds.

## Install

From the latest GitHub release (download the wheel from the [releases page](https://github.com/rootstrap/crawl-triage/releases)):

```sh
pip install ./crawltriage-0.1.0-py3-none-any.whl
```

Or straight from GitHub:

```sh
pip install "git+https://github.com/rootstrap/crawl-triage@v0.1.0"   # a release
pip install "git+https://github.com/rootstrap/crawl-triage"          # latest main
```

`pipx install` works the same way and keeps the tool in its own environment. Either way you get a `crawltriage` command (`python -m crawltriage` also works).

## Quickstart

```sh
crawltriage /var/log/nginx/access.log* --since 24h
```

That prints a report: the share of bot traffic by category, the top crawler families and subnets, spoofed User-Agents and suspected scraper swarms, each with a "what to do" hint. Then generate the rules, review them, and apply the ones you want yourself:

```sh
crawltriage rules /var/log/nginx/access.log* --since 24h --out-dir ./rules
less rules/crawltriage-nginx.conf
```

## Examples

The [`examples/`](https://github.com/rootstrap/crawl-triage/tree/main/examples) directory has synthetic logs for a small git server and an allowlist, so you can try every command below from a clone of the repo:

```sh
# nginx (or Apache) combined log
crawltriage examples/access.log

# Caddy JSON access log (the format is detected per line)
crawltriage examples/caddy-access.json

# today's log plus gzip-compressed rotations, in one run
crawltriage examples/access.log examples/access.log.1.gz
crawltriage /var/log/nginx/access.log /var/log/nginx/access.log.*.gz --since 7d

# check that crawlers are who they claim to be with reverse + forward DNS
crawltriage examples/access.log --verify-dns

# refresh the published crawler IP ranges (optional, bundled snapshots are used otherwise)
crawltriage update-ranges

# nginx, nftables and fail2ban rules, keeping your own network and link previews
crawltriage rules examples/access.log examples/access.log.1.gz --allowlist examples/allowlist.txt \
  --target nginx --target nftables --target fail2ban --out-dir ./rules

# Markdown or JSON for a wiki page or another tool
crawltriage examples/access.log -o markdown --top 5 > bots.md
crawltriage examples/access.log -o json > bots.json
```

Run it from cron and get mail when AI crawlers send more than 30% of the last hour's requests (exit status 1 means the threshold was exceeded, 2 a usage or input error). In a crontab `%` is special, so write the share as `0.3`:

```cron
# m h dom mon dow  command
0 * * * *  crawltriage /var/log/nginx/access.log --since 1h --category ai-training --fail-on 0.3 >/dev/null || echo "AI crawler share above threshold" | mail -s "crawltriage on $(hostname)" root
```

`--fail-on` without `--category` measures all bot traffic.

## Sample report

From the example logs (full output in [docs/sample-report.md](https://github.com/rootstrap/crawl-triage/blob/main/docs/sample-report.md)):

```text
$ crawltriage examples/access.log examples/access.log.1.gz examples/caddy-access.json
crawltriage report: 314 requests, 281 (89.5%) from bots

Top crawler families
  FAMILY               CATEGORY        REQUESTS  SHARE  IPS  VERIFICATION           WHAT TO DO
  meta-externalagent   ai-training          150  47.8%    7  verified 7             Block by User-Agent in your web server and disallow it in robots.txt.
  unknown-bot          unknown-bot           80  25.5%    1  unverified 1           Generic bot User-Agent; block or rate-limit it by User-Agent.
  Googlebot            search                 4   1.3%    2  verified 1, spoofed 1  Search engine; keep it to stay findable, or slow it in its webmaster tools. 1 spoofed IP(s) fake this UA: block those IPs (see spoofed).
  ...

Top offending subnets
  SUBNET               LABEL                REQUESTS  SHARE  IPS  PEAK/MIN  FLAGS                    WHAT TO DO
  57.141.6.0/24        meta-externalagent        150  47.8%    7        40  -                        Mostly meta-externalagent: block by User-Agent, or drop this subnet at the firewall.
  198.18.0.0/24        unknown-bot                80  25.5%    1        20  -                        Mostly unknown-bot: block by User-Agent, or drop this subnet at the firewall.
  198.51.100.0/24      mixed/unknown              40  12.7%    6        40  suspected scraper swarm  Browser-UA scraper swarm: block or rate-limit this subnet.
  ...
```

## Security and scope

- **Read-only.** crawl-triage only reads the log files you point it at and writes reports and rule files to stdout or `--out-dir`.
- **It never applies rules.** It does not touch your firewall, web server or fail2ban configuration. Every generated file starts with a "review before applying" header.
- **Review before applying.** Check every CIDR and User-Agent rule against your own traffic before you load it, and keep a way back in (console access, an allowlisted address) when you change firewall rules on a remote box. Use `--allowlist` for your own networks, monitors and anything you never want blocked.
- **Defensive only.** It never sends traffic to the crawlers: no probing, tarpits or data poisoning.
- **Network use is opt-in** and limited to reverse/forward DNS lookups with `--verify-dns`, and downloading the officially published crawler IP range files with `crawltriage update-ranges`. Everything else runs offline.
- Logs contain your visitors' IP addresses. Reports and rule files do too, so treat them with the same care.

To report a vulnerability, see [SECURITY.md](https://github.com/rootstrap/crawl-triage/blob/main/SECURITY.md).

## Limitations

- **User-Agents can be spoofed.** UA rules only stop crawlers that say who they are. crawl-triage flags fakes of crawlers whose owners publish IP ranges or DNS names (Googlebot, Bingbot, GPTBot, Applebot and others). For crawlers whose owners publish neither, a forged UA can't be told apart from the real one, so those show as `unverified`.
- **Rotating residential proxies.** Swarms spread over many unrelated networks, often residential proxy or botnet IPs. Blocking their addresses mostly hurts the next real user of the IP. crawl-triage reports these swarms and their target paths, and the fail2ban burst jail can slow them down, but rate limits, caching or a proof-of-work challenge in front of the expensive paths work better.
- **Only what's in the logs.** Analysis is per log file set and time window. It is not real-time, and if a log is missing fields (no User-Agent, a proxy address instead of the client), so is the analysis (see `--real-ip-field`).
- **Snapshots age.** The bundled signatures and IP ranges are a snapshot. Run `crawltriage update-ranges` now and then, and open an issue or PR for crawlers that are missing.

## Command reference

### Report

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

Totals and category shares always cover all requests; the filters only pick rows. For cron or CI, `--fail-on SHARE` (`0.5` or `50%`) exits with status 1 when bots exceed that share of requests (or the `--category` selection does, if you pass one). Status 2 means a usage or input error. The JSON output has a stable, versioned schema: see [docs/report-schema.md](https://github.com/rootstrap/crawl-triage/blob/main/docs/report-schema.md).

### Block rules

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

### Parsing logs

```sh
crawltriage parse /var/log/nginx/access.log* --since 24h > records.jsonl
zcat old.log.gz | crawltriage parse - --format combined
```

`crawltriage parse` streams nginx/Apache combined and common logs (with an optional vhost prefix), Caddy JSON and Traefik JSON access logs. Plain, `.gz`, globbed and stdin (`-`) inputs all work. The format is detected per line, or you can force one with `--format` or supply your own `--regex` with named groups. It prints one normalized JSON record per line and a summary on stderr, including a count of unparseable lines. `--since`/`--until` take ISO 8601 times (UTC when no offset is given) or relative ages such as `24h` and `7d`. The client IP is the connecting peer unless you pass `--real-ip-field X-Forwarded-For`, which takes the right-most valid address in that header.

### Identifying crawlers and subnets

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

## Contributing and license

Issues and pull requests are welcome. See [CONTRIBUTING.md](https://github.com/rootstrap/crawl-triage/blob/main/CONTRIBUTING.md) for the development setup and [CHANGELOG.md](https://github.com/rootstrap/crawl-triage/blob/main/CHANGELOG.md) for release notes. crawl-triage is released under the [MIT License](https://github.com/rootstrap/crawl-triage/blob/main/LICENSE).
