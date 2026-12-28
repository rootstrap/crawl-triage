# crawl-triage

Created using [Rootshift](https://rootshift.ai), by [Rootstrap](https://www.rootstrap.com).

Read your web server access logs, find out which AI, social and SEO crawlers (and spoofed or swarming scrapers) are hammering your small self-hosted server, and get ready-to-paste block rules for nginx, Caddy, Apache, nftables, ufw and fail2ban.

Work in progress, built in the open with Rootshift. Inspired by [this !selfhosted thread](https://lemmy.world/post/56184658).

## Parsing logs

```sh
crawltriage parse /var/log/nginx/access.log* --since 24h > records.jsonl
zcat old.log.gz | crawltriage parse - --format combined
```

`crawltriage parse` streams nginx/Apache combined and common logs (with an optional vhost prefix), Caddy JSON and Traefik JSON access logs. Plain, `.gz`, globbed and stdin (`-`) inputs all work. The format is detected per line, or you can force one with `--format` or supply your own `--regex` with named groups. It prints one normalized JSON record per line and a summary on stderr, including a count of unparseable lines. `--since`/`--until` take ISO 8601 times (UTC when no offset is given) or relative ages such as `24h` and `7d`. The client IP is the connecting peer unless you pass `--real-ip-field X-Forwarded-For`, which takes the right-most valid address in that header.
