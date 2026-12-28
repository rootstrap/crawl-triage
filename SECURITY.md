# Security policy

## Supported versions

Security fixes go into the latest release. Please upgrade before reporting.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them privately through GitHub: on the repository's **Security** tab, choose **Report a vulnerability** ([direct link](https://github.com/rootstrap/crawl-triage/security/advisories/new)). Include the version, the command you ran and, if possible, a minimal log sample that triggers the problem, with real visitor IPs removed.

We aim to acknowledge reports within a few working days and will keep you informed while we work on a fix.

## Scope

crawl-triage parses untrusted input (log lines written by whoever sends requests to your server) and generates configuration that you paste into your web server and firewall. Issues we especially want to hear about:

- crafted log lines that crash the parser, make it hang, or make it use unbounded memory
- crafted User-Agents, paths or hostnames that end up as injected directives or broken syntax in the generated nginx, Caddy, Apache, nftables, ufw, fail2ban or robots.txt output
- rules that block much more than the report says, for example an allowlisted address or a whole network
- any network access beyond the documented opt-in `--verify-dns` lookups and `update-ranges` downloads

## By design

- crawl-triage never applies rules, so review generated rules before loading them.
- User-Agent rules can be evaded by spoofing, and IP rules by rotating proxies. These are known limitations (see the README), not vulnerabilities.
