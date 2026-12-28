# Sample report

This is what `crawltriage report -o markdown` prints for the example logs in [`examples/`](../examples/). The logs are synthetic: they replay the kind of traffic described in the [!selfhosted thread](https://lemmy.world/post/56184658) that inspired this tool, on a small self-hosted git server:

- `meta-externalagent` crawling commit pages from `57.141.6.0/24`, with a burst of 301s
- a generic `python-requests` scraper
- a browser-UA scraper swarm on `/repo/blame/*` from one /24
- a fake Googlebot from an address Google does not own
- a little everyday traffic: the real Googlebot, a few low-volume crawlers (GPTBot, Bytespider), link previews and humans

It covers today's nginx log, yesterday's rotated `.gz` and a Caddy JSON log. Every IP address is either from a reserved range (documentation or benchmarking) or from the crawlers' own networks. The test suite regenerates this report and fails if it drifts.

```sh
crawltriage report examples/access.log examples/access.log.1.gz examples/caddy-access.json -o markdown
```

<!-- generated: everything below is the command's output -->

# crawltriage report

314 requests, 281 (89.5%) from bots.

## Bot share by category

| CATEGORY | REQUESTS | SHARE |
|---|---|---|
| ai-training | 155 | 49.4% |
| search | 2 | 0.6% |
| social-preview | 2 | 0.6% |
| unknown-bot | 80 | 25.5% |
| spoofed | 2 | 0.6% |
| swarm | 40 | 12.7% |

## Top crawler families

| FAMILY | CATEGORY | REQUESTS | SHARE | IPS | VERIFICATION | WHAT TO DO |
|---|---|---|---|---|---|---|
| meta-externalagent | ai-training | 150 | 47.8% | 7 | verified 7 | Block by User-Agent in your web server and disallow it in robots.txt. |
| unknown-bot | unknown-bot | 80 | 25.5% | 1 | unverified 1 | Generic bot User-Agent; block or rate-limit it by User-Agent. |
| Googlebot | search | 4 | 1.3% | 2 | verified 1, spoofed 1 | Search engine; keep it to stay findable, or slow it in its webmaster tools. 1 spoofed IP(s) fake this UA: block those IPs (see spoofed). |
| GPTBot | ai-training | 3 | 1.0% | 1 | verified 1 | Block by User-Agent in your web server and disallow it in robots.txt. |
| Bytespider | ai-training | 2 | 0.6% | 1 | unverified 1 | Block by User-Agent in your web server and disallow it in robots.txt. |
| facebookexternalhit | social-preview | 2 | 0.6% | 1 | verified 1 | Link previews; usually harmless, rate-limit it if bursts hurt. |

## Top offending subnets

| SUBNET | LABEL | REQUESTS | SHARE | IPS | PEAK/MIN | FLAGS | WHAT TO DO |
|---|---|---|---|---|---|---|---|
| 57.141.6.0/24 | meta-externalagent | 150 | 47.8% | 7 | 40 | - | Mostly meta-externalagent: block by User-Agent, or drop this subnet at the firewall. |
| 198.18.0.0/24 | unknown-bot | 80 | 25.5% | 1 | 20 | - | Mostly unknown-bot: block by User-Agent, or drop this subnet at the firewall. |
| 198.51.100.0/24 | mixed/unknown | 40 | 12.7% | 6 | 40 | suspected scraper swarm | Browser-UA scraper swarm: block or rate-limit this subnet. |
| 132.196.86.0/24 | GPTBot | 3 | 1.0% | 1 | 1 | - | Mostly GPTBot: block by User-Agent, or drop this subnet at the firewall. |
| 110.249.201.0/24 | Bytespider | 2 | 0.6% | 1 | 1 | - | Mostly Bytespider: block by User-Agent, or drop this subnet at the firewall. |
| 203.0.113.0/24 | Googlebot | 2 | 0.6% | 1 | 1 | spoofed crawler | Spoofed crawler UA from here: block the spoofed IPs, or the subnet if it persists. |
| 2a03:2880:f800::/48 | facebookexternalhit | 2 | 0.6% | 1 | 1 | - | Mostly facebookexternalhit; prefer rate limits over blocking. |
| 66.249.66.0/24 | Googlebot | 2 | 0.6% | 1 | 1 | - | Mostly Googlebot; prefer rate limits over blocking. |

## Spoofed user agents

| CLAIMS | REQUESTS | SPOOFED IPS | WHAT TO DO |
|---|---|---|---|
| Googlebot | 2 | 203.0.113.5 | Not really Googlebot: block these IPs; the genuine crawler is unaffected. |

## Suspected scraper swarms

| SUBNET | PATH PATTERN | REQUESTS | IPS | SUBNETS | PEAK/MIN | WHAT TO DO |
|---|---|---|---|---|---|---|
| 198.51.100.0/24 | /repo/blame/* | 40 | 6 | 1 | 40 | Block or rate-limit this subnet; /repo/blame/* is the main target. |
