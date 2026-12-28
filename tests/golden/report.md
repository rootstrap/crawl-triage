# crawltriage report

197 requests, 196 (99.5%) from bots.

## Bot share by category

| CATEGORY | REQUESTS | SHARE |
|---|---|---|
| ai-training | 62 | 31.5% |
| search | 2 | 1.0% |
| social-preview | 1 | 0.5% |
| unknown-bot | 60 | 30.5% |
| spoofed | 1 | 0.5% |
| swarm | 70 | 35.5% |

## Top crawler families

| FAMILY | CATEGORY | REQUESTS | SHARE | IPS | VERIFICATION | WHAT TO DO |
|---|---|---|---|---|---|---|
| meta-externalagent | ai-training | 60 | 30.5% | 4 | verified 4 | Block by User-Agent in your web server and disallow it in robots.txt. |
| unknown-bot | unknown-bot | 60 | 30.5% | 1 | unverified 1 | Generic bot User-Agent; block or rate-limit it by User-Agent. |
| Googlebot | search | 2 | 1.0% | 2 | verified 1, spoofed 1 | Search engine; keep it to stay findable, or slow it in its webmaster tools. 1 spoofed IP(s) fake this UA: block those IPs (see spoofed). |
| Bytespider | ai-training | 1 | 0.5% | 1 | unverified 1 | Block by User-Agent in your web server and disallow it in robots.txt. |
| GPTBot | ai-training | 1 | 0.5% | 1 | verified 1 | Block by User-Agent in your web server and disallow it in robots.txt. |
| YandexBot | search | 1 | 0.5% | 1 | unverified 1 | Search engine; keep it to stay findable, or slow it in its webmaster tools. |
| facebookexternalhit | social-preview | 1 | 0.5% | 1 | verified 1 | Link previews; usually harmless, rate-limit it if bursts hurt. |

## Top offending subnets

| SUBNET | LABEL | REQUESTS | SHARE | IPS | PEAK/MIN | FLAGS | WHAT TO DO |
|---|---|---|---|---|---|---|---|
| 192.0.2.0/24 | unknown-bot | 60 | 30.5% | 1 | 30 | - | Mostly unknown-bot: block by User-Agent, or drop this subnet at the firewall. |
| 57.141.6.0/24 | meta-externalagent | 60 | 30.5% | 4 | 30 | - | Mostly meta-externalagent: block by User-Agent, or drop this subnet at the firewall. |
| 198.51.100.0/24 | mixed/unknown | 40 | 20.3% | 6 | 40 | suspected scraper swarm | Browser-UA scraper swarm: block or rate-limit this subnet. |
| 203.0.113.0/24 | Googlebot | 2 | 1.0% | 2 | 2 | spoofed crawler | Spoofed crawler UA from here: block the spoofed IPs, or the subnet if it persists. |
| 110.249.201.0/24 | Bytespider | 1 | 0.5% | 1 | 1 | - | Mostly Bytespider: block by User-Agent, or drop this subnet at the firewall. |
| 132.196.86.0/24 | GPTBot | 1 | 0.5% | 1 | 1 | - | Mostly GPTBot: block by User-Agent, or drop this subnet at the firewall. |
| 2a03:2880:f800::/48 | facebookexternalhit | 1 | 0.5% | 1 | 1 | - | Mostly facebookexternalhit; prefer rate limits over blocking. |
| 5.255.231.0/24 | YandexBot | 1 | 0.5% | 1 | 1 | - | Mostly YandexBot; prefer rate limits over blocking. |
| 66.249.66.0/24 | Googlebot | 1 | 0.5% | 1 | 1 | - | Mostly Googlebot; prefer rate limits over blocking. |

## Spoofed user agents

| CLAIMS | REQUESTS | SPOOFED IPS | WHAT TO DO |
|---|---|---|---|
| Googlebot | 1 | 203.0.113.5 | Not really Googlebot: block these IPs; the genuine crawler is unaffected. |

## Suspected scraper swarms

| SUBNET | PATH PATTERN | REQUESTS | IPS | SUBNETS | PEAK/MIN | WHAT TO DO |
|---|---|---|---|---|---|---|
| 198.51.100.0/24 | /repo/blame/* | 40 | 6 | 1 | 40 | Block or rate-limit this subnet; /repo/blame/* is the main target. |
| (many) | /repo/tree/* | 30 | 30 | 30 | 30 | IPs rotate across 30 subnets: rate-limit or challenge /repo/tree/* instead of blocking IPs. |
