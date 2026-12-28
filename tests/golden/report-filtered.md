# crawltriage report

197 requests, 196 (99.5%) from bots; 63 (32.0%) in ai-training, spoofed.

`--fail-on 30.0%: EXCEEDED`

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
| Googlebot | search | 2 | 1.0% | 2 | verified 1, spoofed 1 | Search engine; keep it to stay findable, or slow it in its webmaster tools. 1 spoofed IP(s) fake this UA: block those IPs (see spoofed). |

## Top offending subnets

| SUBNET | LABEL | REQUESTS | SHARE | IPS | PEAK/MIN | FLAGS | WHAT TO DO |
|---|---|---|---|---|---|---|---|
| 57.141.6.0/24 | meta-externalagent | 60 | 30.5% | 4 | 30 | - | Mostly meta-externalagent: block by User-Agent, or drop this subnet at the firewall. |
| 203.0.113.0/24 | Googlebot | 2 | 1.0% | 2 | 2 | spoofed crawler | Spoofed crawler UA from here: block the spoofed IPs, or the subnet if it persists. |

## Spoofed user agents

| CLAIMS | REQUESTS | SPOOFED IPS | WHAT TO DO |
|---|---|---|---|
| Googlebot | 1 | 203.0.113.5 | Not really Googlebot: block these IPs; the genuine crawler is unaffected. |

## Suspected scraper swarms

None.
