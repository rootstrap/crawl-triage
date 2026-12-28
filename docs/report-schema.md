# `crawltriage report --output json` schema

This page describes the document printed by `crawltriage report -o json`. It is stable within a
`schema_version`. Fields may be added in a minor release, but they are never removed, renamed
or given a different meaning without bumping `schema_version`. Every key below is always
present: lists may be empty and some values may be `null`, but no key is ever omitted.

Shares are fractions of `total_requests` between `0` and `1`, rounded to 4 decimals. Times are
ISO 8601 with an offset, taken from the logs.

## Top level

| key | type | meaning |
|---|---|---|
| `schema_version` | int | `1` |
| `total_requests` | int | requests with an IP client address that passed `--since`/`--until` |
| `skipped_non_ip` | int | records whose client is not an IP address (e.g. unix sockets); not in the total |
| `bot_requests` | int | sum of all `categories[].requests` |
| `bot_share` | float | `bot_requests / total_requests` |
| `selected_requests` | int | sum of `categories[].requests` for the `--category` selection (all categories if none) |
| `selected_share` | float | `selected_requests / total_requests`; this is what `--fail-on` measures |
| `filters` | object | `{"top": int, "min_requests": int, "categories": [str]}` as given (`top` 0 = no limit, `categories` empty = all) |
| `options` | object | `{"ipv4_prefix": int, "ipv6_prefix": int}` cluster sizes |
| `fail_on` | object or null | `null` without `--fail-on`, else `{"threshold": float, "exceeded": bool}` |
| `categories` | list | one row per category, always all of them, in the order listed below |
| `families` | list | crawler families, busiest first |
| `subnets` | list | subnets with bot traffic or a flag, busiest first |
| `spoofed` | list | per claimed family, the IPs that fake its User-Agent |
| `swarms` | list | suspected browser-UA scraper swarms |

The display filters (`--top`, `--min-requests` and `--category`) only choose which rows the
`families`, `subnets`, `spoofed` and `swarms` lists hold. `total_requests`, `bot_*` and
`categories` always cover every request. `--top` applies to each list separately.

## Categories

`ai-training`, `ai-assistant`, `search`, `social-preview`, `seo`, `monitoring`, `unknown-bot`,
`spoofed`, `swarm`.

The first seven are signature categories. A request counts under the category of the crawler
family its User-Agent matches, unless its IP was found to be `spoofed` for that family; then it
counts under `spoofed` instead. `swarm` counts requests that have a browser User-Agent and
belong to a suspected scraper swarm. There are two kinds of swarm, and a request in both is
counted once:

- a cross-subnet path pattern (IP rotation)
- a subnet flagged `suspected scraper swarm`

Each request is counted in at most one category, so `bot_requests <= total_requests`. Plain
browser traffic outside a swarm counts as human and is not in any category.

Row: `{"category": str, "requests": int, "share": float}`.

## `families[]`

| key | type | meaning |
|---|---|---|
| `family` | str | family name from the signature file |
| `owner` | str or null | e.g. `Meta` |
| `category` | str | signature category |
| `requests` | int | all requests with this User-Agent, spoofed ones included |
| `share` | float | |
| `ips` | int | distinct client IPs |
| `subnets` | int | distinct subnets |
| `verification` | object | number of IPs per result: `verified-by-range`, `verified-by-dns`, `unverified`, `spoofed` (only non-zero keys) |
| `spoofed_requests` | int | requests from spoofed IPs |
| `hint` | str | what to do |

A family is listed when its category is selected, or when `spoofed` is selected and it has
spoofed IPs.

## `subnets[]`

| key | type | meaning |
|---|---|---|
| `subnet` | str | CIDR, e.g. `57.141.6.0/24` |
| `label` | str | the family with at least half of the requests, else `mixed/unknown` |
| `categories` | [str] | sorted report categories present: families' categories, plus `spoofed`, `swarm` or `unknown-bot` for the matching flags |
| `flags` | [str] | any of `heavy unknown subnet`, `suspected scraper swarm`, `spoofed crawler` |
| `requests`, `share` | int, float | all requests from the subnet (humans included) |
| `ips` | int | distinct client IPs |
| `peak_rpm` | int | requests in the busiest minute |
| `share_3xx`, `share_4xx` | float | share of the subnet's responses |
| `families` | object | `{family: requests}` |
| `top_paths` | [[str, int]] | busiest paths (query strings dropped) |
| `first_seen`, `last_seen` | str or null | |
| `hint` | str | what to do |

A subnet is listed when `categories` intersects the selection. A subnet with only human
traffic has no categories and is never listed.

## `spoofed[]`

`{"family": str, "owner": str|null, "category": str, "requests": int, "share": float,
"ips": [str], "hint": str}`. `category` is the category the User-Agent claims. `requests`
counts the requests from the spoofed IPs. `ips` is sorted and never truncated. Listed only
when `spoofed` is selected.

## `swarms[]`

| key | type | meaning |
|---|---|---|
| `kind` | str | `subnet` (many browser-UA IPs in one subnet) or `pattern` (IPs rotating across many subnets) |
| `key` | str | the subnet, or the path pattern |
| `pattern` | str or null | path pattern being scraped, e.g. `/repo/tree/*` |
| `requests`, `share` | int, float | browser-UA requests in the swarm |
| `ips` | int | distinct browser-UA IPs |
| `subnets` | int | distinct subnets (`1` for `kind: subnet`) |
| `peak_rpm` | int | requests in the busiest minute |
| `hint` | str | what to do |

Listed only when `swarm` is selected.

## Exit status

| code | meaning |
|---|---|
| 0 | report printed |
| 1 | report printed and `selected_share` is strictly greater than `--fail-on` |
| 2 | usage error, or a log file or signature file could not be read |

## Other formats

- `table` (the default) and `markdown` show the same sections for people. Shares appear as
  percentages, categories with no requests are hidden, and control characters in log-derived
  text are replaced with `?`.
- `csv` writes one table with the columns
  `section,name,category,requests,share,ips,subnets,flags,detail,hint`. `section` is one of
  `summary`, `category`, `family`, `subnet`, `spoofed` or `swarm`, and lists inside a cell are
  joined with `;`.
- The CSV `detail` column holds:
  - the verification summary for families
  - the label for subnets
  - the space-separated IPs for spoofed rows
  - the path pattern for swarms
  - `ok` or `exceeded` for the `fail_on` summary row
