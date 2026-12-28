"""Generate ready-to-paste block rules from an :class:`~crawltriage.identify.Analyzer`.

:func:`build_plan` decides *what* to block from the analysis and a :class:`Selection`:

* User-Agent rules for named crawler families in the selected categories (never for the
  generic ``unknown-bot`` patterns, which would also match real search engines).
* Firewall CIDRs for subnets dominated by a selected named family, for subnets flagged
  as heavy unknown-bot subnets or scraper swarms (each with at least
  ``min_subnet_requests`` requests), and single addresses for spoofed crawler IPs.
* robots.txt entries for the selected, well-behaved named families.

Verified search engine IPs are never blocked unless ``search`` (or the family) is asked
for explicitly, and allowlisted networks are carved out of every CIDR. One renderer per
target then turns the plan into commented text; :func:`validate` runs cheap structural
checks on it. Nothing here applies a rule: the output is printed or written to files.
"""

from __future__ import annotations

import argparse
import ipaddress
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from crawltriage.identify import (
    FLAG_HEAVY_UNKNOWN,
    FLAG_SWARM,
    SPOOFED,
    VERIFIED_DNS,
    VERIFIED_RANGE,
    Analyzer,
)
from crawltriage.ranges import Network
from crawltriage.report import REPORT_CATEGORIES, SPOOFED_CATEGORY, SWARM_CATEGORY, parse_share

TARGETS = ("nginx", "caddy", "apache", "nftables", "ufw", "fail2ban", "robots")
FILENAMES = {
    "nginx": "crawltriage-nginx.conf",
    "caddy": "crawltriage.caddy",
    "apache": "crawltriage-apache.conf",
    "nftables": "crawltriage.nft",
    "ufw": "crawltriage-ufw.sh",
    "fail2ban": "crawltriage-fail2ban.conf",
    "robots": "robots.txt",
}
DEFAULT_CATEGORIES = ("ai-training", "unknown-bot", SWARM_CATEGORY)
UNKNOWN = "unknown-bot"
SEARCH = "search"
DEFAULT_MIN_SUBNET_REQUESTS = 10  # a whole subnet is never firewalled over a handful of hits
BURST_MAXRETRY = 30  # 3xx/4xx responses per IP ...
BURST_FINDTIME = 60  # ... within this many seconds
_VERIFIED = (VERIFIED_RANGE, VERIFIED_DNS)
_CONTROL_RE = re.compile(r"[^\x20-\x7e]")
_UNSAFE_PATTERN_RE = re.compile(r"\\\Z|[\"'`]|[^\x20-\x7e]")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class AllowlistError(ValueError):
    """An allowlist file could not be read or has an invalid entry."""


# --------------------------------------------------------------------------- selection


@dataclass(frozen=True)
class Selection:
    """What to block. ``allow_agents`` are regular expressions (case-insensitive)."""

    categories: tuple[str, ...] = DEFAULT_CATEGORIES
    families: tuple[str, ...] = ()
    min_requests: int = 1
    min_share: float = 0.0
    min_subnet_requests: int = DEFAULT_MIN_SUBNET_REQUESTS
    allow_networks: tuple[Network, ...] = ()
    allow_agents: tuple[str, ...] = ()

    def chosen(self, family: str, category: str) -> bool:
        return family in self.families or category in self.categories

    def allows_agent(self, name: str) -> bool:
        return any(re.search(p, name, re.IGNORECASE) for p in self.allow_agents)


@dataclass(frozen=True)
class AgentRule:
    """Block one named crawler family by User-Agent."""

    family: str
    category: str
    patterns: tuple[str, ...]
    requests: int

    @property
    def regex(self) -> str:
        return "|".join(self.patterns)


@dataclass(frozen=True)
class NetworkRule:
    """Block one (collapsed) network; ``reasons`` say why."""

    network: Network
    reasons: tuple[str, ...]

    @property
    def comment(self) -> str:
        return "; ".join(self.reasons)


@dataclass
class Plan:
    """Everything the renderers need, already filtered, collapsed and sanitized."""

    selection: Selection
    total_requests: int
    agents: list[AgentRule] = field(default_factory=list)
    networks: list[NetworkRule] = field(default_factory=list)
    robots: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # rotating swarms etc., for comments
    search_patterns: tuple[str, ...] = ()  # kept out of the fail2ban burst jail

    @property
    def empty(self) -> bool:
        return not self.agents and not self.networks


def clean(text: object) -> str:
    """Printable ASCII on one line, safe inside a config comment."""
    return _CONTROL_RE.sub("?", str(text))


def safe_pattern(pattern: str) -> bool:
    """True if a regex can be pasted into every target's quoting without escaping."""
    return bool(pattern) and not _UNSAFE_PATTERN_RE.search(pattern)


def _inside(a: Network, b: Network) -> bool:
    """True if ``a`` is ``b`` or a subnet of it (always False across IP versions)."""
    if isinstance(a, ipaddress.IPv4Network) and isinstance(b, ipaddress.IPv4Network):
        return a.subnet_of(b)
    if isinstance(a, ipaddress.IPv6Network) and isinstance(b, ipaddress.IPv6Network):
        return a.subnet_of(b)
    return False


def _minus(a: Network, b: Network) -> list[Network]:
    """``a`` without ``b``, for ``b`` inside ``a``."""
    if isinstance(a, ipaddress.IPv4Network) and isinstance(b, ipaddress.IPv4Network):
        return list(a.address_exclude(b))
    if isinstance(a, ipaddress.IPv6Network) and isinstance(b, ipaddress.IPv6Network):
        return list(a.address_exclude(b))
    return [a]


def collapse(rules: Iterable[NetworkRule]) -> list[NetworkRule]:
    """Merge adjacent and overlapping networks (IPv4 first), keeping all reasons."""
    rules = list(rules)
    v4 = [r.network for r in rules if isinstance(r.network, ipaddress.IPv4Network)]
    v6 = [r.network for r in rules if isinstance(r.network, ipaddress.IPv6Network)]
    out: list[NetworkRule] = []
    merged: list[Network] = [*ipaddress.collapse_addresses(v4), *ipaddress.collapse_addresses(v6)]
    for net in merged:
        reasons: list[str] = []
        for r in rules:
            if _inside(r.network, net):
                reasons += [x for x in r.reasons if x not in reasons]
        out.append(NetworkRule(net, tuple(reasons)))
    return out


def exclude(rules: Iterable[NetworkRule], allowed: Iterable[Network]) -> list[NetworkRule]:
    """Drop or carve out every part of ``rules`` that overlaps an allowed network.

    Two networks either nest or do not overlap at all, so each rule is kept, dropped
    (inside an allowed network) or split around the allowed network inside it.
    """
    result = list(rules)
    for allow in allowed:
        nxt: list[NetworkRule] = []
        for rule in result:
            if _inside(rule.network, allow):
                continue
            if _inside(allow, rule.network):
                nxt += [NetworkRule(p, rule.reasons) for p in _minus(rule.network, allow)]
            else:
                nxt.append(rule)
        result = nxt
    return collapse(result)


def build_plan(analyzer: Analyzer, selection: Selection | None = None) -> Plan:
    """Decide what to block from the analysis (see the module docstring)."""
    sel = selection or Selection()
    total = analyzer.total
    search_ok = SEARCH in sel.categories
    category_of = {f.name: f.category for f in analyzer.signatures.families}

    def big(requests: int) -> bool:
        share = requests / total if total else 0.0
        return requests >= sel.min_requests and share >= sel.min_share

    def search_protected(family: str) -> bool:
        return category_of.get(family) == SEARCH and not (search_ok or family in sel.families)

    plan = Plan(sel, total)
    plan.search_patterns = tuple(
        p.pattern
        for f in analyzer.signatures.families
        if f.category == SEARCH and search_protected(f.name)
        for p in f.patterns
        if safe_pattern(p.pattern)
    )

    # Verified search engine IPs are never blocked unless search was asked for.
    protected: list[Network] = list(sel.allow_networks)
    for cluster in analyzer.clusters.values():
        for (family, ip), status in cluster.verification.items():
            if status in _VERIFIED and search_protected(family):
                protected.append(ipaddress.ip_network(ip))

    families = sorted(analyzer.families.values(), key=lambda t: (-t.requests, t.family.name))
    for totals in families:
        fam = totals.family
        if fam.category == UNKNOWN or not sel.chosen(fam.name, fam.category):
            continue
        if search_protected(fam.name) or sel.allows_agent(fam.name):
            continue
        genuine = totals.requests - totals.status_requests[SPOOFED]
        patterns = tuple(p.pattern for p in fam.patterns if safe_pattern(p.pattern))
        if not big(genuine) or not patterns:
            continue
        plan.agents.append(AgentRule(clean(fam.name), fam.category, patterns, genuine))
        plan.robots += [p for p in patterns if _TOKEN_RE.match(p) and p not in plan.robots]

    candidates: list[NetworkRule] = []
    clusters = sorted(analyzer.clusters.values(), key=lambda c: (-c.requests, c.subnet))
    for cluster in clusters:
        if not big(cluster.requests) or cluster.requests < sel.min_subnet_requests:
            continue
        if any(sel.allows_agent(f) for f in cluster.families):
            continue
        flags = cluster.flags(total, analyzer.options)
        top = cluster.families.most_common(1)
        label = top[0][0] if top and top[0][1] * 2 >= cluster.requests else None
        label_category = category_of.get(label, UNKNOWN) if label is not None else UNKNOWN
        reasons = []
        # Unknown bots only cost a subnet when it is flagged heavy (or a swarm, below):
        # "mostly unknown-bot" alone may be one uptime checker or feed reader.
        if label is not None and (
            label in sel.families
            or (label_category != UNKNOWN and label_category in sel.categories)
        ):
            reasons.append(f"mostly {label}")
        if FLAG_HEAVY_UNKNOWN in flags and UNKNOWN in sel.categories:
            reasons.append(FLAG_HEAVY_UNKNOWN)
        if FLAG_SWARM in flags and SWARM_CATEGORY in sel.categories:
            reasons.append(FLAG_SWARM)
        if reasons:
            text = clean(f"{', '.join(reasons)}, {cluster.requests} requests")
            candidates.append(NetworkRule(ipaddress.ip_network(cluster.subnet), (text,)))

    if SPOOFED_CATEGORY in sel.categories:
        for totals in families:
            spoofed = totals.status_requests[SPOOFED]
            if not spoofed or not big(spoofed):
                continue
            reason = clean(f"spoofed {totals.family.name}")
            for ip, status in sorted(totals.verification.items()):
                if status == SPOOFED:
                    candidates.append(NetworkRule(ipaddress.ip_network(ip), (reason,)))

    if SWARM_CATEGORY in sel.categories:
        for p in sorted(analyzer.patterns.values(), key=lambda p: (-p.requests, p.pattern)):
            if p.is_swarm(analyzer.options) and big(p.requests):
                plan.notes.append(
                    clean(
                        f"rotating swarm on {p.pattern}: {p.requests} requests from "
                        f"{len(p.ips)} IPs in {len(p.subnets)} subnets; not blocked by IP, "
                        "use rate limits or the fail2ban burst jail"
                    )
                )

    plan.networks = exclude(collapse(candidates), protected)
    return plan


# --------------------------------------------------------------------------- rendering


def _header(plan: Plan, target: str, usage: Sequence[str]) -> list[str]:
    sel = plan.selection
    lines = [
        f"crawltriage generated rules: {target}",
        f"Generated from {plan.total_requests} requests in your access logs.",
        "REVIEW BEFORE APPLYING. crawltriage never applies rules itself.",
        f"Selection: categories={','.join(sel.categories) or '-'} "
        f"families={','.join(sel.families) or '-'} min-requests={sel.min_requests} "
        f"min-share={sel.min_share:g} min-subnet-requests={sel.min_subnet_requests} "
        f"allowlist={len(sel.allow_networks)} networks, "
        f"{len(sel.allow_agents)} UA patterns",
        *usage,
    ]
    lines += [f"Note: {n}" for n in plan.notes]
    if plan.empty:
        lines.append("Nothing matched the selection; there is nothing to block.")
    return ["# " + clean(line) if line else "#" for line in lines]


def _agent_comment(rule: AgentRule) -> str:
    return f"{rule.family} ({rule.category}, {rule.requests} requests)"


def _nginx_quote(pattern: str) -> str:
    return '"' + pattern.replace("\\", "\\\\") + '"'


def render_nginx(plan: Plan) -> str:
    lines = _header(
        plan,
        "nginx",
        [
            "Put the map/geo blocks in the http {} context and the 'if' in every server {}.",
            "Matching requests get 444 (connection closed, no response).",
        ],
    )
    if plan.empty:
        return "\n".join(lines) + "\n"
    sel = plan.selection
    lines += ["", "# ---- http {} context ----", "geo $crawltriage_allow {", "    default 0;"]
    lines += [f"    {net} 1;  # allowlist" for net in sel.allow_networks]
    lines += ["}", "", "map $http_user_agent $crawltriage_bad_ua {", "    default 0;"]
    lines += [f"    {_nginx_quote('~*' + p)} 0;  # allowlist" for p in sel.allow_agents]
    lines += [f"    {_nginx_quote('~*' + r.regex)} 1;  # {_agent_comment(r)}" for r in plan.agents]
    lines += ["}", "", "geo $crawltriage_bad_ip {", "    default 0;"]
    lines += [f"    {r.network} 1;  # {r.comment}" for r in plan.networks]
    lines += [
        "}",
        "",
        'map "$crawltriage_allow:$crawltriage_bad_ua:$crawltriage_bad_ip" $crawltriage_block {',
        "    default 0;",
        '    "0:1:0" 1;',
        '    "0:0:1" 1;',
        '    "0:1:1" 1;',
        "}",
        "",
        "# ---- server {} context ----",
        "if ($crawltriage_block) {",
        "    return 444;",
        "}",
    ]
    return "\n".join(lines) + "\n"


def render_caddy(plan: Plan) -> str:
    lines = _header(
        plan,
        "Caddy",
        [
            "Paste the snippet at the top level of your Caddyfile, then add",
            "'import crawltriage_block' inside each site block. 'abort' closes the connection.",
            "Behind a proxy, configure trusted_proxies and use client_ip instead of remote_ip.",
        ],
    )
    if plan.empty:
        return "\n".join(lines) + "\n"
    sel = plan.selection
    allow = [f"\t\tnot remote_ip {' '.join(str(n) for n in sel.allow_networks)}"]
    allow = allow if sel.allow_networks else []
    allow += [f"\t\tnot header_regexp User-Agent `(?i){p}`" for p in sel.allow_agents]
    lines += ["", "(crawltriage_block) {"]
    if plan.agents:
        lines += [f"\t# {_agent_comment(r)}" for r in plan.agents]
        regex = "|".join(f"(?:{r.regex})" for r in plan.agents)
        lines += ["\t@crawltriage_ua {", f"\t\theader_regexp User-Agent `(?i){regex}`"]
        lines += [*allow, "\t}", "\tabort @crawltriage_ua"]
    if plan.networks:
        lines += [f"\t# {r.network}: {r.comment}" for r in plan.networks]
        nets = " ".join(str(r.network) for r in plan.networks)
        # Allowlisted networks are already carved out of these.
        lines += ["\t@crawltriage_ip {", f"\t\tremote_ip {nets}", "\t}", "\tabort @crawltriage_ip"]
    lines.append("}")
    return "\n".join(lines) + "\n"


def render_apache(plan: Plan) -> str:
    lines = _header(
        plan,
        "Apache httpd 2.4",
        [
            "Paste into the <VirtualHost> (or server config). Needs mod_rewrite for the",
            "User-Agent rules and mod_authz_core/mod_authz_host for the IP rules.",
        ],
    )
    if plan.empty:
        return "\n".join(lines) + "\n"
    sel = plan.selection
    if plan.agents:
        lines += ["", "<IfModule mod_rewrite.c>", "    RewriteEngine On"]
        if sel.allow_networks or sel.allow_agents:
            lines.append("    # allowlist")
        lines += [f"    RewriteCond expr \"! -R '{n}'\"" for n in sel.allow_networks]
        lines += [f'    RewriteCond "%{{HTTP_USER_AGENT}}" "!{p}" [NC]' for p in sel.allow_agents]
        for i, rule in enumerate(plan.agents):
            more = ",OR" if i < len(plan.agents) - 1 else ""
            lines.append(f"    # {_agent_comment(rule)}")
            lines.append(f'    RewriteCond "%{{HTTP_USER_AGENT}}" "{rule.regex}" [NC{more}]')
        lines += ["    RewriteRule ^ - [F,L]", "</IfModule>"]
    if plan.networks:
        # AuthMerging And: without it this section would *replace* the inherited
        # authorization (Basic Auth, "Require all denied" for .ht* files, ...).
        lines += [
            "",
            "# AuthMerging And keeps your existing Require rules (auth, .ht* denial, ...);",
            "# without it this block would replace them.",
            '<Location "/">',
            "    AuthMerging And",
            "    <RequireAll>",
            "        Require all granted",
        ]
        for r in plan.networks:
            lines += [f"        # {r.comment}", f"        Require not ip {r.network}"]
        lines += ["    </RequireAll>", "</Location>"]
    return "\n".join(lines) + "\n"


def render_nftables(plan: Plan) -> str:
    lines = _header(
        plan,
        "nftables",
        [
            "Load with: nft -f crawltriage.nft  (its own table; remove with:",
            "nft delete table inet crawltriage). Firewall rules cannot match User-Agents.",
        ],
    )
    if not plan.networks:
        if not plan.empty:
            lines.append("# No networks selected; use the web server rules for User-Agents.")
        return "\n".join(lines) + "\n"
    lines += ["", "table inet crawltriage {"]
    for version, kind in ((4, "ipv4_addr"), (6, "ipv6_addr")):
        rules = [r for r in plan.networks if r.network.version == version]
        if not rules:
            continue
        lines += [f"\tset blocked_v{version} {{", f"\t\ttype {kind}", "\t\tflags interval"]
        lines.append("\t\telements = {")
        for i, r in enumerate(rules):
            comma = "," if i < len(rules) - 1 else ""
            lines.append(f"\t\t\t{r.network}{comma}  # {r.comment}")
        lines += ["\t\t}", "\t}"]
    lines += [
        "",
        "\tchain input {",
        "\t\ttype filter hook input priority filter - 1; policy accept;",
    ]
    for version, proto in ((4, "ip"), (6, "ip6")):
        if any(r.network.version == version for r in plan.networks):
            lines.append(f"\t\t{proto} saddr @blocked_v{version} counter drop")
    lines += ["\t}", "}"]
    return "\n".join(lines) + "\n"


def render_ufw(plan: Plan) -> str:
    usage = [
        "Review, then run as root: sh crawltriage-ufw.sh",
        "ufw rules are first-match, so these are prepended before your allow rules.",
    ]
    lines = ["#!/bin/sh", *_header(plan, "ufw", usage)]
    if not plan.networks:
        if not plan.empty:
            lines.append("# No networks selected; use the web server rules for User-Agents.")
        return "\n".join(lines) + "\n"
    lines += ["", "set -e"]
    for r in plan.networks:
        lines.append(
            f"ufw prepend deny from {r.network} to any comment 'crawltriage'  # {r.comment}"
        )
    return "\n".join(lines) + "\n"


def _f2b(pattern: str) -> str:
    return pattern.replace("%", "%%")


_F2B_PREFIX = r'^<HOST> \S+ \S+ \[[^\]]*\] "[^"]*" '
_F2B_UA = r'\d{3} \S+ "[^"]*" "[^"]*'
# 3xx except 304 Not Modified (cache revalidation by ordinary browsers), and any 4xx.
F2B_BURST_STATUS = r"(?:30[0-35-9]|3[1-9]\d|4\d\d)"


def _f2b_ignore(patterns: Sequence[str]) -> str:
    if not patterns:
        return "ignoreregex ="
    prefix = r'^\S+ \S+ \S+ \[[^\]]*\] "[^"]*" '
    return f"ignoreregex = {prefix}{_F2B_UA}(?:{_f2b('|'.join(patterns))})"


def _f2b_jail(name: str, maxretry: int, findtime: int, bantime: int, ignoreip: str) -> list[str]:
    return [
        f"[{name}]",
        "enabled = true",
        "port = http,https",
        f"filter = {name}",
        "logpath = /var/log/nginx/access.log",
        f"maxretry = {maxretry}",
        f"findtime = {findtime}",
        f"bantime = {bantime}",
        f"ignoreip = {ignoreip}",
    ]


def render_fail2ban(plan: Plan) -> str:
    sel = plan.selection
    burst = not plan.empty and (SWARM_CATEGORY in sel.categories or UNKNOWN in sel.categories)
    usage = [
        "Save each section below under the path in its heading.",
        "The filters assume the nginx/Apache combined log format; set logpath to your log.",
        "Unlike the web server rules, the UA filter is case-sensitive.",
    ]
    if burst:
        usage += [
            f"The burst jail bans IPs with {BURST_MAXRETRY}+ 3xx (not 304) or 4xx responses "
            f"in {BURST_FINDTIME}s (redirect or error floods, rotating swarms);",
            "search engine User-Agents are ignored by it unless search was selected.",
        ]
    lines = _header(plan, "fail2ban", usage)
    if not plan.agents and not burst:
        return "\n".join(lines) + "\n"
    ignoreip = " ".join(["127.0.0.1/8", "::1", *(str(n) for n in sel.allow_networks)])
    jails: list[str] = []
    if plan.agents:
        lines += [f"# UA filter: {_agent_comment(r)}" for r in plan.agents]
        regex = _f2b("|".join(f"(?:{r.regex})" for r in plan.agents))
        lines += [
            "",
            "# ---- /etc/fail2ban/filter.d/crawltriage-ua.conf ----",
            "[Definition]",
            f'failregex = {_F2B_PREFIX}{_F2B_UA}(?:{regex})[^"]*"',
            _f2b_ignore(sel.allow_agents),
        ]
        jails += _f2b_jail("crawltriage-ua", 1, 3600, 86400, ignoreip)
    if burst:
        lines += [
            "",
            "# ---- /etc/fail2ban/filter.d/crawltriage-burst.conf ----",
            "[Definition]",
            f"failregex = {_F2B_PREFIX}{F2B_BURST_STATUS} \\S+",
            _f2b_ignore([*sel.allow_agents, *plan.search_patterns]),
        ]
        jails += [""] if jails else []
        jails += _f2b_jail("crawltriage-burst", BURST_MAXRETRY, BURST_FINDTIME, 3600, ignoreip)
    lines += ["", "# ---- /etc/fail2ban/jail.d/crawltriage.local ----", *jails]
    return "\n".join(lines) + "\n"


def render_robots(plan: Plan) -> str:
    lines = _header(
        plan,
        "robots.txt",
        [
            "Add to /robots.txt. Only well-behaved crawlers obey it; it does not stop",
            "spoofers or swarms, so keep the server/firewall rules too.",
        ],
    )
    if plan.robots:
        lines.append("")
        lines += [f"User-agent: {token}" for token in plan.robots]
        lines.append("Disallow: /")
    elif not plan.empty:
        lines.append("# No named crawler families selected.")
    return "\n".join(lines) + "\n"


RENDERERS = {
    "nginx": render_nginx,
    "caddy": render_caddy,
    "apache": render_apache,
    "nftables": render_nftables,
    "ufw": render_ufw,
    "fail2ban": render_fail2ban,
    "robots": render_robots,
}


def render(plan: Plan, target: str) -> str:
    """Render one target and check its structure; raise ValueError if it is malformed."""
    text = RENDERERS[target](plan)
    problems = validate(target, text)
    if problems:
        raise ValueError(f"generated {target} rules failed validation: {'; '.join(problems)}")
    return text


# --------------------------------------------------------------------------- validation


def _code(line: str) -> str:
    """``line`` without a trailing ``#`` comment (quotes and backticks respected)."""
    quote = ""
    for i, ch in enumerate(line):
        if quote:
            if ch == "\\" and quote == '"':
                continue
            if ch == quote and line[i - 1 : i] != "\\":
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch == "#":
            return line[:i].rstrip()
    return line.rstrip()


def _brace_problems(text: str) -> list[str]:
    depth = 0
    for number, line in enumerate(text.splitlines(), 1):
        quote = ""
        for i, ch in enumerate(_code(line)):
            if quote:
                if ch == quote and line[i - 1 : i] != "\\":
                    quote = ""
            elif ch in '"`':
                quote = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth < 0:
                    return [f"line {number}: unbalanced '}}'"]
        if quote:
            return [f"line {number}: unterminated quote"]
    return [f"{depth} unclosed '{{'"] if depth else []


def _network_problem(text: str) -> str | None:
    try:
        ipaddress.ip_network(text)
    except ValueError:
        return f"not a network: {text!r}"
    return None


def validate(target: str, text: str) -> list[str]:
    """Cheap structural checks of rendered rules; returns a list of problems."""
    problems: list[str] = []
    code = [(n, _code(line).strip()) for n, line in enumerate(text.splitlines(), 1)]
    code = [(n, line) for n, line in code if line]
    if "REVIEW BEFORE APPLYING" not in text:
        problems.append("missing review header")
    if target in ("nginx", "caddy", "nftables"):
        problems += _brace_problems(text)
    if target == "nginx":
        problems += [
            f"line {n}: statement not terminated" for n, line in code if line[-1] not in ";{}"
        ]
    elif target == "nftables":
        in_elements = False
        for n, line in code:
            if line == "elements = {":
                in_elements = True
            elif line == "}":
                in_elements = False
            elif in_elements:
                problem = _network_problem(line.rstrip(","))
                if problem:
                    problems.append(f"line {n}: {problem}")
        if "elements = { }" in text or "elements = {}" in text:
            problems.append("empty set")
    elif target == "apache":
        for tag in ("IfModule", "Location", "RequireAll"):
            opened = sum(line.startswith(f"<{tag}") for _, line in code)
            if opened != sum(line == f"</{tag}>" for _, line in code):
                problems.append(f"unbalanced <{tag}>")
        lines = [line for _, line in code]
        if any(line.startswith("<Location") for line in lines) and "AuthMerging And" not in lines:
            problems.append(
                "<Location> without 'AuthMerging And' would replace existing Require rules"
            )
    elif target == "ufw":
        for n, line in code:
            if line.startswith("ufw "):
                parts = line.split()
                if parts[1:4] != ["prepend", "deny", "from"] or _network_problem(parts[4]):
                    problems.append(f"line {n}: unexpected ufw command")
            elif line not in ("#!/bin/sh", "set -e"):
                problems.append(f"line {n}: unexpected line")
    elif target == "fail2ban":
        for n, line in code:
            if line.startswith("failregex") and not line.startswith("failregex = ^<HOST> "):
                problems.append(f"line {n}: failregex not anchored with ^<HOST>")
            if "(?:)" in line:
                problems.append(f"line {n}: empty alternation matches everything")
    elif target == "robots":
        for n, line in code:
            if not re.match(r"^(User-agent: [A-Za-z0-9._-]+|Disallow: /)$", line):
                problems.append(f"line {n}: not a robots.txt directive")
    if target in ("nginx", "caddy", "apache") and "(?:)" in text:
        problems.append("empty alternation matches everything")
    return problems


# --------------------------------------------------------------------------- CLI glue


def load_allowlist(path: Path) -> tuple[tuple[Network, ...], tuple[str, ...]]:
    """Read an allowlist: one IP, CIDR or User-Agent regex per line, ``#`` comments."""
    try:
        text = path.read_text("utf-8")
    except (OSError, UnicodeError) as exc:
        raise AllowlistError(f"cannot read allowlist {path}: {exc}") from None
    networks: list[Network] = []
    agents: list[str] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip() if not raw.lstrip().startswith("#") else ""
        if not line:
            continue
        try:
            networks.append(ipaddress.ip_network(line, strict=False))
            continue
        except ValueError:
            pass
        try:
            re.compile(line)
        except re.error as exc:
            raise AllowlistError(f"{path}:{number}: bad pattern {line!r}: {exc}") from None
        if not safe_pattern(line):
            raise AllowlistError(
                f"{path}:{number}: pattern {line!r} may not contain quotes, backticks, "
                "a trailing backslash or non-ASCII characters"
            )
        agents.append(line)
    return tuple(networks), tuple(agents)


def _split(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def _categories(value: str) -> list[str]:
    items = _split(value)
    bad = [c for c in items if c not in REPORT_CATEGORIES]
    if bad:
        raise argparse.ArgumentTypeError(
            f"unknown categories {', '.join(bad)} (choose from {', '.join(REPORT_CATEGORIES)})"
        )
    return items


def _non_negative(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        number = -1
    if number < 0:
        raise argparse.ArgumentTypeError(f"expected a non-negative integer: {value!r}")
    return number


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """Options for ``crawltriage rules`` (on top of the parse and analysis options)."""
    parser.add_argument(
        "--block-categories",
        type=_categories,
        default=None,
        metavar="CAT[,CAT...]",
        help="categories to block (default: ai-training,unknown-bot,swarm); also "
        f"spoofed, search, ... (choices: {', '.join(REPORT_CATEGORIES)})",
    )
    parser.add_argument(
        "--block-family",
        type=_split,
        action="extend",
        default=[],
        metavar="NAME[,NAME...]",
        help="also block these crawler families by name (repeatable), e.g. Bytespider",
    )
    parser.add_argument(
        "--min-requests",
        type=_non_negative,
        default=1,
        metavar="N",
        help="only block families/subnets with at least N requests (default: 1)",
    )
    parser.add_argument(
        "--min-share",
        type=parse_share,
        default=0.0,
        metavar="SHARE",
        help="only block families/subnets with at least SHARE of all requests, "
        "e.g. 0.05 or 5%% (default: 0)",
    )
    parser.add_argument(
        "--min-subnet-requests",
        type=_non_negative,
        default=DEFAULT_MIN_SUBNET_REQUESTS,
        metavar="N",
        help="only block a whole subnet (CIDR) with at least N requests from it "
        f"(default: {DEFAULT_MIN_SUBNET_REQUESTS}); spoofed single IPs use --min-requests",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        metavar="FILE",
        help="never block these: one IP, CIDR or User-Agent regex per line "
        "(a regex is matched against crawler family names, e.g. Bingbot)",
    )
    parser.add_argument(
        "--target",
        action="append",
        choices=TARGETS,
        default=[],
        help="only generate this target (repeatable; default: all)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        metavar="DIR",
        help="write one file per target into DIR instead of printing to stdout",
    )


def selection_from_args(args: argparse.Namespace) -> Selection:
    """Build the :class:`Selection`; raises :class:`AllowlistError` for a bad allowlist."""
    networks: tuple[Network, ...] = ()
    agents: tuple[str, ...] = ()
    if args.allowlist is not None:
        networks, agents = load_allowlist(args.allowlist)
    categories = args.block_categories
    return Selection(
        categories=DEFAULT_CATEGORIES if categories is None else tuple(categories),
        families=tuple(args.block_family),
        min_requests=args.min_requests,
        min_share=args.min_share,
        min_subnet_requests=args.min_subnet_requests,
        allow_networks=networks,
        allow_agents=agents,
    )
