#!/bin/sh
# crawltriage generated rules: ufw
# Generated from 197 requests in your access logs.
# REVIEW BEFORE APPLYING. crawltriage never applies rules itself.
# Selection: categories=ai-training,unknown-bot,swarm families=- min-requests=1 min-share=0 allowlist=0 networks, 0 UA patterns
# Review, then run as root: sh crawltriage-ufw.sh
# ufw rules are first-match, so these are prepended before your allow rules.
# Note: rotating swarm on /repo/tree/*: 30 requests from 30 IPs in 30 subnets; not blocked by IP, use rate limits or the fail2ban burst jail

set -e
ufw prepend deny from 57.141.6.0/24 to any comment 'crawltriage'  # mostly meta-externalagent, 60 requests
ufw prepend deny from 110.249.201.0/24 to any comment 'crawltriage'  # mostly Bytespider, 1 requests
ufw prepend deny from 132.196.86.0/24 to any comment 'crawltriage'  # mostly GPTBot, 1 requests
ufw prepend deny from 192.0.2.0/24 to any comment 'crawltriage'  # mostly unknown-bot, 60 requests
ufw prepend deny from 198.51.100.0/24 to any comment 'crawltriage'  # suspected scraper swarm, 40 requests
