#!/bin/sh
# crawltriage generated rules: ufw
# Generated from 197 requests in your access logs.
# REVIEW BEFORE APPLYING. crawltriage never applies rules itself.
# Selection: categories=ai-training,spoofed,swarm families=- min-requests=2 min-share=0 min-subnet-requests=10 allowlist=2 networks, 1 UA patterns
# Review, then run as root: sh crawltriage-ufw.sh
# ufw rules are first-match, so these are prepended before your allow rules.
# Note: rotating swarm on /repo/tree/*: 30 requests from 30 IPs in 30 subnets; not blocked by IP, use rate limits or the fail2ban burst jail

set -e
ufw prepend deny from 57.141.6.0/24 to any comment 'crawltriage'  # mostly meta-externalagent, 60 requests
ufw prepend deny from 198.51.100.0/30 to any comment 'crawltriage'  # suspected scraper swarm, 40 requests
ufw prepend deny from 198.51.100.4/31 to any comment 'crawltriage'  # suspected scraper swarm, 40 requests
ufw prepend deny from 198.51.100.6/32 to any comment 'crawltriage'  # suspected scraper swarm, 40 requests
ufw prepend deny from 198.51.100.8/29 to any comment 'crawltriage'  # suspected scraper swarm, 40 requests
ufw prepend deny from 198.51.100.16/28 to any comment 'crawltriage'  # suspected scraper swarm, 40 requests
ufw prepend deny from 198.51.100.32/27 to any comment 'crawltriage'  # suspected scraper swarm, 40 requests
ufw prepend deny from 198.51.100.64/26 to any comment 'crawltriage'  # suspected scraper swarm, 40 requests
ufw prepend deny from 198.51.100.128/25 to any comment 'crawltriage'  # suspected scraper swarm, 40 requests
