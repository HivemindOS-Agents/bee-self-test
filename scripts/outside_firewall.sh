#!/usr/bin/env bash
# The Stage 1 firewall (row 206, 5 Dec 2026): the fetch user reaches the package registries only.
#
# outside-seed.yml runs Stage 1 (scripts/outside_stages.py fetch) as a separate system user, FETCH_USER, because a
# firewall on the runner's own uid would also cut the Actions runner's traffic. Run as root on the throwaway
# GitHub-hosted runner, never on a shared machine:
#
#   1. creates FETCH_USER (no home, no shell);
#   2. resolves each registry host once, now, and pins one address per host in /etc/hosts, so the fetch needs no DNS;
#   3. lets FETCH_USER's IPv4 packets out only to those hosts' addresses, on TCP 443; everything else it sends,
#      loopback and DNS included, is rejected, and all of its IPv6 is rejected;
#   4. proves it: as FETCH_USER, a registry answers, and 1.1.1.1, github.com and the IPv6 path do not. Any of those
#      failing stops the step (exit 1), and the run is recorded "couldn't run here: the Stage 1 firewall did not
#      hold", never run without it.
#
# What it does not stop, said plainly: a registry host's address is a shared CDN (Cloudflare, Fastly), so a request
# to it can name another site behind the same CDN; a lookup through systemd-resolved's local socket (not a packet
# the uid sends) is not filtered. Both need code running in Stage 1, which the fetch-only flags exist to prevent;
# the firewall is the second wall, not the first.
set -euo pipefail
user="${1:?usage: outside_firewall.sh FETCH_USER}"
hosts=(registry.npmjs.org registry.yarnpkg.com repo.yarnpkg.com pypi.org files.pythonhosted.org)

id -u "$user" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$user"
uid=$(id -u "$user")

ips=()
for h in "${hosts[@]}"; do
  mapfile -t a < <(getent ahostsv4 "$h" | awk '{print $1}' | sort -u)
  if [ "${#a[@]}" -eq 0 ]; then echo "Stage 1 firewall: $h did not resolve"; exit 1; fi
  sed -i "/[[:space:]]$h\$/d" /etc/hosts
  echo "${a[0]} $h" >> /etc/hosts
  ips+=("${a[@]}")
done

iptables -N HIVEFETCH 2>/dev/null || iptables -F HIVEFETCH
for ip in $(printf '%s\n' "${ips[@]}" | sort -u); do
  iptables -A HIVEFETCH -d "$ip" -p tcp --dport 443 -j ACCEPT
done
iptables -A HIVEFETCH -j REJECT
iptables -C OUTPUT -m owner --uid-owner "$uid" -j HIVEFETCH 2>/dev/null || iptables -I OUTPUT 1 -m owner --uid-owner "$uid" -j HIVEFETCH
ip6tables -C OUTPUT -m owner --uid-owner "$uid" -j REJECT 2>/dev/null || ip6tables -I OUTPUT 1 -m owner --uid-owner "$uid" -j REJECT

as() { sudo -u "$user" env -i PATH=/usr/bin:/bin HOME=/nonexistent "$@"; }
if ! as curl -sS -m 15 -o /dev/null https://registry.npmjs.org/; then echo "Stage 1 firewall: the fetch user cannot reach the npm registry"; exit 1; fi
if ! as curl -sS -m 15 -o /dev/null https://pypi.org/simple/; then echo "Stage 1 firewall: the fetch user cannot reach PyPI"; exit 1; fi
if as curl -sS -m 8 -o /dev/null https://1.1.1.1/ 2>/dev/null; then echo "Stage 1 firewall: the fetch user reached 1.1.1.1"; exit 1; fi
if as curl -sS -m 8 -o /dev/null https://github.com/ 2>/dev/null; then echo "Stage 1 firewall: the fetch user reached github.com"; exit 1; fi
if as curl -6 -sS -m 8 -o /dev/null https://registry.npmjs.org/ 2>/dev/null; then echo "Stage 1 firewall: the fetch user reached the registry over IPv6"; exit 1; fi
echo "Stage 1 firewall: holds for $user (uid $uid): ${#hosts[@]} hosts, $(printf '%s\n' "${ips[@]}" | sort -u | wc -l) addresses, 443 only, no DNS, no IPv6"
