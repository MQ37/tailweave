#!/bin/sh
# Executed only in the read-only-root network-acquisition container.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mkdir -p /tmp/lists/partial /tmp/cache/archives/partial
apt-get -o APT::Sandbox::User=root -o Dir::State::lists=/tmp/lists -o Dir::Cache=/tmp/cache update > /tools/apt-acquire.log
cd /tools
apt-get -o APT::Sandbox::User=root -o Dir::State::lists=/tmp/lists download nftables=1.1.3-1 dnsmasq-base=2.91-1+deb13u2 libnftables1=1.1.3-1 libnftnl11=1.2.9-1 libnetfilter-conntrack3=1.1.0-1 libnfnetlink0=1.0.2-3 systemd-resolved=257.13-1~deb13u1
curl -fsSL --max-time 90 https://pkgs.tailscale.com/stable/tailscale_1.104.7_amd64.tgz -o tailscale_1.104.7_amd64.tgz
curl -fsSL --max-time 90 https://pkgs.tailscale.com/stable/tailscale_1.104.6_amd64.tgz -o tailscale_1.104.6_amd64.tgz
sha256sum -c /scripts/vm-tool-checksums.txt
mkdir -p extracted
for package in *.deb; do dpkg-deb -x "$package" extracted; done
tar xzf tailscale_1.104.7_amd64.tgz -C extracted

tar xzf tailscale_1.104.6_amd64.tgz -C extracted
