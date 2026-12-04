#!/bin/sh
# Runs (offline, read-only) in the Arch userland image: copies the programs
# the guest needs, at the paths the service uses, with their Arch libraries,
# into /out/root for scripts/vm-run.sh.
set -eu
out=/out/root
rm -rf "$out"
mkdir -p "$out/usr/bin" "$out/usr/sbin" "$out/usr/lib"
place() { # source target
  cp -L "$1" "$out$2"
  ldd "$1" | awk '/=> \// {print $3} /ld-linux/ {print $1}' | while read -r library; do
    cp -L "$library" "$out/usr/lib/$(basename "$library")"
  done
}
for p in cat ip unshare nsenter; do place "/usr/bin/$p" "/usr/bin/$p"; done
for p in sysctl nft dnsmasq; do place "/usr/bin/$p" "/usr/sbin/$p"; done
for p in tailweave tailweave-broker tailweave-vm-tests; do place "/build/$p" "/usr/bin/$p"; done
pacman -Q iproute2 nftables dnsmasq procps-ng util-linux glibc > /out/versions.txt
cat /out/versions.txt
