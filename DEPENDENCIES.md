# Dependencies

## Rust

Direct, exactly pinned: `serde 1.0.228` (derive), `serde_json 1.0.145`, `libc 0.2.186`, `http 1.3.1` (no default features; login URL parsing). The locked graph has 15 registry packages (16 lock entries including Tailweave) and six build scripts. `Cargo.lock` is checked in; `sh dev.sh tools` and `sh dev.sh fetch` are the only networked build steps, after which everything builds `--locked --offline`. `sh dev.sh inventory` and `sh dev.sh metadata` regenerate the package and build-script inventory into the build scratch.

Builder image: `docker.io/library/rust@sha256:4715c3ad743951a3cea90e8b432f2a17e0ef5f3f3c3abf75108879e783b396f0`. Registry checksums and the image digest detect substitution; they are not an audit.

## Runtime (distribution packages, fixed paths)

`/usr/bin/tailscale`, `/usr/sbin/tailscaled` (official Tailscale; 1.104.6 or newer, tested 1.104.6/1.104.7), `/usr/bin/ip` (iproute2), `/usr/sbin/nft`, `/usr/sbin/dnsmasq`, `/usr/bin/resolvectl` (systemd-resolved stub mode), `/usr/sbin/iptables` (only for the system Tailscale `ts-input` exception), `/usr/sbin/sysctl`, `/usr/bin/cat`, and `sudo` (or sudo-rs) to start the service. `tailweave setup` installs the missing ones on Debian/Ubuntu (apt) and Arch (pacman), Tailscale through its official install script (Debian/Ubuntu) or the Arch package.

## Test VM

`sh vm.sh acquire` downloads checksum-pinned Debian packages and Tailscale tarballs listed in `scripts/vm-tool-checksums.txt` into RAM; QEMU, the guest kernel and busybox come from the tool image `sh vm.sh image` builds from `scripts/Containerfile.vm` (digest-pinned Debian 13 base; its packages are whatever Debian serves at build time). `scripts/Containerfile.arch` (digest-pinned Arch base, current Arch packages at build time) provides the Arch userland for `vm.sh arch-test`, which prints the package versions it ran with.
