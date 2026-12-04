# Validation

What has been checked, and what has not.

## Automated

- `sh dev.sh test fmt-check lint-core lint-vm build build-vm-tests`: unit and CLI tests, rustfmt, Clippy `-D warnings` (core and VM features) and locked, offline release builds, in rootless Podman without network.
- `sh vm.sh test` and `sh vm.sh compat-test`: the real broker against a real kernel in a disposable QEMU guest, with official Tailscale 1.104.7 (compat: also 1.104.6 as the system Tailscale, plus systemd-resolved and its policy rules). Peers, DNS servers and LocalAPI answers are labelled fixtures, not real accounts. Each marker (`*_OK`) prints only after its assertions pass; regression markers were checked to fail with their fix removed. Covered among others: per-peer routing and DNS, subnet routes (`SUBNET_ROUTING_*_OK`), DNS-over-HTTP resolvers (`HTTP_SPLIT_RESOLVER_*_OK`), MSS clamping for small tailnet MTUs, shared domains between two accounts (`SHARED_DOMAIN_KEPT_BY_FIRST_ACCOUNT_OK`), account removal, crash recovery and a clean host after quit (`QUIT_RELEASES_ALL_HOST_STATE_AND_ADOPTS_NEW_UPLINK_OK`).
- `sh vm.sh arch-test`: the same VM suite with Arch Linux's own iproute2, nftables, dnsmasq, procps and util-linux (and glibc) instead of Debian's; the guest kernel stays Debian's.
- `sh vm.sh setup-test`: the first-run wizard in the VM as an ordinary user with a real sudo on a Debian userland: `tailweave start` refuses before setup, `setup --yes` turns on forwarding, installs the root-owned service and the sudo rule, sudo then allows only the service for that user (`sudo -n true` and another `--owner-uid` fail), the service starts through `sudo -n`, quits cleanly, and `uninstall` removes every file. `sh vm.sh setup-rs-test` repeats it with sudo-rs.
- `sh vm.sh distro-test`: setup's package steps against the real repositories of Debian 13, Ubuntu 26.04 and Arch in disposable containers: the commands `setup --check` plans (apt or pacman, plus the official Tailscale script on Debian/Ubuntu) install everything, after which nothing is missing and no system dnsmasq service is installed; the sudo rule setup writes passes `visudo` and matches only the service for that user with each distribution's sudo (sudo-rs on Ubuntu). Not covered anywhere automatically: systemd and the name-lookup switch (`Dns` step), which needs a real network manager.
- `sh dev.sh screens` prints sample TUI screens; a unit test checks that every screen fills the terminal exactly and never exceeds its width.

## Real networks (Ubuntu 26.04, December 2026)

- Two corporate tailnets of one company (hundreds of devices, over a hundred subnet routes, many split-DNS domains, a DNS-over-HTTP resolver on a tailnet device, client logging required) ran together next to a system Tailscale on a personal tailnet. MagicDNS names of both tailnets resolved, devices answered on both, subnet hosts and a web console behind an app connector were reachable, and the system Tailscale and internet were unaffected.
- The two tailnets claim some DNS domains and subnets in common; the account connected first kept them and the other skipped only those.
- TUI in a real terminal: connect, disconnect, add, rename, remove, settings, help, small window sizes and quit. Both `q` and closing the terminal window while connected left no rule, namespace, DNS link, firewall exception or process.
- CLI: `up` started the service and connected each account; the service refreshed routes on its own without a front end; `down` and `quit` cleaned up.
- First-run setup with sudo-rs: one password prompt updated the service and installed the sudo rule; afterwards `tailweave setup --check` reported ready and the service started through `sudo -n` without a prompt.

## Limitations

- Subnet and app-connector routes change at the next refresh (within 30 s), not with every network-map update.
- Traffic forwarded from containers or VMs uses the main routing table, not subnet routes.
- More than 512 subnet routes, or one invalid prefix, refuses the account's whole subnet set.
- No exit nodes; IPv6 subnet routes are checked only as rules.
- `https://` and hostname DNS-over-HTTPS resolvers leave their domains answering "not found"; the DNS-over-HTTP bridge truncates UDP answers above 1232 bytes (clients retry over TCP).
- The list of former devices kept unreachable grows until the account is released (limit 4096; the TUI warns above 3500).
- A TUI killed with SIGKILL leaves the service running until the next start and quit.
- Not established: switching Wi-Fi/Ethernet or sleeping during a session, rebooting during a session, sessions longer than a day.
