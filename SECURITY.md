# Security model

## Boundaries

- The TUI/CLI runs as the designated user and holds no authority. Anything running as that user can start the broker as root through its sudo rule, so the broker socket adds no privilege boundary for that user; it must not open one for anyone else. The setup wizard's sudo rule allows only the root-owned `/usr/local/lib/tailweave/tailweave-broker` for that user (any arguments, since sudo-rs cannot match argument patterns), and the broker refuses an `--owner-uid` other than `SUDO_UID`, so it serves only the user who ran sudo.
- `tailweave setup` runs package managers, the official Tailscale install script and file installs through `sudo` only after listing them and asking (or with `--yes`); it never changes name resolution unless a network manager can feed systemd-resolved, and undoes that switch when no DNS server arrives.
- The broker accepts only the designated UID (SO_PEERCRED; root callers are rejected), 8 KiB requests with a deadline, and a closed operation set with validated 32-hex IDs. Clients cannot supply paths, commands, routes, domains or addresses.
- Fixed executables must be root-owned and not group/other-writable on root-owned paths (multi-call hard links allowed); broker data files must be single-link, root-owned and private.
- The system Tailscale is read only through its CLI (`status --json`, `dns status --json --all`); its rules, table 52 and state are never changed. The one exception is a comment-tagged `ts-input` rule `-i twh+ -s 100.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN`, added at Refresh and removed at Quit.

## Network

- Per-peer /32 and /128 host routes, not overlay summaries, and only for peer addresses in Tailscale's ranges (100.64.0.0/10, fd7a:115c:a1e0::/48); other addresses are skipped and counted in Status (`ignored_peer_addresses`). Duplicates across tailnets and conflicts with the system Tailscale are refused.
- IPv4 forwarding: the broker turns it on at start and never turns it off (other programs may rely on it); setup does not persist it, and removes the boot-time file older versions wrote.
- Namespace firewall: input only from the host gateway (DNS) and established traffic; forward only host→peer/subnet and replies; overlay destinations and tailnet-only resolvers are dropped on the uplink; other uplink DNS/DoT is dropped; TCP MSS is clamped to the tun MTU.
- No inter-tailnet transit, no inbound host exposure, no exit nodes.
- DNS: suffix authority is exact and retained after disconnect as local negative answers; a dead forwarder fails rather than falls back. The host resolver's systemd-resolved address (169.254.253.53 on `twdns`) is dropped by the owned nft table `inet tailweave_dns` unless it arrives on `lo`, so other hosts cannot query tailnet names. Every dnsmasq drops root to `nobody` (no capabilities) after binding; the broker writes their PID records itself. Browsers using their own DNS-over-HTTPS bypass system split DNS.
- The HTTP DNS bridge listens on loopback inside one namespace, accepts only loopback peers, connects only to admitted overlay peer addresses, bounds replies (70 KB), in-flight exchanges (64 per resolver) and time (5 s), and stops with Disconnect, Quit or broker exit.

## Secrets

- Logins use the official browser flow. Login URLs are shown only to the designated user (the CLI opens them in the browser instead of printing them) and validated as official HTTPS; `diagnose` requires `--sensitive`.
- Node keys stay in root-only official state under `/var/lib/tailweave/ID/`; Tailweave never parses them. Removing that directory and the node in the admin console revokes a login.

## Supply chain

- Four direct crates (serde, serde_json, libc, http), 15 registry packages, exact pins and a checked-in `Cargo.lock`; acquisition is explicit, builds are `--locked --offline` in rootless Podman with a digest-pinned image. Checksums prove equality to the locked registry source, not upstream safety.
- No JavaScript, browser engine, telemetry, auto-update or runtime downloads.

## Known limits

Subnet and app-connector routes change only at Refresh (≤30 s) instead of with every netmap update; forwarded container/VM traffic does not use subnet routes; sleep/resume and reboot leave no services but are not yet exercised; foreign privileged policy changes between operations are detected only at the next mutating operation.
