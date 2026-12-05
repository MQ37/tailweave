# Runtime reference

## Broker interface

`tailweave-broker --owner-uid UID --uplink IFACE --bootstrap IPV4` runs as root; UID must be non-root. At start it turns on IPv4 forwarding if it is off (never off again, nothing persisted). It listens on `/run/tailweave/broker.sock` (owner-only socket in a root-owned 0711 directory). Requests are one length-prefixed JSON operation of at most 8 KiB with a deadline: Connect, Status, Login, Refresh, Disconnect, Release, Forget, Diagnose, SetClientLogging, SetAcceptRoutes (each with a 32-hex ID), Hello, Shutdown. Replies carry only a fixed failure category; the reason of an account's last failed action is reported to the designated user in Status (`last_error`), which the TUI and CLI show. The broker refreshes every account it routes every 30 s; peer addresses outside Tailscale's ranges are never routed (Status `ignored_peer_addresses`). Subprocesses use fixed paths, argument arrays, cleared environments, bounded output and deadlines.

## System Tailscale coexistence

Read only through `tailscale --socket=/run/tailscale/tailscaled.sock status --json` and `dns status --json --all`. Recognized policy per family: 5210/5230/5250 fwmark `0x80000/0xff0000` and 5270 table 52 (tested with 1.104.6/1.104.7; older versions and non-Running states are refused, newer ones accepted while their rules match). Tailweave uses:

| Pref | Purpose |
|---|---|
| 5200 | inside each namespace: bootstrap resolver pinned to main |
| 5257 | `iif twhN lookup main` (namespace traffic never re-enters tailnet rules) |
| 5258 | main-table pins: Tailweave links, bootstrap resolver, uplink gateways (only while subnets are installed) |
| 5260 | per-peer destinations into the profile table `52200+slot` |
| 5263 | subnet routes, `iif lo`, into the profile table |
| 5265 | retained unreachable guards in table 52100 |

Connect, Login and Refresh refuse unexpected foreign rules or conflicting destinations/domains; teardown (Disconnect, Release, Shutdown, startup recovery) never depends on them. The only change to the system Tailscale's chains is the owned `ts-input` exception for replies arriving on `twh+` from 100.64.0.0/10 (its chain otherwise drops overlay sources not on `tailscale0`).

## Per-account namespace

- Network and mount namespace `tw-ID`, veth `twhN` (host, 172.31.240.4N+1) / `tw-u` (namespace, +2), official daemon with `--accept-dns=false`, netfilter off, shields up, private state `/var/lib/tailweave/ID/` and socket `/run/tailweave/ID/tailscaled.sock`; `/etc/netns/tw-ID/resolv.conf` points at the uplink resolver (bootstrap).
- nft `inet tw`: input only loopback, established traffic and DNS from the host gateway; forward only host→peers/subnets (sets `peers4/6`, `subnets4/6`) and replies; TCP MSS clamped to the tun MTU both ways; masquerade on `tw0`; on `tw-u` drop overlay destinations, tailnet-only resolvers (`resolvers4/6`) and all other DNS/DoT except admitted public resolvers (`uplink_dns4/6`) and the bootstrap.
- Ownership: journal generation, namespace inode/device, interface alias `tailweave:ID:GEN`, nft table comment. Cleanup issues deletes only for objects observed present and owned.

## DNS

- Host: owned dummy link `twdns` (169.254.253.53) with route-only `~suffix` domains in systemd-resolved, and a host dnsmasq on 127.0.0.153/169.254.253.53 forwarding each suffix to its account's namespace dnsmasq. The owned nft table `inet tailweave_dns` (comment `tailweave:dns`, created before the resolver listens on 169.254.253.53, removed at Shutdown) drops traffic to that address unless it arrives on `lo`. Disconnected suffixes stay locally negative until Release; when no domains remain the link's settings are reverted. Only the standard resolved stub symlink gets system routing; regular resolver files keep only the 127.0.0.153 endpoint.
- Every dnsmasq (host and namespace) runs as `nobody` with its primary group (`nogroup` on Debian/Ubuntu, `nobody` on Arch) and no capabilities after binding; it writes no PID file, the broker records `/run/tailweave/host-dns.pid` and `/run/tailweave/ID/dns.pid` (root, 0600).
- Namespace: dnsmasq forwards MagicDNS to Quad100 and each split suffix to its admitted resolvers; retired suffixes are local. Literal resolvers: public addresses (exact address/port admitted on the uplink), overlay peers, or private addresses covered by an acceptable advertised route (then routes are accepted inside the namespace). HTTP resolvers: `http://<observed peer overlay address>[:port]/path` are bridged by `src/doh.rs` (per account, loopback UDP/TCP listeners, RFC 8484 POST, SERVFAIL on failure, TC above 1232 bytes). `https://`, hostnames and other forms leave the suffix locally negative. The built-in `ts.net` route is ignored; global resolvers and MagicDNS overlaps are refused.

## Subnet routes

Per-account opt-in (`accept-routes`/`deny-routes`, TUI `s`), applied at the next Refresh. All advertised `PrimaryRoutes` except exit defaults, expired peers and non-canonical prefixes; overlay, loopback, link-local, multicast or reserved prefixes refuse the whole set; more than 512 are refused. Subnets win over the main table like native table 52; only locally generated traffic uses them. Prefixes overlapping another account's subnets or the system Tailscale's table 52 are skipped (status `used_by_another_account`). State is reconciled from kernel readback; failed deletes stay owned. Any Refresh refusal and Login withdraw them.

## Lifecycle

- Refresh disconnects an account whose daemon is not Running; front ends therefore request it only for Running accounts. After an account's first Refresh request the broker repeats it every 30 s while the account's client runs.
- Forget (TUI remove) requires a disconnected, released account, then drops its journal entry (freeing the slot) and its official state directory (the login).
- Release requires a disconnected account and reads back that its 5260/5265 rules and routes are gone before forgetting peers and suffixes.
- Shutdown disconnects and releases all accounts, removes `ts-input` exception, host dnsmasq and `twdns`, then exits and removes the socket.
- Startup recovery tears down every journal allocation before adopting the current uplink and bootstrap.

## Not native

Subnet and app-connector routes change at Refresh (≤30 s), not with each netmap update; forwarded traffic keeps the main table; whole-set subnet refusal; no exit nodes; HTTPS DoH resolvers stay negative.

When two accounts claim the same DNS domain or overlapping subnets, the account already holding it keeps it; the other skips only those (status `used_by_another_account`, shown in the TUI).
