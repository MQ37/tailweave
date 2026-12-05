# Tailweave specification

## Product

A Linux host connects to any number of Tailscale tailnets at once (bounded by 60 runtime slots), next to an unchanged system Tailscale. Ordinary host applications reach every connected tailnet's peers, MagicDNS names, split-DNS domains and, if opted in, advertised subnets. Accounts have opaque IDs and user-chosen names; email and tailnet are observed from the official daemon for display only, and one email may own several tailnets.

## Components

- `tailweave` (unprivileged): TUI, profile list in `$XDG_DATA_HOME/tailweave/profiles`, JSON CLI. It starts the broker on demand through `sudo -n`, using the rule `tailweave setup` (the first-run wizard) installs for only the broker.
- `tailweave-broker` (root): fixed-schema requests on `/run/tailweave/broker.sock` from one designated UID; root journal and official daemon state in `/var/lib/tailweave`. Nothing runs at boot.
- Official `tailscale`/`tailscaled`, `ip`, `nft`, `dnsmasq`, `resolvectl`, `iptables` from the distribution, at fixed paths. No WireGuard, control-plane or DNS protocol implementation is vendored beyond the HTTP DNS bridge's minimal HTTP/1.1 and DNS message framing.

## Behaviour

1. Connect allocates a slot: namespace `tw-ID`, veth `twhN`/`tw-u`, nft table, official daemon with private state and bootstrap DNS from the uplink. Login runs the official browser flow in the user's browser.
2. Refresh (on connect, on request, and every 30 s by the broker for every account it routes) reads official status and DNS configuration, admits them, then publishes per-peer host rules (5260) into the profile table for peer addresses in Tailscale's ranges (others are skipped and counted), retained unreachable guards (5265), namespace DNS forwarding and the host split-DNS link `twdns`, whose address answers only this host.
3. Split DNS: each suffix forwards to its admitted resolvers. Literal IP resolvers (public, overlay peers, or private behind an acceptable advertised route) are forwarded by the namespace dnsmasq; `http://` resolvers at observed peer overlay addresses are bridged (RFC 8484 POST) by broker threads inside the namespace. Every other resolver form leaves the suffix locally negative. Global resolver overrides and MagicDNS overlaps are refused.
4. Subnet routes (opt-in per account): native `--accept-routes` precedence for locally generated traffic (5257/5258/5263), all-or-nothing admission of advertised routes; prefixes overlapping another account or the system Tailscale are skipped for that account.
5. Disconnect stops the daemon and removes the allocation, keeping guards and negative DNS; Release (part of every disconnect in the TUI and CLI) removes those too. Quit releases everything, removes `twdns` and its firewall table, the host dnsmasq and the `ts-input` exception, and stops the broker.
6. Broker start recovers from a crash: it tears down every allocation recorded in the journal, then adopts the current uplink.
7. Broker start turns on IPv4 forwarding if it is off and never turns it off; setup does not persist it. Every dnsmasq drops root to `nobody` after binding its sockets.

## Requirements

- Fail closed on ambiguous or conflicting addresses, routes, DNS authority, unknown official schemas and unexpected foreign policy; teardown never depends on foreign policy.
- Mutate only owned objects, identified by journal generation, namespace inode, interface alias and nft comment; read back before forgetting ownership.
- No inter-tailnet forwarding, no inbound exposure of the host, no fallback of tailnet traffic or DNS to the uplink.
- No hardcoded account, tailnet, hostname or company network.
- Bounded inputs, subprocess output, deadlines and threads; fixed argv with cleared environments.
