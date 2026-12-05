<p align="center"><img src="docs/logo.svg" width="96" alt=""></p>

<h1 align="center">Tailweave</h1>

<p align="center"><b>Several Tailscale tailnets at once on one Linux machine.</b><br>
Your work tailnet, the infra tailnet and your personal one, all reachable from ordinary apps at the same time. The system Tailscale stays untouched.</p>

---

The official client is signed in to one tailnet at a time; switching accounts drops the others. Tailweave runs one official `tailscaled` per extra account, each in its own network namespace, and a small root service routes each tailnet's devices, MagicDNS names, split-DNS domains and (if you want) subnet routes from your host into the right namespace. Your browser, `ssh`, `curl` and `psql` just work, whichever tailnet a name belongs to.

```text
 Tailweave  several tailnets at once                                        network wlan0

   Account      Status               Devices   Subnet routes
 › Work         ● Connected          184       on · 40 
   Work infra   ● Connected          2         on · 1
   Lab          ○ Off                –         off

 ── Work ──────────────────────────────────────────────────────────────────────────────
   Signed in as jane@example.com · tailnet example.ts.net
   Subnet routes: on · 40 routes reach this computer
   Client logging: on
   DNS: names of this tailnet and 2 domains (1 resolver over HTTP)
   Routes and DNS updated 12 s ago (every 30 s).

 ↑↓ choose  Enter disconnect  s subnet routes  g client logging  r update now  e rename
 x remove  a add  ? help  q quit
 ✓ Work infra is connected: 2 devices, 1 subnet route.
```

## Features

- **Many tailnets, one host.** Any number of accounts side by side, next to your normal system Tailscale. Several accounts may use the same email.
- **Names resolve.** MagicDNS names of every connected tailnet, and split-DNS domains with plain resolvers, resolvers behind subnet routes, or DNS-over-HTTP resolvers on tailnet devices (used by app connectors).
- **Subnet routes**, opt-in per account, with the same precedence as `tailscale up --accept-routes`.
- **Fails closed.** Conflicting addresses or DNS authority are refused, never guessed. A disconnected tailnet's names and devices stay unreachable instead of leaking to your normal network. When two accounts of one company claim the same domain or subnet, the account connected first keeps it and the other skips only that part.
- **Leaves nothing behind.** Nothing runs at boot. Quitting (or closing the window) disconnects everything and removes every rule, DNS link and firewall exception Tailweave added.
- **Keyboard-first TUI** and a **JSON CLI** for scripts and AI agents.
- **Small.** Rust, four direct dependencies, no telemetry, no auto-update.

## Install

Debian, Ubuntu and Arch (including derivatives such as Omarchy) are set up automatically. Other distributions work when the tools below are installed.

```sh
cargo install --locked --git https://github.com/MQ37/tailweave
tailweave
```

The first run checks the computer, shows exactly what it will change, asks once and then asks for your sudo password:

```text
Tailweave setup  Ubuntu 26.04 LTS

  ✓ Tailscale 1.106.4
  ✗ Missing: nftables, dnsmasq-base
  ✓ Name lookups use systemd-resolved: tailnet names work in every app
  ✗ Tailweave service not installed
  ✗ No way to start the service as root yet

Tailweave will:
  1. Install nftables dnsmasq-base
  2. Install the Tailweave service to /usr/local/lib/tailweave/tailweave-broker (owned by root)
  3. Let jane start that service without a password (/etc/sudoers.d/tailweave; nothing else)

Continue? [Y/n]

sudo asks for your password to make these changes.
[sudo: authenticate] Password:
```

Then press `a` to add an account and `Enter` to connect; the login page opens in your browser. Some corporate tailnets only accept clients with logging on: press `g` before connecting.

What setup may do, each step shown with its commands first:

- install missing packages: iproute2, nftables, dnsmasq (`dnsmasq-base` on Debian/Ubuntu, so no second DNS server starts), iptables, and Tailscale (official install script on Debian/Ubuntu, the `tailscale` package on Arch). Tailscale 1.104.6 or newer is needed; the system Tailscale may stay logged out.
- offer to switch name lookups to systemd-resolved when NetworkManager or systemd-networkd manages the network (Debian and Arch often do not use it yet). It is checked afterwards and undone if no DNS server shows up. Without it Tailweave works, but tailnet names resolve only through `127.0.0.153`;
- copy the root service to `/usr/local/lib/tailweave/` and add a sudo rule that lets only your user start only that program without a password.

`tailweave setup` runs the checks again (after updating Tailweave it installs the new service), `tailweave setup --check` reports them as JSON, and `tailweave uninstall` removes the service, the sudo rule and the settings, and asks whether to delete the logins. [docs/HOST-INSTALL.md](docs/HOST-INSTALL.md) lists every file Tailweave creates.

Requires Rust 1.99 or newer to build. Used daily on Ubuntu 26.04; the setup steps are tested on Debian 13, Ubuntu 26.04 and Arch, and the networking in VMs with Debian and Arch userlands.

## Use

### Terminal UI

`↑`/`↓` (or `j`/`k`, `1`–`9`) choose · `Enter` connect or disconnect (logs in when needed) · `d` disconnect · `o` open the login link again · `Esc` stop waiting for a login · `s` subnet routes · `g` client logging · `r` update now · `a`/`e`/`x` add, rename, remove · `n` restart after a Wi-Fi/Ethernet switch · `?` help · `q` quit.

Connected accounts are kept up to date every 30 s. `q`, Ctrl-C or closing the window disconnects everything. Removing an account deletes its login from this computer.

### CLI for scripts and agents

Accounts can be given by name or ID. Results are JSON on stdout and messages on stderr. Exit codes: 0 done, 1 error, 2 login needed or not finished, 3 waiting for a tailnet admin to approve the device, 4 `restart` left accounts unconnected; a failed `up` still prints the account's JSON with an `error` field. Running bare `tailweave` without a terminal refuses instead of opening the interactive view.

```sh
tailweave show                   # the service and every account
tailweave up "Work infra"        # start the service if needed, connect, log in, apply routes and DNS
tailweave down "Work infra"      # disconnect one account
tailweave restart                # after a network change or an update
tailweave quit                   # disconnect everything and remove every rule
tailweave list | add NAME | rename ACCOUNT NAME | remove ACCOUNT
tailweave accept-routes | deny-routes | allow-logging | deny-logging ACCOUNT
```

`up` never prints login links: when a login is needed it opens the page in the desktop browser and waits for you (`--login-wait SECS`, default 300). The TUI and the CLI share one service, so quitting either disconnects everything. `tailweave --help` also lists the low-level service operations.

## How it works

```text
  apps on your host ── routed by destination ──┬── system Tailscale (tailscale0, unchanged)
  (browser, ssh, …)                            │
                                               ├── twh0 ══ namespace tw-<work>  ── tailscaled ── Work tailnet
         systemd-resolved                      │
   ~work.example  ─┐                           └── twh1 ══ namespace tw-<infra> ── tailscaled ── Infra tailnet
   ~infra.example ─┴─ twdns → dnsmasq → each namespace's resolver
```

- Each account gets a network and mount namespace with its own official `tailscaled`, private state and a veth link to the host.
- On every refresh the root service reads the official status and DNS configuration, checks them, and installs per-device routes and policy rules, split-DNS routing domains and, if enabled, subnet routes. Everything it creates is tagged and read back, so teardown removes exactly what it added.
- The root service turns on IPv4 forwarding when it starts (routing into the namespaces needs it) and never turns it off, since VMs or containers on the computer may rely on it too; nothing keeps it on across a reboot.
- The unprivileged `tailweave` program talks to the root service over a socket only your user can use, with a fixed set of operations.

Details: [SPEC.md](SPEC.md), [docs/RUNTIME.md](docs/RUNTIME.md), [SECURITY.md](SECURITY.md).

## Limitations

- No exit nodes, and no inbound connections from a tailnet to your host.
- Traffic forwarded from containers or VMs on the host does not use subnet routes.
- Subnet and app-connector route changes arrive within 30 s, not instantly.
- DNS-over-HTTPS (`https://`) split-DNS resolvers are not supported; their domains answer "not found".
- Browsers using their own DNS-over-HTTPS bypass split DNS; let them use the system resolver.
- Not yet exercised: sleep/resume and network switches during long sessions (`n` restarts on the new network).

## Development

All builds and tests run in rootless Podman with RAM scratch (`/dev/shm/tailweave-build-*`); kernel networking is tested in a disposable QEMU guest.

```sh
sh dev.sh test           # unit and CLI tests
sh dev.sh screens        # print sample TUI screens
sh dev.sh fmt-check && sh dev.sh lint-core && sh dev.sh lint-vm
sh vm.sh image           # build the VM tool images (network)
sh vm.sh acquire         # checksum-pinned guest packages and Tailscale (network)
sh dev.sh build && sh dev.sh build-vm-tests
sh vm.sh test            # the service in a VM against fixture peers
sh vm.sh compat-test     # plus systemd-resolved and a system Tailscale 1.104.6
sh vm.sh arch-test       # the same suite with Arch's iproute2, nftables and dnsmasq
sh vm.sh setup-test      # first-run setup with a real sudo, as an ordinary user
sh vm.sh setup-rs-test   # the same with sudo-rs (Ubuntu's default sudo)
sh vm.sh distro-test     # setup's package steps on Debian, Ubuntu and Arch (network)
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [DEPENDENCIES.md](DEPENDENCIES.md) and [VALIDATION.md](VALIDATION.md).

## License

MIT. Tailweave is an independent project, not affiliated with or endorsed by Tailscale Inc. "Tailscale" is a trademark of Tailscale Inc.
