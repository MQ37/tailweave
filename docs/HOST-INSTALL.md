# Installation

Tailweave runs on demand: the TUI or `tailweave up` starts the root service, and `q` (or `tailweave quit`) stops it after removing everything it added. Nothing starts at boot. Use it for tailnets the system Tailscale is not already on.

## Install or update

```sh
cargo install --locked --git https://github.com/MQ37/tailweave
tailweave            # the first run sets up the computer
```

The first run (and `tailweave setup` at any time) checks the computer, lists the changes with their commands, asks once and then asks for your sudo password. After `cargo install` brings a new version, the next start notices that the installed service is older and offers to update it. A running service keeps its old program; the TUI notices the update and restarts it (or asks first when accounts are connected).

For scripts and agents: `tailweave setup --check` prints readiness, missing pieces and the planned steps as JSON without changing anything. `tailweave start`/`up` refuse with a pointer to `tailweave setup` until the computer is set up.

### Starting the root service

Setup installs `/etc/sudoers.d/tailweave`, which allows your user to run exactly the root-owned `/usr/local/lib/tailweave/tailweave-broker` as root without a password, nothing else; the service refuses to serve anyone but the user who ran sudo (`SUDO_UID`). The rule works with both sudo and sudo-rs (Ubuntu's default). Setup records that the rule exists in `~/.config/tailweave/config.json`; every other root change needs your password.

### Name lookups

Apps resolve tailnet names only when `/etc/resolv.conf` is the systemd-resolved stub. Ubuntu uses it by default; Debian and Arch often do not. When NetworkManager or systemd-networkd manages the network, setup offers to switch (installing `systemd-resolved` on Debian, enabling it, pointing `/etc/resolv.conf` at the stub and restarting the network manager so it hands its DNS servers over). The previous file is kept as `/etc/resolv.conf.tailweave-backup`, and the switch is undone when no DNS server reaches systemd-resolved. Without the switch Tailweave works, but tailnet names resolve only through `127.0.0.153`. A `/etc/resolv.conf` symlink to anything else (for example resolvconf) is refused.

To undo a switch by hand: `sudo mv /etc/resolv.conf.tailweave-backup /etc/resolv.conf`, `sudo systemctl disable --now systemd-resolved`, then restart the network manager.

## First account

1. `a` and a name.
2. `g` if the tailnet requires client logging (most corporate tailnets refuse logins otherwise).
3. `Enter`: connects and opens the login page in your browser (the link is also shown); the screen updates once you finish.
4. `s` subnet routes on (optional).

## Files

| Path | Owner | Purpose |
|---|---|---|
| `~/.cargo/bin/tailweave`, `tailweave-broker` | you | the program and the service it installs |
| `/usr/local/lib/tailweave/tailweave-broker` | root 0755 | the root service |
| `/etc/sudoers.d/tailweave` | root 0440 | sudo rule for starting the service |
| `/etc/sysctl.d/60-tailweave.conf` | root 0644 | only from older versions (forwarding at every boot); setup removes it |
| `~/.config/tailweave/config.json` | you | records that setup installed the sudo rule |
| `~/.local/share/tailweave/profiles/` | you, 0700 | account labels and opaque IDs |
| `/var/lib/tailweave/` | root 0700 | journal and per-account official node state (logins) |
| `/run/tailweave/` | root 0711 | socket, lock, resolver configuration (RAM) |
| `/etc/netns/` | root 0755 | per-account resolver views, removed on disconnect |
| `$XDG_RUNTIME_DIR/tailweave-broker.log`, else `~/.local/state/tailweave/` | you, 0600 | service errors |

While the service runs, IPv4 forwarding is on (it turns it on at start and leaves it on until the next reboot). While an account runs, the host has: per-peer rules 5260/5265, optional subnet rules 5257/5258/5263, profile table `522xx` and guard table 52100, veth `twhN`, namespace `tw-ID`, dummy link `twdns` with routing domains in systemd-resolved, the nft table `inet tailweave_dns` that keeps `twdns`'s address answering only this computer, a dnsmasq on 127.0.0.153 (running as `nobody`), and the `ts-input` rule `-i twh+ -s 100.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment tailweave-owned -j RETURN`.

After switching Wi-Fi/Ethernet or updating, the TUI says so; press `n` to restart Tailweave (connected accounts reconnect).

## Uninstall

```sh
tailweave uninstall          # disconnects everything, removes the service, sudo rule, sysctl file and settings
cargo uninstall tailweave
```

`uninstall` asks whether to delete the logins too (`/var/lib/tailweave` and your account list); their devices stay in the tailnets' admin consoles until removed there. IPv4 forwarding stays on until the next restart, and a name-lookup switch is not undone (see above). If the service is stuck: `sudo pkill -x tailweave-broker`, then run `tailweave` once and press `q`; startup recovery removes runtime state.

Check: `ip rule` shows only the base and system Tailscale rules, `ip link show twdns` fails, `sudo nft list table inet tailweave_dns` fails, and `sudo iptables -S ts-input | grep tailweave` prints nothing.
