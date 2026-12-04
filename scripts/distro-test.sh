#!/bin/sh
# Runs as root inside a disposable distribution container (`sh vm.sh
# distro-test`): the setup wizard's package and Tailscale steps against the
# real distribution repositories. Root changes (sudo rule, service, sysctl)
# are covered by `sh vm.sh setup-test`; networking by the VM suites.
set -eu
TW=/opt/tailweave/tailweave
command -v useradd >/dev/null || { echo "DISTRO_FAILED no useradd"; exit 1; }
getent passwd 1000 >/dev/null || useradd -m -u 1000 tester
home=$(getent passwd 1000 | cut -d: -f6)
check() {
  setpriv --reuid=1000 --regid=1000 --clear-groups env HOME="$home" "$TW" setup --check
}
check > /tmp/before.json
cat /tmp/before.json
grep -q '"family": "'"$1"'"' /tmp/before.json || { echo "DISTRO_FAILED family"; exit 1; }
# The commands the wizard would run with sudo, run here as root.
if [ "$1" = arch ]; then pacman -Sy --noconfirm >/dev/null; fi
grep -o '"sudo \(apt-get\|pacman\) [^"]*"\|"curl -fsSL https://tailscale.com/install.sh | sh"' /tmp/before.json | tr -d '"' | sed 's/^sudo //' > /tmp/commands
cat /tmp/commands
[ -s /tmp/commands ] || { echo "DISTRO_FAILED no install commands"; exit 1; }
while read -r command; do
  echo "+ $command"
  sh -c "$command" > /tmp/step.log 2>&1 || { tail -30 /tmp/step.log; echo "DISTRO_FAILED $command"; exit 1; }
done < /tmp/commands
check > /tmp/after.json
cat /tmp/after.json
grep -q '"missing": \[\]' /tmp/after.json || { echo "DISTRO_FAILED still missing"; exit 1; }
if grep -q '"tailscale": null' /tmp/after.json; then echo "DISTRO_FAILED no tailscale"; exit 1; fi
if grep -q '"sudo apt-get\|"sudo pacman\|tailscale.com/install.sh' /tmp/after.json; then echo "DISTRO_FAILED steps left"; exit 1; fi
# Installing dnsmasq must not start a DNS server competing for port 53.
if [ -e /etc/init.d/dnsmasq ] || [ -e /usr/lib/systemd/system/multi-user.target.wants/dnsmasq.service ] || [ -e /etc/systemd/system/multi-user.target.wants/dnsmasq.service ]; then
  echo "DISTRO_FAILED system dnsmasq service installed"; exit 1
fi
# The sudo rule setup writes, checked with this distribution's sudo
# (sudo-rs on Ubuntu) as root: only the service, only for this user.
. /etc/os-release
case "$ID" in
  ubuntu) apt-get install -y sudo-rs > /tmp/step.log 2>&1 && update-alternatives --set sudo /usr/lib/cargo/bin/sudo >/dev/null 2>&1 || true;;
  debian) apt-get install -y sudo > /tmp/step.log 2>&1;;
  arch) pacman -S --needed --noconfirm sudo > /tmp/step.log 2>&1;;
esac
sudo --version 2>&1 | head -1
grep -o '"sudo_rule": "[^"]*"' /tmp/after.json | sed 's/^"sudo_rule": "//; s/"$//' > /tmp/rule.escaped
printf '%b' "$(cat /tmp/rule.escaped)" > /etc/sudoers.d/tailweave
chmod 0440 /etc/sudoers.d/tailweave
cat /etc/sudoers.d/tailweave
grep -q '^#includedir\|^@includedir' /etc/sudoers || { echo "DISTRO_FAILED sudoers has no includedir"; exit 1; }
install -D -m 0755 /opt/tailweave/tailweave-broker /usr/local/lib/tailweave/tailweave-broker
visudo -c -f /etc/sudoers.d/tailweave || { echo "DISTRO_FAILED visudo"; exit 1; }
user=$(getent passwd 1000 | cut -d: -f1)
if sudo -n true 2>&1 | grep -q "no new privileges"; then
  # sudo-rs refuses to run under no-new-privileges even as root; rule
  # matching with sudo-rs is covered by `sh vm.sh setup-rs-test`.
  echo "DISTRO_SUDO_RULE_PARSED_OK $(sudo --version 2>&1 | head -1)"
else
  sudo -n -l -U "$user" /usr/local/lib/tailweave/tailweave-broker --owner-uid 1000 --uplink eth0 --bootstrap 192.0.2.1 || { echo "DISTRO_FAILED rule not matched"; exit 1; }
  if sudo -n -l -U "$user" /usr/bin/true >/dev/null 2>&1; then echo "DISTRO_FAILED rule allows more"; exit 1; fi
  echo "DISTRO_SUDO_RULE_OK $(sudo --version 2>&1 | head -1)"
fi
echo "DISTRO_PACKAGES_OK $1 $(grep -o '"distro": "[^"]*"' /tmp/after.json)"
