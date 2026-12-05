# Sourced by /init for `sh vm.sh setup-test`: the first-run wizard with a
# real sudo on a Debian userland, as an ordinary user. Each marker prints
# only after its assertions pass.
hostname localhost
chown -R 1000:1000 /home/user
mkdir -p /run/user/1000 && chown 1000:1000 /run/user/1000 && chmod 700 /run/user/1000
as_user() {
  /bin/su user -s /bin/sh -c "HOME=/home/user XDG_RUNTIME_DIR=/run/user/1000 PATH=/usr/bin:/usr/sbin:/bin $1"
}
fail() { echo "SETUP_FAILED: $1"; cat /run/user/1000/tailweave-broker.log /home/user/.local/state/tailweave/tailweave-broker.log 2>/dev/null; poweroff -f; }
echo 0 > /proc/sys/net/ipv4/ip_forward
# Left by an older Tailweave: forwarding on at every boot.
printf 'net.ipv4.ip_forward = 1\n' > /etc/sysctl.d/60-tailweave.conf

as_user '/usr/bin/tailweave setup --check' > /run/check-before.json || fail "check before"
cat /run/check-before.json
grep -q '"ready": false' /run/check-before.json || fail "not ready before"
# A plain `tailweave start` explains instead of trying.
if as_user '/usr/bin/tailweave start' 2>/run/start-before.err; then fail "started before setup"; fi
grep -q 'tailweave setup' /run/start-before.err || fail "start hint"
echo SETUP_REQUIRED_BEFORE_START_OK

echo "SUDO_IMPLEMENTATION $(sudo --version 2>&1 | head -1)"
as_user '/usr/bin/tailweave setup --yes' || fail "wizard"
# Setup no longer touches forwarding and removes the older boot-time file.
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ] || fail "setup changed forwarding"
[ ! -e /etc/sysctl.d/60-tailweave.conf ] || fail "old sysctl file kept"
[ "$(stat -c '%u %a' /usr/local/lib/tailweave/tailweave-broker)" = "0 755" ] || fail "service file"
cmp -s /usr/bin/tailweave-broker /usr/local/lib/tailweave/tailweave-broker || fail "service copy"
[ "$(stat -c '%u %a' /etc/sudoers.d/tailweave)" = "0 440" ] || fail "rule file"
cat /etc/sudoers.d/tailweave
grep -q '"sudo_rule": true' /home/user/.config/tailweave/config.json || fail "config"
echo SETUP_WIZARD_OK

# From here on only the wizard's rule applies.
rm /etc/sudoers.d/00-test-preauth
if as_user 'sudo -n /bin/true' 2>/dev/null; then fail "sudo still unrestricted"; fi
if as_user 'sudo -n /usr/local/lib/tailweave/tailweave-broker --owner-uid 0 --uplink eth0 --bootstrap 10.0.2.3' 2>/run/other-owner.err; then
  fail "service accepted another owner"
fi
grep -q 'owner-uid must be the user who started it' /run/other-owner.err || { cat /run/other-owner.err; fail "owner guard"; }
echo SETUP_RULE_ONLY_ALLOWS_THE_SERVICE_FOR_THIS_USER_OK

as_user '/usr/bin/tailweave setup --check' > /run/check-after.json || fail "check after"
grep -q '"ready": true' /run/check-after.json || { cat /run/check-after.json; fail "ready after"; }
# Without XDG_RUNTIME_DIR (cron, su, agents) the service log goes to the
# user's private state directory, never a shared one such as /tmp.
/bin/su user -s /bin/sh -c "HOME=/home/user PATH=/usr/bin:/usr/sbin:/bin /usr/bin/tailweave start" > /run/start.json || fail "start through sudo"
[ "$(stat -c '%u %a' /home/user/.local/state/tailweave)" = "1000 700" ] || fail "log directory"
[ "$(stat -c '%u %a' /home/user/.local/state/tailweave/tailweave-broker.log)" = "1000 600" ] || fail "log file"
[ ! -e /tmp/tailweave-broker.log ] || fail "log in /tmp"
echo SETUP_SERVICE_LOG_PRIVATE_WITHOUT_RUNTIME_DIR_OK
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || fail "service did not turn on forwarding"
echo SETUP_SERVICE_TURNS_ON_FORWARDING_OK
cat /run/start.json
grep -q '"running": true' /run/start.json || fail "running"
[ "$(stat -c %u /run/tailweave/broker.sock)" = 1000 ] || fail "socket owner"
as_user '/usr/bin/tailweave quit' > /run/quit.json || fail "quit"
grep -q '"stopped": true' /run/quit.json || fail "stopped"
sleep 1
if pidof tailweave-broker >/dev/null; then fail "service still running"; fi
echo SETUP_SERVICE_STARTS_THROUGH_SUDO_OK

# Uninstall uses sudo for the root files (a password in real use).
printf 'user ALL=(ALL:ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/00-test-preauth
chmod 0440 /etc/sudoers.d/00-test-preauth
as_user '/usr/bin/tailweave uninstall --yes' || fail "uninstall"
[ ! -e /etc/sudoers.d/tailweave ] && [ ! -e /etc/sysctl.d/60-tailweave.conf ] && [ ! -e /usr/local/lib/tailweave ] || fail "files left"
[ ! -e /home/user/.config/tailweave/config.json ] || fail "config left"
as_user '/usr/bin/tailweave setup --check' | grep -q '"ready": false' || fail "ready after uninstall"
echo SETUP_UNINSTALL_OK
