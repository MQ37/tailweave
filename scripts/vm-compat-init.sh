#!/bin/busybox sh
/usr/bin/tailscale version
/usr/bin/resolvectl --version
# Disposable guest only: real D-Bus/resolved, standard resolver symlink.
modprobe dummy
mkdir -p /run/dbus /etc/systemd /run/systemd/resolve
chown 991:991 /run/systemd/resolve
cat > /etc/dbus-system.conf <<'EOF'
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>system</type><listen>unix:path=/run/dbus/system_bus_socket</listen><auth>EXTERNAL</auth><policy context="default"><allow user="*"/><allow own="*"/><allow send_destination="*"/><allow receive_sender="*"/></policy></busconfig>
EOF
/usr/bin/dbus-daemon --config-file=/etc/dbus-system.conf --fork
cat > /etc/systemd/resolved.conf <<'EOF'
[Resolve]
DNS=100.99.0.1
FallbackDNS=100.99.0.1
LLMNR=no
MulticastDNS=no
EOF
/usr/bin/systemd-resolved >/run/resolved.log 2>&1 &
sleep 1
rm /etc/resolv.conf
ln -s /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
cat /run/resolved.log
if ! /usr/bin/resolvectl --no-pager status; then poweroff -f; fi
ls -l /etc/resolv.conf

# Fictional personal interface/policy; never impersonated as an authenticated daemon.
/usr/bin/ip link add tailscale0 type dummy
/usr/bin/ip addr add 100.99.0.1/32 dev tailscale0
/usr/bin/ip -6 addr add fd7a:115c:a1e0::99/128 dev tailscale0 nodad
/usr/bin/ip link set tailscale0 up
/usr/bin/ip route add 100.99.0.2/32 dev tailscale0 table 52
/usr/bin/ip -6 route add fd7a:115c:a1e0::/48 dev tailscale0 table 52
for af in -4 -6; do
 /usr/bin/ip $af rule add pref 5210 fwmark 0x80000/0xff0000 lookup main
 /usr/bin/ip $af rule add pref 5230 fwmark 0x80000/0xff0000 lookup default
 /usr/bin/ip $af rule add pref 5250 fwmark 0x80000/0xff0000 unreachable
 /usr/bin/ip $af rule add pref 5270 lookup 52
 /usr/bin/ip $af -j rule show
 /usr/bin/ip $af -j route show table 52
done
/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/dev/null --pid-file=/run/personal-dns.pid --user=root --group=root --no-hosts --no-resolv --cache-size=0 --bind-interfaces --listen-address=100.99.0.1 --host-record=node.personal.example.test,100.99.0.2,fd7a:115c:a1e0::100 --address=/a.example.test/192.0.2.254 --address=/b.example.test/192.0.2.254 --address=/corp.example.test/192.0.2.254 --log-queries --log-facility=/run/personal-dns.log &
/usr/bin/resolvectl dns tailscale0 100.99.0.1
/usr/bin/resolvectl domain tailscale0 '~personal.example.test'
/usr/bin/resolvectl default-route tailscale0 yes
/usr/bin/tailweave-vm-tests --external-fixture >/run/external-fixture.log 2>&1 &
sleep 1
/usr/bin/tailscale --socket=/run/tailscale/tailscaled.sock status --json
/usr/bin/tailscale --socket=/run/tailscale/tailscaled.sock dns status --json --all

/usr/bin/tailweave-vm-tests --capture-foreign
