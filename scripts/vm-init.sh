#!/bin/busybox sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
set -e
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs -o mode=755 tmpfs /run
mount -t tmpfs tmpfs /tmp
mkdir -p /dev/net
mknod /dev/net/tun c 10 200
echo /bin/modprobe > /proc/sys/kernel/modprobe
modprobe nf_tables
modprobe nft_chain_nat
modprobe nft_masq
modprobe nft_ct
modprobe tun
modprobe veth
modprobe e1000
/usr/bin/ip link set lo up
/usr/bin/ip addr add 10.0.2.15/24 dev eth0
/usr/bin/ip link set eth0 up
/usr/bin/ip route add default via 10.0.2.2
echo nameserver 100.100.100.100 > /etc/resolv.conf
if [ -f /compat-test ]; then . /compat-init.sh; fi
if [ -f /setup-test ]; then . /setup-init.sh; poweroff -f; fi
# The broker turns IPv4 forwarding on itself (nothing at boot does).
echo 0 > /proc/sys/net/ipv4/ip_forward
/usr/bin/tailweave-broker --owner-uid 1000 --uplink eth0 --bootstrap 10.0.2.3 >/run/broker.log 2>&1 &
broker_pid=$!
sleep 2
if [ -S /run/tailweave/broker.sock ]; then echo BROKER_START_OK; else cat /run/broker.log; echo BROKER_START_MISSING; poweroff -f; fi
if [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ]; then echo BROKER_TURNS_ON_FORWARDING_OK; else echo FORWARDING_NOT_TURNED_ON; poweroff -f; fi
/usr/bin/tailweave-vm-tests --auth-probe
id=11111111111111111111111111111111
if /bin/su user -s /bin/sh -c '/usr/bin/tailweave connect 11111111111111111111111111111111' > /run/connect.json 2>/run/connect.err; then
 cat /run/connect.json
 echo CONNECT_OK
else
 cat /run/connect.err /run/broker.log
 /bin/su user -s /bin/sh -c '/usr/bin/tailweave status 11111111111111111111111111111111' || true
 echo CONNECT_FAILED
 poweroff -f
fi
/usr/bin/ip netns exec tw-$id /usr/bin/ip addr show
for pid in $(/usr/bin/ip netns pids tw-$id); do
 [ "$(readlink /proc/$pid/ns/net)" != "$(readlink /proc/1/ns/net)" ]
 [ "$(readlink /proc/$pid/ns/mnt)" != "$(readlink /proc/1/ns/mnt)" ]
 /usr/bin/nsenter -t "$pid" -m /usr/bin/cat /etc/resolv.conf | grep -q 'nameserver 10.0.2.3'
 # The account's resolver dropped root right after binding.
 case "$(readlink /proc/$pid/exe)" in */dnsmasq)
  [ "$(awk '/^Uid:/ {print $2,$3,$4,$5}' /proc/$pid/status)" = "65534 65534 65534 65534" ] || { grep -E '^(Uid|Gid|Cap)' /proc/$pid/status; echo NAMESPACE_DNS_PRIVILEGED; poweroff -f; }
  [ "$(awk '/^CapEff:/ {print $2}' /proc/$pid/status)" = 0000000000000000 ] || { echo NAMESPACE_DNS_CAPABLE; poweroff -f; }
  resolvers=$((${resolvers:-0} + 1))
 ;; esac
done
[ "${resolvers:-0}" = 1 ] || { echo NAMESPACE_DNS_MISSING; poweroff -f; }
echo ACTUAL_NET_MOUNT_BOOTSTRAP_ISOLATION_OK
[ -f /compat-test ] || echo nameserver 100.100.100.100 > /etc/resolv.conf
/usr/bin/ip netns exec tw-$id cat /etc/resolv.conf
sleep 3
/bin/su user -s /bin/sh -c '/usr/bin/tailweave status 11111111111111111111111111111111'
/bin/su user -s /bin/sh -c '/usr/bin/tailweave disconnect 11111111111111111111111111111111'
if [ ! -e /run/netns/tw-$id ] && [ ! -e /sys/class/net/twh0 ]; then echo LIFECYCLE_OK; fi
/bin/su user -s /bin/sh -c '/usr/bin/tailweave connect 11111111111111111111111111111111' >/run/reconnect.json
# The broker is killed while its actual official daemon is still live.
kill -9 "$broker_pid"
wait "$broker_pid" || true
set +e
/usr/bin/tailweave-vm-tests
result=$?
set -e
[ "$result" = 77 ]
/usr/bin/tailweave-vm-tests --recover
poweroff -f
