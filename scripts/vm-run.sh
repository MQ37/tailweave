#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
guest=/work/guest
# A library missing from the tool image would only show up as a silent
# failure inside the guest: stop here instead.
for executable in $([ "${VM_ACTION:-test}" = arch-test ] || echo /usr/sbin/sysctl /usr/bin/ip /tools/extracted/usr/sbin/nft /tools/extracted/usr/sbin/dnsmasq /tools/extracted/usr/lib/systemd/systemd-resolved); do
  if LD_LIBRARY_PATH=/tools/extracted/usr/lib/x86_64-linux-gnu ldd "$executable" | grep -q "not found"; then
    echo "MISSING_LIBRARY $executable (add its package to scripts/Containerfile.vm)"; exit 1
  fi
done
rm -rf "$guest"
mkdir -p "$guest/usr/lib"
mkdir -p "$guest"/{bin,sbin,dev,proc,sys,run,tmp,etc,usr/bin,usr/sbin,var/lib,lib/modules}
cp /bin/busybox "$guest/bin/"
# As on real systems (Arch's iproute2 uses /var/run/netns).
ln -s ../run "$guest/var/run"
if [ "${VM_ACTION:-test}" = arch-test ]; then
  # Arch's programs and libraries only (scripts/arch-userland.sh).
  cp -a /userland/root/. "$guest/"
  ln -s usr/lib "$guest/lib64"
  ln -s lib "$guest/usr/lib64"
  cp -R --no-preserve=mode,ownership,timestamps /lib/modules/. "$guest/lib/modules/"
else
  for executable in /usr/bin/cat /usr/bin/ip /usr/bin/unshare /usr/bin/nsenter /usr/sbin/sysctl; do
    target=/usr/bin/$(basename "$executable")
    if [ "$(basename "$executable")" = sysctl ]; then target=/usr/sbin/sysctl; fi
    cp "$executable" "$guest$target"
    while read -r library; do mkdir -p "$guest$(dirname "$library")"; cp "$library" "$guest$library"; done < <(ldd "$executable" | awk '/=> \// {print $3} /ld-linux/ {print $1}')
  done
  cp -R --no-preserve=mode,ownership,timestamps /lib/modules/. "$guest/lib/modules/"
  cp -r /tools/extracted/usr/lib/. "$guest/usr/lib/"
  for executable in /tools/extracted/usr/sbin/nft /tools/extracted/usr/sbin/dnsmasq /build/target/release/tailweave /build/target/release/tailweave-broker /build/target/release/tailweave-vm-tests; do
    target=/usr/bin/$(basename "$executable")
    case "$(basename "$executable")" in nft|dnsmasq) target=/usr/sbin/$(basename "$executable");; esac
    cp "$executable" "$guest$target"
    while read -r library; do mkdir -p "$guest$(dirname "$library")"; cp "$library" "$guest$library"; done < <(LD_LIBRARY_PATH=/tools/extracted/usr/lib/x86_64-linux-gnu ldd "$executable" | awk '/=> \// {print $3} /ld-linux/ {print $1}')
  done
fi
ts_version=1.104.7
[ "${VM_ACTION:-test}" != compat-test ] || ts_version=1.104.6
cp /tools/extracted/tailscale_${ts_version}_amd64/tailscale "$guest/usr/bin/"
cp /tools/extracted/tailscale_${ts_version}_amd64/tailscaled "$guest/usr/sbin/"
if [ "${VM_ACTION:-test}" = compat-test ]; then
  touch "$guest/compat-test"
  cp /scripts/vm-compat-init.sh "$guest/compat-init.sh"
  for executable in /usr/bin/dbus-daemon /tools/extracted/usr/bin/resolvectl /tools/extracted/usr/lib/systemd/systemd-resolved; do
    target=/usr/bin/$(basename "$executable")
    cp "$executable" "$guest$target"
    while read -r library; do mkdir -p "$guest$(dirname "$library")"; cp "$library" "$guest$library"; done < <(ldd "$executable" | awk '/=> \// {print $3} /ld-linux/ {print $1}')
  done
  cp /etc/machine-id "$guest/etc/machine-id"
fi
case "${VM_ACTION:-test}" in setup-test|setup-rs-test)
  # Real sudo, visudo and iptables for the first-run wizard test.
  copy_with_libraries() {
    mkdir -p "$guest$(dirname "$1")"
    cp -a "$1" "$guest$1"
    while read -r library; do mkdir -p "$guest$(dirname "$library")"; cp -L "$library" "$guest$library"; done < <(ldd "$1" | awk '/=> \// {print $3} /ld-linux/ {print $1}')
  }
  mkdir -p "$guest/usr/libexec" "$guest/etc/sudoers.d" "$guest/etc/pam.d" "$guest/etc/sysctl.d" "$guest/usr/lib/x86_64-linux-gnu/security" "$guest/home/user/.config" "$guest/run/user"
  cp -a /usr/libexec/sudo "$guest/usr/libexec/"
  for library in /usr/libexec/sudo/*.so*; do copy_with_libraries "$library"; done
  for executable in /usr/bin/sudo /usr/sbin/visudo /usr/sbin/xtables-nft-multi; do copy_with_libraries "$executable"; done
  if [ "$VM_ACTION" = setup-rs-test ]; then
    # sudo-rs (Ubuntu's default sudo) in place of sudo.
    for executable in /usr/lib/cargo/bin/sudo /usr/lib/cargo/bin/visudo; do copy_with_libraries "$executable"; done
    cp "$guest/usr/lib/cargo/bin/sudo" "$guest/usr/bin/sudo"
    cp "$guest/usr/lib/cargo/bin/visudo" "$guest/usr/sbin/visudo"
  fi
  ln -s xtables-nft-multi "$guest/usr/sbin/iptables"
  cp -a /usr/lib/x86_64-linux-gnu/xtables "$guest/usr/lib/x86_64-linux-gnu/"
  for module in pam_permit pam_deny; do copy_with_libraries /usr/lib/x86_64-linux-gnu/security/$module.so; done
  chmod 4755 "$guest/usr/bin/sudo"
  printf 'Defaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"\nroot ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n' > "$guest/etc/sudoers"
  chmod 0440 "$guest/etc/sudoers"
  # Stands in for a password already typed: removed after the wizard.
  printf 'user ALL=(ALL:ALL) NOPASSWD: ALL\n' > "$guest/etc/sudoers.d/00-test-preauth"
  chmod 0440 "$guest/etc/sudoers.d/00-test-preauth"
  # No password can ever succeed: only NOPASSWD rules work.
  printf 'auth required pam_deny.so\naccount required pam_permit.so\nsession required pam_permit.so\n' > "$guest/etc/pam.d/sudo"
  cp "$guest/etc/pam.d/sudo" "$guest/etc/pam.d/other"
  cp /etc/os-release "$guest/etc/os-release"
  printf 'localhost\n' > "$guest/etc/hostname"
  printf '127.0.0.1 localhost\n' > "$guest/etc/hosts"
  cp /scripts/vm-setup-init.sh "$guest/setup-init.sh"
  touch "$guest/setup-test"
  ;;
esac
cp /etc/ssl/certs/ca-certificates.crt "$guest/etc/ca-certificates.crt"
# `nobody` as on the real distributions: group nogroup on Debian/Ubuntu,
# nobody on Arch (the resolvers drop root to it).
nobody_group=nogroup
[ "${VM_ACTION:-test}" != arch-test ] || nobody_group=nobody
printf 'root:x:0:0:root:/:/bin/sh\nuser:x:1000:1000:user:/:/bin/sh\nsystemd-resolve:x:991:991:resolver:/:/bin/false\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n' > "$guest/etc/passwd"
printf 'root:x:0:\nuser:x:1000:\nsystemd-resolve:x:991:\n%s:x:65534:\n' "$nobody_group" > "$guest/etc/group"
cp /scripts/vm-init.sh "$guest/init"
chmod 755 "$guest/init"
cd "$guest"
find . -print0 | cpio --null -o -H newc --quiet | gzip -1 > /work/initrd.gz
kernel=(/boot/vmlinuz-*)
timeout 240 qemu-system-x86_64 -accel tcg -machine q35 -cpu max -smp 2 -m 1536 -nodefaults -nographic -serial stdio -monitor none -no-reboot -netdev user,id=up0,restrict=on -device e1000,netdev=up0 -object filter-dump,id=capture,netdev=up0,file=/work/uplink.pcap -kernel "${kernel[0]}" -initrd /work/initrd.gz -append 'console=ttyS0 rdinit=/init panic=-1 quiet' > /work/vm.log 2>&1
cat /work/vm.log
if [ -e "$guest/setup-test" ]; then
  grep -q SETUP_UNINSTALL_OK /work/vm.log
  [ "$VM_ACTION" != setup-rs-test ] || grep -q "SUDO_IMPLEMENTATION sudo-rs" /work/vm.log
else
  grep -q LIFECYCLE_OK /work/vm.log
  grep -q FIXTURE_PACKET_SUITE_OK /work/vm.log
fi

