#!/bin/sh
set -eu
cd "$(dirname "$0")"
ROOT=$(pwd)
[ -f .build-path ] || { echo "run sh dev.sh build first" >&2; exit 2; }
SCRATCH=$(cat .build-path)
case "$SCRATCH" in /dev/shm/tailweave-build-*) ;; *) exit 2;; esac
case "${SCRATCH#/dev/shm/tailweave-build-}" in ""|*[!A-Za-z0-9]*) exit 2;; esac
[ -d "$SCRATCH" ] && [ ! -L "$SCRATCH" ]
[ "$(stat -c %u "$SCRATCH")" = "$(id -u)" ]
[ "$(podman info --format '{{.Host.Security.Rootless}}')" = true ]
ACTION=${1:-test}
IMAGE=localhost/tailweave-vm:1
if [ "$ACTION" = image ]; then
 podman build --pull=missing -t "$IMAGE" -f scripts/Containerfile.vm scripts
 exec podman build --pull=missing -t localhost/tailweave-arch:1 -f scripts/Containerfile.arch scripts
fi
if [ "$ACTION" = distro-test ]; then
 # Package steps of the setup wizard against the real repositories
 # (network). Not read-only: the package managers write /usr; the
 # capabilities are what apt/pacman need inside the user namespace.
 status=0
 for spec in \
   "debian docker.io/library/debian@sha256:1c2fd3096624441883bc13fd646c376664b3ee8a990fde0f6246e567349512e9" \
   "debian docker.io/library/ubuntu@sha256:59ece4bf6b7ecc5850550e13c2703fd252715fa4b0108bddb402651f68274c4c" \
   "arch docker.io/library/archlinux@sha256:5d5afbcdeaddc1d57f4ac5dcd65d71d9f4d68469aec2e5398ca9d1406548abc8"; do
  set -- $spec
  echo "=== $2"
  timeout 600s podman run --rm --cap-drop=ALL --cap-add=CHOWN,DAC_OVERRIDE,FOWNER,FSETID,SETUID,SETGID,SYS_CHROOT,KILL \
    --security-opt=no-new-privileges --network=slirp4netns --ipc=private --pid=private --cpus=2 --memory=2g --pids-limit=256 \
    -v "$ROOT/scripts:/scripts:ro" -v "$SCRATCH/target/release:/opt/tailweave:ro" \
    --entrypoint /bin/sh "$2" /scripts/distro-test.sh "$1" || status=1
 done
 exit $status
fi
podman image exists "$IMAGE" || { echo "run sh vm.sh image first" >&2; exit 2; }
NET=none
case "$ACTION" in compat-test|setup-test|setup-rs-test|test|arch-test) ;; acquire) NET=slirp4netns;; *) exit 2;; esac
SUITE=regular
[ "$ACTION" != compat-test ] || SUITE=compat
case "$ACTION" in setup-test|setup-rs-test) SUITE=setup;; esac
USERLAND=
if [ "$ACTION" = arch-test ]; then
 SUITE=arch
 podman image exists localhost/tailweave-arch:1 || { echo "run sh vm.sh image first" >&2; exit 2; }
 mkdir -p "$SCRATCH/vm-arch-userland"
 timeout 120s podman run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges --network=none --ipc=private --pid=private --cpus=1 --memory=512m --pids-limit=64 \
   --tmpfs /tmp:rw,size=64m -v "$ROOT/scripts:/scripts:ro" -v "$SCRATCH/target/release:/build:ro" -v "$SCRATCH/vm-arch-userland:/out:rw" \
   --entrypoint /bin/sh localhost/tailweave-arch:1 /scripts/arch-userland.sh
 USERLAND="-v $SCRATCH/vm-arch-userland:/userland:ro"
fi
mkdir -p "$SCRATCH/vm-$SUITE" "$SCRATCH/vm-tools"
if [ "$ACTION" = acquire ]; then
 exec timeout 240s podman run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges --network=slirp4netns --ipc=private --pid=private --cpus=2 --memory=1g --pids-limit=128 --tmpfs /tmp:rw,size=512m -v "$ROOT/scripts:/scripts:ro" -v "$SCRATCH/vm-tools:/tools:rw" --entrypoint /bin/sh "$IMAGE" /scripts/vm-acquire.sh
fi
exec timeout 300s podman run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges --network="$NET" --ipc=private --pid=private --cpus=4 --memory=4g --pids-limit=256 --tmpfs /tmp:rw,size=512m -v "$ROOT/scripts:/scripts:ro" -v "$SCRATCH/vm-tools:/tools:ro" -v "$SCRATCH/target:/build/target:ro" -v "$SCRATCH/vm-$SUITE:/work:rw" $USERLAND -e VM_ACTION="$ACTION" --entrypoint /bin/bash "$IMAGE" /scripts/vm-run.sh
