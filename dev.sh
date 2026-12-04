#!/bin/sh
set -eu
cd "$(dirname "$0")"
ROOT=$(pwd)
if [ ! -f .build-path ]; then
  SCRATCH=$(mktemp -d /dev/shm/tailweave-build-XXXXXXXX)
  chmod 700 "$SCRATCH"
  mkdir "$SCRATCH/cargo" "$SCRATCH/target" "$SCRATCH/out"
  printf '%s\n' "$SCRATCH" > .build-path
fi
SCRATCH=$(cat .build-path)
case "$SCRATCH" in /dev/shm/tailweave-build-*) ;; *) exit 2;; esac
case "${SCRATCH#/dev/shm/tailweave-build-}" in ""|*[!A-Za-z0-9]*) exit 2;; esac
[ -d "$SCRATCH" ] && [ ! -L "$SCRATCH" ]
[ "$(stat -c %u "$SCRATCH")" = "$(id -u)" ]
[ "$(podman info --format '{{.Host.Security.Rootless}}')" = true ]
IMAGE=docker.io/library/rust@sha256:4715c3ad743951a3cea90e8b432f2a17e0ef5f3f3c3abf75108879e783b396f0
ACTION=${1:-test}
RUNTIME=localhost/tailweave-vm:1
case "$ACTION" in
 inventory)
  exec timeout 60s podman run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    --network=none --ipc=private --pid=private --cpus=1 --memory=512m --pids-limit=64 \
    --tmpfs /tmp:rw,size=64m -v "$ROOT/scripts:/scripts:ro" -v "$ROOT/Cargo.lock:/input/Cargo.lock:ro" \
    -v "$SCRATCH/out:/build/out:rw" --entrypoint /usr/bin/python3 "$RUNTIME" -I -S /scripts/inventory.py
  ;;
esac
NETWORK=none
case "$ACTION" in fetch|tools) NETWORK=slirp4netns;; esac
timeout 900s podman run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --network="$NETWORK" --ipc=private --pid=private --cpus=6 --memory=12g --pids-limit=512 \
  --tmpfs /tmp:rw,size=2g,mode=1777 --tmpfs /run:rw,size=32m \
  -v "$ROOT:/input:ro" -v "$SCRATCH:/build:rw" \
  -e RUSTUP_HOME=/build/rustup -e CARGO_HOME=/build/cargo -e CARGO_TARGET_DIR=/build/target -e CARGO_BUILD_JOBS=6 \
  "$IMAGE" sh -eu -c '
    if [ ! -d /build/rustup ]; then cp -a /usr/local/rustup /build/rustup; fi
    mkdir /tmp/source; cp -r /input/Cargo.toml /input/src /input/tests /input/fixtures /tmp/source/
    if [ -f /input/Cargo.lock ]; then cp /input/Cargo.lock /tmp/source/; fi
    cd /tmp/source
    case "$1" in
      tools) rustup component add clippy rustfmt; rustc --version; cargo --version;;
      fetch) if [ ! -f Cargo.lock ]; then cargo generate-lockfile; fi; cargo fetch --locked; cp Cargo.lock /build/out/Cargo.lock;;
      test) cargo test --locked --offline;;
      build-vm-tests) cargo build --release --bin tailweave-vm-tests --features vm-fixtures --locked --offline;;
      build) cargo build --release --bin tailweave --bin tailweave-broker --locked --offline;;
      screens) cargo test --locked --offline --lib tui::tests::screens -- --nocapture;;
      fmt) cargo fmt; cp -r src tests /build/out/;;
      fmt-check) cargo fmt --check;;
      lint-vm) cargo clippy --all-targets --features vm-fixtures --locked --offline -- -D warnings;;
      lint-core) cargo clippy --all-targets --locked --offline -- -D warnings;;
      metadata) cargo metadata --locked --offline --format-version=1 > /build/out/core-metadata.json;
        cargo metadata --locked --offline --filter-platform x86_64-unknown-linux-gnu --format-version=1 > /build/out/core-linux-metadata.json;
        cargo tree --locked --offline > /build/out/core-tree.txt;;
      inventory-build) cargo build --release --bin tailweave --bin tailweave-broker --locked --offline --message-format=json > /build/out/core-build.jsonl;;
      *) exit 2;;
    esac
  ' sh "$ACTION"
if [ "$ACTION" = fetch ]; then cp "$SCRATCH/out/Cargo.lock" Cargo.lock; fi
