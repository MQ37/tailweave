# Contributing

Read [SPEC.md](SPEC.md), [SECURITY.md](SECURITY.md) and [docs/RUNTIME.md](docs/RUNTIME.md) first.

- **Isolation.** Builds, tests and Cargo run in rootless Podman through `dev.sh` and `vm.sh` (read-only root, no capabilities, no network except `dev.sh tools|fetch`, `vm.sh image|acquire`). `vm.sh distro-test` is the exception: it installs packages from the Debian, Ubuntu and Arch repositories in disposable, writable containers with only the capabilities the package managers need. Kernel networking is tested only in the disposable QEMU guest, never on the host.
- **Dependencies.** Keep the four exactly pinned crates and the checked-in `Cargo.lock`; builds are `--locked --offline`. No JavaScript, GUI toolkit or network code beyond what is there.
- **Fail closed.** Refuse ambiguous addresses, routes or DNS authority rather than guess. Mutate only objects Tailweave owns and read them back. Nothing may be hardcoded to an account, tailnet, hostname or company network; email is a display field, never an ID.
- **Tests first.** Reproduce a bug in a unit test or VM fixture, then fix it, and check that the new test fails without the fix. VM fixtures are labelled fixtures, never presented as real networks.
- **TUI.** `render()` stays pure; `sh dev.sh screens` prints the sample screens and a test checks every screen fits the terminal exactly. Broker calls never run on the main thread.
- **Before a change is done:** `sh dev.sh test fmt-check lint-core lint-vm build build-vm-tests`, `sh vm.sh test`, `sh vm.sh compat-test`, `sh vm.sh arch-test`, `sh vm.sh setup-test` and `sh vm.sh setup-rs-test`; `sh vm.sh distro-test` when setup's package steps change. Record real-network checks and limitations in VALIDATION.md.
