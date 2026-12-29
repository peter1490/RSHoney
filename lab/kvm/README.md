# A KVM host on a Mac

Firecracker needs `/dev/kvm`. Docker Desktop has none, so the Firecracker twins
([`crates/rsh-twin`](../../crates/rsh-twin/README.md), [`twins/`](../../twins/README.md)) are
developed in a small Debian VM with nested virtualisation (Apple M3 or later, macOS 15 or later).

```sh
lab/kvm/kvm.sh up                          # about two minutes the first time
lab/kvm/kvm.sh sh sudo firecracker --version
lab/kvm/kvm.sh put file /var/tmp/          # nothing of the Mac is mounted: copy in and out
lab/kvm/kvm.sh stop
```

Lima, Firecracker and the Debian image are pinned by digest. All of it lives in `lab/out/kvm`.
No port of the VM is forwarded to the Mac. There is one VM per machine: git worktrees share it.
launchd runs it (job `rshoney.kvm`, not installed: gone after `stop` or a restart of the Mac), so it does
not end with the terminal that started it.

To run a crate's Linux tests in it, build them on the Mac and copy the test binary:

```sh
cd crates/rsh-twin
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo test --no-run --target aarch64-unknown-linux-musl --test vm_drivers
```

## Measured here (29 December 2026, M4 Pro, macOS 27.3)

An unmodified Debian 13 with its own kernel and initrd boots in Firecracker 1.19.0. With
`--enable-pci` it takes 3.8 s (`systemd-analyze`); with the default MMIO devices, 16 s. A snapshot
(MMIO) loads in 10 ms and answers its first SSH command 2.7 s later; its clock then still shows the
time the snapshot was taken. These are single runs under nested virtualisation, not the times of a
production host.

A production host is an x86_64 Linux machine with KVM; this one is arm64. Images, kernels and
snapshots of one do not run on the other.
