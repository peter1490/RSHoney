# Twin images

One directory per live twin of the catalogue (docs/04): real software in a disposable
container, run by [`rsh-twin`](../crates/rsh-twin/README.md). Each holds

- a `Dockerfile` with every input pinned (base image by digest, packages by version from a
  Debian snapshot, downloads by SHA-256) and a `build.sh` that fetches and checks them;
- `kind.yaml`, the twin kind (limits, mounts, capabilities, site persona, switches) that
  `rsh-twin` and the farm load;
- a `README.md`: the persona, the switches, and what is verified.

`debian/` is the exception to this and to what follows: a virtual machine image, built from a
persona file, with a `build.sh` that writes its `kind.yaml`.

An image holds software only: no persona, password, key or configuration. Those are given when
a twin starts. Every writable path is a tmpfs on a read-only root, so nothing of a session
survives the twin.

| Directory | Twin |
|---|---|
| [`wordpress/`](wordpress/README.md) | WordPress 7.2 (Apache, PHP, MariaDB), with four vulnerable plugins switchable as vuln packs |
| [`debian/`](debian/README.md) | Debian 13 over SSH: a Firecracker virtual machine for the [`deploy/twinhost`](../deploy/twinhost/README.md) slots |
