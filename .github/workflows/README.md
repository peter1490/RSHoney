# GitHub Actions

| Workflow | Trigger | Does |
|---|---|---|
| `ci.yml` | push to `main`/`dev`, pull requests, daily 05:17 UTC, manual | Checks below; pushes nothing |
| `release.yml` | **tags `v*.*.*` only** | Gate, signed binaries, signed multi-arch images on GHCR, signed SBOMs, draft release |
| `../dependabot.yml` | weekly | Updates action SHAs, image digests, Cargo and npm lockfiles |

## CI jobs (`ci.yml`)

| Job | What fails it |
|---|---|
| `rustfmt` | `cargo fmt --all --check`, then `rustfmt --check` on every tracked source file (`cargo fmt` does not see modules that a macro declares) |
| `clippy` | `cargo clippy --workspace --all-targets --features rsh-farm/all-services --locked -- -D warnings` |
| `test (x86_64, aarch64)` | `cargo test` of the workspace with `rsh-farm/all-services`, on native x86_64 and arm64 runners, without the performance and scale tests; then any test that skipped itself and is not on the allow list |
| `network namespace tests` | `crates/rsh-fakenet/tests/netns.sh`, `crates/rsh-edge/tests/netns.sh`: netfilter, TPROXY and packet sockets in containers with their own network namespace |
| `sensor in containers` | `cargo test -p rsh-edge --test docker` with `RSH_EDGE_DOCKER=1`, without its round-trip time bound |
| `twin containment in containers` | `cargo test -p rsh-twin --test docker_containment`, after building the gateway image |
| `deployment checks` | `deploy/validate.sh --strict`: zone model, firewall rules, OpenTofu, Kubernetes, policies, every shipped configuration parsed by the real binary, systemd units, the fetch proxy, alert rules, runbooks and Ansible lint. `--strict` leaves role convergence out (`deploy/validate.sh`) |
| `cargo-deny` | `cargo deny --all-features check`: advisories, licences, bans (OpenSSL), sources. Policy in `/deny.toml`. |
| `dependency audit` | `just audit` (cargo-audit with the accepted advisories of `deny.toml`); on PRs, GitHub dependency review (informative until the dependency graph is enabled on the repository) |
| `SBOM (CycloneDX)` | `just sbom` (one CycloneDX 1.5 JSON per workspace crate) and `npm sbom` for the console; uploaded as artifact `sbom-<sha>` (30 days) |
| `console` | `npm ci --ignore-scripts`, lint, typecheck, test, build, `npm audit --omit=dev --audit-level=high`. Skipped with a notice while `console/package-lock.json` does not exist. |
| `Dockerfiles, workflows, pins` | hadolint, actionlint (with shellcheck), `just check-pins`, `docker compose config` of the dev stack |
| `image <service>` | `deploy/docker/rust.Dockerfile` for every service crate that has a bin target (computed by `plan images`), no push |
| `image rsh-console` | `deploy/docker/console.Dockerfile`, no push |

The daily run exists so that a new RustSec advisory fails CI without anyone
pushing.

## Skipped tests

Tests that need Docker, a tool or a reference system return early and print why.
Cargo counts them as passed, so the jobs run with `--show-output` and
[`ci/skips.py`](../ci/skips.py) prints every `SKIPPED` line and fails the job on
one that [`ci/allowed-skips.txt`](../ci/allowed-skips.txt) does not list, with
its reason, for that job. The container jobs allow none. A test that returns
early without printing "skip" is not seen.

## Performance tests

No performance or scale test decides a build. They are listed with their reason
in [`ci/performance-tests.txt`](../ci/performance-tests.txt) and passed to the
test binaries as `--skip`; rsh-store's ClickHouse `load` step is left out of
`RSH_STORE_STEPS`, `RSH_LAB_TIMING` is not set and `RSH_EDGE_DOCKER_NO_TIMING`
is.

## Security conventions

- `permissions: {}` at workflow level; every job declares the minimum (CI:
  `contents: read` only). No secrets are used: CI needs none, the release
  uses `GITHUB_TOKEN` and the job's OIDC token (keyless signing).
- Every third-party action is pinned to a full commit SHA with the version in
  a comment; `just check-pins` rejects a tag reference. Dependabot keeps the
  SHAs current.
- `actions/checkout` never persists the token.
- Dependabot reads `FROM` lines, not `ARG …IMAGE=` defaults: the base images
  of `deploy/docker/*.Dockerfile` (pinned through build arguments) are bumped
  by hand, tag and digest together; compose images are covered.
- Caches are written by pushes and scheduled runs only, never by pull
  requests; release builds use no cache at all.
- Tools are installed at pinned versions: cargo-deny 0.22.3, cargo-audit
  0.23.0, cargo-cyclonedx 0.5.10, just 1.59.0 (via `taiki-e/install-action`,
  checksum-verified); hadolint and actionlint run from images pinned by
  digest; Node 24.24.0; the Rust toolchain comes from `rust-toolchain.toml`
  (`.github/actions/setup-rust`).

## Release (`release.yml`)

1. **gate**: tag must equal the workspace version; fmt, clippy and tests (with
   `rsh-farm/all-services`, without the performance tests), cargo-deny, pins.
   The released rsh-farm binary and image are built with `all-services`.
2. **binaries**: `x86_64-` and `aarch64-unknown-linux-gnu` on native runners, of each
   service and of `rsh-twin-agent` (the root service of a twin host, no image);
   reproducible tarballs (`SOURCE_DATE_EPOCH` = commit time), `SHA256SUMS`,
   a Sigstore bundle per file (`cosign sign-blob`, keyless), and a GitHub
   build-provenance attestation.
3. **images**: per-architecture builds pushed by digest, merged into
   multi-arch manifests (`<version>`, `<major>.<minor>`, `sha-<commit>`) at
   `ghcr.io/<owner>/rshoney/<service>`, with BuildKit SBOM and max-mode
   provenance, a keyless cosign signature and a GitHub provenance attestation
   stored in the registry. The console image is built the same way when
   `console/` exists.
4. **sbom**: CycloneDX SBOMs bundled and signed.
5. **release**: a **draft** GitHub release with every artifact; a person
   reviews and publishes it.

Verification commands: [`deploy/docker/README.md`](../../deploy/docker/README.md#verifying-a-release).

Permissions used by the release: `contents: read` everywhere,
`id-token: write` + `attestations: write` where something is signed,
`packages: write` where images are pushed, `contents: write` only in the
final job that creates the draft release.

## Verified / not verified

Verified locally: `actionlint` 1.7.12 with shellcheck passes on both
workflows; hadolint passes on the three Dockerfiles; `skips.py` fails on an
unlisted skip and passes listed ones (sample logs); the checks that the
`deployment checks` job runs were run with `deploy/validate.sh`
(see [`deploy/README.md`](../../deploy/README.md#tests-and-evidence)).

Not verified: neither workflow has run on GitHub yet. Assumptions to check on
the first run: arm64 hosted runners (`ubuntu-24.04-arm`) are available to
this repository; the disk of a hosted runner holds the test build with
`all-services`; the netns, sensor and twin jobs work on a hosted runner (their
scripts and tests were not run as CI runs them); which tests skip there (the
allow list was written from the test sources, so the first run may name more);
GHCR package creation is allowed for the organisation;
dependency review needs the dependency graph (GitHub Advanced Security on a
private repository); keyless signing writes to the public Sigstore
transparency log (Rekor), which records the repository and workflow identity
of each signature: decide whether that is acceptable (docs/07 §5.1, §5.4)
or point cosign at a private Sigstore instance.
