# GitHub Actions

| Workflow | Trigger | Does |
|---|---|---|
| `ci.yml` | push to `main`/`dev`, pull requests, daily 05:17 UTC, manual | Checks below; pushes nothing |
| `release.yml` | **tags `v*.*.*` only** | Gate, signed binaries, signed multi-arch images on GHCR, signed SBOMs, draft release |
| `../dependabot.yml` | weekly | Updates action SHAs, image digests, Cargo and npm lockfiles |

## CI jobs (`ci.yml`)

| Job | What fails it |
|---|---|
| `rustfmt` | `cargo fmt --all --check` |
| `clippy` | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| `test (x86_64, aarch64)` | `cargo test --workspace --locked --no-fail-fast` on native x86_64 and arm64 runners. Tests that need Docker skip themselves when it is missing. |
| `cargo-deny` | `cargo deny --all-features check`: advisories, licences, bans (OpenSSL), sources. Policy in `/deny.toml`. |
| `dependency audit` | `just audit` (cargo-audit with the accepted advisories of `deny.toml`); on PRs, GitHub dependency review (informative until the dependency graph is enabled on the repository) |
| `SBOM (CycloneDX)` | `just sbom` (one CycloneDX 1.5 JSON per workspace crate) and `npm sbom` for the console; uploaded as artifact `sbom-<sha>` (30 days) |
| `console` | `npm ci --ignore-scripts`, lint, typecheck, test, build, `npm audit --omit=dev --audit-level=high`. Skipped with a notice while `console/package-lock.json` does not exist. |
| `Dockerfiles, workflows, pins` | hadolint, actionlint (with shellcheck), `just check-pins`, `docker compose config` of the dev stack |
| `image <service>` | `deploy/docker/rust.Dockerfile` for every service crate that has a bin target (computed by `plan images`), no push |
| `image rsh-console` | `deploy/docker/console.Dockerfile`, no push |

The daily run exists so that a new RustSec advisory fails CI without anyone
pushing.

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

1. **gate**: tag must equal the workspace version; fmt, clippy, tests,
   cargo-deny, pins.
2. **binaries**: `x86_64-` and `aarch64-unknown-linux-gnu` on native runners;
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
workflows; `just check-pins` passes and fails as expected on a scratch copy
with a drifted toolchain, an unpinned image and a tag-pinned action;
`just deny`, `just audit`, `just sbom` and `just lint-docker` pass; the image
build was run for one binary.

Not verified: neither workflow has run on GitHub yet. Assumptions to check on
the first run: arm64 hosted runners (`ubuntu-24.04-arm`) are available to
this repository; GHCR package creation is allowed for the organisation;
dependency review needs the dependency graph (GitHub Advanced Security on a
private repository); keyless signing writes to the public Sigstore
transparency log (Rekor), which records the repository and workflow identity
of each signature: decide whether that is acceptable (docs/07 §5.1, §5.4)
or point cosign at a private Sigstore instance.
