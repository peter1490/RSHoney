# Container images (`deploy/docker`)

| File | Builds |
|---|---|
| `rust.Dockerfile` | Any RSHoney Rust binary (`rsh-farm`, `rsh-edge`, `rsh-workers`, `rsh-api`, `rsh-cli`, `rsh-mcp`, `rsh-lab`), selected by build argument |
| `rust.Dockerfile.dockerignore` | Build-context allow-list for the above (manifests, lockfile, toolchain pin, `crates/`) |
| `console.Dockerfile` | The admin console (`console/`) as a static build behind static-web-server |
| `console.Dockerfile.dockerignore` | Build-context allow-list for the above (`console/`, `deploy/docker/console/`) |
| `console/sws.toml` | Web server configuration and security headers for the console |
| `hadolint.yaml` | Dockerfile lint configuration (`just lint-docker`) |

BuildKit (Docker 23+) is required: the Dockerfiles use cache mounts and
per-Dockerfile ignore files.

## Rust binaries

```sh
just image rsh-farm                     # -> rshoney/rsh-farm:dev
just images                             # every service that has a bin target
docker build -f deploy/docker/rust.Dockerfile --build-arg PACKAGE=rsh-api -t rshoney/rsh-api:dev .
```

| Build argument | Default | Meaning |
|---|---|---|
| `PACKAGE` | – (required) | Cargo package |
| `BIN` | `PACKAGE` | Binary target |
| `PROFILE` | `release` | Cargo profile |
| `FEATURES` | none | Comma-separated features |
| `VERSION`, `REVISION` | `dev`, `unknown` | OCI labels |
| `RUST_IMAGE`, `RUNTIME_IMAGE`, `RUST_TOOLCHAIN`, `CARGO_CHEF_VERSION` | pinned | Change only together with `rust-toolchain.toml` (`just check-pins`) |

Stages:

1. **chef**: `rust:1.97.0-slim-trixie` pinned by digest, `cargo-chef` 0.1.78
   installed with `--locked`. `RUSTUP_TOOLCHAIN` is set to the image's
   toolchain, which `just check-pins` keeps equal to `rust-toolchain.toml`.
2. **planner**: `cargo chef prepare` turns the workspace manifests into a
   recipe.
3. **builder**: `cargo chef cook` builds only the dependencies of `PACKAGE`
   (a cached layer, invalidated by `Cargo.toml`/`Cargo.lock` changes), then
   `cargo build --locked` builds the binary. The binary is refused if it links
   `libssl`/`libcrypto`. Shared libraries it needs beyond glibc (in practice
   `libgcc_s`) are copied next to it.
4. **runtime**: `gcr.io/distroless/base-nossl-debian13:nonroot` pinned by
   digest: glibc, CA certificates, tzdata; **no OpenSSL, no shell, no package
   manager**. (The `cc` distroless variant was rejected because it ships
   `libssl3`.)

Runtime contract:

- runs as uid/gid `65532` (`nonroot`), numeric so `runAsNonRoot` can check it;
- expects a read-only root filesystem (`docker run --read-only`,
  `readOnlyRootFilesystem: true`) and no capabilities; mount a volume or tmpfs
  for anything the binary writes;
- `ENTRYPOINT ["/usr/local/bin/entrypoint"]`, a symlink to
  `/usr/local/bin/<BIN>` (exec-form entrypoints cannot expand build
  arguments). Binaries that print usage should set their clap `name`, since
  `argv[0]` is `entrypoint`;
- no `EXPOSE` and no `HEALTHCHECK`: ports and probes are per binary and
  belong to the deployment (there is no shell to run a probe command anyway).

## Console

```sh
just image-console                                   # connect-src 'self'
just image-console "'self' https://sso.example.test" # API/IdP on other origins
```

| Build argument | Default | Meaning |
|---|---|---|
| `CSP_CONNECT_SRC` | `'self'` | CSP `connect-src`: the API and OIDC origins the console calls |
| `CONSOLE_DIST` | `dist` | Build output directory inside `console/` |
| `NODE_IMAGE`, `WEB_IMAGE` | pinned | Node 24.24.0 (alpine) for the build, static-web-server 2.44.3 (scratch) for serving |

- The build stage runs `npm ci --ignore-scripts` from `package-lock.json`
  (no dependency install scripts), then `npm run build`. It runs on the build
  platform, so a multi-platform image needs no emulation.
- The runtime image is static-web-server's scratch image: one static Rust
  binary, no shell; uid `65532`; listens on `8080`; `GET /health` for probes;
  works with a read-only root filesystem.
- Unknown paths serve `index.html` (client-side routing). Directory listing,
  dotfiles and symlinks are off.
- Headers on every response: `Content-Security-Policy` (`default-src 'none'`;
  `script-src`, `style-src`, `font-src`, `manifest-src`, `worker-src`
  `'self'`; `img-src 'self' data:`; `connect-src` from the build argument;
  `frame-ancestors 'none'`; `base-uri 'none'`; `form-action 'self'`;
  `object-src 'none'`), `Strict-Transport-Security`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Permissions-Policy` (sensors, camera,
  microphone, payment, USB off), `Cross-Origin-Opener-Policy`,
  `-Resource-Policy` and `-Embedder-Policy`,
  `X-Permitted-Cross-Domain-Policies: none`, `Cache-Control: no-cache`;
  `/assets/**` (content-hashed) is `immutable` for a year.
- `style-src 'self'` forbids `<style>` elements injected at runtime
  (CSS-in-JS). If the console needs them, prefer a build-time extraction over
  relaxing the policy.

## Verifying a release

The release workflow (`.github/workflows/release.yml`) signs everything
keylessly with Sigstore and records GitHub build-provenance attestations.
Replace `OWNER/REPO` and the version:

```sh
# Container image
cosign verify ghcr.io/owner/rshoney/rsh-farm:1.2.3 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/OWNER/REPO/\.github/workflows/release\.yml@refs/tags/v'
gh attestation verify oci://ghcr.io/owner/rshoney/rsh-farm:1.2.3 --repo OWNER/REPO

# Binary tarball
cosign verify-blob rsh-farm-1.2.3-x86_64-unknown-linux-gnu.tar.gz \
  --bundle rsh-farm-1.2.3-x86_64-unknown-linux-gnu.tar.gz.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/OWNER/REPO/\.github/workflows/release\.yml@refs/tags/v'
gh attestation verify rsh-farm-1.2.3-x86_64-unknown-linux-gnu.tar.gz --repo OWNER/REPO
```

Nodes that load binaries (docs/02 §9) should pin that certificate identity.

## What was verified (2026-12-14, Docker 29.10.1, arm64)

- `rust.Dockerfile` with `PACKAGE=rsh-farm` (a placeholder binary): builds in
  about 30 s cold; image 37 MB; bundles only `libgcc_s.so.1`; runs with
  `--read-only --cap-drop ALL --security-opt no-new-privileges` as
  `65532:65532`; `/bin/sh` does not exist; a rebuild reuses every layer.
- `console.Dockerfile` with a stub console (scratch context): headers above
  present; `/assets/*` immutable; client routes, `/.hidden` and
  `../`/`%2e%2e` traversal attempts all get `index.html`, never the file or
  the server configuration; `/health` 200; no shell; runs read-only.
- With the real `console/` (scaffold in progress at the time), the pipeline
  got through `npm ci --ignore-scripts`; `npm run build` then failed on
  TypeScript errors in the console sources (console owner's work in progress).
- `hadolint` (2.16.1, `hadolint.yaml`) passes on both Dockerfiles.

## Not verified, known gaps

- Only one Rust binary image was built (`rsh-farm`), on arm64 only. The other
  binaries are placeholders today; a binary that embeds files from outside
  `crates/` will need them added to `rust.Dockerfile.dockerignore`.
- Builds are not yet bit-for-bit reproducible: `SOURCE_DATE_EPOCH` is set in
  release builds, but the Rust build itself is not checked for
  reproducibility.
- glibc dynamic linking (Debian 13) was chosen over static musl to keep the
  system allocator's performance; revisit if a fully static image is wanted.
