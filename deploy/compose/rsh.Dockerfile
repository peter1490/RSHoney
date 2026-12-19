# Every RSHoney server binary of the single-host deployment, compiled once.
#
#   docker build -f deploy/compose/rsh.Dockerfile --target runtime -t rshoney/rsh:local .
#   docker build -f deploy/compose/rsh.Dockerfile --target tools   -t rshoney/rsh-tools:local .
#
# deploy/compose/compose.yaml builds both targets. One `cargo build` compiles
# rsh-api, rsh-workers, rsh-farm and the rsh CLI together, so their shared
# dependencies compile once (deploy/docker/rust.Dockerfile builds one binary
# per image, which compiles them once per binary).
#
# Targets
#   runtime  distroless glibc base without OpenSSL, no shell, uid 65532; the
#            compose file picks the binary with `entrypoint:`
#   tools    Debian slim + the same binaries, sh, curl, jq, openssl and
#            python3-minimal: the bootstrap jobs (keys, migrations, fleet seed)
#
# Build arguments
#   FARM_FEATURES     rsh-farm service groups (default all-services)
#   CARGO_BUILD_JOBS  parallel compiler jobs (default 6; lower it if the
#                     build runs out of memory)
#
# The build context is filtered by rsh.Dockerfile.dockerignore (allow-list).

# Same pins as deploy/docker/rust.Dockerfile: bump them together
# (`just check-pins` verifies the toolchain there).
ARG RUST_IMAGE=rust:1.97.0-slim-trixie@sha256:686a437ead83701e8f871e66e838c3ec55f46b5fc235b025756396ac823bdc51
ARG RUNTIME_IMAGE=gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b
ARG TOOLS_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# ---------------------------------------------------------------------------
FROM ${RUST_IMAGE} AS builder
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG RUST_TOOLCHAIN=1.97.0
ARG FARM_FEATURES=all-services
ARG CARGO_BUILD_JOBS=6
# The image's toolchain, not rust-toolchain.toml's component list (see
# deploy/docker/rust.Dockerfile).
ENV RUSTUP_TOOLCHAIN=${RUST_TOOLCHAIN} \
    CARGO_TERM_COLOR=never \
    CARGO_INCREMENTAL=0 \
    CARGO_NET_RETRY=5 \
    CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}
WORKDIR /src
COPY . .
# The target directory is a cache mount: a rebuild after a source change only
# recompiles what changed. Binaries are copied out of it before the step ends.
RUN --mount=type=cache,id=rsh-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=rsh-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=rsh-compose-target,target=/src/target,sharing=locked \
    set -eu; \
    cargo build --locked --release \
      -p rsh-api -p rsh-workers -p rsh-farm -p rsh-cli \
      --bin rsh-api --bin rsh-workers --bin rsh-farm --bin rsh \
      --features "rsh-farm/${FARM_FEATURES}"; \
    for bin in rsh-api rsh-workers rsh-farm rsh; do \
      install -D -m 0755 "target/release/${bin}" "/out/usr/local/bin/${bin}"; \
      if ldd "target/release/${bin}" | grep -Eq 'lib(ssl|crypto)\.so'; then \
        echo "error: ${bin} links OpenSSL; see deny.toml" >&2; exit 1; \
      fi; \
    done; \
    # Shared libraries beyond glibc (in practice libgcc_s), at their real paths.
    for bin in rsh-api rsh-workers rsh-farm rsh; do ldd "target/release/${bin}"; done \
      | awk '$2 == "=>" && $3 ~ /^\// { print $3 }' | sort -u | while read -r lib; do \
        name="$(basename "${lib}")"; \
        case "${name}" in \
          libc.so.*|libm.so.*|libpthread.so.*|libdl.so.*|librt.so.*|ld-linux*) continue ;; \
        esac; \
        real="$(readlink -f "${lib}")"; \
        install -D -m 0644 "${real}" "/out$(dirname "${real}")/${name}"; \
        echo "bundled ${name}"; \
      done

# ---------------------------------------------------------------------------
FROM ${TOOLS_IMAGE} AS tools
# Debian package versions are not pinned: the base image is pinned by digest
# (one Debian release), and trixie's archive drops superseded point versions,
# which would break a pinned build. These tools never face attacker input.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl jq openssl python3-minimal \
 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /out/usr/local/bin/ /usr/local/bin/
USER 65532:65532
WORKDIR /tmp

# ---------------------------------------------------------------------------
# The farm network's host firewall rule (bootstrap/guard.sh): nft and a shell,
# nothing of RSHoney's own. Does not need the builder stage.
FROM ${TOOLS_IMAGE} AS guard
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables \
 && rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------------------
FROM ${RUNTIME_IMAGE} AS runtime
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="rsh" \
      org.opencontainers.image.description="RSHoney rsh-api, rsh-workers, rsh-farm and rsh (single-host deployment)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="LicenseRef-Proprietary" \
      org.opencontainers.image.vendor="RSHoney"
COPY --from=builder /out/ /
USER 65532:65532
WORKDIR /home/nonroot
