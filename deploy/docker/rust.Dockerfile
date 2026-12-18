# One parameterised image for every RSHoney Rust binary.
#
#   docker build -f deploy/docker/rust.Dockerfile \
#     --build-arg PACKAGE=rsh-farm -t rshoney/rsh-farm:dev .
#
# Build arguments
#   PACKAGE   cargo package to build (required), e.g. rsh-farm
#   BIN       binary target inside that package (default: PACKAGE)
#   PROFILE   cargo profile (default: release)
#   FEATURES  comma-separated cargo features (default: none)
#
# Stages
#   chef     pinned Rust toolchain + cargo-chef
#   planner  computes the dependency recipe from manifests only
#   builder  compiles dependencies (cached layer), then the binary
#   runtime  distroless glibc base without OpenSSL, non-root, no shell
#
# The runtime image expects a read-only root filesystem (docker run
# --read-only / readOnlyRootFilesystem: true); mount a volume or tmpfs for
# anything the binary writes. The build context is filtered by
# rust.Dockerfile.dockerignore (allow-list).

# Bump tag and digest together. RUST_TOOLCHAIN must equal the channel in
# rust-toolchain.toml (`just check-pins` and CI verify it).
ARG RUST_IMAGE=rust:1.97.0-slim-trixie@sha256:686a437ead83701e8f871e66e838c3ec55f46b5fc235b025756396ac823bdc51
ARG RUNTIME_IMAGE=gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b

# ---------------------------------------------------------------------------
FROM ${RUST_IMAGE} AS chef
ARG RUST_TOOLCHAIN=1.97.0
ARG CARGO_CHEF_VERSION=0.1.78
# Use the image's toolchain even though rust-toolchain.toml is in the context:
# rustup would otherwise try to download the rustfmt and clippy components it
# lists, which a release build does not need.
ENV RUSTUP_TOOLCHAIN=${RUST_TOOLCHAIN} \
    CARGO_TERM_COLOR=never \
    CARGO_INCREMENTAL=0 \
    CARGO_NET_RETRY=5
RUN --mount=type=cache,id=rsh-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    cargo install cargo-chef --version "${CARGO_CHEF_VERSION}" --locked \
 && rm -rf /usr/local/cargo/registry/src
WORKDIR /src

# ---------------------------------------------------------------------------
FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# ---------------------------------------------------------------------------
FROM chef AS builder
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG PACKAGE
ARG BIN=${PACKAGE}
ARG PROFILE=release
ARG FEATURES=""
RUN if [ -z "${PACKAGE}" ]; then echo "error: --build-arg PACKAGE=<crate> is required" >&2; exit 1; fi

# Dependencies only: this layer is reused until Cargo.toml/Cargo.lock change.
COPY --from=planner /src/recipe.json recipe.json
RUN --mount=type=cache,id=rsh-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=rsh-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    cargo chef cook --locked --profile "${PROFILE}" --package "${PACKAGE}" \
      ${FEATURES:+--features "${FEATURES}"} --recipe-path recipe.json

COPY . .
RUN --mount=type=cache,id=rsh-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=rsh-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    cargo build --locked --profile "${PROFILE}" --package "${PACKAGE}" --bin "${BIN}" \
      ${FEATURES:+--features "${FEATURES}"}

# Stage the binary and the few shared libraries it needs beyond glibc
# (typically libgcc_s for unwinding) at their real paths under /out, and
# refuse a binary that links OpenSSL.
RUN set -eu; \
    dir="${PROFILE}"; if [ "${PROFILE}" = "dev" ]; then dir=debug; fi; \
    bin="target/${dir}/${BIN}"; \
    install -D -m 0755 "${bin}" "/out/usr/local/bin/${BIN}"; \
    ln -s "${BIN}" /out/usr/local/bin/entrypoint; \
    if ldd "${bin}" | grep -Eq 'lib(ssl|crypto)\.so'; then \
      echo "error: ${BIN} links OpenSSL; see deny.toml" >&2; exit 1; \
    fi; \
    ldd "${bin}" | awk '$2 == "=>" && $3 ~ /^\// { print $3 }' | while read -r lib; do \
      name="$(basename "${lib}")"; \
      case "${name}" in \
        libc.so.*|libm.so.*|libpthread.so.*|libdl.so.*|librt.so.*|ld-linux*) continue ;; \
      esac; \
      real="$(readlink -f "${lib}")"; \
      install -D -m 0644 "${real}" "/out$(dirname "${real}")/${name}"; \
      echo "bundled ${name}"; \
    done

# ---------------------------------------------------------------------------
FROM ${RUNTIME_IMAGE} AS runtime
ARG PACKAGE
ARG BIN=${PACKAGE}
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="${BIN}" \
      org.opencontainers.image.description="RSHoney ${BIN}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="LicenseRef-Proprietary" \
      org.opencontainers.image.vendor="RSHoney"
COPY --from=builder /out/ /
# distroless `nonroot` user; numeric so that runAsNonRoot can verify it.
USER 65532:65532
WORKDIR /home/nonroot
# `entrypoint` is a symlink to /usr/local/bin/${BIN}: exec-form ENTRYPOINT
# cannot expand build arguments.
ENTRYPOINT ["/usr/local/bin/entrypoint"]
