# Image for the rsh-edge Docker integration test (tests/docker.rs): the statically linked
# test build of the binary (feature test-tools, built by tests/docker/build.sh) on the pinned
# distroless base used by deploy/docker. No shell, no package manager.
FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b
COPY rsh-edge /rsh-edge
ENTRYPOINT ["/rsh-edge"]
