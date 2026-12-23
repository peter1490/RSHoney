# Image for the rsh-edge Docker integration test (tests/docker.rs): the statically linked
# test build of the binary (feature test-tools, built by tests/docker/build.sh) on the pinned
# distroless base used by deploy/docker. No shell, no package manager. BASE is overridden
# only by RSH_EDGE_DOCKER_BASE (a run on a machine that does not hold the pinned image).
ARG BASE=gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b
FROM ${BASE}
COPY rsh-edge /rsh-edge
ENTRYPOINT ["/rsh-edge"]
