# NetExec on top of the tools image (../tools/Dockerfile), for share and user enumeration and
# password spraying in the tool-level comparison.
#
#   docker build -t rsh-proto-smb-tools:1 crates/rsh-proto-smb/tests/docker/tools
#   docker build -t rsh-proto-smb-netexec:1 crates/rsh-proto-smb/tests/docker/netexec
#
# NetExec is not published on PyPI. It is installed from its Git repository at the commit of
# release tag v1.4.0 into a virtual environment. Two of its dependencies (aardwolf, arc4) have
# no arm64 wheels, so a builder stage with Debian's compilers builds them; only the virtual
# environment is copied into the final image. Python packages other than NetExec and dploot are
# resolved by pip at build time and are not pinned.
FROM rsh-proto-smb-tools:1 AS build
# refs/tags/v1.4.0 of https://github.com/Pennyw0rth/NetExec
ARG NETEXEC_COMMIT=806e4c73b21fca54b5a6b79cf39fde5c01c89a45
RUN set -eux; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential python3-dev rustc cargo pkg-config libssl-dev libffi-dev; \
    python3 -m venv /opt/nxc; \
    /opt/nxc/bin/pip install --no-cache-dir "git+https://github.com/Pennyw0rth/NetExec@${NETEXEC_COMMIT}"; \
    (/opt/nxc/bin/nxc --version || true)
# NetExec v1.4.0 declares dploot without an upper bound; dploot 4 removed dploot.lib.smb, which
# NetExec imports, so every `nxc smb` run fails. Pin the last 3.1 release.
RUN /opt/nxc/bin/pip install --no-cache-dir --no-deps "dploot==3.1.2" \
    && cd /tmp && /opt/nxc/bin/python -c "import nxc.protocols.smb"

FROM rsh-proto-smb-tools:1
COPY --from=build /opt/nxc /opt/nxc
RUN ln -s /opt/nxc/bin/nxc /usr/local/bin/nxc && (nxc --version || true)
ENV HOME=/root
