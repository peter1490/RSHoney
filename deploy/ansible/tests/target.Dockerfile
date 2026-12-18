# syntax=docker/dockerfile:1
# Stand-in host for the role tests: Debian 13 with systemd as PID 1 and every
# package the roles install already present, so that converging needs no
# network (tests run on an --internal Docker network). Packages that cannot
# work in a container (QEMU/KVM, Firecracker) are left out; the twin_host test
# turns them off. Debian packages are not version-pinned (DL3008): the archive
# drops superseded versions; the base image is pinned by digest.
# hadolint global ignore=DL3008
ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
FROM ${DEBIAN_IMAGE}
ENV container=docker DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus python3 python3-apt sudo ca-certificates procps \
      nftables chrony unattended-upgrades apt-listchanges auditd audispd-plugins \
      rsyslog rsyslog-gnutls openssh-server iproute2 ethtool conntrack \
      wireguard-tools tinyproxy haproxy xfsprogs systemd-resolved- \
      python3-minimal curl \
 && apt-get clean && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/ssh/ssh_host_*_key* \
 && systemctl mask getty.target console-getty.service systemd-logind.service 2>/dev/null || true
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
