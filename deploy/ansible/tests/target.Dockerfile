# syntax=docker/dockerfile:1
# Stand-in host for the role tests: Debian 13 with systemd as PID 1 and every
# package the roles install already present, so that converging needs no
# network (tests run with no network). KVM and Firecracker cannot work in a
# container; the twin_host test turns the KVM check off. Debian packages are not
# version-pinned (DL3008): the archive drops superseded versions; the base image
# is pinned by digest.
# hadolint global ignore=DL3008
ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
FROM ${DEBIAN_IMAGE}
ENV container=docker DEBIAN_FRONTEND=noninteractive
# The tests run this image privileged, on the kernel of the Docker host, which
# every other container shares. The second `mask` keeps its boot away from that
# kernel: systemd-binfmt drops all registered emulators (Docker Desktop loses
# amd64), and the others set sysctls, load modules or audit rules. The services
# installed for one role each are disabled (a role enables its own), and so are
# chrony and auditd, which would step the clock and load rules.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus python3 python3-apt sudo ca-certificates procps \
      nftables chrony unattended-upgrades apt-listchanges auditd audispd-plugins \
      rsyslog rsyslog-gnutls openssh-server iproute2 ethtool conntrack \
      wireguard-tools tinyproxy haproxy xfsprogs systemd-resolved- \
      python3-minimal curl python3-venv git \
      qemu-system-x86 qemu-utils ovmf bridge-utils jq \
 && apt-get clean && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/ssh/ssh_host_*_key* \
 && { systemctl mask getty.target console-getty.service systemd-logind.service 2>/dev/null || true; } \
 && systemctl mask systemd-binfmt.service proc-sys-fs-binfmt_misc.automount \
      proc-sys-fs-binfmt_misc.mount systemd-sysctl.service systemd-modules-load.service \
      systemd-journald-audit.socket audit-rules.service \
      sys-kernel-config.mount sys-kernel-debug.mount sys-kernel-tracing.mount \
 && systemctl disable tinyproxy haproxy chrony auditd
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
