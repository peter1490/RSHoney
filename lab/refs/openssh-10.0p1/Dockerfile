# OpenSSH server as packaged by Debian 13 (trixie). Every package comes from the
# Debian snapshot archive at SNAPSHOT, so a rebuild installs the same versions.
# Host keys are not baked in: the entrypoint installs the ones prepare.sh
# generated under lab/out/keys/, so they survive rebuilds.
FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG SNAPSHOT=20261123T000000Z
RUN set -eux; \
    printf '%s\n' \
      'Types: deb' "URIs: http://snapshot.debian.org/archive/debian/${SNAPSHOT}" 'Suites: trixie trixie-updates' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' '' \
      'Types: deb' "URIs: http://snapshot.debian.org/archive/debian-security/${SNAPSHOT}" 'Suites: trixie-security' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' \
      > /etc/apt/sources.list.d/debian.sources; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server=1:10.0p1-7+deb13u4; \
    rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*; \
    mkdir -p /run/sshd
# Accounts of the persona (lab-only passwords, listed in a/target.yaml).
RUN set -eux; \
    useradd -m -s /bin/bash -c 'John Smith' jsmith; \
    useradd -m -s /bin/bash -c 'Maria Lopez' mlopez; \
    useradd -m -s /bin/bash -c 'Deployment' deploy; \
    printf '%s\n' 'jsmith:Northwind2026!' 'mlopez:Welcome123' 'deploy:deploy' | chpasswd
COPY entrypoint.sh /usr/local/sbin/rshlab-entrypoint
RUN chmod 0755 /usr/local/sbin/rshlab-entrypoint
EXPOSE 22
ENTRYPOINT ["/usr/local/sbin/rshlab-entrypoint"]
