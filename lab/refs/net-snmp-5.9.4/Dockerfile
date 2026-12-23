# Net-SNMP snmpd as packaged by Debian 13 (trixie), with the package's own snmpd.conf and
# the listening address, communities and users the lab adds (snmpd.conf.d/rshlab.conf,
# rshlab-users.conf). Every package comes from the Debian snapshot archive at SNAPSHOT.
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
      snmpd=5.9.4+dfsg-2+deb13u1 libsnmp40t64=5.9.4+dfsg-2+deb13u1 libsnmp-base=5.9.4+dfsg-2+deb13u1; \
    rm -rf /var/lib/apt/lists/*
# The stock snmpd.conf listens on the loopback only: listen on every address, UDP and TCP.
RUN sed -i 's/^agentaddress .*/agentaddress  udp:161,tcp:161/' /etc/snmp/snmpd.conf && grep -q '^agentaddress  udp:161,tcp:161$' /etc/snmp/snmpd.conf
COPY rshlab.conf /etc/snmp/snmpd.conf.d/rshlab.conf
COPY rshlab-users.conf /var/lib/snmp/snmpd.conf
RUN chown Debian-snmp:Debian-snmp /var/lib/snmp/snmpd.conf && chmod 0600 /var/lib/snmp/snmpd.conf
EXPOSE 161/udp 161
# The command line of the package's systemd unit.
ENTRYPOINT ["/usr/sbin/snmpd", "-LOw", "-u", "Debian-snmp", "-g", "Debian-snmp", "-I", "-smux,mteTrigger,mteTriggerConf", "-f"]
