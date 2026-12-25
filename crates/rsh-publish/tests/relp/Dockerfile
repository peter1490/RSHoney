# rsyslog with its RELP input (imrelp), for tests/relp_rsyslog.rs.
#   docker build -t rsh-publish-relp:1 crates/rsh-publish/tests/relp
FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
    && apt-get install -y --no-install-recommends rsyslog rsyslog-relp \
    && rm -rf /var/lib/apt/lists/*
# The test mounts rsyslog.conf over /etc/rsyslog.conf.
ENTRYPOINT ["rsyslogd", "-n", "-i", "/tmp/rsyslogd.pid"]
