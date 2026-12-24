# Suricata (GPL-2.0) from Debian, run offline on pcaps to produce real EVE records.
#
#   docker build -t rsh-attrib-suricata:7 capture/suricata
#   docker build -t rsh-attrib-suricata:8 --build-arg SUITE=trixie-backports capture/suricata
FROM debian:trixie-20261123-slim
ARG SUITE=trixie
RUN set -eu; \
    if [ "$SUITE" != trixie ]; then \
      echo "deb http://deb.debian.org/debian $SUITE main" > /etc/apt/sources.list.d/extra.list; \
    fi; \
    apt-get update -q; \
    apt-get install -y -q --no-install-recommends -t "$SUITE" suricata; \
    rm -rf /var/lib/apt/lists/*
