# Clients used as the second ("b") environment of the captures: other versions than the
# host's. Built from Debian 13 packages.
FROM debian:trixie-20261123-slim
RUN apt-get update -q \
 && apt-get install -y -q --no-install-recommends curl python3 python3-requests masscan libpcap0.8t64 ca-certificates wget hydra ffuf sqlmap perl libnet-ssleay-perl libjson-perl libxml-writer-perl \
 && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
