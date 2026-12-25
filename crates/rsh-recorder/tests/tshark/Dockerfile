# Wireshark's tshark for tests/tshark.rs. Build once:
#   docker build -t rsh-recorder-tshark:1 crates/rsh-recorder/tests/tshark
FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark \
 && rm -rf /var/lib/apt/lists/*
