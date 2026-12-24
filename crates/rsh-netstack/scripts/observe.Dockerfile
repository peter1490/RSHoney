# The image both ends of the observation run from: a pinned Debian with the tools that read
# and set up the link, and the two fingerprinting tools whose readings are recorded.
FROM debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
 && apt-get install -y --no-install-recommends ethtool iproute2 nmap p0f procps socat \
 && rm -rf /var/lib/apt/lists/*
