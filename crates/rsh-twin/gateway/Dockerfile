# Helper image of the rsh-twin Docker driver: egress agent, gateway and bandwidth shaper.
# Build it on the twin host and set `helper_image` to its tag; the driver never pulls it.
#
#   docker build -t rsh-twin-gateway:latest crates/rsh-twin/gateway
#
# That image relays TCP and DNS; other UDP from twins is dropped. To have it relayed too
# (`gateway.udp_upstream`), build with the `rsh-udp-relay` program:
#
#   crates/rsh-twin/gateway/build.sh rsh-twin-gateway:latest
#
# Everything the containers run is passed by the driver as typed values (addresses, ports,
# numbers, the twin identifier); the image holds only the tools.
ARG RELAY=none

# How the versions are fixed: the base image by digest (the index, so every architecture),
# the tools by their release (`~`). Alpine keeps only the newest package revision of a
# release, so an exact pin would stop building after a security fix; a new minor release
# fails the build instead of arriving unnoticed. Built with: Alpine 3.21.10, dnsmasq 2.90-r3,
# haproxy 3.0.31-r0, iptables 1.8.11-r1, iproute2 6.11.0-r0.
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab AS tools
RUN apk add --no-cache 'haproxy~3.0' 'dnsmasq~2.90' 'iptables~1.8' 'ip6tables~1.8' \
    'iproute2~6.11' \
    && rm -rf /var/cache/apk/*
# The driver overrides the entrypoint with /bin/sh -c <script>.
ENTRYPOINT ["/bin/sh"]

FROM tools AS relay-none

# `rsh-udp-relay` is a static binary that build.sh puts in the build context.
FROM tools AS relay-binary
COPY rsh-udp-relay /usr/local/bin/rsh-udp-relay

FROM relay-${RELAY}
