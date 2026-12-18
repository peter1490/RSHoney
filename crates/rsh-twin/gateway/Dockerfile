# Helper image of the rsh-twin Docker driver: egress agent, gateway and bandwidth shaper.
# Build it on the twin host and set `helper_image` to its tag; the driver never pulls it.
#
#   docker build -t rsh-twin-gateway:latest crates/rsh-twin/gateway
#
# Everything the containers run is passed by the driver as typed values (addresses, ports,
# numbers, the twin identifier); the image holds only the tools.
FROM alpine:3.21
RUN apk add --no-cache haproxy dnsmasq iptables ip6tables iproute2 \
    && rm -rf /var/cache/apk/*
# The driver overrides the entrypoint with /bin/sh -c <script>.
ENTRYPOINT ["/bin/sh"]
