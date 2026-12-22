# FreeRDP on a virtual X server, for the client-to-server key-update test
# (tests/interop_freerdp_stdsec.rs): a full session whose window xdotool clicks in.
#   docker build -t rsh-proto-rdp-xvfb:2 crates/rsh-proto-rdp/tests/docker/xvfb
# Built once, with network access; the test itself never needs the internet and skips when the
# image is absent.
FROM alpine:3.22
RUN apk add --no-cache freerdp xvfb xdotool socat
COPY session.sh /usr/local/bin/rdp-session
ENTRYPOINT ["/bin/sh", "/usr/local/bin/rdp-session"]
