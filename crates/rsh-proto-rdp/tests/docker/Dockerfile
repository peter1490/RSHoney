# Real RDP client (FreeRDP) for the interoperability test (tests/interop_freerdp.rs).
# Build once, with network access:
#   docker build -t rsh-proto-rdp-freerdp:1 crates/rsh-proto-rdp/tests/docker
# The test itself never needs the internet and skips when Docker or this image is absent.
FROM alpine:3.22
RUN apk add --no-cache freerdp
ENTRYPOINT ["xfreerdp3"]
