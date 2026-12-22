# impacket's LDAP client, for tests/channel_binding.rs: an NTLM client that sends channel
# bindings over LDAPS, by Sicily and by GSS-SPNEGO.
# Build once, with network access:
#   docker build -t rsh-proto-ldap-impacket:1 tests/docker/impacket
# The tests never need the internet and skip when this image is absent.
FROM alpine:3
RUN apk add --no-cache py3-impacket
ENTRYPOINT ["python3"]
