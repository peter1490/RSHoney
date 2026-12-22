# Independent reference peers for tests/docker_ref.rs: Samba's NTLMSSP and SPNEGO client
# (ntlm_auth), Samba's NDR decoder for NTLM messages (ndrdump) and impacket (an NTLM client
# that sends channel bindings).
# Build once, with network access:
#   docker build -t rsh-proto-ntlm-ref:1 crates/rsh-proto-ntlm/tests/docker/ref
# The tests never need the internet and skip when this image is absent.
FROM alpine:3
RUN apk add --no-cache samba-winbind-clients samba-test py3-impacket
ENTRYPOINT ["/bin/sh", "-c"]
