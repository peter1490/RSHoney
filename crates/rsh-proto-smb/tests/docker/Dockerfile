# Real SMB client for the end-to-end test (tests/docker_smbclient.rs).
# Build once, with network access:
#   docker build -t rsh-proto-smb-smbclient:1 crates/rsh-proto-smb/tests/docker
# The test itself never needs the internet and skips when this image is absent.
FROM alpine:3.22
RUN apk add --no-cache samba-client
ENTRYPOINT ["smbclient"]
