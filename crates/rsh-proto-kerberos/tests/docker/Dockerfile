# Real MIT Kerberos client tools for the interoperability test (tests/docker_mit.rs).
# Build once, with network access:
#   docker build -t rsh-proto-kerberos-mitkrb5:1 crates/rsh-proto-kerberos/tests/docker
# The test itself never needs the internet and skips when this image is absent.
FROM alpine:3.23
RUN apk add --no-cache krb5
ENTRYPOINT ["/bin/sh", "-c"]
