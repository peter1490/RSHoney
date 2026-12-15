# strongSwan initiator for the optional interop test (tests/interop.rs).
# Build once, by hand (the test never pulls or builds):
#   docker build -t rsh-proto-ike-strongswan:1 tests/interop
FROM alpine:3.22
RUN apk add --no-cache strongswan
COPY initiate.sh /usr/local/bin/initiate.sh
RUN chmod 0755 /usr/local/bin/initiate.sh
ENTRYPOINT ["/usr/local/bin/initiate.sh"]
