# strongSwan initiator for the interop tests (tests/interop.rs, tests/swan/mod.rs).
# Build once, by hand (the test never pulls or builds):
#   docker build -t rsh-proto-ike-strongswan:1 tests/interop
# The test passes its own copy of initiate.sh, so the image only has to hold strongSwan.
FROM alpine:3.22
RUN apk add --no-cache strongswan
COPY initiate.sh /usr/local/bin/initiate.sh
RUN chmod 0755 /usr/local/bin/initiate.sh
ENTRYPOINT ["/usr/local/bin/initiate.sh"]
