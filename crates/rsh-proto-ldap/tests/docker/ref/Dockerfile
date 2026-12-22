# A reference directory server (slapd) with the same clients, for tests/docker_ref.rs.
# Build the client image first:
#   docker build -t rsh-proto-ldap-client:1 tests/docker/client
#   docker build -t rsh-proto-ldap-ref:1 tests/docker/ref
# The test starts slapd on a unix socket and one TCP port (published to loopback on macOS).
FROM rsh-proto-ldap-client:1
RUN apk add --no-cache openldap openldap-back-mdb openldap-overlay-syncprov openldap-overlay-sssvlv
