# OpenSSH client with a Kerberos KDC beside it, for the `hostbased` and `gssapi-with-mic`
# tests (tests/openssh_auth_container.rs). It is built on the Golden Lab image of the
# openssh-10.0p1 reference, whose apt sources point at a fixed Debian snapshot:
#
#   lab/up.sh openssh-10.0p1 && lab/down.sh openssh-10.0p1     # builds the base image
#   docker build -t rsh-proto-ssh-auth-client:1 crates/rsh-proto-ssh/tests/docker/auth-client
FROM rshlab/openssh:10.0p1-7-deb13u4
RUN set -eux; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      krb5-kdc krb5-admin-server krb5-user; \
    rm -rf /var/lib/apt/lists/*
COPY run.sh /usr/local/bin/run
ENTRYPOINT ["/bin/sh", "/usr/local/bin/run"]
