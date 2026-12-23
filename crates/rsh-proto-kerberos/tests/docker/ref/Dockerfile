# Independent reference peers for tests/docker_ref.rs: MIT Kerberos 5 client tools (with
# PKINIT), a helper around MIT libkrb5 (kref.c: PRF, KRB-FX-CF2, KDC-side PAC verification),
# Samba's ndrdump (NDR decoding of the PAC), openssl (throw-away PKINIT certificates) and an MIT
# KDC with kadmind, to compare its answers with the engine's.
# Build once, with network access:
#   docker build -t rsh-proto-kerberos-ref:1 crates/rsh-proto-kerberos/tests/docker/ref
# The tests never need the internet and skip when this image is absent.
FROM alpine:3 AS build
RUN apk add --no-cache gcc musl-dev krb5-dev
COPY kref.c /src/kref.c
RUN gcc -O1 -Wall -o /usr/local/bin/kref /src/kref.c -lkrb5 -lk5crypto

FROM alpine:3
RUN apk add --no-cache krb5 krb5-pkinit krb5-server samba-test openssl
COPY --from=build /usr/local/bin/kref /usr/local/bin/kref
ENTRYPOINT ["/bin/sh", "-c"]
