# A program on MariaDB Connector/C (the library of the `mariadb` client), for what the
# command-line client cannot do: bulk execution, server-side cursors, direct execution
# (tests/interop_mariadb_capi.rs). Build once, with network access:
#   docker build -t rsh-proto-mysql-capi:1 crates/rsh-proto-mysql/tests/docker/capi
# The test itself never needs the internet and skips when the image is absent.
FROM alpine:3.23
RUN apk add --no-cache build-base mariadb-connector-c-dev
COPY client.c /src/client.c
RUN gcc -Wall -Werror -o /usr/local/bin/capi-client /src/client.c $(mariadb_config --cflags --libs)
ENTRYPOINT ["/usr/local/bin/capi-client"]
