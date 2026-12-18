# Real MySQL-family command-line client for the interoperability test (tests/interop_mysql_cli.rs):
# the MariaDB project's `mariadb` client and its connector plugins, from Alpine packages.
# Build once, with network access:
#   docker build -t rsh-proto-mysql-cli:1 crates/rsh-proto-mysql/tests/docker
# The test itself never needs the internet and skips when the image is absent. To use another
# client image whose entrypoint accepts `mysql`-style options (for example an official
# `mysql` image), set RSH_MYSQL_CLI_IMAGE and RSH_MYSQL_CLI_BIN.
FROM alpine:3.23
RUN apk add --no-cache mariadb-client mariadb-connector-c
ENTRYPOINT []
