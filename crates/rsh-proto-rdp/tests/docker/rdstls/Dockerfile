# A libfreerdp client that speaks RDSTLS, for tests/interop_freerdp_rdstls.rs: xfreerdp itself
# uses RDSTLS only after a server redirection, which the engine does not send.
#   docker build -t rsh-proto-rdp-rdstls:1 crates/rsh-proto-rdp/tests/docker/rdstls
# Built once, with network access; the test skips when the image is absent.
FROM alpine:3.22 AS build
RUN apk add --no-cache build-base freerdp-dev
COPY rdstls-client.c /src/
RUN cc -O1 -Wall -o /rdstls-client /src/rdstls-client.c $(pkg-config --cflags --libs freerdp3 winpr3)

FROM alpine:3.22
RUN apk add --no-cache freerdp-libs
COPY --from=build /rdstls-client /usr/local/bin/rdstls-client
ENTRYPOINT ["rdstls-client"]
