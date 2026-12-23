# Regenerates tests/fixtures/mit-gss-tokens.json: real GSS-API tokens from MIT Kerberos, made
# against a throw-away KDC that lives and dies inside the container.
#   docker build -t rsh-proto-ntlm-capture:1 crates/rsh-proto-ntlm/tests/docker/capture
#   docker run --rm --network none rsh-proto-ntlm-capture:1 > crates/rsh-proto-ntlm/tests/fixtures/mit-gss-tokens.json
FROM alpine:3
RUN apk add --no-cache gcc musl-dev krb5 krb5-dev krb5-server
COPY gsstok.c capture.sh /src/
RUN gcc -O1 -Wall -o /usr/local/bin/gsstok /src/gsstok.c -lgssapi_krb5
ENTRYPOINT ["/bin/sh", "/src/capture.sh"]
