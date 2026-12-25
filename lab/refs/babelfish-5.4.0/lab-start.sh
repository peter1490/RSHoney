#!/bin/sh
# Runs the image's own /start.sh unchanged, except that its last line (exec postgres) gets
# the server options of this lab variant and leaves a marker for the health check:
#   plain         none (image default: no TLS on either port)
#   tls           ssl=on with the persona certificate: TDS offers encryption
#   tls-required  the same, and babelfishpg_tds.tds_ssl_encrypt=on
set -eu
opts=""
case "${LAB_VARIANT:-plain}" in
  plain) ;;
  tls|tls-required)
    cp /lab-certs/cert.pem /tmp/server.crt
    cp /lab-certs/key.pem /tmp/server.key
    chmod 600 /tmp/server.key
    opts="-c ssl=on -c ssl_cert_file=/tmp/server.crt -c ssl_key_file=/tmp/server.key"
    [ "$LAB_VARIANT" = tls-required ] && opts="$opts -c babelfishpg_tds.tds_ssl_encrypt=on"
    ;;
  *) echo "unknown LAB_VARIANT $LAB_VARIANT" >&2; exit 1 ;;
esac
sed "s|^exec ./postgres -D \${BABELFISH_DATA}/ -i\$|touch /tmp/lab-ready; exec ./postgres -D \${BABELFISH_DATA}/ -i $opts|" /start.sh > /tmp/start.sh
grep -q lab-ready /tmp/start.sh || { echo "lab-start: the image's start.sh changed" >&2; exit 1; }
exec sh /tmp/start.sh "$@"
