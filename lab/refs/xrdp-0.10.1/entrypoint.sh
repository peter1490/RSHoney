#!/bin/sh
# Runs the two daemons of the package as its systemd units do: xrdp-sesman and
# xrdp with --nodaemon, both as root (the units set no User=). A container has no
# systemd. LAB_VARIANT changes exactly one thing against the packaged default.
set -eu
ini=/etc/xrdp/xrdp.ini

# What installation does on a real host: a self-signed certificate that names the
# machine (the one made at image build time names the build container).
make-ssl-cert generate-default-snakeoil --force-overwrite

run_as=
case "${LAB_VARIANT:-default}" in
  default) ;;
  # TLS required.
  tls) sed -i 's/^security_layer=.*/security_layer=tls/' "$ini" ;;
  # TLS required, but the configured key does not exist.
  tls-nokey)
    sed -i -e 's/^security_layer=.*/security_layer=tls/' \
      -e 's|^key_file=.*|key_file=/etc/xrdp/missing-key.pem|' "$ini" ;;
  # Standard RDP Security only.
  rdp) sed -i 's/^security_layer=.*/security_layer=rdp/' "$ini" ;;
  # As the package's init script starts it (start-stop-daemon --chuid xrdp:xrdp).
  # The user is not in group ssl-cert, so it cannot read the private key.
  sysv) run_as=xrdp ;;
  *) echo "unknown LAB_VARIANT ${LAB_VARIANT}" >&2; exit 2 ;;
esac

touch /var/log/xrdp.log /var/log/xrdp-sesman.log
chown xrdp:adm /var/log/xrdp.log
tail -q -n 0 -F /var/log/xrdp.log /var/log/xrdp-sesman.log &
/usr/sbin/xrdp-sesman --nodaemon >/dev/null 2>&1 &

if [ -n "$run_as" ]; then
  install -d -o xrdp -g xrdp -m 0755 /run/xrdp
  exec setpriv --reuid=xrdp --regid=xrdp --init-groups /usr/sbin/xrdp --nodaemon >/dev/null 2>&1
fi
exec /usr/sbin/xrdp --nodaemon >/dev/null 2>&1
