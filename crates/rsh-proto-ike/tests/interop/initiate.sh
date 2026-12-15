#!/bin/sh
# Writes the swanctl configuration given in $SWANCTL_CONF, starts charon, loads the
# configuration and initiates connection "rsh" once. Everything goes to stdout.
set -u
printf '%s\n' "$SWANCTL_CONF" > /etc/swanctl/conf.d/rsh.conf
cat > /etc/strongswan.d/rsh.conf <<'CONF'
charon {
  # The initiator side of the aggressive-mode test only; this image is a test tool.
  i_dont_care_about_security_and_use_aggressive_mode_psk = yes
  retransmit_tries = 1
  retransmit_timeout = 2.0
  filelog {
    stdout {
      path = /dev/stdout
      default = 1
      ike = 2
      enc = 1
    }
  }
}
CONF
charon=$(for p in /usr/libexec/ipsec/charon /usr/lib/strongswan/charon /usr/libexec/strongswan/charon; do [ -x "$p" ] && echo "$p" && break; done)
[ -n "$charon" ] || { echo "charon not found"; exit 3; }
"$charon" > /tmp/charon.log 2>&1 &
i=0
while [ ! -S /var/run/charon.vici ] && [ $i -lt 100 ]; do i=$((i+1)); sleep 0.1; done
swanctl --load-all
swanctl --initiate --child rsh --timeout 15
rc=$?
sleep 0.5
echo "=== charon log ==="
cat /tmp/charon.log
exit $rc
