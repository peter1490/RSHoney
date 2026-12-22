#!/bin/sh
# Runs one initiation of connection "rsh" and prints everything, charon's log included.
# The test passes this script as the container's command (tests/swan/mod.rs), so an image built
# earlier needs only to hold strongSwan. Environment:
#   SWANCTL_CONF  contents of swanctl.conf.d/rsh.conf
#   CHARON_EXTRA  extra lines of the charon {} section of strongswan.conf
#   SETUP         shell commands that write certificates and keys under /etc/swanctl
set -u
eval "${SETUP:-}"
printf '%s\n' "$SWANCTL_CONF" > /etc/swanctl/conf.d/rsh.conf
cat > /etc/strongswan.d/rsh.conf <<CONF
charon {
  # The initiator side of the aggressive-mode test only; this image is a test tool.
  i_dont_care_about_security_and_use_aggressive_mode_psk = yes
  retransmit_tries = 1
  retransmit_timeout = 2.0
  ${CHARON_EXTRA:-}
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
