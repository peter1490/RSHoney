#!/bin/sh
# Starts charon-systemd (in the foreground, no systemd), loads the swanctl configuration the
# way the unit's ExecStartPost does, and stays up as long as the daemon does.
#
# /run/rshlab/swanctl       the swanctl directory (swanctl.conf, x509, x509ca, private)
# RSHLAB_AGGRESSIVE=yes     allow IKEv1 aggressive mode with pre-shared keys (the option an
#                           administrator of such a connection has to set; default: stock)
# RSHLAB_THRESHOLDS=off     dos_protection = no: no half-open cookie and block thresholds
#                           (survey instance only; default: stock)
# RSHLAB_DPD=<seconds>      dpd_delay of the IKEv1 and IKEv2 connections (default: none)
set -eu

cp -a /run/rshlab/swanctl/. /etc/swanctl/
if [ -n "${RSHLAB_DPD:-}" ]; then
    sed -i "s/^\([[:space:]]*\)#dpd_delay$/\1dpd_delay = ${RSHLAB_DPD}s/" /etc/swanctl/swanctl.conf
fi

# Log to the container's output (stock: the journal, which does not exist here).
cat > /etc/strongswan.d/zz-rshlab.conf <<CONF
charon-systemd {
    filelog {
        stderr { default = 1 }
    }
}
CONF
if [ "${RSHLAB_AGGRESSIVE:-no}" = yes ]; then
    cat >> /etc/strongswan.d/zz-rshlab.conf <<CONF
charon-systemd {
    i_dont_care_about_security_and_use_aggressive_mode_psk = yes
}
CONF
fi
if [ "${RSHLAB_THRESHOLDS:-stock}" = off ]; then
    cat >> /etc/strongswan.d/zz-rshlab.conf <<CONF
charon-systemd {
    dos_protection = no
}
CONF
fi

/usr/sbin/charon-systemd &
pid=$!
trap 'kill "$pid" 2>/dev/null' TERM INT
i=0
while [ ! -S /var/run/charon.vici ]; do
    i=$((i + 1))
    [ "$i" -gt 100 ] && { echo "charon did not start" >&2; exit 1; }
    sleep 0.1
done
swanctl --load-all --noprompt
echo "rshlab: ready"
wait "$pid"
