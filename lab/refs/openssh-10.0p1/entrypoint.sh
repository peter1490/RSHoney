#!/bin/sh
# Install the persistent host keys, then run sshd in the foreground with the
# stock Debian sshd_config.
#
# Lab deviation (documented in README.md): every lab client reaches sshd through the
# gateway (one source address), so OpenSSH's PerSourcePenalties would turn the probe
# corpus into an order-dependent flow ("Not allowed at this time"). RSHLAB_PENALTY_EXEMPT
# (set in compose.yaml to the gateway address) exempts that address only; set it to an
# empty value to run the stock penalty behaviour, e.g. to capture the penalty flow itself.
set -eu
for k in /run/rshlab/hostkeys/ssh_host_*_key; do
  install -o root -g root -m 0600 "$k" /etc/ssh/
  install -o root -g root -m 0644 "$k.pub" /etc/ssh/
done
rm -f /etc/ssh/sshd_config.d/10-rshlab-lab.conf
if [ -n "${RSHLAB_PENALTY_EXEMPT:-}" ]; then
  printf 'PerSourcePenaltyExemptList %s\n' "$RSHLAB_PENALTY_EXEMPT" > /etc/ssh/sshd_config.d/10-rshlab-lab.conf
fi
/usr/sbin/sshd -t
exec /usr/sbin/sshd -D -e
