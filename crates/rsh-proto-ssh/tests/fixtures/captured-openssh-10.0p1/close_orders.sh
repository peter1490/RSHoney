#!/bin/sh
# Real-client end-of-session orders against the lab reference. Runs inside a container that has
# the OpenSSH client and reaches the reference; prints DEBUG3 client output for
# close_orders.py. N runs each of: exec and pty, with stdin /dev/null (the client's EOF goes
# with the request) or closed one second later.
#
#   close_orders.sh HOST N [COMMAND] > orders.log  (lab account jsmith; password in $PW)
# COMMAND (default `echo x`) with `exit 3` gives the orders of a program that writes nothing.
H=$1; N=$2; C=${3:-echo x}
printf '#!/bin/sh\necho "$PW"\n' > /tmp/askpass && chmod 700 /tmp/askpass
export SSH_ASKPASS=/tmp/askpass SSH_ASKPASS_REQUIRE=force DISPLAY=:0
ssh_() {
    timeout 30 ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o GlobalKnownHostsFile=/dev/null -o LogLevel=DEBUG3 \
        -o PreferredAuthentications=password -o ConnectTimeout=10 "$@" jsmith@"$H" "$C" 2>&1
    echo "=== exit $?"
}
i=0
while [ "$i" -lt "$N" ]; do
    echo "=== exec"; ssh_ </dev/null
    echo "=== pty"; ssh_ -tt </dev/null
    echo "=== late-exec"; (sleep 1) | ssh_
    echo "=== late-pty"; (sleep 1) | ssh_ -tt
    i=$((i + 1))
done
