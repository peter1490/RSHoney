# run hostbased <ssh port>
# run gssapi <ssh port> <kdc port>
# Expects --network host: the server under test and the KDC are on the loopback interface.
set -eu
mode=$1
port=$2
quiet="-F /dev/null -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

case $mode in
hostbased)
    ssh-keygen -q -A
    for key in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -l -E sha256 -f "$key"; done
    echo "hostname $(hostname)"
    printf 'HostbasedAuthentication yes\nEnableSSHKeysign yes\n' >>/etc/ssh/ssh_config
    # ssh-keysign reads the system configuration, so no -F here.
    ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
        -o HostbasedAuthentication=yes -o PreferredAuthentications=hostbased \
        -p "$port" jsmith@127.0.0.1 true || echo "ssh exit $?"
    ;;
gssapi)
    kdc=$3
    cat >/etc/krb5.conf <<CONF
[libdefaults]
    default_realm = EXAMPLE.TEST
    rdns = false
    dns_canonicalize_hostname = false
    dns_lookup_kdc = false
[realms]
    EXAMPLE.TEST = {
        kdc = 127.0.0.1:$kdc
    }
CONF
    cat >/etc/krb5kdc/kdc.conf <<CONF
[realms]
    EXAMPLE.TEST = {
        kdc_listen = 127.0.0.1:$kdc
        kdc_tcp_listen = 127.0.0.1:$kdc
    }
CONF
    kdb5_util create -s -r EXAMPLE.TEST -P master-pw >/dev/null
    kadmin.local -q 'addprinc -pw alice-pw alice' >/dev/null
    # The client also asks for the name with a trailing dot.
    kadmin.local -q 'addprinc -randkey host/localhost' >/dev/null
    kadmin.local -q 'addprinc -randkey host/localhost.' >/dev/null
    krb5kdc
    echo alice-pw | kinit alice >/dev/null
    ssh $quiet -4 -o GSSAPIAuthentication=yes -o PreferredAuthentications=gssapi-with-mic \
        -p "$port" alice@localhost true || echo "ssh exit $?"
    ;;
esac
