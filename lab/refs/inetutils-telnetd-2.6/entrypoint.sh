#!/bin/sh
# syslogd for the daemon's and login's own messages, then inetd in the background as the package's
# init script starts it. PID 1 only waits (compose runs it under an init, which reaps sessions).
set -eu
/usr/sbin/syslogd
/usr/sbin/inetutils-inetd
exec sleep infinity
