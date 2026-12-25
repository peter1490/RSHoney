#!/bin/sh
# The AD DC in the foreground, its log on stdout (the lab's server-side log).
set -eu
exec /usr/sbin/samba --foreground --no-process-group --debug-stdout
