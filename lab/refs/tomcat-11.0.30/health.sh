#!/usr/bin/env bash
# Healthy when the portal answers. The first success also asks every page once, from an address
# that is not loopback (so that the remote-address valves refuse, as they do to the gateway), so
# that no capture times Jasper's compilation of a page.
set -eu
curl -sf -o /dev/null --max-time 60 http://127.0.0.1:8080/portal/api/status
if [[ ! -f /tmp/rshlab-warm ]]; then
  ip=$(hostname -i | awk '{print $1}')
  for path in / /index.jsp /portal/ /portal/products.jsp /portal/login.jsp /portal/login-error.jsp \
              /portal/account/orders.jsp /portal/api/status /portal/api/products /portal/missing.jsp \
              /manager/html /manager/status /manager/missing /host-manager/html /docs/ /examples/ /missing /missing.jsp; do
    curl -s -o /dev/null --max-time 60 "http://$ip:8080$path"
  done
  curl -s -o /dev/null --max-time 60 --data 'j_username=warm&j_password=warm' "http://$ip:8080/portal/j_security_check"
  curl -sk -o /dev/null --max-time 60 "https://$ip:8443/"
  : > /tmp/rshlab-warm
fi
