#!/usr/bin/env bash
# Entrypoint of the lab's Tomcat. Turns the official image into the installation an
# administrator runs, then starts it. Changes (README.md, "What `seed.sh` changes in the image"):
#   1. the default web applications of the distribution (webapps.dist) are put into webapps;
#   2. the remote-address valve of /manager is removed (the manager is used from elsewhere);
#      /host-manager, /docs and /examples keep theirs;
#   3. conf/tomcat-users.xml holds the accounts of the persona;
#   4. conf/server.xml gets the HTTPS connector (conf/https-connector.xml);
#   5. the portal application (portal.war) is deployed.
set -euo pipefail
home=/usr/local/tomcat
marker=/var/local/rshlab-seeded

if [[ ! -f "$marker" ]]; then
  cp -a "$home/webapps.dist/." "$home/webapps/"

  context="$home/webapps/manager/META-INF/context.xml"
  sed -i '/RemoteCIDRValve/,/\/>/d' "$context"
  if grep -q RemoteCIDRValve "$context"; then echo "seed: the manager valve is still there" >&2; exit 1; fi

  install -m 0600 /seed/app/tomcat-users.xml "$home/conf/tomcat-users.xml"

  # After the HTTP connector: the first line that ends it.
  sed -i '0,/redirectPort="8443" \/>/{/redirectPort="8443" \/>/r /seed/https-connector.xml
}' "$home/conf/server.xml"
  if ! grep -q "sslImplementationName=\"org.apache.tomcat.util.net.jsse.JSSEImplementation\"" "$home/conf/server.xml"; then
    echo "seed: the HTTPS connector was not added" >&2; exit 1
  fi

  cp --preserve=timestamps /seed/app/portal.war "$home/webapps/portal.war"
  touch "$marker"
fi

exec catalina.sh run
