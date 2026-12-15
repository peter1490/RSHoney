# Samba smbd as packaged by Debian 13 (trixie), standalone server with the
# Debian stock smb.conf plus the persona's workgroup, NetBIOS name, two shares
# and two users. Every package comes from the Debian snapshot archive at
# SNAPSHOT. Only smbd runs (TCP 445/139); nmbd and its UDP ports are not used.
FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG SNAPSHOT=20261123T000000Z
RUN set -eux; \
    printf '%s\n' \
      'Types: deb' "URIs: http://snapshot.debian.org/archive/debian/${SNAPSHOT}" 'Suites: trixie trixie-updates' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' '' \
      'Types: deb' "URIs: http://snapshot.debian.org/archive/debian-security/${SNAPSHOT}" 'Suites: trixie-security' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' \
      > /etc/apt/sources.list.d/debian.sources; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      samba=2:4.22.11+dfsg-0+deb13u1; \
    rm -rf /var/lib/apt/lists/*; \
    cp /etc/samba/smb.conf /etc/samba/smb.conf.debian
# Persona: workgroup, NetBIOS name, shares, users and files (fixed times).
RUN set -eux; \
    sed -i -e 's/^   workgroup = WORKGROUP$/   workgroup = NORTHWIND\n   netbios name = NWT-FS01/' /etc/samba/smb.conf; \
    printf '%s\n' '' \
      '[public]' '   comment = Public documents' '   path = /srv/samba/public' '   read only = yes' '   guest ok = yes' '' \
      '[finance]' '   comment = Finance department' '   path = /srv/samba/finance' '   read only = no' '   valid users = @finance' \
      >> /etc/samba/smb.conf; \
    groupadd finance; \
    useradd -m -s /bin/bash -c 'John Smith' -G finance jsmith; \
    useradd -m -s /bin/bash -c 'Maria Lopez' mlopez; \
    printf 'Northwind2026!\nNorthwind2026!\n' | smbpasswd -s -a jsmith; \
    printf 'Welcome123\nWelcome123\n' | smbpasswd -s -a mlopez; \
    mkdir -p /srv/samba/public/brochures /srv/samba/finance/2026; \
    printf 'Opening hours: Mon-Fri 08:00-18:00\n' > /srv/samba/public/opening-hours.txt; \
    printf 'Northwind Trading product brochure (placeholder)\n' > /srv/samba/public/brochures/catalogue-2026.txt; \
    printf 'month,revenue_gbp\n2026-01,184220\n2026-02,171940\n' > /srv/samba/finance/2026/revenue.csv; \
    chgrp -R finance /srv/samba/finance; chmod -R 2770 /srv/samba/finance; \
    find /srv/samba -exec touch -h -d '2026-03-02 08:15:00 UTC' {} +; \
    testparm -s >/dev/null
EXPOSE 139 445
CMD ["/usr/sbin/smbd", "--foreground", "--no-process-group", "--debug-stdout"]
