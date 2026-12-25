# A QEMU guest that boots a pinned distribution kernel, for hosts whose own kernel cannot be
# the reference (here: booted without IPv6) and so that the observation is reproducible.
# The first stage is the guest's whole filesystem; the second holds the emulator and the guest
# as an initramfs.
FROM debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS guest
# The kernel is unpacked from its package rather than installed: the archive no longer carries
# the helper package that version depends on, and the guest needs none of it. apt checks the
# download against the signed index.
RUN echo "deb http://deb.debian.org/debian trixie-backports main" \
      > /etc/apt/sources.list.d/backports.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends ethtool iproute2 kmod nmap p0f procps socat \
 && cd /tmp \
 && apt-get download linux-image-6.18.15+deb13-cloud-amd64=6.18.15-1~bpo13+1 \
 && sha256sum linux-image-*.deb | cut -d' ' -f1 > /kernel.sha256 \
 && dpkg-deb -x linux-image-*.deb / \
 && depmod 6.18.15+deb13-cloud-amd64 \
 && rm -rf /tmp/linux-image-*.deb /var/lib/apt/lists/* /var/cache/apt/* /usr/share/doc \
      /usr/share/man /usr/share/locale

FROM debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
 && apt-get install -y --no-install-recommends qemu-system-x86 cpio \
 && rm -rf /var/lib/apt/lists/*
COPY --from=guest / /guest
RUN cp /guest/kernel.sha256 /kernel.sha256 \
 && grep -h '^CONFIG_HZ=' /guest/boot/config-* >/guest/etc/rsh-kernel-config \
 && cp "$(find /guest/boot /guest/usr/lib -name 'vmlinuz*' | head -1)" /vmlinuz \
 && cd /guest \
 && find . -xdev \( -path ./proc -o -path ./sys -o -path ./dev -o -path ./boot \) -prune \
      -o -print0 | cpio --quiet --null -o -H newc > /guest.cpio \
 && cd / && rm -rf /guest
