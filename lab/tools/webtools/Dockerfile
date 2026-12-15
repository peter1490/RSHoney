# rshlab/webtools: WhatWeb 0.6.4 and nuclei 3.11.1 on the pinned Ruby/Alpine image.
# Built offline from verified artefacts by lab/tools/fetch-tools.sh (build context:
# lab/out/cache/tools/webtools-ctx). nuclei comes from the release binary instead of the
# projectdiscovery/nuclei image (1.2 GB with a headless browser) to keep the lab small;
# headless templates therefore do not run.
FROM ruby:3.4.13-alpine3.25@sha256:3af758c1d12f4eb19bd17502f489eadea68849810d609a4cf700ae323934b3ea
RUN --mount=type=bind,source=.,target=/tmp/build \
    set -eux; \
    gem install --local --no-document /tmp/build/public_suffix-7.1.0.gem; \
    gem install --local --no-document /tmp/build/addressable-2.10.0.gem; \
    mkdir -p /opt/whatweb; \
    tar -xzf /tmp/build/whatweb-0.6.4.tar.gz -C /opt/whatweb --strip-components 1; \
    ln -s /opt/whatweb/whatweb /usr/local/bin/whatweb; \
    unzip -o /tmp/build/nuclei.zip nuclei -d /usr/local/bin; \
    chmod 0755 /usr/local/bin/nuclei; \
    adduser -D -u 1000 -h /home/tool tool
USER tool
WORKDIR /home/tool
ENV HOME=/home/tool
