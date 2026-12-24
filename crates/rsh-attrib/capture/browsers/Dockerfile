# Headless browsers (MPL-2.0 Firefox ESR, BSD Chromium) as traffic no tool signature may
# claim.
#
#   docker build -t rsh-attrib-chromium:1 capture/browsers
FROM debian:trixie-20261123-slim
RUN apt-get update -q && apt-get install -y -q --no-install-recommends chromium firefox-esr fonts-dejavu-core ca-certificates && rm -rf /var/lib/apt/lists/*
