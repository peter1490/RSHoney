# Admin console image: static build of console/ served by static-web-server
# (Rust, scratch-based: no shell, no package manager), non-root, strict
# security headers.
#
#   docker build -f deploy/docker/console.Dockerfile -t rshoney/console:dev .
#
# Build arguments
#   CSP_CONNECT_SRC  value of the CSP connect-src directive (default 'self').
#                    List the API and OIDC origins when they are not served
#                    from the console's own origin, e.g.
#                    "'self' https://api.example.test https://sso.example.test"
#   CONSOLE_DIST     build output directory inside console/ (default dist)
#
# Runtime: listens on 8080, GET /health for probes, expects a read-only root
# filesystem. The build context is filtered by console.Dockerfile.dockerignore.

ARG NODE_IMAGE=node:24.24.0-alpine3.24@sha256:0a86784c21bbebb1d901d01fcfb06659da580c0d7e81a712d93e4fa2fb3a89f0
ARG WEB_IMAGE=joseluisq/static-web-server:2.44.3@sha256:ccf2d666ffe5f8ef2ec96bc40f07757605998c04b78f7d8fdb98a584dd4f5717

# ---------------------------------------------------------------------------
# The static build is platform-independent: run it once on the build host's
# platform, even for a multi-platform image (no emulation needed).
FROM --platform=${BUILDPLATFORM} ${NODE_IMAGE} AS build
ENV CI=true \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_AUDIT=false
USER node
WORKDIR /home/node/console

# Dependencies first, from the lockfile only. Install scripts are disabled:
# a dependency's postinstall must not run in the build.
COPY --chown=node:node console/package.json console/package-lock.json ./
RUN --mount=type=cache,id=rsh-npm,target=/home/node/.npm,uid=1000,gid=1000 \
    npm ci --ignore-scripts

COPY --chown=node:node console/ ./
RUN npm run build

ARG CONSOLE_DIST=dist
ARG CSP_CONNECT_SRC="'self'"
COPY --chown=node:node deploy/docker/console/sws.toml /home/node/sws.toml.in
RUN set -eu; \
    test -f "${CONSOLE_DIST}/index.html" || { echo "error: ${CONSOLE_DIST}/index.html not found after npm run build" >&2; exit 1; }; \
    mkdir -p /home/node/out/public; \
    cp -R "${CONSOLE_DIST}/." /home/node/out/public/; \
    case "${CSP_CONNECT_SRC}" in *'|'*|*'"'*) echo "error: CSP_CONNECT_SRC must not contain | or \"" >&2; exit 1 ;; esac; \
    sed "s|@CSP_CONNECT_SRC@|${CSP_CONNECT_SRC}|" /home/node/sws.toml.in > /home/node/out/sws.toml

# ---------------------------------------------------------------------------
FROM ${WEB_IMAGE} AS runtime
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="rsh-console" \
      org.opencontainers.image.description="RSHoney admin console (static build)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="LicenseRef-Proprietary" \
      org.opencontainers.image.vendor="RSHoney"
# The base image ships a demo page; replace /public entirely.
COPY --from=build /home/node/out/public/ /public/
COPY --from=build /home/node/out/sws.toml /etc/static-web-server/sws.toml
ENV SERVER_CONFIG_FILE=/etc/static-web-server/sws.toml
# Scratch image: no /etc/passwd, so a numeric non-root identity.
USER 65532:65532
EXPOSE 8080
