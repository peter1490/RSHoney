# The build arguments of every image the checks build: the HTTPS proxy of
# RSH_DEPLOY_HTTPS_PROXY (as a container sees it), where there is no direct
# access to the package mirrors. Sourced; use as
#   docker build ${BUILD_PROXY[@]+"${BUILD_PROXY[@]}"} ...
# shellcheck shell=bash
BUILD_PROXY=()
[ -z "${RSH_DEPLOY_HTTPS_PROXY:-}" ] ||
  BUILD_PROXY=(--build-arg "http_proxy=$RSH_DEPLOY_HTTPS_PROXY" --build-arg "https_proxy=$RSH_DEPLOY_HTTPS_PROXY")
