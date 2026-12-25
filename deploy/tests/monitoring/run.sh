#!/usr/bin/env bash
# The alert rules and dashboards: metric names against the code, test coverage
# and runbooks (check-names.py), then `promtool check rules` (the dashboards'
# queries included), `promtool test rules` and `promtool check config` (the
# compose stack's Prometheus) in the pinned Prometheus image, with no network.
# Exit 77 = skipped.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
DEPLOY=$(cd "$HERE/../.." && pwd)
RULES="$DEPLOY/k8s/base/monitoring/rsh-alerts.rules.yaml"
# The image of deploy/compose and deploy/dev.
IMG="prom/prometheus:v3.17.0@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c"

command -v python3 >/dev/null 2>&1 || { echo "python3 not found"; exit 77; }
python3 -B "$HERE/check-names.py"

{ command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; } || { echo "Docker not available"; exit 77; }
if ! docker image inspect "$IMG" >/dev/null 2>&1; then
  { [ "${RSH_DEPLOY_NO_PULL:-0}" != 1 ] && docker pull -q "$IMG" >/dev/null; } || { echo "image $IMG not available"; exit 77; }
fi

K8S="$DEPLOY/k8s/base/monitoring"
work=$(mktemp -d "${TMPDIR:-/tmp}/rsh-deploy-promtool.XXXXXX")
trap 'rm -rf "$work"' EXIT
python3 -B "$DEPLOY/tools/dashboards.py" --rules >"$work/dashboards.rules.yaml"
chmod 0755 "$work" && chmod 0644 "$work/dashboards.rules.yaml"
docker run --rm --name "rsh-deploy-promtool-$$" --network none --memory 512m --user 65534:65534 \
  --cap-drop ALL --security-opt no-new-privileges \
  -v "$RULES:/t/rsh-alerts.rules.yaml:ro" -v "$HERE/rsh-alerts.test.yaml:/t/rsh-alerts.test.yaml:ro" \
  -v "$K8S/rsh-targets.rules.yaml:/t/rsh-targets.rules.yaml:ro" -v "$HERE/rsh-targets.test.yaml:/t/rsh-targets.test.yaml:ro" \
  -v "$DEPLOY/compose/config/targets.rules.yaml:/t/compose-targets.rules.yaml:ro" \
  -v "$HERE/compose-targets.test.yaml:/t/compose-targets.test.yaml:ro" \
  -v "$K8S/rsh-scrape.yaml:/t/rsh-scrape.yaml:ro" \
  -v "$work/dashboards.rules.yaml:/t/dashboards.rules.yaml:ro" \
  -v "$DEPLOY/compose/config/prometheus.yaml:/etc/prometheus/prometheus.yml:ro" \
  -v "$RULES:/etc/prometheus/rsh-alerts.rules.yaml:ro" \
  -v "$DEPLOY/compose/config/targets.rules.yaml:/etc/prometheus/targets.rules.yaml:ro" \
  -w /t --entrypoint sh "$IMG" -ec '
    promtool check rules rsh-alerts.rules.yaml rsh-targets.rules.yaml compose-targets.rules.yaml dashboards.rules.yaml
    for t in rsh-alerts rsh-targets compose-targets; do promtool test rules "$t.test.yaml"; done
    promtool check config /etc/prometheus/prometheus.yml
    # The scrape file the cluster lists under scrape_config_files (syntax only:
    # there is no API server here).
    printf "scrape_config_files: [/t/rsh-scrape.yaml]\n" >/tmp/with-scrape.yml
    promtool check config --syntax-only /tmp/with-scrape.yml
  '
