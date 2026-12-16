# RSHoney task runner — https://just.systems (just >= 1.27).
#
#   just                    list recipes
#   just test               whole workspace
#   just test rsh-http      one crate (runs inside crates/rsh-http)
#   just dev-up             development data platform (deploy/dev)
#   just run rsh-api        a binary against the dev stack
#
# Tools: cargo (via rustup), docker with compose v2. Optional, per recipe:
# cargo-deny, cargo-audit, cargo-cyclonedx, npm, jq. Linters for Dockerfiles
# and workflows run from pinned container images when not installed.

set shell := ["bash", "-euo", "pipefail", "-c"]

# --- Settings ------------------------------------------------------------------

# deploy/dev/.env (git-ignored) overrides the checked-in development values.
dev_env := if path_exists(justfile_directory() / "deploy/dev/.env") == "true" { "deploy/dev/.env" } else { "deploy/dev/.env.example" }
compose := "docker compose --project-name rsh-dev --project-directory deploy/dev -f deploy/dev/compose.yaml --env-file " + dev_env

# --locked whenever CI is set (GitHub Actions sets CI=true); locally the
# lockfile may legitimately move while crates are being written.
locked := if env("CI", "") != "" { "--locked" } else { "" }

# Images.
image_prefix := env("RSH_IMAGE_PREFIX", "rshoney")
image_tag := env("RSH_IMAGE_TAG", "dev")
hadolint_image := "hadolint/hadolint:v2.16.1@sha256:e34c5043282e5d76212d5aff8e0cf002fb9348d6ccf19bd487b4a4675a16ff6d"
actionlint_image := "rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667"

# Service binaries that get an image (only those that currently have a bin
# target are built by `just images`).
services := "rsh-farm rsh-edge rsh-workers rsh-api rsh-cli rsh-mcp rsh-lab"

[private]
default:
    @just --list --unsorted

# --- Rust ----------------------------------------------------------------------

# Type-check: the workspace, or one crate (`just check rsh-http`).
[group('rust')]
[positional-arguments]
check crate="":
    #!/usr/bin/env bash
    {{ _scope }}
    cargo check $scope --all-targets {{ locked }}

# Run tests (`just test rsh-http -- --nocapture`; `just test "" -- x` = workspace).
[group('rust')]
[positional-arguments]
test crate="" *args:
    #!/usr/bin/env bash
    {{ _scope }}
    [ "${1:-}" = "--" ] && shift
    cargo test $scope {{ locked }} -- "$@"

# Clippy with warnings denied: the workspace, or one crate.
[group('rust')]
[positional-arguments]
lint crate="":
    #!/usr/bin/env bash
    {{ _scope }}
    cargo clippy $scope --all-targets {{ locked }} -- -D warnings

# Format the code: the workspace, or one crate.
[group('rust')]
[positional-arguments]
fmt crate="":
    #!/usr/bin/env bash
    {{ _scope }}
    if [ -n "$scope" ]; then cargo fmt --all; else cargo fmt; fi

# Check formatting without changing files.
[group('rust')]
[positional-arguments]
fmt-check crate="":
    #!/usr/bin/env bash
    {{ _scope }}
    if [ -n "$scope" ]; then cargo fmt --all --check; else cargo fmt --check; fi

# Build documentation with warnings denied.
[group('rust')]
[positional-arguments]
doc crate="":
    #!/usr/bin/env bash
    {{ _scope }}
    RUSTDOCFLAGS="-D warnings" cargo doc $scope --no-deps {{ locked }}

# Supply-chain policy (deny.toml): advisories, licences, bans, sources.
[group('supply-chain')]
deny *checks="":
    cargo deny --all-features check {{ checks }}

# RustSec audit of Cargo.lock. Accepted advisories come from deny.toml only.
[group('supply-chain')]
audit:
    #!/usr/bin/env bash
    set -euo pipefail
    # deny.toml [advisories].ignore is the single list of accepted advisories,
    # each with its reason; cargo-audit gets the same ids.
    args=()
    for id in $(sed -n '/^\[advisories\]/,/^\[/p' deny.toml | grep -oE 'RUSTSEC-[0-9]{4}-[0-9]{4}' | sort -u); do
      args+=(--ignore "$id")
    done
    cargo audit --deny unsound --deny yanked ${args[@]+"${args[@]}"}

# CycloneDX SBOM of every workspace crate, collected in target/sbom/.
[group('supply-chain')]
sbom:
    #!/usr/bin/env bash
    set -euo pipefail
    # cargo-cyclonedx writes <crate>.cdx.json next to each manifest; move them
    # out of the source tree straight away.
    out=target/sbom
    mkdir -p "$out"
    cargo cyclonedx --format json --spec-version 1.5 --all-features --describe crate
    find crates -maxdepth 2 -name '*.cdx.json' -print0 | while IFS= read -r -d '' f; do mv "$f" "$out/"; done
    echo "SBOMs in $out: $(ls "$out" | wc -l | tr -d ' ') files"

# Verify that toolchain and tool pins agree across the repository.
[group('supply-chain')]
check-pins:
    #!/usr/bin/env bash
    set -euo pipefail
    want=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
    df=deploy/docker/rust.Dockerfile
    arg=$(sed -n 's/^ARG RUST_TOOLCHAIN=//p' "$df")
    img=$(sed -n 's/^ARG RUST_IMAGE=rust:\([0-9.]*\)-.*/\1/p' "$df")
    status=0
    [ "$arg" = "$want" ] || { echo "error: $df RUST_TOOLCHAIN=$arg, rust-toolchain.toml says $want"; status=1; }
    [ "$img" = "$want" ] || { echo "error: $df RUST_IMAGE tag $img, rust-toolchain.toml says $want"; status=1; }
    # Every image reference in the dev stack and Dockerfiles carries a digest.
    if grep -nE '^\s*image:' deploy/dev/compose.yaml | grep -v '@sha256:'; then echo "error: unpinned image in compose.yaml"; status=1; fi
    if grep -nE '^ARG [A-Z_]*IMAGE=' deploy/docker/*.Dockerfile | grep -v '@sha256:'; then echo "error: unpinned image in a Dockerfile"; status=1; fi
    # Every third-party action is pinned to a full commit SHA.
    if grep -rnE '^\s*-?\s*uses:' .github/workflows .github/actions | grep -vE 'uses: *\./' | grep -vE '@[0-9a-f]{40}( |$)'; then echo "error: action not pinned by commit SHA"; status=1; fi
    [ "$status" = 0 ] && echo "pins consistent (toolchain $want)"
    exit "$status"

# Everything CI checks for Rust, in CI order.
[group('rust')]
ci: fmt-check lint test deny check-pins

# --- Development stack (deploy/dev) --------------------------------------------

# Start the data platform and wait until every service is healthy.
[group('dev')]
dev-up:
    {{ compose }} up -d --wait --wait-timeout 300
    {{ compose }} run --rm --quiet-pull s3-init
    @just dev-ps

# Start the data platform plus Prometheus and Grafana.
[group('dev')]
dev-up-monitoring:
    {{ compose }} --profile monitoring up -d --wait --wait-timeout 300
    {{ compose }} run --rm --quiet-pull s3-init
    @just dev-ps

# Stop the stack; data volumes are kept.
[group('dev')]
dev-down:
    {{ compose }} --profile monitoring --profile init down --remove-orphans

# Stop the stack and DELETE its volumes (init SQL runs again on next start).
[group('dev')]
[confirm("Delete all rsh-dev volumes (events, state, objects)?")]
dev-reset:
    {{ compose }} --profile monitoring --profile init down --volumes --remove-orphans

# Service status.
[group('dev')]
dev-ps:
    {{ compose }} --profile monitoring ps --format 'table {{{{.Service}}\t{{{{.Status}}\t{{{{.Ports}}'

# Follow logs: all services, or the ones named (`just dev-logs clickhouse`).
[group('dev')]
dev-logs *services:
    {{ compose }} --profile monitoring logs --follow --tail 100 {{ services }}

# Re-apply the init SQL to the running stack (statements must be idempotent).
[group('dev')]
dev-migrate clickhouse_dir="deploy/dev/init/clickhouse" postgres_dir="deploy/dev/init/postgres":
    #!/usr/bin/env bash
    set -euo pipefail
    shopt -s nullglob
    for f in "{{ clickhouse_dir }}"/*.sql; do
      echo "clickhouse <- $f"
      {{ compose }} exec -T clickhouse sh -c \
        'clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --database "$CLICKHOUSE_DB" --multiquery' < "$f"
    done
    for f in "{{ postgres_dir }}"/*.sql; do
      echo "postgres <- $f"
      {{ compose }} exec -T postgres sh -c \
        'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -q' < "$f"
    done

# Interactive psql in the state store.
[group('dev')]
dev-psql:
    {{ compose }} exec postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'

# Interactive clickhouse-client in the events store.
[group('dev')]
dev-clickhouse:
    {{ compose }} exec clickhouse sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --database "$CLICKHOUSE_DB"'

# Print the client settings for the dev stack as shell exports.
[group('dev')]
dev-env:
    #!/usr/bin/env bash
    set -euo pipefail
    set -a; source "{{ dev_env }}"; set +a
    env | grep -E '^(RSH_|RUST_LOG=)' | sort | sed 's/^/export /'

# Run a binary on the host against the dev stack: `just run rsh-api -- --help`.
[group('dev')]
[positional-arguments]
run bin *args:
    #!/usr/bin/env bash
    set -euo pipefail
    set -a; source "{{ dev_env }}"; set +a
    shift
    [ "${1:-}" = "--" ] && shift
    exec cargo run --package "{{ bin }}" --bin "{{ bin }}" -- "$@"

# --- Local demo (deploy/dev/demo) ------------------------------------------------
# The whole platform on this machine, loopback only: data platform, rsh-api,
# rsh-workers and rsh-farm with a demo fleet. State in deploy/dev/.run/.

# Start the demo (`just demo-up --fresh` resets the rsh-dev volumes first).
[group('demo')]
[positional-arguments]
demo-up *args:
    deploy/dev/demo/demo.sh up "$@"

# What the demo runs and where it listens.
[group('demo')]
demo-status:
    deploy/dev/demo/demo.sh status

# Stop everything the demo started, and nothing else.
[group('demo')]
demo-down:
    deploy/dev/demo/demo.sh down

# Attack the running demo's decoys from 127.0.0.1 (`just demo-attack ssh ftp`).
[group('demo')]
[positional-arguments]
demo-attack *args:
    deploy/dev/demo/demo.sh attack "$@"

# Clean start, attack, check everything through the API, stop (DEMO_KEEP=1 keeps it up).
[group('demo')]
demo-e2e:
    deploy/dev/demo/demo.sh e2e

# Follow one component's log: api, workers, farm, tls.
[group('demo')]
demo-logs name="api":
    deploy/dev/demo/demo.sh logs {{ name }}

# Console dev server against the running demo's API (sign in as admin@rsh-dev.test).
[group('demo')]
demo-console:
    deploy/dev/demo/console.sh

# --- Images (deploy/docker) ----------------------------------------------------

# Build the runtime image of one binary: `just image rsh-farm`.
[group('images')]
image package bin=package:
    docker build -f deploy/docker/rust.Dockerfile \
        --build-arg PACKAGE={{ package }} --build-arg BIN={{ bin }} \
        --build-arg REVISION="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)" \
        -t {{ image_prefix }}/{{ bin }}:{{ image_tag }} .

# Build images for every service that currently has a binary target.
[group('images')]
images:
    #!/usr/bin/env bash
    set -euo pipefail
    bins=$(cargo metadata --no-deps --format-version 1 \
      | jq -r '.packages[] | .targets[] | select(.kind | index("bin")) | .name')
    for svc in {{ services }}; do
      if grep -qx "$svc" <<<"$bins"; then just image "$svc"; else echo "skip $svc: no binary target yet"; fi
    done

# Build the console image (static build behind static-web-server).
[group('images')]
image-console csp_connect_src="'self'":
    docker build -f deploy/docker/console.Dockerfile \
        --build-arg CSP_CONNECT_SRC="{{ csp_connect_src }}" \
        --build-arg REVISION="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)" \
        -t {{ image_prefix }}/rsh-console:{{ image_tag }} .

# Lint the Dockerfiles (hadolint; container fallback).
[group('images')]
lint-docker:
    #!/usr/bin/env bash
    set -euo pipefail
    files=(deploy/docker/*.Dockerfile)
    if command -v hadolint >/dev/null; then
      hadolint --config deploy/docker/hadolint.yaml "${files[@]}"
    else
      docker run --rm -v "$PWD:/repo:ro" -w /repo {{ hadolint_image }} \
        hadolint --config deploy/docker/hadolint.yaml "${files[@]}"
    fi

# --- Console -------------------------------------------------------------------

# Install console dependencies from the lockfile (no install scripts).
[group('console')]
console-install:
    cd console && npm ci --ignore-scripts

# Lint, type-check, test and build the console, as CI does.
[group('console')]
console-ci: console-install
    cd console && npm run lint --if-present && npm run typecheck --if-present \
        && npm run test --if-present && npm run build

# --- Repository hygiene ----------------------------------------------------------

# Lint the GitHub workflows (actionlint, with shellcheck when installed).
[group('repo')]
lint-actions:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v actionlint >/dev/null; then
      actionlint
    else
      docker run --rm -v "$PWD:/repo:ro" -w /repo {{ actionlint_image }}
    fi

# --- Helpers -----------------------------------------------------------------------

# Shared prologue of the Rust recipes: with an empty first argument cargo runs
# over the workspace; otherwise it runs inside crates/<crate>, so a per-crate
# .cargo/config.toml (target directory, jobs) applies.
_scope := '''
set -euo pipefail
crate="${1:-}"; shift || true
if [ -z "$crate" ]; then
  scope="--workspace"
else
  [ -f "crates/$crate/Cargo.toml" ] || { echo "error: no crate at crates/$crate" >&2; exit 1; }
  cd "crates/$crate"
  scope=""
fi
'''
