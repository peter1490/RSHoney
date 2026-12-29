# Sourced by the checks that run the real binaries. Sets BIN to the directory
# with rsh, rsh-api, rsh-edge, rsh-farm, rsh-twin-agent and rsh-workers: $RSH_BIN_DIR when set
# (a cargo target/debug directory), otherwise built here, once.
# The caller sets REPO and defines skip().
BIN=${RSH_BIN_DIR:-}
if [ -z "$BIN" ]; then
  command -v cargo >/dev/null 2>&1 || skip "no cargo, and RSH_BIN_DIR is not set"
  BIN=${CARGO_TARGET_DIR:-$REPO/target}/debug
  (cd "$REPO" && cargo build --locked \
    -p rsh-api --bin rsh-api -p rsh-cli --bin rsh -p rsh-edge --bin rsh-edge \
    -p rsh-workers --bin rsh-workers -p rsh-twin --bin rsh-twin-agent -p rsh-farm --bin rsh-farm --features rsh-farm/all-services)
fi
BIN=$(cd "$BIN" && pwd)
