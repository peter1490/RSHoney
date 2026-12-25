#!/usr/bin/env bash
# Converges each role twice in a systemd container and fails when the second
# run changes anything (idempotence), then runs the role's verify playbook.
# Needs two local images that are too large for some machines; skips cleanly
# (exit 77) when they are absent:
#   rsh-deploy-tools/ansible:local  (deploy/tools/ansible-tools.Dockerfile, ~1 GB)
#   rsh-deploy-target:trixie        (deploy/ansible/tests/target.Dockerfile, ~380 MB)
# Usage: run-role-tests.sh [ROLE...]
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ANSIBLE_DIR=$(cd "$HERE/.." && pwd)
TOOLS=rsh-deploy-tools/ansible:local
TARGET=rsh-deploy-target:trixie
ROLES=("$@")
[ ${#ROLES[@]} -gt 0 ] || ROLES=(base sensor farm twin_host fetch_proxy bastion)

command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 || { echo "SKIP: Docker not available"; exit 77; }
for img in "$TOOLS" "$TARGET"; do
  docker image inspect "$img" >/dev/null 2>&1 || { echo "SKIP: image $img not present"; exit 77; }
done

LOGS=${TMPDIR:-/tmp}
fail=0
for role in "${ROLES[@]}"; do
  name="rsh-deploy-target-$role"
  docker rm -f "$name" >/dev/null 2>&1
  docker run -d --name "$name" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    --tmpfs /run --tmpfs /run/lock --network none "$TARGET" >/dev/null || { fail=1; continue; }
  run() {
    # Root: the Docker socket belongs to root, the tools image runs as another user.
    docker run --rm --name "rsh-deploy-ansible-$role" --user 0 -v /var/run/docker.sock:/var/run/docker.sock \
      -v "$ANSIBLE_DIR/..:/deploy:ro" -w /deploy/ansible -e RSH_SECRET_BACKEND=file -e RSH_SECRET_DIR=/tmp/secrets \
      -e ANSIBLE_CONFIG=/deploy/ansible/ansible.cfg "$TOOLS" bash -c "
        { ansible-playbook -i tests/inventory.yml tests/prepare.yml >/tmp/prepare || { cat /tmp/prepare; false; }; } &&
        ansible-playbook -i tests/inventory.yml --limit $name roles/$role/molecule/default/converge.yml &&
        ansible-playbook -i tests/inventory.yml --limit $name roles/$role/molecule/default/converge.yml | tee /tmp/second &&
        grep -Eq 'changed=0 .*failed=0' /tmp/second &&
        ansible-playbook -i tests/inventory.yml --limit $name roles/$role/molecule/default/verify.yml"
  }
  if run >"$LOGS/rsh-deploy-role-$role.log" 2>&1; then echo "PASS role $role (converged twice, idempotent, verified)"; else echo "FAIL role $role (log: $LOGS/rsh-deploy-role-$role.log)"; fail=1; fi
  docker rm -f "$name" >/dev/null 2>&1
done
exit $fail
