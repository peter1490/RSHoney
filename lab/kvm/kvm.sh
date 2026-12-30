#!/usr/bin/env bash
# The Mac's KVM host: a Debian VM (Lima, Apple's virtualisation) with /dev/kvm and Firecracker.
#
#   lab/kvm/kvm.sh up                 download (pinned), create, start, install; safe to repeat
#   lab/kvm/kvm.sh sh [command...]    a command (or a shell) in the VM
#   lab/kvm/kvm.sh put FILE... DIR    copy files into the VM (DIR is a path in the VM)
#   lab/kvm/kvm.sh get FILE... DIR    copy files out of the VM
#   lab/kvm/kvm.sh status | stop
#
# Everything it makes is under lab/out/kvm (git-ignored). To remove it all: `stop`, then
# `LIMA_HOME=lab/out/kvm/home lab/out/kvm/lima/bin/limactl delete kvm`.
set -euo pipefail

LIMA_VERSION=2.3.2
LIMA_SHA256=40fcf4757d218735382c25ac69b82eb6cff87e85f55eb476352372080d92cf51
FC_VERSION=1.19.0
FC_SHA256=73ff6d342a3a318c8c233325dbcbc422ee40713ea174d53c190bf76cd2f6d19d   # aarch64

here=$(cd "$(dirname "$0")" && pwd)
# A git worktree uses the main checkout's VM: there is one per machine.
main=$(cd "$here" && cd "$(git rev-parse --git-common-dir)/.." && pwd)
out=${RSH_KVM_DIR:-$main/lab/out/kvm}
export LIMA_HOME=$out/home
limactl=$out/lima/bin/limactl
job=gui/$(id -u)/rshoney.kvm

die() { echo "kvm.sh: $*" >&2; exit 1; }

fetch() { # url sha256 file
  if [ ! -f "$3" ] || ! echo "$2  $3" | shasum -a 256 -c - >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$3.part" "$1"
    echo "$2  $3.part" | shasum -a 256 -c - >/dev/null || die "wrong digest: $1"
    mv "$3.part" "$3"
  fi
}

up() {
  [ "$(uname -s)/$(uname -m)" = Darwin/arm64 ] || die "for Apple silicon Macs (M3 or later); on Linux use the host's own /dev/kvm"
  mkdir -p "$out/dl" "$out/lima" "$LIMA_HOME"
  fetch "https://github.com/lima-vm/lima/releases/download/v$LIMA_VERSION/lima-$LIMA_VERSION-Darwin-arm64.tar.gz" \
    "$LIMA_SHA256" "$out/dl/lima-$LIMA_VERSION-Darwin-arm64.tar.gz"
  fetch "https://github.com/firecracker-microvm/firecracker/releases/download/v$FC_VERSION/firecracker-v$FC_VERSION-aarch64.tgz" \
    "$FC_SHA256" "$out/dl/firecracker-v$FC_VERSION-aarch64.tgz"
  [ -x "$limactl" ] || tar -xzf "$out/dl/lima-$LIMA_VERSION-Darwin-arm64.tar.gz" -C "$out/lima"
  [ -d "$LIMA_HOME/kvm" ] || "$limactl" create --tty=false --name kvm "$here/lima.yaml"
  [ "$(vm_status)" = Running ] || start_vm
  if ! in_vm sh -c "firecracker --version 2>/dev/null | grep -q v$FC_VERSION && command -v mmdebstrap nft jq sshpass >/dev/null"; then
    "$limactl" copy "$out/dl/firecracker-v$FC_VERSION-aarch64.tgz" kvm:/tmp/fc.tgz
    in_vm sudo sh -ec "
      apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        mmdebstrap e2fsprogs fdisk nftables jq sshpass zstd xz-utils file binutils iproute2 tcpdump python3-yaml
      mkdir -p /opt/fc && tar -xzf /tmp/fc.tgz -C /opt/fc --strip-components=1 && rm /tmp/fc.tgz
      install -m 755 /opt/fc/firecracker-v$FC_VERSION-aarch64 /usr/local/bin/firecracker
      install -m 755 /opt/fc/jailer-v$FC_VERSION-aarch64 /usr/local/bin/jailer"
  fi
  in_vm sh -c 'test -e /dev/kvm && firecracker --version | head -1' || die "no /dev/kvm in the VM: nested virtualisation needs an M3 or later and macOS 15 or later"
}

vm_status() { "$limactl" list --format '{{.Status}}' kvm; }

# launchd runs the VM, so that it does not end with the terminal or agent that started it.
# The job is not installed: it is gone after `stop`, a log-out or a restart of the Mac.
start_vm() {
  local i
  launchctl bootout "$job" 2>/dev/null || true
  cat >"$out/job.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>${job##*/}</string>
  <key>ProgramArguments</key><array>
    <string>$limactl</string><string>start</string><string>--tty=false</string><string>--foreground</string><string>kvm</string>
  </array>
  <key>EnvironmentVariables</key><dict>
    <key>LIMA_HOME</key><string>$LIMA_HOME</string>
    <key>PATH</key><string>/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>StandardOutPath</key><string>$out/job.log</string>
  <key>StandardErrorPath</key><string>$out/job.log</string>
</dict></plist>
PLIST
  launchctl bootstrap "${job%/*}" "$out/job.plist"
  for ((i = 0; i < 120; i++)); do
    if [ "$(vm_status)" = Running ] && in_vm true 2>/dev/null; then return 0; fi
    sleep 1
  done
  tail -5 "$out/job.log" >&2
  die "the VM did not start (log: $out/job.log)"
}

in_vm() { "$limactl" shell --workdir / kvm "$@"; }
need() { [ -x "$limactl" ] || die "run '$0 up' first"; }

cmd=${1:-}; [ $# -gt 0 ] && shift
case "$cmd" in
  up) up ;;
  sh) need; in_vm "$@" ;;
  put) need; [ $# -ge 2 ] || die "put FILE... DIR"; dir=${*: -1}; "$limactl" copy -r "${@:1:$#-1}" "kvm:$dir" ;;
  get) need; [ $# -ge 2 ] || die "get FILE... DIR"; dir=${*: -1}; files=("${@:1:$#-1}"); "$limactl" copy -r "${files[@]/#/kvm:}" "$dir" ;;
  status) need; "$limactl" list ;;
  stop) need; "$limactl" stop kvm; launchctl bootout "$job" 2>/dev/null || true ;;
  *) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
