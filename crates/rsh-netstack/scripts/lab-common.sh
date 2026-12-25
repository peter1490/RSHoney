# Shared by tcpip-observe.sh and tcpip-check.sh. Sourced, not run.
# Variables set here: crate, repo, image, vm_image; build_lab sets bin (the static lab binary).
# merge reads the caller's work (run directory) and out (document to write).
# shellcheck shell=sh

crate=$(cd "$(dirname "$0")/.." && pwd)
repo=$(cd "$crate/../.." && pwd)
image=rsh-netstack-observe:lab
vm_image=rsh-netstack-vm:lab

# A static, optimised build of the lab program, so that it runs in any image and in the guest,
# where an emulated processor would make an unoptimised stack answer late.
build_lab() {
    triple=$(rustc -vV | sed -n 's/^host: //p')
    (cd "$crate" &&
        RUSTFLAGS="-C target-feature=+crt-static" cargo build --quiet --release --example tcpip_lab \
            --target "$triple" --target-dir "$repo/target/netlab")
    bin="$repo/target/netlab/$triple/release/examples/tcpip_lab"
}

# build_image TAG DOCKERFILE (http_proxy and https_proxy are passed to the build when set).
build_image() {
    empty=$(mktemp -d)
    set -- -t "$1" -f "$crate/scripts/$2"
    [ -n "${http_proxy:-}" ] && set -- "$@" --build-arg "http_proxy=$http_proxy"
    [ -n "${https_proxy:-}" ] && set -- "$@" --build-arg "https_proxy=$https_proxy"
    docker build --quiet "$@" "$empty" >/dev/null
    rmdir "$empty"
}

base_digest() {
    sed -n 's/^FROM debian@\([^ ]*\).*/\1/p' "$crate/scripts/observe.Dockerfile"
}

# run_vm JOB-DIRECTORY OUTPUT-DIRECTORY: boots the guest with the job.
# The guest is emulated, so a busy host shows in every timing. VM_RUN_FLAGS adds flags to its
# container, for example a --cgroup-parent of its own on a host that builds at the same time.
run_vm() {
    # shellcheck disable=SC2086
    docker run --rm --name rsh-netstack-vm --network none ${VM_RUN_FLAGS:-} \
        -v "$1:/job:ro" -v "$2:/out" "$vm_image" sh /job/vm-run.sh
}

# Joins the parts into the document. merge NAME-OF-SYSTEM IMAGE-DESCRIPTION LINK COMMAND
merge() {
    expiry=
    [ -f "$work/out/expiry.json" ] && expiry="$work/out/expiry.json"
    set -- "$1" "$2" "$3" "$4"
    nmap6=
    [ -s "$work/out/nmap6.txt" ] && nmap6="nmap6=$work/out/nmap6.txt"
    sysctls=
    [ -f "$work/out/sysctls.json" ] && sysctls="$work/out/sysctls.json"
    "$bin" merge --out "$out" \
        ${sysctls:+--sysctls "$sysctls"} \
        --tool nmap4="$work/out/nmap4.txt" --tool p0f="$work/out/p0f.txt" \
        ${nmap6:+--tool "$nmap6"} \
        --system "$1" --image "$2" \
        --observed-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --link "$3" --mtu 1500 \
        --command "$4" \
        --command "nmap -O -sS -Pn -n -p 80,81 --osscan-guess -d <target>" \
        --command "p0f -i eth0 'tcp and host <target>' while connecting to port 80" \
        "$work/out/default.json" "$work/out/cookies.json" "$work/out/keepalive.json" $expiry
}
