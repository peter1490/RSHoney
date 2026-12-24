#!/usr/bin/env bash
# Lets a real Debian 13 judge the files of a generated host: the pinned debian:trixie image
# with the packages of the host's application. First the generated tree is compared with the real
# one (kind, mode, owner and group of every path both have; the package file lists; package
# versions), then the exported files are applied over it and pwck, grpck, dpkg, the
# configuration check of the application's daemon, ifup and sshd run.
#
# usage: verify.sh EXPORTDIR
#
# EXPORTDIR is what `cargo run --example export-host` wrote. An apt proxy may be given in
# CAPTURE_HTTP_PROXY. One container, removed at the end; nothing is written to EXPORTDIR.
set -euo pipefail

dir=${1:?usage: verify.sh EXPORTDIR}
dir=$(cd "$dir" && pwd)
IMAGE='debian:trixie-20261123@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2'
SNAPSHOT='20261123T000000Z'
app=$(cut -f2 "$dir/host.tsv")
NAME="rsh-world-verify-$app"
case "$app" in
postfix | samba | apache2 | nginx | postgresql | vsftpd | slapd) packages=$app ;;
mariadb) packages='mariadb-server' ;;
redis) packages='redis-server' ;;
*)
    echo "no checks for application $app" >&2
    exit 2
    ;;
esac

proxy_env=()
if [ -n "${CAPTURE_HTTP_PROXY:-}" ]; then
    proxy_env=(-e "http_proxy=$CAPTURE_HTTP_PROXY" -e "https_proxy=$CAPTURE_HTTP_PROXY")
fi
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" "${proxy_env[@]}" "$IMAGE" sleep 3600 >/dev/null
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
in_box() { docker exec -e DEBIAN_FRONTEND=noninteractive -e LC_ALL=C.UTF-8 "$NAME" sh -ec "umask 022; $1"; }

# The suites of the capture, at the same snapshot.
in_box "printf '%s\n' \
  'Types: deb' 'URIs: http://snapshot.debian.org/archive/debian/$SNAPSHOT' 'Suites: trixie trixie-updates' 'Components: main' \
  'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' '' \
  'Types: deb' 'URIs: http://snapshot.debian.org/archive/debian-security/$SNAPSHOT' 'Suites: trixie-security' 'Components: main' \
  'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' \
  > /etc/apt/sources.list.d/debian.sources"
in_box "apt-get update -q >/dev/null"
in_box "apt-get install -y -q ifupdown openssh-server $packages >/dev/null 2>&1"

# What the real system has, before anything of the generated host is applied.
work=$(mktemp -d)
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
in_box "find / -xdev -printf '%p\t%y\t%m\t%u\t%g\n'" >"$work/real.tsv"
in_box "cat /var/lib/dpkg/info/*.list | LC_ALL=C sort -u" >"$work/real.listed"
in_box "dpkg-query -W -f='\${Package}\t\${Version}\n'" >"$work/real.versions"

status=0
echo "== tree: kind, mode, owner and group of the paths both systems have"
# Docker mounts the three files, so their real ones are not those of an installed system.
awk -F'\t' '
    FNR == NR { kind[$1] = $2; mode[$1] = $3; user[$1] = $4; group[$1] = $5; next }
    $1 == "/etc/hostname" || $1 == "/etc/hosts" || $1 == "/etc/resolv.conf" { next }
    $1 in kind {
        both++
        if (kind[$1] != $2 || ($2 != "l" && mode[$1] != $3) || user[$1] != $4 || group[$1] != $5) {
            differ++
            printf "  %s generated %s %s %s:%s real %s %s %s:%s\n", \
                $1, $2, $3, $4, $5, kind[$1], mode[$1], user[$1], group[$1]
        }
        next
    }
    { only++ }
    END { printf "compared %d, different %d, only generated %d\n", both, differ, only }
' "$work/real.tsv" "$dir/tree.tsv" >"$work/tree.diff"
tail -n 1 "$work/tree.diff"
head -n 40 "$work/tree.diff" | grep '^  ' || true
tail -n 1 "$work/tree.diff" | grep -q ', different 0,' || status=1

echo "== package file lists: paths the generated lists name that no real list does"
cat "$dir"/root/var/lib/dpkg/info/*.list | LC_ALL=C sort -u >"$work/made.listed"
# Only packages the container has can be judged.
made_packages=$(sed -n 's/^Package: //p' "$dir/root/var/lib/dpkg/status")
in_both=0
for package in $made_packages; do
    cut -f1 "$work/real.versions" | grep -qxF -- "$package" || continue
    in_both=$((in_both + 1))
    for list in "$dir/root/var/lib/dpkg/info/$package.list" "$dir/root/var/lib/dpkg/info/$package:amd64.list"; do
        [ -f "$list" ] && LC_ALL=C sort "$list"
    done
done | LC_ALL=C sort -u >"$work/made.judged"
LC_ALL=C comm -23 "$work/made.judged" "$work/real.listed" >"$work/unlisted"
echo "listed $(wc -l <"$work/made.judged") paths, not in a real list: $(wc -l <"$work/unlisted")"
head -n 10 "$work/unlisted"
[ ! -s "$work/unlisted" ] || status=1

echo "== package versions (an older patch level has older versions)"
awk '/^Package: / { p = $2 } /^Version: / { print p "\t" $2 }' "$dir/root/var/lib/dpkg/status" >"$work/made.versions"
awk -F'\t' '
    FNR == NR { real[$1] = $2; next }
    $1 in real { both++; if (real[$1] != $2) { differ++; if (differ <= 5) print "  " $1 " generated " $2 " real " real[$1] } }
    END { printf "in both %d, other version %d\n", both, differ }
' "$work/real.versions" "$work/made.versions"

# The check of the application's daemon. Daemons without a check mode are started for three
# seconds: `timeout` ends them with 124 when they run, and they end by themselves when they
# cannot read their configuration.
starts() { echo "set +e; timeout 3 $1; test \$? = 124"; }
case "$app" in
postfix) check='postfix check 2>&1; postconf -n >/dev/null; newaliases' ;;
samba) check='testparm -s >/dev/null' ;;
apache2) check='apache2ctl configtest' ;;
# The containers have no IPv6: the two daemons that listen on it by default are checked with
# the IPv6 listener taken out.
nginx) check="sed -i '/listen \\[::\\]:/d' /etc/nginx/sites-available/default; nginx -t" ;;
postgresql) check='pg_lsclusters -h >/dev/null; test -s /etc/postgresql/17/main/postgresql.conf' ;;
mariadb) check='mariadbd --user=mysql --help --verbose >/dev/null' ;;
redis) check=$(starts 'redis-server /etc/redis/redis.conf --daemonize no --supervised no') ;;
slapd) check='mkdir -p /run/slapd; slaptest -u -F /etc/ldap/slapd.d' ;;
vsftpd)
    check="mkdir -p /run/vsftpd/empty; $(starts '/usr/sbin/vsftpd /etc/vsftpd.conf -olisten=YES -olisten_ipv6=NO')"
    ;;
esac

docker cp "$dir/root/." "$NAME:/export"
docker cp "$dir/manifest.tsv" "$NAME:/manifest.tsv"
# Apply the manifest: directories, links, then files, with their owners and modes.
docker exec -i "$NAME" sh -eu <<'APPLY'
tab=$(printf '\t')
while IFS="$tab" read -r path kind mode uid gid target; do
    case "$kind" in
    d)
        [ -L "$path" ] || mkdir -p "$path"
        ;;
    l)
        mkdir -p "$(dirname "$path")"
        [ -d "$path" ] && [ ! -L "$path" ] || ln -sfn "$target" "$path"
        ;;
    f)
        mkdir -p "$(dirname "$path")"
        # Docker mounts hostname, hosts and resolv.conf: those are written in place.
        if rm -f "$path" 2>/dev/null; then
            cp "/export$path" "$path"
        else
            cat "/export$path" >"$path"
        fi
        ;;
    esac
    [ "$kind" = l ] || { chown "$uid:$gid" "$path"; chmod "$mode" "$path"; }
done </manifest.tsv
APPLY
# The files the export leaves out keep their bytes; they take the generated owner and mode,
# by name, so that they agree with the generated /etc/passwd and /etc/group.
docker cp "$dir/tree.tsv" "$NAME:/tree.tsv"
docker exec -i "$NAME" sh -eu <<'OWN'
tab=$(printf '\t')
while IFS="$tab" read -r path kind mode user group; do
    case "$path" in /proc/* | /sys/* | /dev/* | /etc/hostname | /etc/hosts | /etc/resolv.conf) continue ;; esac
    [ "$kind" = l ] && continue
    [ -e "$path" ] && [ ! -L "$path" ] || continue
    chown "$user:$group" "$path"
    chmod "$mode" "$path"
done </tree.tsv
OWN

run() {
    echo "== $1"
    if in_box "$2"; then echo "-- ok"; else
        echo "-- FAILED ($?)"
        status=1
    fi
}
run 'grpck (groups)' 'grpck -r'
run 'pwck (accounts)' 'pwck -r -q'
# `dpkg --audit` reports the md5sums files, which the generated database does not have.
run 'dpkg database' 'dpkg --audit | head -n 3; dpkg -l >/dev/null'
run 'sshd configuration' 'mkdir -p /run/sshd; ssh-keygen -A >/dev/null; sshd -t'
run 'interfaces file' 'ifup --no-act -a -i /etc/network/interfaces >/dev/null'
run "$app" "$check"
exit "$status"
