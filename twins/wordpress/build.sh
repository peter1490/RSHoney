#!/bin/sh
# Builds the WordPress twin image. Every downloaded file is checked against a pinned SHA-256:
# core, theme, stock plugins from lab/refs/_shared/wordpress/artifacts.lock (the same versions
# as the lab reference wordpress-7.2.0), the vuln pack plugins from plugins.lock beside this
# script. The artifacts are put in a build context under target/, never in the source tree; the
# image itself holds no persona, password, key or wp-config.php.
#
#   twins/wordpress/build.sh [image-tag] [docker build arguments...]
#   default tag: rsh-twin-wordpress:7.2
#
# Behind a proxy pass it as build arguments:
#   --build-arg http_proxy=... --build-arg https_proxy=...
# RSH_TWIN_BUILD_DIR moves the build context. Needs curl, sha256sum and Docker.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
lab="$repo/lab/refs/_shared/wordpress"
cache="$repo/lab/out/cache/wordpress"
tag=rsh-twin-wordpress:7.2
if [ $# -gt 0 ]; then
    tag=$1
    shift
fi
context=${RSH_TWIN_BUILD_DIR:-$repo/target/twins/wordpress}

# The pinned release of WordPress and what the lab reference installs with it.
LAB_FILES="wordpress-7.2.tar.gz astra.4.14.4.zip contact-form-7.6.2.6.zip wordpress-seo.29.1.zip classic-editor.1.7.0.zip"

sum_of() { sha256sum "$1" | cut -d' ' -f1; }

# fetch <file> <sha256> <url>
fetch() {
    dest="$context/artifacts/$1"
    if [ -f "$cache/$1" ] && [ "$(sum_of "$cache/$1")" = "$2" ]; then
        cp "$cache/$1" "$dest"
    else
        echo "fetching $3" >&2
        curl -fsSL --retry 3 -o "$dest" "$3"
    fi
    got=$(sum_of "$dest")
    if [ "$got" != "$2" ]; then
        echo "$1: sha256 $got, pinned $2" >&2
        rm -f "$dest"
        exit 1
    fi
}

rm -rf "$context"
mkdir -p "$context/artifacts"
: > "$context/artifacts.sha256"

# add <lock file> <file name>: the pinned line of that file, downloaded and listed.
add() {
    line=$(awk -v f="$2" '$1 == f { print $2 " " $3 }' "$1")
    [ -n "$line" ] || {
        echo "$2 is not pinned in $1" >&2
        exit 1
    }
    fetch "$2" "${line%% *}" "${line##* }"
    printf '%s  %s\n' "${line%% *}" "$2" >> "$context/artifacts.sha256"
}

for f in $LAB_FILES; do
    add "$lab/artifacts.lock" "$f"
done
for f in $(awk '!/^#/ && NF { print $1 }' "$here/plugins.lock"); do
    add "$here/plugins.lock" "$f"
done

cp -R "$here/image" "$context/image"
cp "$here/Dockerfile" "$context/Dockerfile"
docker build -t "$tag" "$@" "$context"
