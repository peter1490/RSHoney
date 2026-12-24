#!/bin/sh
# Fetches the public-suffix list to the file named in a feed's `public_suffix.file`.
# A compiler that follows the file takes the new list at its next compilation.
#
#   fetch-public-suffix-list.sh DESTINATION
#
# The list is published by the Public Suffix List project under the Mozilla Public License
# 2.0; its publisher asks that it be fetched at most once a day. RSH_PSL_URL names another
# source (a mirror, or file:// for a copy brought in by hand). Nothing but the request for
# the list leaves this machine. The file is replaced only when the whole list arrived, and
# its SHA-256 is printed, for a policy that pins the copy it reviewed.
set -eu

[ $# -eq 1 ] || { echo "usage: $0 DESTINATION" >&2; exit 2; }
destination=$1
url=${RSH_PSL_URL:-https://publicsuffix.org/list/public_suffix_list.dat}

temporary=$(mktemp "$destination.XXXXXX")
trap 'rm -f "$temporary"' EXIT
curl --fail --silent --show-error --location --max-time 120 --max-filesize 16777216 \
    --user-agent "public-suffix-list fetch" --output "$temporary" "$url"
for marker in '===BEGIN ICANN DOMAINS===' '===END ICANN DOMAINS===' \
    '===BEGIN PRIVATE DOMAINS===' '===END PRIVATE DOMAINS==='; do
    grep -q "$marker" "$temporary" || {
        echo "what $url returned is not a whole public-suffix list: no $marker" >&2
        exit 1
    }
done
chmod 644 "$temporary"
mv -f "$temporary" "$destination"
sha256sum "$destination"
