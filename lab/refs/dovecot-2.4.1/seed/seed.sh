#!/bin/sh
# Writes the Maildirs of the persona's accounts from `manifest`, `folders` and msg/, with
# fixed UIDs, UIDVALIDITY, mailbox GUIDs, flags and internal dates. Everything of an earlier
# run is removed first, so a container restart is a full reset (mailbox changes and indexes).
set -eu
SEED="$(cd "$(dirname "$0")" && pwd)"

maildir_of() { echo "/home/$1/Maildir"; }

folder_dir() {
  if [ "$2" = INBOX ]; then maildir_of "$1"; else echo "$(maildir_of "$1")/.$2"; fi
}

for user in $(awk '!/^#/ && NF { print $1 }' "$SEED/folders" | sort -u); do
  rm -rf "$(maildir_of "$user")"
done

grep -v '^#' "$SEED/folders" | while read -r user folder uidvalidity uidnext subscribed guid; do
  [ -n "$user" ] || continue
  dir="$(folder_dir "$user" "$folder")"
  mkdir -p "$dir/cur" "$dir/new" "$dir/tmp"
  [ "$folder" = INBOX ] || : > "$dir/maildirfolder"
  printf '3 V%s N%s G%s\n' "$uidvalidity" "$uidnext" "$guid" > "$dir/dovecot-uidlist"
  if [ "$subscribed" = yes ]; then
    subs="$(maildir_of "$user")/subscriptions"
    [ -f "$subs" ] || printf 'V\t2\n\n' > "$subs"
    # Dovecot writes the hierarchy separator as a TAB.
    printf '%s\n' "$folder" | tr . '\t' >> "$subs"
  fi
done

grep -v '^#' "$SEED/manifest" | while read -r user folder uid sub flags date file; do
  [ -n "$user" ] || continue
  dir="$(folder_dir "$user" "$folder")"
  stamp="$(date -u -d "${date}Z" +%s)"
  base="$stamp.M${uid}P100.mail"
  if [ "$sub" = new ]; then
    path="$dir/new/$base"
  elif [ "$flags" = - ]; then
    path="$dir/cur/$base:2,"
  else
    path="$dir/cur/$base:2,$flags"
  fi
  cp "$SEED/msg/$file" "$path"
  touch -d "@$stamp" "$path"
  printf '%s :%s\n' "$uid" "$base" >> "$dir/dovecot-uidlist"
  case "$flags" in
    *a*) printf '0 $Forwarded\n' > "$dir/dovecot-keywords" ;;
  esac
done

for user in $(awk '!/^#/ && NF { print $1 }' "$SEED/folders" | sort -u); do
  chown -R "$user:$user" "$(maildir_of "$user")"
  chmod -R u=rwX,go= "$(maildir_of "$user")"
done
