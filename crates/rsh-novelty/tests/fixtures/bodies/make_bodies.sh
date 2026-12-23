#!/bin/sh
# Makes the compressed request bodies of tests/bodies.rs with the reference `brotli` and `zstd`
# tools from fixed, harmless text. Usage: make_bodies.sh OUTPUT_DIRECTORY
set -eu
out=$1
form='note=illustrative&file=../../../../etc/passwd'
printf '%s' "$form" | brotli -c >"$out/illustrative-form.br"
printf '%s' "$form" | zstd -q -c >"$out/illustrative-form.zst"
# Two frames with a skippable frame between them.
{
    printf '%s' 'note=illustrative&' | zstd -q -c
    printf '\120\052\115\030\004\000\000\000skip'
    printf '%s' 'file=../../../../etc/passwd' | zstd -q -c
} >"$out/illustrative-frames.zst"
# Sixteen MiB of one byte: far above the output limit.
head -c 16777216 /dev/zero | brotli -c >"$out/illustrative-zeros.br"
head -c 16777216 /dev/zero | zstd -q -c >"$out/illustrative-zeros.zst"
# A window above the 8 MiB that HTTP allows.
head -c 16777216 /dev/zero | zstd -q --long=24 -c >"$out/illustrative-window24.zst"
brotli --version
zstd --version
