# A zlib (RFC 1950) stream written by the zlib library

Made 2026-12-23 (UTC) with Python 3.13.18's `zlib` module, runtime zlib 1.3:
`compressobj(6, DEFLATED, 15)`; the input is `../captured-dovecot-2.4.1-compress/rawlog.out`
(6099 bytes), fed 1000 bytes at a time, each part followed by `Z_SYNC_FLUSH`, and the stream
ended with `Z_FINISH`. `chunks.jsonl` holds one `{"hex": "…"}` per part, the finishing one
last. Python's `decompressobj(15)` gives the input back and reaches the end of the stream.
