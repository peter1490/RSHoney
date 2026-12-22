# Compresses deterministic inputs with Samba's MS-XCA compressors (run inside the Samba image).
# The inputs are rebuilt by the Rust test with the same rules; only the compressed forms are kept.
from samba import compression as c

def lcg(n, seed):
    out = bytearray()
    x = seed
    for _ in range(n):
        x = (x * 1103515245 + 12345) & 0xFFFFFFFF
        out.append((x >> 16) & 0xFF)
    return bytes(out)

def text(n):
    out = bytearray()
    i = 0
    while len(out) < n:
        out += b"line %d of an illustrative document, the same words again and again.\n" % i
        i += 1
    return bytes(out[:n])

def mix(n):
    out = bytearray()
    i = 0
    while len(out) < n:
        out += lcg(700, i + 1)
        out += bytes([i & 0xFF]) * 900
        out += lcg(700, i + 1)
        i += 1
    return bytes(out[:n])

CASES = {
    "one": b"a",
    "short": b"abcdefghijklmnopqrstuvwxyz",
    "thirty-two": b"abcdefghijklmnopqrstuvwxyz012345",
    "text": text(5000),
    "text-blocks": text(150000),
    "long-run": b"a" * 200000,
    "mix": mix(20000),
    "noise": lcg(3000, 7),
}

for name, data in CASES.items():
    for kind, comp, decomp in (("lz77", c.plain_compress, c.plain_decompress),
                               ("huffman", c.huffman_compress, c.huffman_decompress)):
        try:
            z = comp(data)
            assert decomp(z, len(data)) == data, "samba round trip"
        except Exception as e:
            print(name, kind, "skipped:", e)
            continue
        with open("/out/%s.%s" % (name, kind), "wb") as f:
            f.write(z)
        print(name, kind, len(data), len(z))
