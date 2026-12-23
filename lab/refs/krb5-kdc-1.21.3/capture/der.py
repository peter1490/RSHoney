"""Just enough DER and Kerberos (RFC 4120) to write requests byte by byte and read the
answers. Used by capture.py. Nothing here comes from the engine under test."""

import struct
import time


def length(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, body):
    return bytes([tag]) + length(len(body)) + body


def integer(v):
    n = max(1, (v.bit_length() + 8) // 8) if v >= 0 else max(1, ((~v).bit_length() + 8) // 8)
    return tlv(0x02, v.to_bytes(n, "big", signed=True))


def octets(b):
    return tlv(0x04, b)


def gstr(s):
    return tlv(0x1B, s if isinstance(s, bytes) else s.encode())


def gtime(t):
    return tlv(0x18, time.strftime("%Y%m%d%H%M%SZ", time.gmtime(t)).encode())


def seq(*items):
    return tlv(0x30, b"".join(items))


def ctx(n, inner):
    return tlv(0xA0 | n, inner)


def app(n, inner):
    return tlv(0x60 | n, inner)


def bits(v):
    return tlv(0x03, b"\x00" + struct.pack(">I", v))


def principal(name_type, parts):
    return seq(ctx(0, integer(name_type)), ctx(1, seq(*[gstr(p) for p in parts])))


def padata(entries):
    return seq(*[seq(ctx(1, integer(t)), ctx(2, octets(v))) for t, v in entries])


# -- reading ------------------------------------------------------------------------------

def read(buf, off=0):
    """One TLV: (tag, content, raw, end offset)."""
    tag = buf[off]
    first = buf[off + 1]
    if first < 128:
        n, head = first, 2
    else:
        k = first & 0x7F
        n, head = int.from_bytes(buf[off + 2 : off + 2 + k], "big"), 2 + k
    end = off + head + n
    if end > len(buf):
        raise ValueError("truncated")
    return tag, buf[off + head : end], buf[off:end], end


def items(content):
    out, off = [], 0
    while off < len(content):
        tag, body, raw, off = read(content, off)
        out.append((tag, body, raw))
    return out


def fields(seq_der):
    """The context fields of a SEQUENCE: {number: (content of the explicit tag)}."""
    tag, body, _, _ = read(seq_der)
    if tag != 0x30:
        raise ValueError(f"not a sequence: {tag:#x}")
    return {t & 0x1F: c for t, c, _ in items(body)}


def as_int(der):
    _, body, _, _ = read(der)
    return int.from_bytes(body, "big", signed=True)


def as_bytes(der):
    return read(der)[1]


def app_tag(msg):
    return msg[0] & 0x1F if msg and msg[0] & 0xC0 == 0x40 else None
