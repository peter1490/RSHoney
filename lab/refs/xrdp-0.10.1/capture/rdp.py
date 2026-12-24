"""Client side of the RDP connection sequence, written from MS-RDPBCGR, ITU-T T.125/T.124 and
RFC 1006. It builds what a client sends and takes apart what the server answers, only as far as
the captures need it. Nothing here comes from the engine under test."""

import hashlib
import os
import struct

# ---------------------------------------------------------------------------------- framing


def tpkt(payload, version=3, length=None):
    n = len(payload) + 4 if length is None else length
    return struct.pack(">BBH", version, 0, n) + payload


def data_tpdu(payload):
    return b"\x02\xf0\x80" + payload


def per_length(n):
    return bytes([n]) if n < 0x80 else struct.pack(">H", 0x8000 | n)


def read_per_length(b, i):
    if b[i] & 0x80:
        return ((b[i] & 0x3F) << 8) | b[i + 1], i + 2
    return b[i], i + 1


# ---------------------------------------------------------------------------------- X.224


def neg_req(protocols, flags=0, length=8, typ=1):
    return struct.pack("<BBHI", typ, flags, length, protocols)


def connection_request(variable=b"", code=0xE0, li=None, dst=0, src=0, klass=0):
    body = struct.pack(">BHHB", code, dst, src, klass) + variable
    li = len(body) if li is None else li
    return tpkt(bytes([li]) + body)


def cookie(name):
    return b"Cookie: mstshash=" + name.encode() + b"\r\n"


def correlation_info(identifier=bytes(range(1, 17))):
    return struct.pack("<BBH", 6, 0, 36) + identifier + bytes(16)


def parse_cc(pdu):
    """The fields of a connection confirm (the TPKT included)."""
    out = {"tpkt_length": struct.unpack(">H", pdu[2:4])[0], "li": pdu[4], "code": pdu[5]}
    out["dst_ref"], out["src_ref"] = struct.unpack(">HH", pdu[6:10])
    out["class"] = pdu[10]
    if len(pdu) >= 19:
        typ, flags, length, value = struct.unpack("<BBHI", pdu[11:19])
        out["neg"] = {"type": typ, "flags": flags, "length": length, "value": value}
    return out


# ---------------------------------------------------------------------------------- BER / GCC


def ber_len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return struct.pack(">BH", 0x82, n)


def ber(tag, content):
    return tag + ber_len(len(content)) + content


def ber_int(v):
    raw = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big")
    return ber(b"\x02", raw)


def domain_parameters(*values):
    return ber(b"\x30", b"".join(ber_int(v) for v in values))


def block(tag, body):
    return struct.pack("<HH", tag, len(body) + 4) + body


def utf16_fixed(text, size):
    raw = text.encode("utf-16-le")[: size - 2]
    return raw + bytes(size - len(raw))


class Client:
    """What the scripted client tells the server about itself."""

    def __init__(self, **kw):
        self.name = "NWT-WS042"
        self.width = 1024
        self.height = 768
        self.high_color_depth = 16
        self.supported_color_depths = 0x0007
        self.early_capability_flags = 0x0001  # RNS_UD_CS_SUPPORT_ERRINFO_PDU
        self.version = 0x00080004
        self.keyboard_layout = 0x00000409
        self.build = 2600
        self.encryption_methods = 0x0000001B
        self.ext_encryption_methods = 0
        self.channels = ["rdpdr", "cliprdr"]
        self.server_selected_protocol = 0
        self.core_length = "full"  # or "short": stops after imeFileName
        self.h221 = b"Duca"
        self.blocks = None  # explicit block list, in order
        self.core_bytes = None  # CS_CORE body cut to this many bytes
        self.extra_blocks = []  # after CS_NET
        self.__dict__.update(kw)

    def core(self):
        body = struct.pack(
            "<IHHHHII32sIII64s",
            self.version,
            self.width,
            self.height,
            0xCA01,
            0xAA03,
            self.keyboard_layout,
            self.build,
            utf16_fixed(self.name, 32),
            4,
            0,
            12,
            bytes(64),
        )
        if self.core_length == "full":
            body += struct.pack(
                "<HHIHHH64sBBI",
                0xCA01,
                1,
                0,
                self.high_color_depth,
                self.supported_color_depths,
                self.early_capability_flags,
                bytes(64),
                0,
                0,
                self.server_selected_protocol,
            )
        if self.core_bytes is not None:
            body = body[: self.core_bytes]
        return block(0xC001, body)

    def security(self):
        return block(0xC002, struct.pack("<II", self.encryption_methods, self.ext_encryption_methods))

    def network(self):
        body = struct.pack("<I", len(self.channels))
        for name in self.channels:
            body += name.encode()[:8].ljust(8, b"\x00") + struct.pack("<I", 0x80800000)
        return block(0xC003, body)

    def cluster(self):
        return block(0xC004, struct.pack("<II", 0x0000000D, 0))

    def user_data(self):
        if self.blocks is not None:
            return b"".join(self.blocks)
        out = self.core() + self.cluster() + self.security()
        if self.channels is not None:
            out += self.network()
        return out + b"".join(self.extra_blocks)


def monitor_block(monitors, flags=0, count=None):
    """CS_MONITOR: (left, top, right, bottom, is_primary) each."""
    count = len(monitors) if count is None else count
    body = struct.pack("<II", flags, count)
    return block(0xC005, body + b"".join(struct.pack("<iiiiI", *m) for m in monitors))


def monitor_extension_block(count, flags=0, size=20):
    """CS_MONITOR_EX: physical width, height, orientation and two scale factors each."""
    body = struct.pack("<III", flags, size, count)
    return block(0xC008, body + struct.pack("<IIIII", 500, 300, 0, 100, 100) * count)


def conference_create_request(client, user_data=None):
    user_data = client.user_data() if user_data is None else user_data
    connect_pdu = (
        b"\x00\x08\x00\x10\x00\x01\xc0\x00" + client.h221 + per_length(len(user_data)) + user_data
    )
    return b"\x00\x05\x00\x14\x7c\x00\x01" + per_length(len(connect_pdu)) + connect_pdu


def connect_initial(client, gcc=None, tag=b"\x7f\x65", selectors=(b"\x01", b"\x01"), upward=b"\xff",
                    parameters=None, outer=None):
    """MCS Connect Initial. `parameters` are the three encoded DomainParameters; `outer`
    encodes the whole body instead of the tag and a minimal length."""
    gcc = conference_create_request(client) if gcc is None else gcc
    if parameters is None:
        parameters = [
            domain_parameters(34, 2, 0, 1, 0, 1, 65535, 2),
            domain_parameters(1, 1, 1, 1, 0, 1, 1056, 2),
            domain_parameters(65535, 64535, 65535, 1, 0, 1, 65535, 2),
        ]
    body = (
        ber(b"\x04", selectors[0])
        + ber(b"\x04", selectors[1])
        + ber(b"\x01", upward)
        + b"".join(parameters)
        + ber(b"\x04", gcc)
    )
    return tpkt(data_tpdu(outer(body) if outer else ber(tag, body)))


def parse_connect_response(pdu):
    """The server data blocks of an MCS connect response: {type: body}, in order."""
    start = pdu.find(b"McDn")
    if start < 0:
        return {}
    n, i = read_per_length(pdu, start + 4)
    data = pdu[i : i + n]
    blocks, order, j = {}, [], 0
    while j + 4 <= len(data):
        tag, length = struct.unpack("<HH", data[j : j + 4])
        if length < 4:
            break
        blocks[tag] = data[j + 4 : j + length]
        order.append(tag)
        j += length
    blocks["order"] = order
    return blocks


def server_channels(blocks):
    net = blocks.get(0x0C03)
    if not net:
        return 1003, []
    io, count = struct.unpack("<HH", net[:4])
    ids = list(struct.unpack("<%dH" % count, net[4 : 4 + 2 * count]))
    return io, ids


# ---------------------------------------------------------------------------------- domain PDUs


def erect_domain():
    return tpkt(data_tpdu(b"\x04\x01\x00\x01\x00"))


def attach_user():
    return tpkt(data_tpdu(b"\x28"))


def channel_join(user, channel):
    return tpkt(data_tpdu(b"\x38" + struct.pack(">HH", user - 1001, channel)))


def send_data_request(user, channel, data):
    return tpkt(data_tpdu(b"\x64" + struct.pack(">HHB", user - 1001, channel, 0x70) + per_length(len(data)) + data))


def disconnect_provider_ultimatum(reason=3):
    return tpkt(data_tpdu(bytes([0x20 | ((reason >> 1) & 3), (reason & 1) << 7])))


def parse_send_data_indication(pdu):
    """(initiator, channel, data) of a server TPKT, or None."""
    if len(pdu) < 14 or pdu[4:7] != b"\x02\xf0\x80" or pdu[7] != 0x68:
        return None
    initiator, channel = struct.unpack(">HH", pdu[8:12])
    n, i = read_per_length(pdu, 13)
    return initiator + 1001, channel, pdu[i : i + n]


# ---------------------------------------------------------------------------------- client info

INFO_NORMAL = 0x33  # MOUSE | DISABLECTRLALTDEL | UNICODE | MAXIMIZESHELL
INFO_AUTOLOGON = 0x0008
INFO_LOGONNOTIFY = 0x0040
INFO_COMPRESSION = 0x0080
INFO_ENABLEWINDOWSKEY = 0x0100
INFO_LOGONERRORS = 0x00010000
INFO_RAIL = 0x00008000


def client_info(domain="", user="", password="", shell="", work="", flags=INFO_NORMAL, extended=True):
    fields = [domain, user, password, shell, work]
    raw = [f.encode("utf-16-le") for f in fields]
    out = struct.pack("<II5H", 0, flags, *(len(r) for r in raw))
    out += b"".join(r + b"\x00\x00" for r in raw)
    if extended:
        address = "10.231.25.50".encode("utf-16-le") + b"\x00\x00"
        folder = "C:\\Windows\\System32\\mstscax.dll".encode("utf-16-le") + b"\x00\x00"
        out += struct.pack("<HH", 2, len(address)) + address
        out += struct.pack("<H", len(folder)) + folder
        out += bytes(172) + struct.pack("<II", 0, 0x0000000F) + struct.pack("<H", 0)
    return out


# ---------------------------------------------------------------------------------- share PDUs


def share_control(pdu_type, source, body):
    return struct.pack("<HHH", len(body) + 6, pdu_type | 0x10, source) + body


def share_data(source, share_id, pdu_type2, payload, stream=1):
    body = struct.pack("<IBBHBBH", share_id, 0, stream, len(payload) + 4, pdu_type2, 0, 0) + payload
    return share_control(7, source, body)


def capability(kind, body):
    return struct.pack("<HH", kind, len(body) + 4) + body


def client_capabilities(client, fastpath_output=True):
    extra = 0x0400 | (0x0001 if fastpath_output else 0)
    general = struct.pack("<HHHHHHHHHBB", 1, 3, 0x0200, 0, 0, extra, 0, 0, 0, 1, 1)
    bitmap = struct.pack(
        "<HHHHHHHHHHBBHH",
        client.high_color_depth, 1, 1, 1, client.width, client.height, 0, 1, 1, 0, 0x08, 0, 1, 0,
    )
    order = bytes(16) + struct.pack("<IHHHHHH", 0, 1, 20, 0, 1, 0, 0x002A) + bytes(32)
    order += struct.pack("<HHIIHHHH", 0x06A1, 0x0000, 0, 230400, 0, 0, 0x04E4, 0)
    pointer = struct.pack("<HHH", 1, 20, 20)
    input_set = struct.pack("<HHIIII", 0x0035, 0, client.keyboard_layout, 4, 0, 12) + bytes(64)
    return [capability(1, general), capability(2, bitmap), capability(3, order), capability(8, pointer), capability(13, input_set)]


def confirm_active(user, share_id, capabilities, source=b"MSTSC\x00"):
    combined = b"".join(capabilities)
    body = struct.pack("<IHHH", share_id, 0x03EA, len(source), len(combined) + 4)
    body += source + struct.pack("<HH", len(capabilities), 0) + combined
    return share_control(3, user, body)


def synchronize(user, share_id, target=1002):
    return share_data(user, share_id, 31, struct.pack("<HH", 1, target))


def control(user, share_id, action):
    return share_data(user, share_id, 20, struct.pack("<HHI", action, 0, 0))


def font_list(user, share_id, flags=3):
    return share_data(user, share_id, 39, struct.pack("<HHHH", 0, 0, flags, 50))


def shutdown_request(user, share_id):
    return share_data(user, share_id, 36, b"")


def input_scancodes(user, share_id, codes):
    events = b""
    for code, flags in codes:
        events += struct.pack("<IHHHH", 0, 0x0004, flags, code, 0)
    return share_data(user, share_id, 28, struct.pack("<HH", len(codes), 0) + events)


def fastpath_scancodes(codes):
    events = b""
    for code, flags in codes:
        events += bytes([(0 << 5) | (1 if flags & 0x8000 else 0), code])
    header = bytes([(len(codes) << 2)])
    total = len(header) + 1 + len(events)
    return header + bytes([total]) + events


# ---------------------------------------------------------------------------------- standard security


class Rc4:
    def __init__(self, key):
        s = list(range(256))
        j = 0
        for i in range(256):
            j = (j + s[i] + key[i % len(key)]) & 0xFF
            s[i], s[j] = s[j], s[i]
        self.s, self.i, self.j = s, 0, 0

    def apply(self, data):
        s, i, j = self.s, self.i, self.j
        out = bytearray(data)
        for n in range(len(out)):
            i = (i + 1) & 0xFF
            j = (j + s[i]) & 0xFF
            s[i], s[j] = s[j], s[i]
            out[n] ^= s[(s[i] + s[j]) & 0xFF]
        self.i, self.j = i, j
        return bytes(out)


class StandardSecurity:
    """Keys of one connection, from the server's security data block (client's point of view)."""

    def __init__(self, sc_sec, client_random=None):
        self.method, self.level, rlen, clen = struct.unpack("<IIII", sc_sec[:16])
        self.server_random = sc_sec[16 : 16 + rlen]
        cert = sc_sec[16 + rlen : 16 + rlen + clen]
        self.certificate = cert
        blob = cert[16:]
        magic, keylen, bitlen, _datalen, exponent = struct.unpack("<4sIIII", blob[:20])
        assert magic == b"RSA1"
        modulus = int.from_bytes(blob[20 : 20 + keylen], "little")
        self.client_random = client_random or os.urandom(32)
        c = pow(int.from_bytes(self.client_random, "little"), exponent, modulus)
        self.encrypted_random = c.to_bytes(bitlen // 8, "little") + bytes(8)
        self._derive()

    def _derive(self):
        cr, sr = self.client_random, self.server_random

        def salted(secret, label):
            return hashlib.md5(secret + hashlib.sha1(label + secret + cr + sr).digest()).digest()

        pre = cr[:24] + sr[:24]
        master = salted(pre, b"A") + salted(pre, b"BB") + salted(pre, b"CCC")
        blob = salted(master, b"X") + salted(master, b"YY") + salted(master, b"ZZZ")

        def final(k):
            return hashlib.md5(k + cr + sr).digest()

        mac, decrypt, encrypt = blob[:16], final(blob[16:32]), final(blob[32:48])
        if self.method in (1, 8):  # 40 and 56 bit
            prefix = bytes([0xD1, 0x26, 0x9E]) if self.method == 1 else bytes([0xD1])

            def cut(k):
                return prefix + k[len(prefix) : 8]

            mac, decrypt, encrypt = cut(mac), cut(decrypt), cut(encrypt)
        self.mac_key = mac
        self.encryptor, self.decryptor = Rc4(encrypt), Rc4(decrypt)

    def mac(self, data):
        inner = hashlib.sha1(self.mac_key + b"\x36" * 40 + struct.pack("<I", len(data)) + data).digest()
        return hashlib.md5(self.mac_key + b"\x5c" * 48 + inner).digest()[:8]

    def exchange_pdu(self, flags=0x0001):
        return struct.pack("<HHI", flags, 0, len(self.encrypted_random)) + self.encrypted_random

    def seal(self, flags, data):
        return struct.pack("<HH", flags | 0x0008, 0) + self.mac(data) + self.encryptor.apply(data)

    def open(self, data):
        """(flags, plaintext, mac_ok) of a server PDU carrying a security header."""
        flags, _ = struct.unpack("<HH", data[:4])
        if not flags & 0x0008:
            return flags, data[4:], True
        signature, plain = data[4:12], self.decryptor.apply(data[12:])
        return flags, plain, signature == self.mac(plain)
