"""Records the identification line and KEXINIT an SSH client sends."""
import json, socket, struct, sys

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 0))
s.listen(1)
print(s.getsockname()[1], flush=True)
s.settimeout(60)
c, _ = s.accept()
c.settimeout(20)
c.sendall(b"SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4\r\n")
buf = b""
while b"\n" not in buf:
    buf += c.recv(4096)
ident, buf = buf.split(b"\n", 1)
def need(n):
    global buf
    while len(buf) < n:
        d = c.recv(65536)
        if not d:
            raise SystemExit("closed")
        buf += d
need(4)
length = struct.unpack(">I", buf[:4])[0]
need(4 + length)
pad = buf[4]
payload = buf[5:4 + length - pad]
assert payload[0] == 20
at = 17
names = ["kex", "host_key", "cipher_cts", "cipher_stc", "mac_cts", "mac_stc", "comp_cts", "comp_stc", "lang_cts", "lang_stc"]
out = {"identification": ident.rstrip(b"\r").decode(), "line_ending": "crlf" if ident.endswith(b"\r") else "lf"}
for n in names:
    ln = struct.unpack(">I", payload[at:at + 4])[0]
    at += 4
    out[n] = payload[at:at + ln].decode().split(",") if ln else []
    at += ln
out["first_kex_packet_follows"] = bool(payload[at])
json.dump(out, sys.stdout, indent=2)
print()
