"""Banner and greeting sets: smtp, ssh, ftp, mysql, postgres, redis, ldap.

Each probe is one connection. Servers that speak first (SMTP, SSH, FTP, MySQL)
get a first `recv` for the greeting. Binary protocols are written with
`send_hex` from the encoders in gen_lib, so every byte is reproducible.
Persona-specific values (user names, directory DN) appear only where the lab
reference is single-instance; such probes carry the tag `persona-a`.
"""

from __future__ import annotations

from gen_lib import (
    RC, be32, ber_int, close, ldap_abandon, ldap_bind_sasl, ldap_bind_simple, ldap_extended, ldap_filter_eq,
    ldap_filter_present, ldap_modify, ldap_msg, ldap_search, ldap_unbind, le16, mysql_handshake_response,
    mysql_packet, mysql_ssl_request, ostr, pg_msg, pg_startup, plen, probe, rc, rd, recv, ri, send, send_hex, seq,
    sleep, ssh_kexinit, ssh_packet, starttls, tlv, MYSQL_CAPS, CLIENT_PROTOCOL_41, CLIENT_PLUGIN_AUTH,
)
from sets_http import tls_client_hello

GREET = ri(1000, 10000)
STEP = ri(1000, 10000)


def bdat(chunk: str, last: bool = True) -> str:
    """SMTP CHUNKING command line followed by its chunk; the size is computed, never typed."""
    return f"BDAT {plen(chunk)}{' LAST' if last else ''}\r\n{chunk}"


def chat(pid, desc, tags, *lines, greet=True, final=None, r=None):
    """Greeting, then one send/recv pair per line, then `final` (default: QUIT-less read until close)."""
    steps = [recv(GREET)] if greet else []
    for line in lines:
        steps += [send(line), recv(r or STEP)]
    if final:
        steps += final
    return probe(pid, desc, tags, *steps)


# =====================================================================
# smtp
# =====================================================================

def smtp():
    T = ["smtp"]
    Q = "QUIT\r\n"
    E = "EHLO probe.example\r\n"
    M = "MAIL FROM:<probe@example.com>\r\n"
    quit_ = [send(Q), recv(RC)]
    P = [
        probe("greeting", "Greeting, then QUIT", T + ["baseline"], recv(GREET), send(Q), recv(RC)),
        chat("ehlo", "EHLO: extension list and its order", T + ["baseline"], E, final=quit_),
        chat("helo", "HELO", T + ["baseline"], "HELO probe.example\r\n", final=quit_),
        chat("ehlo-no-arg", "EHLO without a domain", T, "EHLO\r\n", final=quit_),
        chat("helo-no-arg", "HELO without a domain", T, "HELO\r\n", final=quit_),
        chat("ehlo-ip-literal", "EHLO with an IPv4 literal", T, "EHLO [192.0.2.1]\r\n", final=quit_),
        chat("ehlo-ipv6-literal", "EHLO with an IPv6 literal", T, "EHLO [IPv6:2001:db8::1]\r\n", final=quit_),
        chat("ehlo-long", "EHLO with a 600-character name", T, "EHLO {{rand.alnum:590}}.example\r\n", final=quit_),
        chat("ehlo-bad-chars", "EHLO with invalid characters", T, "EHLO a_b!c$d\r\n", final=quit_),
        chat("ehlo-twice", "EHLO twice", T, E, "EHLO second.example\r\n", final=quit_),
        chat("ehlo-lowercase", "Lower-case ehlo", T, "ehlo probe.example\r\n", final=quit_),
        probe("early-talker", "EHLO sent before the greeting", T, send(E), recv(GREET), send(Q), recv(RC)),
        chat("noop", "NOOP", T, "NOOP\r\n", final=quit_),
        chat("rset", "RSET", T, "RSET\r\n", final=quit_),
        chat("help", "HELP", T, "HELP\r\n", final=quit_),
        chat("vrfy-root", "VRFY root", T + ["class:user-enum"], E, "VRFY root\r\n", final=quit_),
        chat("vrfy-postmaster", "VRFY postmaster", T + ["class:user-enum"], E, "VRFY postmaster\r\n", final=quit_),
        chat("vrfy-rand", "VRFY a random user", T + ["class:user-enum"], E, "VRFY {{rand.alnum:8}}\r\n", final=quit_),
        chat("vrfy-known", "VRFY a persona mailbox (jsmith)", T + ["class:user-enum", "persona-a"], E,
             "VRFY jsmith\r\n", final=quit_),
        chat("expn-root", "EXPN root", T + ["class:user-enum"], E, "EXPN root\r\n", final=quit_),
        chat("etrn", "ETRN", T, E, "ETRN example.com\r\n", final=quit_),
        chat("turn", "TURN", T, E, "TURN\r\n", final=quit_),
        chat("xclient", "XCLIENT from an unauthorised client", T, E, "XCLIENT ADDR=192.0.2.1\r\n", final=quit_),
        chat("unknown-command", "Unknown command", T, "FOOBAR\r\n", final=quit_),
        chat("mail-before-helo", "MAIL before HELO/EHLO", T, M, final=quit_),
        chat("mail-null", "MAIL FROM:<>", T, E, "MAIL FROM:<>\r\n", final=quit_),
        chat("mail-invalid", "MAIL FROM with a malformed address", T, E, "MAIL FROM:<a b>\r\n", final=quit_),
        chat("mail-no-brackets", "MAIL FROM without angle brackets", T, E, "MAIL FROM:probe@example.com\r\n", final=quit_),
        chat("mail-twice", "Nested MAIL", T, E, M, M, final=quit_),
        chat("mail-size-huge", "MAIL with SIZE above the limit", T, E,
             "MAIL FROM:<probe@example.com> SIZE=999999999999\r\n", final=quit_),
        chat("mail-unknown-param", "MAIL with an unknown parameter", T, E, "MAIL FROM:<probe@example.com> FOO=BAR\r\n",
             final=quit_),
        chat("rcpt-postmaster", "RCPT to postmaster (no domain)", T, E, M, "RCPT TO:<postmaster>\r\n", final=quit_),
        chat("rcpt-root", "RCPT to root", T, E, M, "RCPT TO:<root>\r\n", final=quit_),
        chat("rcpt-unknown-local", "RCPT to an unknown local user", T + ["class:user-enum"], E, M,
             "RCPT TO:<nosuch{{rand.alnum:6}}>\r\n", final=quit_),
        chat("rcpt-relay", "RCPT to a foreign domain (relay check)", T, E, M, "RCPT TO:<victim@example.com>\r\n",
             final=quit_),
        chat("rcpt-percent-hack", "RCPT with a percent-hack address", T, E, M, "RCPT TO:<victim%example.com@localhost>\r\n",
             final=quit_),
        chat("rcpt-source-route", "RCPT with a source route", T, E, M, "RCPT TO:<@relay.example:victim@example.com>\r\n",
             final=quit_),
        chat("rcpt-bang-path", "RCPT with a bang path", T, E, M, "RCPT TO:<example.com!victim>\r\n", final=quit_),
        chat("rcpt-without-mail", "RCPT without MAIL", T, E, "RCPT TO:<postmaster>\r\n", final=quit_),
        chat("data-without-rcpt", "DATA without RCPT", T, E, M, "DATA\r\n", final=quit_),
        chat("data-full", "Deliver a short message to postmaster: queue ID format", T, E, M, "RCPT TO:<postmaster>\r\n",
             "DATA\r\n",
             "From: <probe@example.com>\r\nTo: <postmaster>\r\nSubject: rshlab probe\r\n\r\nprobe\r\n.\r\n",
             final=quit_),
        chat("data-bare-lf-dot", "Message containing <LF>.<LF> before the real end (smuggling probe)", T, E, M,
             "RCPT TO:<postmaster>\r\n", "DATA\r\n",
             "Subject: rshlab probe\r\n\r\nline\n.\nMAIL FROM:<x@example.com>\r\n.\r\n", final=quit_),
        chat("bdat-without-mail", "BDAT (with its 5-byte chunk) without MAIL", T, E, bdat("hello"), final=quit_),
        chat("bdat-last", "BDAT delivery to postmaster", T, E, M, "RCPT TO:<postmaster>\r\n",
             bdat("Subject: rshlab probe\r\n\r\nx\r\n"), final=quit_),
        probe("starttls", "STARTTLS, then EHLO over TLS", T + ["tls"], recv(GREET), send(E), recv(STEP),
              send("STARTTLS\r\n"), recv(STEP), starttls(), send(E), recv(STEP), send(Q), recv(RC)),
        probe("starttls-before-ehlo", "STARTTLS before EHLO", T + ["tls"], recv(GREET), send("STARTTLS\r\n"),
              recv(STEP), starttls(), send(E), recv(STEP), send(Q), recv(RC)),
        probe("starttls-injection", "STARTTLS with a pipelined command (CVE-2011-0411 shape)", T + ["tls"],
              recv(GREET), send(E), recv(STEP), send("STARTTLS\r\nRSET\r\n"), recv(STEP), starttls(), send(E),
              recv(STEP), send(Q), recv(RC)),
        probe("starttls-twice", "STARTTLS again inside TLS", T + ["tls"], recv(GREET), send(E), recv(STEP),
              send("STARTTLS\r\n"), recv(STEP), starttls(), send(E), recv(STEP), send("STARTTLS\r\n"), recv(STEP),
              send(Q), recv(RC)),
        probe("auth-after-tls", "AUTH PLAIN inside TLS", T + ["tls", "class:login"], recv(GREET), send(E), recv(STEP),
              send("STARTTLS\r\n"), recv(STEP), starttls(), send(E), recv(STEP),
              send("AUTH PLAIN AGFkbWluAHBhc3N3b3Jk\r\n"), recv(STEP), send(Q), recv(RC)),
        chat("auth-plain", "AUTH PLAIN without TLS", T + ["class:login"], E, "AUTH PLAIN AGFkbWluAHBhc3N3b3Jk\r\n",
             final=quit_),
        chat("auth-login", "AUTH LOGIN without TLS", T + ["class:login"], E, "AUTH LOGIN\r\n", final=quit_),
        chat("pipelining", "Envelope pipelined in one write", T, E,
             "MAIL FROM:<probe@example.com>\r\nRCPT TO:<postmaster>\r\nRCPT TO:<victim@example.com>\r\nRSET\r\n",
             final=quit_),
        chat("line-too-long", "Command line of 2100 characters", T, "NOOP " + "{{rand.alnum:2100}}" + "\r\n", final=quit_),
        chat("bare-lf", "Commands ending with bare LF", T, "EHLO probe.example\n", final=[send("QUIT\n"), recv(RC)]),
        chat("nul-in-command", "NUL byte inside a command", T, "EHLO pro\x00be.example\r\n", final=quit_),
        chat("error-limit", "25 unknown commands in one write (hard error limit)", T,
             "".join(f"BAD{i}\r\n" for i in range(25)), final=[recv(rc(15000))]),
        chat("http-get", "HTTP request on the SMTP port", T + ["class:wrong-protocol"], "GET / HTTP/1.0\r\n\r\n",
             final=[recv(rc(15000))]),
        chat("connect-command", "CONNECT on the SMTP port (proxy check)", T + ["class:wrong-protocol"],
             "CONNECT www.example.com:443 HTTP/1.1\r\n\r\n", final=[recv(rc(15000))]),
        probe("quit-only", "QUIT immediately after the greeting", T, recv(GREET), send(Q), recv(RC)),
        probe("idle-timeout", "Greeting, then silence until the server's command timeout (about 300 s)",
              T + ["slow", "class:timeout"], recv(GREET), recv(rc(330000))),
    ]
    return P


# =====================================================================
# ssh
# =====================================================================

MODERN_KEX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ecdh-sha2-nistp256",
              "diffie-hellman-group16-sha512", "diffie-hellman-group14-sha256", "ext-info-c", "kex-strict-c-v00@openssh.com"]
MODERN_HK = ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256"]
MODERN_CIPH = ["chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr",
               "aes256-ctr"]
MODERN_MAC = ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256"]


def ssh():
    T = ["ssh"]
    CID = "SSH-2.0-OpenSSH_10.0\r\n"
    kx = lambda **kw: ssh_kexinit(kw.get("kex", MODERN_KEX), kw.get("hk", MODERN_HK), kw.get("c", MODERN_CIPH),  # noqa: E731
                                  kw.get("m", MODERN_MAC))
    banner = recv(ri(1500, 10000))

    def kexp(pid, desc, tags, kexinit):
        return probe(pid, desc, T + tags, banner, send(CID), recv(STEP), send_hex(kexinit), recv(rc(10000)))

    P = [
        probe("banner", "Server identification string", T + ["baseline"], banner),
        probe("banner-and-kexinit", "Client identification, then the server KEXINIT (algorithm lists)",
              T + ["baseline"], banner, send(CID), recv(STEP)),
        kexp("kexinit-modern", "Modern client KEXINIT: server waits for the key exchange", ["baseline"], kx()),
        kexp("kexinit-dh-group1", "Only diffie-hellman-group1-sha1 offered (no common KEX)", ["class:negotiation"],
             kx(kex=["diffie-hellman-group1-sha1"])),
        kexp("kexinit-dss-only", "Only ssh-dss host keys offered", ["class:negotiation"], kx(hk=["ssh-dss"])),
        kexp("kexinit-rsa-sha1-only", "Only ssh-rsa (SHA-1) host keys offered", ["class:negotiation"], kx(hk=["ssh-rsa"])),
        kexp("kexinit-3des-only", "Only 3des-cbc offered", ["class:negotiation"], kx(c=["3des-cbc"])),
        kexp("kexinit-cbc-only", "Only aes128-cbc offered", ["class:negotiation"], kx(c=["aes128-cbc"])),
        kexp("kexinit-md5-only", "Only hmac-md5 offered", ["class:negotiation"], kx(m=["hmac-md5"])),
        kexp("kexinit-empty", "Empty algorithm lists", ["class:negotiation", "malformed"], kx(kex=[], hk=[], c=[], m=[])),
        kexp("kexinit-unknown-names", "Unknown algorithm names only", ["class:negotiation"],
             kx(kex=["rshlab-kex@example.com"], hk=["rshlab-key@example.com"])),
        probe("kexinit-twice", "Two KEXINIT messages", T + ["malformed"], banner, send(CID), recv(STEP),
              send_hex(kx() + kx()), recv(rc(10000))),
        probe("version-ssh1", "SSH-1.5 client", T + ["class:version"], banner, send("SSH-1.5-OpenSSH_3.0\r\n"), recv(RC)),
        probe("version-199", "SSH-1.99 client", T + ["class:version"], banner, send("SSH-1.99-PuTTY_Release_0.83\r\n"),
              recv(STEP)),
        probe("version-lf-only", "Client identification ending with LF only", T + ["class:version"], banner,
              send("SSH-2.0-client\n"), recv(STEP)),
        probe("version-empty-software", "SSH-2.0- with empty software version", T + ["class:version"], banner,
              send("SSH-2.0-\r\n"), recv(STEP)),
        probe("version-comment", "Identification with a comment", T + ["class:version"], banner,
              send("SSH-2.0-OpenSSH_10.0 Debian-1\r\n"), recv(STEP)),
        # OpenSSH accepts it and sends KEXINIT, then waits: read until idle, not until close.
        probe("version-long", "Identification of 300 characters (RFC 4253 limit is 255)",
              T + ["class:version", "malformed"], banner, send("SSH-2.0-{{rand.alnum:292}}\r\n"), recv(ri())),
        probe("version-nul", "NUL inside the identification", T + ["class:version", "malformed"], banner,
              send("SSH-2.0-a\x00b\r\n"), recv(RC)),
        probe("version-lowercase", "Lower-case ssh-2.0-", T + ["class:version", "malformed"], banner,
              send("ssh-2.0-client\r\n"), recv(RC)),
        probe("pre-banner-lines", "Text lines before the client identification", T + ["class:version", "malformed"],
              banner, send("hello\r\nworld\r\n" + CID), recv(RC)),
        probe("http-get", "HTTP request on the SSH port", T + ["class:wrong-protocol"], banner,
              send("GET / HTTP/1.0\r\n\r\n"), recv(RC)),
        probe("binary-garbage", "Binary bytes instead of an identification", T + ["class:wrong-protocol"], banner,
              send_hex(bytes((i * 37 + 11) & 0xFF for i in range(128))), recv(RC)),
        probe("packet-no-version", "KEXINIT without a client identification", T + ["malformed"], banner,
              send_hex(kx()), recv(RC)),
        probe("bad-packet-length", "Packet length 0xfffffff0 after the identification", T + ["malformed"], banner,
              send(CID), recv(STEP), send_hex(be32(0xFFFFFFF0) + bytes(12)), recv(RC)),
        probe("small-packet-length", "Packet length 1 after the identification", T + ["malformed"], banner,
              send(CID), recv(STEP), send_hex(be32(1) + bytes(4)), recv(RC)),
        probe("unknown-msg-before-kex", "Message type 192 before key exchange", T + ["malformed"], banner,
              send(CID), recv(STEP), send_hex(ssh_packet(bytes([192]) + bytes(8))), recv(rc(10000))),
        probe("disconnect-before-kex", "Client SSH_MSG_DISCONNECT before key exchange", T, banner, send(CID),
              recv(STEP), send_hex(ssh_packet(bytes([1]) + be32(11) + be32(3) + b"bye" + be32(0))), recv(RC)),
        probe("id-then-fin", "Client identification, then half-close", T, banner, send(CID), recv(STEP),
              close("fin", linger_ms=3000)),
        probe("idle-after-version", "Client identification, then silence (LoginGraceTime)", T + ["slow", "class:timeout"],
              banner, send(CID), recv(STEP), recv(rc(130000))),
        probe("idle-no-version", "Silence after the server identification", T + ["slow", "class:timeout"], banner,
              recv(rc(130000))),
    ]
    return P


# =====================================================================
# ftp
# =====================================================================

def ftp():
    T = ["ftp"]
    Q = [send("QUIT\r\n"), recv(RC)]
    P = [
        probe("banner", "Banner, then QUIT", T + ["baseline"], recv(GREET), *Q),
        chat("user-anonymous", "Anonymous login attempt", T + ["class:login"], "USER anonymous\r\n",
             "PASS probe@example.com\r\n", final=Q, r=ri(1500, 10000)),
        chat("user-ftp", "Login attempt as ftp", T + ["class:login"], "USER ftp\r\n", "PASS x\r\n", final=Q),
        chat("user-known-wrong", "Persona user with a wrong password (jsmith)", T + ["class:login", "persona-a"],
             "USER jsmith\r\n", "PASS rshlab-wrong-1\r\n", final=Q),
        chat("user-rand-wrong", "Random user with a wrong password", T + ["class:login"], "USER {{rand.alnum:8}}\r\n",
             "PASS {{rand.alnum:10}}\r\n", final=Q),
        chat("user-root", "Login attempt as root", T + ["class:login"], "USER root\r\n", "PASS root\r\n", final=Q),
        chat("max-login-fails", "Four failed logins on one connection", T + ["class:login"],
             *(["USER jsmith\r\n", "PASS x\r\n"] * 4), final=[recv(rc(10000))]),
        chat("pass-without-user", "PASS before USER", T, "PASS x\r\n", final=Q),
        chat("syst", "SYST", T + ["baseline"], "SYST\r\n", final=Q),
        chat("feat", "FEAT", T + ["baseline"], "FEAT\r\n", final=Q),
        chat("help", "HELP", T, "HELP\r\n", final=Q),
        chat("stat", "STAT before login", T, "STAT\r\n", final=Q),
        chat("noop", "NOOP", T, "NOOP\r\n", final=Q),
        chat("site-help", "SITE HELP before login", T, "SITE HELP\r\n", final=Q),
        chat("opts-utf8", "OPTS UTF8 ON", T, "OPTS UTF8 ON\r\n", final=Q),
        chat("clnt", "CLNT", T, "CLNT rshlab\r\n", final=Q),
        chat("host", "HOST (RFC 7151)", T, "HOST ftp.example.com\r\n", final=Q),
        chat("pasv-before-login", "PASV before login", T, "PASV\r\n", final=Q),
        chat("epsv-before-login", "EPSV before login", T, "EPSV\r\n", final=Q),
        chat("port-before-login", "PORT before login", T, "PORT 192,0,2,1,4,1\r\n", final=Q),
        chat("list-before-login", "LIST before login", T, "LIST\r\n", final=Q),
        chat("retr-before-login", "RETR before login", T, "RETR /etc/passwd\r\n", final=Q),
        chat("cwd-before-login", "CWD before login", T, "CWD /\r\n", final=Q),
        chat("pwd-before-login", "PWD before login", T, "PWD\r\n", final=Q),
        chat("rein", "REIN", T, "REIN\r\n", final=Q),
        chat("abor", "ABOR", T, "ABOR\r\n", final=Q),
        chat("type-i", "TYPE I before login", T, "TYPE I\r\n", final=Q),
        chat("mode-s", "MODE S before login", T, "MODE S\r\n", final=Q),
        chat("pbsz-before-auth", "PBSZ before AUTH", T + ["tls"], "PBSZ 0\r\n", final=Q),
        chat("prot-before-auth", "PROT P before AUTH", T + ["tls"], "PROT P\r\n", final=Q),
        probe("auth-tls", "AUTH TLS, then FEAT and a failed login over TLS", T + ["tls", "class:login"], recv(GREET),
              send("AUTH TLS\r\n"), recv(STEP), starttls(), send("FEAT\r\n"), recv(STEP), send("PBSZ 0\r\n"),
              recv(STEP), send("PROT P\r\n"), recv(STEP), send("USER anonymous\r\n"), recv(STEP),
              send("PASS x\r\n"), recv(STEP), *Q),
        probe("auth-ssl", "AUTH SSL", T + ["tls"], recv(GREET), send("AUTH SSL\r\n"), recv(STEP), starttls(),
              send("SYST\r\n"), recv(STEP), *Q),
        chat("auth-unknown", "AUTH with an unknown mechanism", T + ["tls"], "AUTH KERBEROS_V4\r\n", final=Q),
        chat("unknown-command", "Unknown command", T, "FOOBAR\r\n", final=Q),
        chat("lowercase", "Lower-case command", T, "syst\r\n", final=Q),
        chat("long-line", "Command line of 600 characters", T + ["malformed"], "USER {{rand.alnum:600}}\r\n",
             final=[recv(rc(10000))]),
        chat("very-long-line", "Command line of 5000 characters", T + ["malformed"],
             "USER {{rand.alnum:4096}}{{rand.alnum:900}}\r\n", final=[recv(rc(10000))]),
        chat("nul-in-command", "NUL inside a command", T + ["malformed"], "SY\x00ST\r\n", final=Q),
        chat("bare-lf", "Command ending with bare LF", T + ["malformed"], "SYST\n", final=[send("QUIT\n"), recv(RC)]),
        chat("telnet-iac", "Telnet IAC sequences before a command", T + ["malformed"], "\xff\xf4\xff\xf2SYST\r\n",
             final=Q),
        chat("http-get", "HTTP request on the FTP port", T + ["class:wrong-protocol"], "GET / HTTP/1.0\r\n\r\n",
             final=[recv(rc(10000))]),
        probe("early-input", "USER sent before the banner", T, send("USER anonymous\r\n"), recv(GREET), *Q),
        probe("idle-timeout", "Banner, then silence (idle session timeout)", T + ["slow", "class:timeout"],
              recv(GREET), recv(rc(330000))),
    ]
    return P


# =====================================================================
# mysql
# =====================================================================

FAKE_SCRAMBLE = bytes(range(1, 33))


def mysql():
    T = ["mysql"]
    g = recv(ri(1000, 10000))
    hr = mysql_handshake_response

    def auth(pid, desc, tags, pkt, extra=()):
        return probe(pid, desc, T + tags, g, send_hex(pkt), recv(STEP), *extra)

    P = [
        probe("greeting", "Initial handshake packet (version, capabilities, auth plugin, salt)", T + ["baseline"], g),
        auth("auth-root-wrong", "root with a wrong caching_sha2_password scramble (server asks for full auth)",
             ["class:login"], hr("root", FAKE_SCRAMBLE, "caching_sha2_password")),
        auth("auth-root-pubkey", "root, wrong scramble, then request the server RSA public key", ["class:login"],
             hr("root", FAKE_SCRAMBLE, "caching_sha2_password"), (send_hex(mysql_packet(3, b"\x02")), recv(STEP))),
        auth("auth-root-empty", "root with an empty password", ["class:login"],
             hr("root", b"", "caching_sha2_password")),
        auth("auth-unknown-user", "Unknown user with a scramble", ["class:login"],
             hr("rshlab_scanner", FAKE_SCRAMBLE, "caching_sha2_password")),
        auth("auth-unknown-user-empty", "Unknown user with an empty password", ["class:login"],
             hr("rshlab_scanner", b"", "caching_sha2_password")),
        auth("auth-native-plugin", "root claiming mysql_native_password", ["class:login"],
             hr("root", FAKE_SCRAMBLE[:20], "mysql_native_password")),
        auth("auth-unknown-plugin", "root claiming an unknown plugin", ["class:login"],
             hr("root", FAKE_SCRAMBLE[:20], "rshlab_plugin")),
        auth("auth-cleartext-plugin", "root claiming mysql_clear_password", ["class:login"],
             hr("root", b"secret\x00", "mysql_clear_password")),
        auth("handshake-pre41", "Pre-4.1 handshake response", ["class:version"],
             mysql_packet(1, le16(0x0001 | 0x0004 | 0x0008 | 0x2000) + b"\x00\x00\x01" + b"root\x00" + b"ABCDEFGH")),
        auth("handshake-no-plugin-auth", "4.1 response without CLIENT_PLUGIN_AUTH", ["class:version"],
             mysql_packet(1, (MYSQL_CAPS & ~CLIENT_PLUGIN_AUTH & ~0x200000).to_bytes(4, "little")
                          + (16 * 1024 * 1024).to_bytes(4, "little") + bytes([255]) + bytes(23) + b"root\x00"
                          + bytes([20]) + FAKE_SCRAMBLE[:20])),
        auth("handshake-garbage", "COM_QUIT where the handshake response is expected", ["malformed"],
             mysql_packet(1, b"\x01")),
        auth("handshake-empty", "Empty packet as the handshake response", ["malformed"], mysql_packet(1, b"")),
        auth("handshake-wrong-seq", "Handshake response with sequence id 5", ["malformed"],
             hr("root", b"", "caching_sha2_password", seq_id=5)),
        probe("oversized-header", "Packet header announcing 16 MB, then silence", T + ["malformed"], g,
              send_hex(b"\xff\xff\xff\x01"), recv(rc(15000))),
        probe("ssl-only", "SSLRequest, then TLS handshake (server certificate)", T + ["tls"], g,
              send_hex(mysql_ssl_request()), starttls(), recv(ri(1000, 3000))),
        probe("ssl-auth-root-empty", "SSLRequest, TLS, then root with an empty password", T + ["tls", "class:login"], g,
              send_hex(mysql_ssl_request()), starttls(),
              send_hex(hr("root", b"", "caching_sha2_password", seq_id=2, ssl=True)), recv(STEP)),
        probe("ssl-auth-root-wrong", "SSLRequest, TLS, root with a wrong scramble (full auth asked)",
              T + ["tls", "class:login"], g, send_hex(mysql_ssl_request()), starttls(),
              send_hex(hr("root", FAKE_SCRAMBLE, "caching_sha2_password", seq_id=2, ssl=True)), recv(STEP),
              send_hex(mysql_packet(4, b"wrong-password\x00")), recv(STEP)),
        probe("http-get", "HTTP request on the MySQL port", T + ["class:wrong-protocol"], g,
              send("GET / HTTP/1.0\r\n\r\n"), recv(RC)),
        probe("idle", "Greeting, then silence (connect_timeout)", T + ["class:timeout"], g, recv(rc(20000))),
    ]
    return P


# =====================================================================
# postgres
# =====================================================================

def postgres():
    T = ["postgres"]
    SSLREQ = be32(8) + be32(80877103)
    GSSREQ = be32(8) + be32(80877104)
    su = lambda **kw: pg_startup(kw)  # noqa: E731
    std = {"user": "postgres", "database": "postgres", "application_name": "psql", "client_encoding": "UTF8"}
    first = b"n,,n=,r=rshlabclientnonce0000000000"
    sasl = pg_msg(b"p", b"SCRAM-SHA-256\x00" + be32(len(first)) + first)

    def st(pid, desc, tags, pkt, *extra):
        return probe(pid, desc, T + tags, send_hex(pkt), recv(STEP), *extra)

    P = [
        st("ssl-request", "SSLRequest", ["baseline", "tls"], SSLREQ),
        st("gssenc-request", "GSSENCRequest", ["baseline"], GSSREQ),
        probe("ssl-then-startup", "SSLRequest, then StartupMessage in clear", T + ["baseline"], send_hex(SSLREQ),
              recv(STEP), send_hex(pg_startup(std)), recv(STEP)),
        st("startup-postgres", "StartupMessage for postgres (authentication request)", ["baseline", "class:login"],
           pg_startup(std)),
        st("startup-unknown-user", "StartupMessage for an unknown role", ["class:login"],
           su(user="rshlab_scanner", database="postgres")),
        st("startup-unknown-db", "StartupMessage for an unknown database", ["class:login"],
           su(user="postgres", database="rshlab_nodb")),
        st("startup-no-user", "StartupMessage without user", ["malformed"], su(database="postgres")),
        st("startup-empty", "StartupMessage without parameters", ["malformed"], pg_startup({})),
        st("startup-proto-2", "Protocol 2.0 startup", ["class:version"], pg_startup({"user": "postgres"}, 0x00020000)),
        st("startup-proto-3-2", "Protocol 3.2 startup", ["class:version"], pg_startup({"user": "postgres"}, 0x00030002)),
        st("startup-proto-3-9", "Protocol 3.9 startup (NegotiateProtocolVersion)", ["class:version"],
           pg_startup({"user": "postgres"}, 0x00030009)),
        st("startup-proto-4", "Protocol 4.0 startup", ["class:version"], pg_startup({"user": "postgres"}, 0x00040000)),
        st("startup-pq-option", "Unknown _pq_ protocol option", ["class:version"],
           su(user="postgres", database="postgres", _pq_rshlab="1") if False else
           pg_startup({"user": "postgres", "database": "postgres", "_pq_.rshlab": "1"})),
        st("startup-unknown-param", "Unknown startup parameter", ["malformed"],
           pg_startup({"user": "postgres", "rshlab_param": "1"})),
        st("startup-replication", "Replication connection", ["class:login"],
           pg_startup({"user": "postgres", "replication": "database", "database": "postgres"})),
        st("startup-long-user", "Role name of 100 characters", ["malformed"], su(user="u" * 100, database="postgres")),
        st("startup-huge-length", "Startup length 0x7fffffff", ["malformed"], be32(0x7FFFFFFF) + be32(196608)),
        st("startup-short-length", "Startup length 4", ["malformed"], be32(4)),
        probe("cancel-request", "CancelRequest with an unknown key", T, send_hex(be32(16) + be32(80877102) + be32(1) + be32(2)),
              recv(RC)),
        probe("sasl-first", "SCRAM client-first: server-first message (salt, iterations)", T + ["class:login"],
              send_hex(pg_startup(std)), recv(STEP), send_hex(sasl), recv(STEP)),
        probe("sasl-wrong-proof", "SCRAM client-final with a wrong nonce and proof", T + ["class:login"],
              send_hex(pg_startup(std)), recv(STEP), send_hex(sasl), recv(STEP),
              send_hex(pg_msg(b"p", b"c=biws,r=rshlabclientnonce0000000000wrong,p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")),
              recv(STEP)),
        probe("sasl-wrong-mech", "SASLInitialResponse with mechanism PLAIN", T + ["class:login"],
              send_hex(pg_startup(std)), recv(STEP),
              send_hex(pg_msg(b"p", b"PLAIN\x00" + be32(8) + b"\x00a\x00bcdef")), recv(STEP)),
        probe("password-instead-of-sasl", "Cleartext PasswordMessage where SASL is expected", T + ["class:login"],
              send_hex(pg_startup(std)), recv(STEP), send_hex(pg_msg(b"p", b"wrong\x00")), recv(STEP)),
        probe("terminate-after-startup", "Terminate right after the authentication request", T,
              send_hex(pg_startup(std)), recv(STEP), send_hex(pg_msg(b"X", b"")), recv(RC)),
        probe("query-before-auth", "Simple query before authentication", T + ["malformed"],
              send_hex(pg_startup(std)), recv(STEP), send_hex(pg_msg(b"Q", b"SELECT version();\x00")), recv(STEP)),
        probe("ssl-request-twice", "Two SSLRequests", T + ["malformed"], send_hex(SSLREQ), recv(STEP), send_hex(SSLREQ),
              recv(STEP)),
        probe("direct-tls", "TLS ClientHello without SSLRequest (direct SSL negotiation)", T + ["tls"],
              send_hex(tls_client_hello()), recv(RC)),
        probe("http-get", "HTTP request on the PostgreSQL port", T + ["class:wrong-protocol"],
              send("GET / HTTP/1.0\r\n\r\n"), recv(RC)),
        probe("idle-no-startup", "Connect and send nothing", T + ["slow", "class:timeout"], recv(rc(70000))),
        probe("idle-after-startup", "Startup, then silence (authentication_timeout 60 s)", T + ["slow", "class:timeout"],
              send_hex(pg_startup(std)), recv(STEP), recv(rc(70000))),
    ]
    return P


# =====================================================================
# redis
# =====================================================================

def resp(*args: str) -> str:
    return f"*{len(args)}\r\n" + "".join(f"${len(a.encode('latin-1'))}\r\n{a}\r\n" for a in args)


def redis():
    T = ["redis"]
    R = ri(500, 5000)

    def c(pid, desc, tags, *cmds, r=None):
        steps = []
        for cmd in cmds:
            steps += [send(cmd), recv(r or R)]
        return probe(pid, desc, T + tags, *steps)

    P = [
        c("ping-inline", "Inline PING", ["baseline"], "PING\r\n"),
        c("ping", "PING", ["baseline"], resp("PING")),
        c("echo", "ECHO", [], resp("ECHO", "rshlab")),
        c("info", "INFO (all default sections)", ["baseline"], resp("INFO")),
        c("info-server", "INFO server", ["baseline"], resp("INFO", "server")),
        c("info-everything", "INFO everything", [], resp("INFO", "everything")),
        c("hello-3", "HELLO 3 (RESP3 handshake)", ["baseline"], resp("HELLO", "3")),
        c("hello-2", "HELLO 2", [], resp("HELLO", "2")),
        c("hello-4", "HELLO 4 (unsupported protocol)", [], resp("HELLO", "4")),
        c("client-id", "CLIENT ID", [], resp("CLIENT", "ID")),
        c("client-info", "CLIENT INFO", [], resp("CLIENT", "INFO")),
        c("client-list", "CLIENT LIST", [], resp("CLIENT", "LIST")),
        c("command-count", "COMMAND COUNT", [], resp("COMMAND", "COUNT")),
        c("command-info-get", "COMMAND INFO get", [], resp("COMMAND", "INFO", "get")),
        c("config-get-all", "CONFIG GET *", [], resp("CONFIG", "GET", "*")),
        c("config-get-dir", "CONFIG GET dir", [], resp("CONFIG", "GET", "dir")),
        c("dbsize", "DBSIZE", [], resp("DBSIZE")),
        c("keys-all", "KEYS *", [], resp("KEYS", "*")),
        c("scan", "SCAN 0", [], resp("SCAN", "0")),
        c("randomkey", "RANDOMKEY", [], resp("RANDOMKEY")),
        c("time", "TIME", [], resp("TIME")),
        c("lastsave", "LASTSAVE", [], resp("LASTSAVE")),
        c("role", "ROLE", [], resp("ROLE")),
        c("memory-doctor", "MEMORY DOCTOR", [], resp("MEMORY", "DOCTOR")),
        c("latency-doctor", "LATENCY DOCTOR", [], resp("LATENCY", "DOCTOR")),
        c("lolwut", "LOLWUT (version-dependent art)", [], resp("LOLWUT")),
        c("module-list", "MODULE LIST", [], resp("MODULE", "LIST")),
        c("acl-whoami", "ACL WHOAMI", [], resp("ACL", "WHOAMI")),
        c("acl-list", "ACL LIST", [], resp("ACL", "LIST")),
        c("acl-cat", "ACL CAT", [], resp("ACL", "CAT")),
        c("function-list", "FUNCTION LIST", [], resp("FUNCTION", "LIST")),
        c("cluster-info", "CLUSTER INFO on a standalone server", [], resp("CLUSTER", "INFO")),
        c("slowlog-get", "SLOWLOG GET", [], resp("SLOWLOG", "GET")),
        c("eval-return", "EVAL returning a constant (Lua scripting)", [], resp("EVAL", "return 1", "0")),
        c("debug-denied", "DEBUG SLEEP 0 (DEBUG disabled by default)", [], resp("DEBUG", "SLEEP", "0")),
        c("auth-wrong", "AUTH without a configured password", ["class:login"], resp("AUTH", "wrongpass")),
        c("auth-user-wrong", "AUTH default user with a wrong password", ["class:login"],
          resp("AUTH", "default", "wrongpass")),
        c("unknown-command", "Unknown command", [], resp("RSHLABCMD", "a", "b")),
        c("wrong-arity", "GET without arguments", [], resp("GET")),
        c("select-out-of-range", "SELECT 99", [], resp("SELECT", "99")),
        c("multi-exec", "MULTI, PING, EXEC", [], resp("MULTI"), resp("PING"), resp("EXEC")),
        c("subscribe-ping", "SUBSCRIBE, then PING in subscriber mode", [], resp("SUBSCRIBE", "rshlab"), resp("PING")),
        c("pipeline-three", "Three commands in one write", [], resp("PING") + resp("ECHO", "x") + resp("DBSIZE")),
        c("psync", "PSYNC ? -1 (replication handshake, full resync and RDB)", [], resp("PSYNC", "?", "-1"),
          r=ri(2000, 10000)),
        c("reset", "RESET", [], resp("RESET")),
        c("quit", "QUIT", [], resp("QUIT"), r=RC),
        c("bulk-length-huge", "Bulk length larger than allowed", ["malformed"], "*1\r\n$999999999999\r\n", r=RC),
        c("multibulk-huge", "Multibulk count larger than allowed", ["malformed"], "*99999999999\r\n", r=RC),
        c("multibulk-negative", "Negative multibulk count", ["malformed"], "*-5\r\n"),
        c("missing-dollar", "Bulk string without $", ["malformed"], "*1\r\nfoo\r\n", r=RC),
        c("unbalanced-quotes", "Inline command with an unbalanced quote", ["malformed"], '"PING\r\n', r=RC),
        c("inline-too-big", "Inline request above 64 KB without a newline", ["malformed"], "{{rand.alnum:4096}}" * 17,
          r=RC),
        c("http-get", "HTTP request on the Redis port (security-attack detector)", ["class:wrong-protocol"],
          "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", r=RC),
        c("http-post", "HTTP POST on the Redis port", ["class:wrong-protocol"],
          "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", r=RC),
        probe("binary-garbage", "Binary bytes", T + ["class:wrong-protocol"],
              send_hex(bytes((i * 53 + 7) & 0xFF for i in range(128))), recv(rc(5000))),
    ]
    return P


# =====================================================================
# ldap
# =====================================================================

BASE = "dc=northwind-trading,dc=example"
WHOAMI = "1.3.6.1.4.1.4203.1.11.3"
STARTTLS_OID = "1.3.6.1.4.1.1466.20037"
PASSMOD = "1.3.6.1.4.1.4203.1.11.1"


def ldap():
    T = ["ldap"]
    R = ri(1000, 10000)
    oc = ldap_filter_present("objectClass")
    root_all = ldap_msg(1, ldap_search("", 0, oc, ["*", "+"]))

    def L(pid, desc, tags, *msgs, r=None):
        steps = []
        for m in msgs:
            steps += [send_hex(m), recv(r or R)]
        return probe(pid, desc, T + tags, *steps)

    def bind(dn, pw, mid=1, v=3):
        return ldap_msg(mid, ldap_bind_simple(dn, pw, v))

    sub_all = ldap_msg(2, ldap_search(BASE, 2, oc, []))
    P = [
        L("rootdse-all", "Root DSE with all user and operational attributes", ["baseline"], root_all),
        L("rootdse-default", "Root DSE with default attributes", ["baseline"], ldap_msg(1, ldap_search("", 0, oc, []))),
        L("rootdse-named", "Root DSE, named attributes", ["baseline"], ldap_msg(1, ldap_search("", 0, oc, [
            "namingContexts", "supportedLDAPVersion", "supportedSASLMechanisms", "supportedExtension",
            "supportedControl", "supportedFeatures", "subschemaSubentry", "vendorName", "vendorVersion",
            "configContext", "monitorContext"]))),
        L("schema", "Subschema entry (objectClasses, attributeTypes)", [],
          ldap_msg(1, ldap_search("cn=Subschema", 0, ldap_filter_eq("objectClass", "subschema"),
                                  ["objectClasses", "attributeTypes", "ldapSyntaxes", "matchingRules"])),
          r=ri(1500, 15000)),
        L("anon-bind", "Anonymous simple bind", ["class:login"], bind("", "")),
        L("bind-admin-wrong", "Wrong password for the directory admin DN", ["class:login", "persona-a"],
          bind(f"cn=admin,{BASE}", "rshlab-wrong-1")),
        L("bind-user-wrong", "Wrong password for a persona user", ["class:login", "persona-a"],
          bind(f"uid=jsmith,ou=people,{BASE}", "rshlab-wrong-1")),
        L("bind-unknown-dn", "Bind as a DN outside the directory", ["class:login"],
          bind("cn=nobody,dc=example,dc=com", "x")),
        L("bind-dn-no-password", "Unauthenticated bind (DN without password)", ["class:login"],
          bind(f"cn=admin,{BASE}", "")),
        L("bind-invalid-dn", "Bind with an invalid DN syntax", ["class:login", "malformed"], bind("not a dn", "x")),
        L("bind-v2", "LDAPv2 bind", ["class:version"], bind("", "", v=2)),
        L("bind-v4", "LDAP version 4 bind", ["class:version", "malformed"], bind("", "", v=4)),
        L("bind-sasl-external", "SASL EXTERNAL without a client certificate", ["class:login"],
          ldap_msg(1, ldap_bind_sasl("", "EXTERNAL"))),
        L("bind-sasl-unknown", "SASL bind with an unknown mechanism", ["class:login"],
          ldap_msg(1, ldap_bind_sasl("", "RSHLAB-MECH"))),
        L("bind-sasl-digest", "SASL DIGEST-MD5 first step", ["class:login"], ldap_msg(1, ldap_bind_sasl("", "DIGEST-MD5"))),
        L("whoami-anon", "Who am I? anonymously", [], ldap_msg(1, ldap_extended(WHOAMI))),
        L("unknown-extended", "Unknown extended operation", [], ldap_msg(1, ldap_extended("1.2.3.4.5.6.7"))),
        L("passmod-anon", "Password modify anonymously", [], ldap_msg(1, ldap_extended(PASSMOD))),
        probe("starttls", "StartTLS, then Who am I? and the root DSE over TLS", T + ["tls"],
              send_hex(ldap_msg(1, ldap_extended(STARTTLS_OID))), recv(R), starttls(),
              send_hex(ldap_msg(2, ldap_extended(WHOAMI))), recv(R),
              send_hex(ldap_msg(3, ldap_search("", 0, oc, ["*", "+"]))), recv(R)),
        probe("starttls-bind-wrong", "StartTLS, then a wrong password for a persona user",
              T + ["tls", "class:login", "persona-a"], send_hex(ldap_msg(1, ldap_extended(STARTTLS_OID))), recv(R),
              starttls(), send_hex(bind(f"uid=jsmith,ou=people,{BASE}", "rshlab-wrong-1", mid=2)), recv(R)),
        L("subtree-anon", "Anonymous subtree search of the naming context", ["persona-a"], sub_all),
        L("subtree-sizelimit", "Subtree search with size limit 2", ["persona-a"],
          ldap_msg(2, ldap_search(BASE, 2, oc, [], size_limit=2))),
        L("search-uid", "Equality search uid=jsmith", ["persona-a", "class:user-enum"],
          ldap_msg(2, ldap_search(BASE, 2, ldap_filter_eq("uid", "jsmith"), []))),
        L("search-uid-absent", "Equality search for an absent uid", ["persona-a", "class:user-enum"],
          ldap_msg(2, ldap_search(BASE, 2, ldap_filter_eq("uid", "rshlabnobody"), []))),
        L("search-userpassword", "Request userPassword anonymously", ["persona-a"],
          ldap_msg(2, ldap_search(BASE, 2, oc, ["userPassword"]))),
        L("search-no-such-base", "Search below a base that does not exist", [],
          ldap_msg(2, ldap_search("dc=example,dc=com", 2, oc, []))),
        L("search-cn-config", "Search cn=config anonymously", [], ldap_msg(2, ldap_search("cn=config", 0, oc, []))),
        L("search-cn-monitor", "Search cn=Monitor anonymously", [], ldap_msg(2, ldap_search("cn=Monitor", 0, oc, []))),
        L("modify-anon", "Modify an entry anonymously", ["persona-a"],
          ldap_msg(2, ldap_modify(f"uid=jsmith,ou=people,{BASE}", "description", "x"))),
        L("add-anon", "Add an entry anonymously", ["persona-a"], ldap_msg(2, seq(
            ostr(f"cn=rshlab,{BASE}"), seq(seq(ostr("objectClass"), seq(ostr("person"), tag=0x31)),
                                           seq(ostr("cn"), seq(ostr("rshlab"), tag=0x31)),
                                           seq(ostr("sn"), seq(ostr("rshlab"), tag=0x31))), tag=0x68))),
        L("delete-anon", "Delete an entry anonymously", ["persona-a"],
          ldap_msg(2, tlv(0x4A, f"uid=jsmith,ou=people,{BASE}".encode()))),
        L("compare-anon", "Compare anonymously", ["persona-a"], ldap_msg(2, seq(
            ostr(f"uid=jsmith,ou=people,{BASE}"), seq(ostr("uid"), ostr("jsmith")), tag=0x6E))),
        probe("abandon-unbind", "Abandon, then unbind", T, send_hex(ldap_msg(5, ldap_abandon(1))), recv(ri(500, 2000)),
              send_hex(ldap_msg(6, ldap_unbind())), recv(RC)),
        probe("unbind", "Unbind immediately", T, send_hex(ldap_msg(1, ldap_unbind())), recv(RC)),
        probe("ber-bad-length", "BER message with an impossible length", T + ["malformed"],
              send_hex(bytes.fromhex("3084ffffffff020101")), recv(RC)),
        probe("ber-wrong-tag", "Message not starting with a SEQUENCE", T + ["malformed"],
              send_hex(bytes.fromhex("310702010160020500")), recv(RC)),
        probe("ber-truncated", "Truncated message, then silence", T + ["malformed"],
              send_hex(root_all[:10]), recv(rc(10000))),
        probe("msgid-zero", "Search with message ID 0", T + ["malformed"],
              send_hex(ldap_msg(0, ldap_search("", 0, oc, []))), recv(ri())),  # slapd answers and keeps the session
        probe("http-get", "HTTP request on the LDAP port", T + ["class:wrong-protocol"],
              send("GET / HTTP/1.0\r\n\r\n"), recv(RC)),
        probe("ldaps-rootdse", "Root DSE over LDAPS", T + ["tls", "baseline"], send_hex(root_all), recv(R),
              transport="tls", service="ldaps"),
        probe("ldaps-bind-wrong", "Wrong password for a persona user over LDAPS", T + ["tls", "class:login", "persona-a"],
              send_hex(bind(f"uid=jsmith,ou=people,{BASE}", "rshlab-wrong-1")), recv(R), transport="tls",
              service="ldaps"),
        probe("ldaps-plain", "Plain LDAP sent to the LDAPS port", T + ["class:wrong-protocol"], send_hex(root_all),
              recv(RC), service="ldaps"),
    ]
    return P


def sets():
    d = lambda svc: {"transport": "tcp", "service": svc}  # noqa: E731
    return {
        "smtp": {"smtp.yaml": ("SMTP greeting, commands, envelope, STARTTLS and limits", d("smtp"), smtp())},
        "ssh": {"ssh.yaml": ("SSH identification and pre-authentication key exchange", d("ssh"), ssh())},
        "ftp": {"ftp.yaml": ("FTP banner, pre-login commands, logins and AUTH TLS", d("ftp"), ftp())},
        "mysql": {"mysql.yaml": ("MySQL handshake, authentication failures and TLS", d("mysql"), mysql())},
        "postgres": {"postgres.yaml": ("PostgreSQL startup, protocol negotiation and SCRAM first step",
                                       d("postgres"), postgres())},
        "redis": {"redis.yaml": ("Redis commands, information disclosure and protocol errors", d("redis"), redis())},
        "ldap": {"ldap.yaml": ("LDAP root DSE, binds, searches, StartTLS and LDAPS", d("ldap"), ldap())},
    }
