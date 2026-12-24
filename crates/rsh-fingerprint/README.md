# rsh-fingerprint

All network fingerprints RSHoney uses, in one library. It supports the plan's two roles
(docs/03 §2 and §10, docs/06 §4.1):

* **Passive role.** It computes client fingerprints from raw captured material: ClientHello
  (SSLv2-compatible ones included), SSH KEXINIT, HTTP request head, HTTP/2 connection bytes
  or preface, TCP SYN, and (JA4+) packet traces, DHCP and NTP messages.
* **Lab role.** It computes server fingerprints of a reference system and of a decoy, so that
  the two can be compared for equality: JA3S, JARM, X.509 shape, hasshServer, server header
  order, favicon hash, TCP SYN-ACK.

The fingerprints are pure functions of bytes. The one exception is the JARM scanner, which
is active.

The crate depends only on `rsh-base` and on workspace crates. It never binds or listens.
Randomness (JARM probes) comes from `rsh_base::Env`. `#![forbid(unsafe_code)]`.

> **JA4+ is behind the cargo feature `ja4plus`, which is OFF by default.**
> JA4S, JA4H, JA4X, JA4T, JA4TS, JA4SSH, JA4L, JA4LS, JA4D and JA4N are part of FoxIO's
> JA4+ family. They are licensed under the
> **[FoxIO License 1.1](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE)**, which is separate
> from JA4's BSD-3-Clause licence, and FoxIO states that the methods are patent pending. The
> licence allows internal business use. It does not allow selling the software, or running it as
> a hosted or managed service for others, without an OEM licence from FoxIO. Whoever gets a copy
> of this crate must get those terms too, so keep this notice with it.
> docs/06 §4.1 asks for the terms to be checked before use. They were read on 23 December 2026:
> internal use with no commercial use is within them. The feature stays off because no other
> crate turns it on yet. Without the feature, none of that code is
> compiled. The `FingerprintKind::Ja4*` enum variants always exist, so that stored data stays
> readable.

## Public API sketch

```rust
// Uniform output, serde-serialisable (FingerprintKind serialises in snake_case).
pub struct Fingerprint { pub kind: FingerprintKind, pub value: String,
                         pub raw_string: Option<String>, pub details: serde_json::Value }

// Registry: "every fingerprint computable from this material".
pub enum Material {            // serde tag "type", snake_case
    TlsClientHello { bytes, flavor: HelloFlavor, transport: Ja4Transport },
    TlsServerHello { bytes, flavor, transport }, JarmAnswers { answers: Vec<JarmAnswer> },
    Certificate { der }, SshClient { bytes }, SshServer { bytes },
    HttpRequest { bytes }, HttpResponse { bytes }, Favicon { bytes },
    Http2Client { preface: Http2ClientPreface }, Http2ClientBytes { bytes }, TcpPacket { bytes },
    Http2ServerBytes { bytes },
    PacketTrace { packets: Vec<TimedPacket>, server_port: Option<u16> },   // JA4SSH, JA4L/LS
    Dhcp { bytes }, Ntp { payload, first_packet_unix_secs },              // JA4D, JA4N
}
Registry::default();  Registry::empty();  registry.register(Box<dyn FingerprintComputer>);
registry.compute_all(&Material) -> Vec<(FingerprintKind, Result<Fingerprint, FingerprintError>)>;
registry.fingerprints(&Material) -> Vec<Fingerprint>;   // failures dropped
registry.kinds() -> Vec<FingerprintKind>;

// TLS (tls::)
ClientHello::parse(&[u8]) / parse_with(bytes, HelloFlavor, &TlsLimits); ServerHello::parse…
handshake_messages(stream, &TlsLimits);  ja3(&ch) / ja3n(&ch) / ja3s(&sh) -> Ja3 { string, hash }
ja4(&ch, Ja4Transport) -> Ja4 { ja4, ja4_r, ja4_o, ja4_ro }
ja3_fingerprint, ja3s_fingerprint, ja4_fingerprint;  [ja4plus] ja4s, ja4s_fingerprint
// JARM (jarm::)
scan(&JarmTarget, &JarmScanOptions, &dyn rsh_base::Env).await -> JarmScan { jarm, probes, .. }
jarm_from_answers(&[JarmAnswer]) -> Jarm { raw, hash };  jarm_hash(raw);  jarm_fingerprint
build_probe(&JarmProbeSpec, host, &mut dyn ProbeRandom);  STANDARD_PROBES
// X.509 (x509::)
parse_certificate(der) -> ParsedCertificate { shape, values, .. };  pem_certificates(pem)
CertificateShape::{canonical, hash};  compare_shapes(&ref, &cand) -> Vec<ShapeDifference>
x509_shape_fingerprint;  [ja4plus] ja4x, ja4x_fingerprint
// SSH (ssh::)
KexInit::parse(bytes) (payload, packet or stream);  parse_stream_start(stream, &SshLimits)
kex.hassh() / kex.hassh_server() -> Hassh { algorithms, hash };  hassh_fingerprint(&k, ident)
// HTTP (http::)
parse_head(bytes, &HttpLimits) -> HttpHead;  header_order(&names) -> HeaderOrder
http_client_fingerprint(&head);  http_server_fingerprint(&head)
favicon_mmh3(bytes) -> i32;  favicon_fingerprint;  murmur3_32;  base64_encodebytes
[ja4plus] ja4h(method, version, &headers), ja4h_from_head, ja4h_fingerprint
// HTTP/2 (http2::)
akamai_string(&Http2ClientPreface);  http2_fingerprint(&Http2ClientPreface)
parse_client_preface(bytes, &Http2Limits) -> ParsedHttp2Client { preface, frames, headers, complete, .. }
Http2ClientPreface::from_bytes(bytes);  http2_fingerprint_from_bytes(bytes, &Http2Limits)
HpackDecoder::new(HpackLimits).decode_block(block) -> Vec<Http2HeaderField>
parse_server_stream(bytes, &Http2Limits) -> ParsedHttp2Server { settings, window_update, frames, headers, complete, .. }
server_string(&ParsedHttp2Server);  http2_server_fingerprint(bytes, &Http2Limits)
// TCP (tcp::)
parse_packet(bytes) -> TcpPacket;  signature(&p) -> TcpSignature;  tcp_fingerprint(bytes)
signature_with_peer_mss(&p, Option<u16>);  window_form(..) -> WindowForm
syn_ack_fingerprint(syn_ack, Option<syn>) -> Fingerprint   // lab role; errors on anything else
inferred_mtu(mss, ip_version);  link_type(mtu, &[MtuLabel]);  measured_mtu_labels() -> Vec<MtuLabel>
parse_udp_packet(bytes) -> UdpPacket
[ja4plus] ja4t(&p), ja4t_fingerprint(bytes)
// JA4+ connection and protocol fingerprints (ja4plus::, feature ja4plus)
Ja4Ssh::new(Ja4SshConfig).push(&TcpPacket) -> Option<String>;  ja4ssh(&[TcpPacket], cfg)
ja4l(&[TimedPacket]) -> Option<Ja4Latency { ja4l, ja4ls, .. }>;  ja4l_tcp;  ja4l_quic
DhcpMessage::parse(bytes);  ja4d(&DhcpMessage);  ja4n(payload, first_packet_unix_secs)
ja4ssh_fingerprint, ja4l_fingerprint, ja4d_fingerprint, ja4n_fingerprint
```

All parsers return `Result<_, FingerprintError>`. The variants are `Truncated`, `Malformed`,
`LimitExceeded`, `Unsupported`, `NotFound` and `Io`. The TLS, SSH and HTTP parsers are
tolerant: they keep what they could read, and report it through `truncated` / `anomalies`
fields rather than failing.

## Values and notations

| Kind | `value` | `raw_string` | Notes |
|---|---|---|---|
| `ja3` | MD5 | `771,4865-…,0-23-…,29-23,0` | GREASE removed. Version = legacy_version. Details: `ja3n` (extensions sorted), `sni`, `truncated` |
| `ja3s` | MD5 | `771,4865,43-51` | GREASE **not** removed, as in `ja3s.py` |
| `ja4` | `t13d1516h2_8daaf6152771_e5627efa2ab1` | `ja4_r` | Details: `ja4_o`, `ja4_r`, `ja4_ro` |
| `jarm` | 62 characters | `cipher\|version\|alpn\|exts,…` (10 answers) | Any timeout, or ten failed connections, gives 62 zeros |
| `x509_shape` | SHA-256 of the canonical shape | canonical shape (one `field=value` per line) | Details: `values` (serial, names, dates, SANs, certificate SHA-256), `anomalies` |
| `hassh` / `hassh_server` | MD5 | `kex;enc;mac;comp` | Client uses c2s lists, server uses s2c lists |
| `http_client_headers` / `http_server_headers` | `orderhash_casinghash` (2×SHA-256/12) | names as sent, `,`-joined | The order hash uses lowercased names, so it ignores casing. The casing hash uses the exact names |
| `favicon_mmh3` | signed decimal MurmurHash3 | — | Details: `md5`, `sha256`, `size` |
| `http2_akamai` | MD5 | `1:65536;3:1000\|15663105\|0\|m,a,s,p` | See below. From bytes, details: `magic`, `frames`, `headers_priority`, `header_order`, `representations`, `window_updates`, `table_size_updates`, `anomalies` |
| `http2_server` | MD5 | `3:128;4:65536\|983041\|S,W,SA,H,D/e` | Server SETTINGS, connection WINDOW_UPDATE, frame order up to the end of the first response. Details: `header_order`, `representations`, `frame_lengths`, `anomalies`. See below |
| `tcp_syn` / `tcp_syn_ack` | p0f-layout signature (initial TTL) | p0f raw form (`observed+distance`) | See below. Details: `window_multiple`, `raw_window`, `inferred_mtu` |
| `ja4ssh` (`ja4plus`) | `c36s36_c51s80_c69s0` | — | Details: `all` (every window), `complete`, `server_port` |
| `ja4l` / `ja4ls` (`ja4plus`) | `{half latency µs}_{ttl}_{half latency µs \| tcp \| quic}` | — | Details: `delta`, `transport` |
| `ja4d` (`ja4plus`) | `disco1500nn_61-57-60-12-55_1-3-6-15` | — | DHCPv4 only. Details: `op`, `truncated` |
| `ja4n` (`ja4plus`) | `c4-0-1-10-25-22_1111_addr_1024` | — | One NTP message |

**X.509 shape** covers what is identical between two installations of the same product but is
not a per-installation value. Canonical lines, in order:

* `version`: whether the version is encoded explicitly.
* `serial`: nominal length (DER sign padding excluded) and sign. Random serials gain a
  `0x00` padding octet whenever their top bit is set, so the padding flag is reported but
  not hashed.
* `tbs_signature`: OID, plus parameters absent, NULL, an OID, or other.
* `issuer` and `subject`: RDN order, attribute OIDs and string encodings.
* `validity`: the two time encodings and the span in seconds.
* `key`: type, bits, algorithm parameters.
* `unique_ids`.
* `extensions`: OIDs in order, criticality, an explicitly encoded `FALSE`, and the value shape
  of basicConstraints, keyUsage, EKU, SAN name kinds, certificatePolicies (policy OIDs,
  qualifier kinds and string types, user-notice structure), authority and subject
  information access (access methods and name kinds) and CRL distribution points (name
  form and kinds, reasons, CRL issuer kinds). The values themselves (CPS URIs, notice texts,
  OCSP and CA-issuer URIs, CRL URIs) are in `values`.
* `signature`, `signature_len`, `self_issued`. `signature_len` is `var` for ECDSA, DSA and
  SM2: their DER `SEQUENCE { r, s }` length changes with every signature (70–72 octets for
  P-256). A malformed value of that kind is recorded as an anomaly.

`compare_shapes` lists the differing lines by field name. That is the lab-role "equal or
not, and where" check.

**Favicon convention (exactly what is implemented).** The value is
`mmh3.hash(codecs.encode(favicon_bytes, "base64"))`, the Python idiom Shodan uses. In detail:

* Python `base64.encodebytes`: standard alphabet with `=` padding, cut into lines of 76
  characters (57 input bytes). **Every** line ends with `\n`, including the last one. Empty
  input encodes to the empty string.
* The hash is MurmurHash3 x86_32 with seed 0 over those ASCII bytes, read as a signed
  32-bit integer and printed in decimal.

This is not RFC 2045 MIME wrapping (CRLF line ends) and not unwrapped base64. Both of those
give different values.

**HTTP/2 (Akamai notation).** `SETTINGS|WINDOW_UPDATE|PRIORITY|PSEUDO_HEADERS`:

* SETTINGS: `id:value` pairs joined by `;`.
* WINDOW_UPDATE: the connection increment, or `00` when there is none.
* PRIORITY: `stream:excl:dep:weight` entries joined by `,`, or `0`. The weight is the wire
  octet + 1.
* PSEUDO_HEADERS: the first letter after `:`, joined by `,`.

The fields come from an engine that decoded the frames, or from raw connection bytes through
`parse_client_preface`. That reader takes the client magic (optional), then frames until the
first header block ends (HEADERS plus CONTINUATION, padding and priority block removed). It
uses the first SETTINGS frame, the first connection-level WINDOW_UPDATE and every PRIORITY
frame before the first HEADERS. The block goes through a full HPACK decoder: static table,
dynamic table with eviction and size updates, Huffman with the RFC's padding rules. The
tables were generated from the `h2` crate's and checked to form the canonical code. Input
that ends early gives `complete = false`. The registry then reports `Truncated`, so a partial
preface is never indexed. `Http2Limits` bounds frames, frame size, header block, strings,
fields and the dynamic table.

**HTTP/2 server (our own notation).** `SETTINGS|WINDOW_UPDATE|FRAMES`, from the server's
bytes after TLS (for h2c upgrade, after the `101` head): the first SETTINGS frame, the first
connection-level WINDOW_UPDATE (`00` when none), and every frame up to the end of the first
response (END_STREAM or RST_STREAM on an odd stream) or a GOAWAY: `S`, `SA` (ACK), `W`
(connection) / `WS` (stream), `H`, `C`, `D`, `P`, `R`, `G`, `PI`, `PA`, `Y`, `X<type>`, with
`/e` for END_STREAM. The position of ACKs and PINGs and the number of DATA frames depend on
the request and its timing: compare reference and decoy with the same client doing the same
thing. A stream that ends before the response does gives `Truncated`, so nothing partial is
indexed. `header_order` and `representations` are those of the final response: interim 1xx
responses before it are skipped (their frames stay in `FRAMES`), and later blocks are
decoded against the table the earlier ones, PUSH_PROMISE included, built.

**TCP (p0f v3 layout).** `ver:ittl:olen:mss:wsize,scale:olayout:quirks:pclass`.

* `ittl` is the first of 32/64/128/255 not below the observed TTL.
* `wsize` is written as p0f writes it (`detect_win_multi` in `fp_tcp.c`). The first divisor
  that divides the window wins, in p0f's order. The `mss*N` divisors are: the MSS; MSS − 12
  with timestamps; 1460 and 1448; on IPv6 also 1440 and 1428. The `mtu*N` divisors are:
  MSS + 40; MSS + the packet's header length; on IPv6 MSS + 60; then 1500. On a SYN-ACK
  built with `signature_with_peer_mss`, the SYN's MSS and that MSS − 12 come last, as
  `mss*N`. Otherwise the decimal window is written. `raw_window_signature()` (detail
  `raw_window`) keeps the decimal form.
* MTU inference follows `fp_mtu.c`: MSS + 40 (IPv4) or + 60 (IPv6), exact-match lookup in a
  `[MtuLabel]` table. The shipped one (`data/mtu-linux.json`, `measured_mtu_labels()`) holds
  only what was measured: Ethernet 1500, VXLAN over Ethernet 1450, Linux loopback 65535.
* `olayout` uses `eol+N`, `nop`, `mss`, `ws`, `sok`, `sack`, `ts`, and `?K` for any other
  kind K.
* Quirks are written in this order: `df,id+,id-,ecn,0+,flow,seq-,ack+,ack-,uptr+,urgf+,pushf+,ts1-,ts2+,opt+,exws,bad`.

The parser handles IPv4 options and IPv6 extension headers (0/43/60/51/44, at most 8). The
`kind` is `tcp_syn_ack` when ACK is set. Example:
`4:64:0:1460:mss*44,7:mss,sok,ts,nop,ws:df,id+:0`. Before this version the window was always
decimal (`64240`), so stored `tcp_syn` values with a multiple window differ.

**JARM scanner.** It sends the 10 standard probes, byte-identical to `jarm.py` v1.0 for the
same random values. Each probe uses its own connection, with a connect timeout and a read
timeout (default 20 s each). The scanner keeps at most 1484 bytes per answer, stops at the
first timeout (the reference blanks the fingerprint), and resolves no names: the target is a
`SocketAddr` plus an optional SNI. **Use it only against lab reference systems and our own
decoys.** It never takes a target from attacker input.

## Verification status

| Fingerprint | Status | Evidence |
|---|---|---|
| JA3 | **Published vectors, reference-checked** | Both salesforce/ja3 README strings and MD5s, from strings and from ClientHello bytes; 23 recorded hellos equal tshark 4.2.2 (`tests/captured_vectors.rs`) |
| JA3S | **Published vectors** | Both JA3S MD5s in the ja3 README (`623de93d…`, `80b3a14b…`). The README publishes no input strings; they were recovered by MD5 pre-image search (`769,49172,65281-11`, `771,60,65281`) and rebuilt as ServerHello bytes. A third case is hand-derived. The 20 recorded ServerHellos of the lab TLS terminator (socat, OpenSSL) equal tshark 4.2.2 |
| JA4 | **Published vectors, reference-checked** | JA4.md example: `ja4`, `ja4_r`, `ja4_o`, `ja4_ro`, the no-signature-algorithm hash `6d807ffa2a79`, and the spec's ALPN examples. 23 recorded hellos of 15 programs against tshark 4.2.2: equal except in the two cases where tshark departs from JA4.md (GREASE signature algorithms of Chromium; `JA4_c` of hellos without extensions) |
| HASSH | **Published vector, reference-checked** | Cyberduck `8a8ae540…` (hassh README), from payload, packet and stream; recorded KEXINITs of OpenSSH, libssh, nmap and Go equal tshark 4.2.2 |
| hasshServer | **Reference-checked** | The KEXINITs an OpenSSH server sent in 7 recorded exchanges equal tshark 4.2.2 (`671c5858369db8e0a60108d866bbf8ec`). The README publishes hashes only |
| JARM | **Reference-checked** | Probes are byte-for-byte equal to `jarm.py`'s functions, run with fixed randomness (SHA-256 of every probe, plus one full probe in hex). The offline hash equals the reference's `jarm_hash` on recorded answers. The scanner is tested against a local rustls server, a closed port and a silent server |
| Favicon mmh3 | **Published vectors, reference-checked** | SMHasher's verification value for MurmurHash3 x86_32 (`0xB0F57EE3`) and published test vectors; favicon values from the Python `mmh3` package and `base64.encodebytes` (multi-line, exact 57-byte, and empty inputs) |
| X.509 shape | Spec only | Checked on rcgen certificates and hand-assembled DER. The canonical form is our own design: there is no external reference |
| HTTP header order | Our own definition; digests checked on recorded heads | 36 request heads of 15 programs and 2 nginx response heads: names and digests equal a Python (hashlib) rendering of the definition. Hand-derived tests besides |
| HTTP/2 Akamai | Reader checked against real clients; notation spec only | The `h2` 0.4.21 client with chosen settings is read back value for value; a curl 8.5.0 / nghttp2 preface gives the header fields in the order curl reports them (`3:100;4:10485760;2:0\|1048510465\|0\|m,s,a,p`). No browser preface was captured |
| HTTP/2 server | Reader checked against a real server | The `h2` 0.4.21 server with chosen settings is read back value for value; two runs give one fingerprint. The notation is our own |
| TCP p0f layout | **Checked against p0f 3.09b** (IPv4) | 23 packets with p0f's own `raw_sig`: a SYN of Linux 7.2 and 22 SYN-ACKs reaching each quirk and window form (`tests/tcp_p0f_vectors.rs`, captured in the `rsh-netstack` lab). IPv6 was not compared. The MTU table holds three measured Linux links, each recognised again from its recorded SYN |
| JA4S (`ja4plus`) | **Published value** | JA4+ README: `t130200_1301_a56c5b993250` (Sliver/SoftEther). Part c was confirmed by pre-image (`002b,0033`) |
| JA4X (`ja4plus`) | **Published values** | JA4+ README: Cobalt Strike, Pikabot, SoftEther, Qakbot. The OID lists were recovered by SHA-256 pre-image search, and the certificates were assembled from them |
| JA4H (`ja4plus`) | **Published a+b sections** | IcedID, Cobalt Strike and LummaC2 examples (header lists recovered by pre-image). The cookie sections c and d are hand-derived |
| JA4T/JA4TS (`ja4plus`) | Fields reference-checked; notation from source | Format from FoxIO's Wireshark `ja4t()`. On recorded SYNs and SYN-ACKs (Linux, nmap, masscan) window, option kinds, MSS and window scale equal tshark's TCP dissector, and the value is those four in that order. No value computed by a FoxIO tool was compared |
| JA4SSH (`ja4plus`) | Implemented from source, tested on built traces | FoxIO Wireshark plugin: 200-packet windows, mode ties to the smallest length, pure-ACK counting, FIN+ACK emission. No captured vector reproduced. The server port is a parameter, not hard-coded to 22 |
| JA4L/JA4LS (`ja4plus`) | Implemented from source, tested on built traces | FoxIO Wireshark plugin: TCP points A–F and the HTTP short form, QUIC on port 443, µs halves truncated, deltas rounded to 0.1. "HTTP" is a server payload starting with `HTTP/`, where the plugin asks Wireshark's HTTP dissector |
| JA4D (`ja4plus`) | Implemented from source; **published value** reproduced | FoxIO Wireshark plugin (type table, exclusions 0/50/53/81). The published examples show no `255`, so End is excluded too. The JA4+ README's Windows 11 value `disco0000in_61-12-60-55_1-3-6-15-…-252` comes out of a discover built with those options (the captured packet was not available). DHCPv6 is not implemented |
| JA4N (`ja4plus`) | Implemented from source, documented form reproduced | No FoxIO document exists. Follows Arkime's `ja4plus.c` (format, codes, refid and poll rules); its comment example `c4-0-1-10-25-22_1111_addr_1024` comes out of a message built to match |

"Pre-image search" means a published hash was matched by hashing candidate inputs. That fixes
the exact pre-image format, but the full captured packet was never available.

## Choices on edge cases

* **SSLv2-compatible ClientHello** (2-byte header, RFC 5246 E.2) is parsed. `sslv2` holds
  the 3-byte cipher specs and the challenge. The TLS fields hold its TLS reading: suites
  `0x00XXXX`, challenge right-justified as the random, null compression, no extensions.
  * JA3 uses every spec in decimal and has empty extension, curve and point-format fields.
    This follows Zeek's JA3 script over Zeek's SSLv2 analyser, from its description; it was
    not compared with Zeek output. The reference `ja3.py` ignores such hellos.
  * JA4 uses the TLS suites only. SSLv2-only specs have no 4-hex form and are listed in the
    `sslv2_only_specs` detail. JA4.md does not cover this case.
* **JA4**: GREASE is ignored, including in signature algorithms. The version comes from the
  highest `supported_versions` value, otherwise `legacy_version`. Counts are capped at 99.
  The ALPN code uses the first and last characters when both are alphanumeric, otherwise the
  hex rule of the specification. Empty lists hash to `000000000000`. DTLS uses `d`, and its
  version codes are `d1`/`d2`/`d3`. tshark 4.2.2 keeps GREASE signature algorithms (so its
  value for one Chromium changes from connection to connection) and hashes an empty
  extension list instead of writing zeros.
* **JARM**: Python crashes in the reference become `|||` (a Python `IndexError` becomes `|`)
  exactly where `jarm.py` catches them. A version digit outside `0`–`5`, which makes the
  reference abort, gives `x`. The scanner reads until the first TLS record is complete,
  1484 bytes have arrived, EOF, or the timeout. The reference does a single `recv(1484)`, so
  on a slow link it may cut an answer earlier than this scanner does.
* **JA4H**:
  * `Cookie` values are split on `;` and trimmed. Empty parts are skipped. The name is the
    text before the first `=`.
  * Pairs are sorted by `(name, pair)`, and several Cookie headers are concatenated.
  * The language comes from the first `Accept-Language` only. Non-letters are written as hex,
    as in the Wireshark plugin.
  * An unknown method gives `00`.
  * HTTP/2 pseudo-headers, Cookie and Referer are excluded from the header count and list.
* **HTTP heads**: bare LF, obs-fold, lines without a colon, and whitespace before the colon
  are accepted and recorded in `anomalies`. An unterminated last line is not counted as a
  header.
* **TCP**: a malformed option length sets the `bad` quirk instead of failing. Non-first
  fragments and non-TCP payloads are `Unsupported`. p0f's `*` MSS (an echo of p0f-sendsyn's
  special MSS) does not apply to passive captures and is not produced.

## Limits (hostile input)

`TlsLimits` (handshake 256 KiB, 256 records, 512 extensions), `SshLimits` (packet,
identification line and preamble lines), `HttpLimits` (64 KiB head, 256 headers),
`Http2Limits` (128 frames, header block 64 KiB, HPACK strings 16 KiB, 256 fields, dynamic
table 4096; a server stream that reaches the frame limit before its response ends is
`LimitExceeded`) and `JarmScanOptions` (bytes kept, timeouts) are all configurable. Packet traces
read at most 100 000 packets; extension value lists keep at most 256 entries. There is no `unwrap`, no
unchecked indexing, and no unchecked arithmetic on input values. The property tests
(`tests/proptest_parsers.rs`) feed arbitrary bytes, every truncation of valid material of
each kind, and random byte edits through every parser and the registry. Tight limits are
included.

## Tests

```
cd crates/rsh-fingerprint
cargo test                        # default features (the curl test skips without HTTP/2)
cargo test --features ja4plus     # JA4+ vectors too
cargo clippy --all-targets -- -D warnings   (and with --features ja4plus)
cargo fmt --check
```

`tests/captured_vectors.rs` reads `tests/fixtures/captured-rig/vectors.json`, compiled from
recorded traffic by `capture/vectors.py` (provenance beside the file).

The JARM scanner tests start a rustls server on `127.0.0.1:0` (dev-dependencies `rustls` and
`tokio-rustls` with ring, and `rcgen`). They need no internet and no Docker.

## Known gaps

* JA4+ as a whole is off: no other crate turns the feature on yet. JA4D6 (DHCPv6) is not implemented:
  the plugin's DHCPv6 fields (`dhcpv6.iata`, `dhcpv6.client_domain`) could not be mapped to
  wire options with confidence. JA4SSH and JA4L/JA4LS were not compared with a capture that
  FoxIO's tools fingerprinted.
* JA4T/JA4TS were not compared with a value computed by a FoxIO tool; TCP over IPv6 was
  not compared with p0f, and no IPv6 SYN was recorded.
* Retransmissions and timing (the fifth part FoxIO's tools can add to JA4TS) are not
  computed: JA4T and JA4TS are computed from one packet.
* The HTTP/2 client reader stops at the first header block and the server reader at the end
  of the first response. Neither follows the other direction's SETTINGS (a header table
  larger than the default is a limit to set in `HpackLimits`).
* The MTU table has three links. Tunnels other than VXLAN (GRE, IPIP, WireGuard, PPPoE,
  IPsec) could not be measured on the kernel at hand and are absent.
* The X.509 shape compares single certificates. Statistical traits of a generator, such as
  how often its serial needs sign padding, would need many samples. A random serial whose
  top octet is zero (1 in 256) also encodes one octet shorter.
* Extension values other than the eight listed above (for example SCT lists, name
  constraints, policy constraints) are shaped by OID, criticality and order only.
* The JARM scanner is single-target and sequential (10 connections). It has no rate limiting
  of its own: the lab orchestrator is expected to provide it.
