# rsh-fakenet

The fake internet that every sandboxed twin talks to, plus the one policy-controlled path to
the real internet (plan §2.6, containment and egress requirements in §07 §1–§2).

**Containment model.** Nothing a twin sends reaches a third party. Every DNS query, TCP
connection, UDP datagram and fetch attempt produces a typed `Verdict` event. Payloads
(mail, HTTP bodies, raw streams, fetched objects) go to an `ArtifactSink`, keyed by SHA-256.
The only code in the crate that connects outwards is `FetchProxy`. It is off by default,
selected per decoy and session, and its hard rules cannot be relaxed by policy.

This crate is a service: it binds its own sockets, the one exception to "engines never
listen". Getting twin traffic here (resolver settings, DNAT/TPROXY of all twin egress to the
catch-all listeners) is the job of the network and lab crates. Connections that are accepted
elsewhere can be handed in with `FakeNetHandle::serve_tcp`.

## What it does

| Piece | Behaviour |
|---|---|
| DNS sinkhole (UDP and TCP) | Own bounded parser; never recurses. A/AAAA → sink addresses (one fixed address, or a per-name address from a pool so that raw TCP to that address reveals the name). Plausible MX/NS/SOA/TXT/PTR from templates. NXDOMAIN lists, per-name overrides. FORMERR/NOTIMP/BADVERS/REFUSED (non-IN class, AXFR/IXFR); NODATA carries the SOA; UDP size limit honoured (512 or EDNS) with TC. Every query recorded. |
| Catch-all TCP | Sniffs the first bytes (bounded size and time), then dispatches: **HTTP** (HTTP/1.x byte for byte and **HTTP/2** with prior knowledge or `h2` in TLS ALPN; persona rules, full request recording, bodies stored, CONNECT tunnels re-dispatched; **DNS over HTTPS** on `http.doh.paths`), **TLS** (on-the-fly leaf per SNI or IP from a generated or supplied sink CA, ClientHello captured raw, then sniff again inside), **SMTP** sink (accepts, stores, never relays; AUTH PLAIN/LOGIN/CRAM-MD5 captured; STARTTLS), **line profiles** (IRC and similar answered from configuration: greeting, rules on the first token, templates, captured variables and credentials), **DNS over TCP / DNS over TLS** on ports marked `dns`, **generic recorder** for SSH and anything else, with an optional banner. Server-first ports (SMTP, FTP banner…) are set per port. |
| Twin gateways | `listen.gateway`: PROXY protocol v1/v2 listeners for streams relayed by rsh-twin's Docker gateway (twin address, original destination, twin id in the unique-id TLV, peers restricted to `trusted_peers`). Catch-all listeners can also recover the original destination themselves: `original_destination: netfilter` (`SO_ORIGINAL_DST`) or `tproxy` (Linux). |
| UDP catch-all | Records every datagram; never answers. |
| NTP | Answers mode-3 client requests (v1–v4) from a persona; mode 6/7 (monlist-style) is flagged as a reflection probe and never answered; replies are never larger than requests. |
| Fetch proxy | Downloads a URL a twin asked for (via the HTTP sink, or called directly), stores the body by SHA-256 and serves it back as if from the origin. |
| Limits | Connection slots, idle and total deadlines, record caps, header and body caps, dispatch depth, events per second per UDP listener (floods are summarised, not dropped silently). |

## Public API

```rust
// Service
FakeNet::start(config: FakeNetConfig, deps: FakeNetDeps, env: Arc<dyn Env>)
    -> Result<FakeNetHandle, StartError>;
pub struct FakeNetDeps {               // Default: Null/Discard/StaticSessions/System/Direct
    pub observer: Arc<dyn FakeNetObserver>, pub artifacts: Arc<dyn ArtifactSink>,
    pub sessions: Arc<dyn SessionDirectory>, pub resolver: Arc<dyn Resolver>,
    pub dialer: Arc<dyn Dialer>,
}
impl FakeNetHandle {
    fn bound(&self) -> &BoundAddrs;                       // actual addresses (port 0 resolved)
    fn ca_cert_pem(&self) -> Option<String>;              // install in twins' trust stores
    fn tls(&self) -> Option<Arc<SinkTls>>;
    fn fetch_proxy(&self) -> Arc<FetchProxy>;
    fn set_fetch_policy(&self, p: FetchPolicy) -> Result<(), ConfigError>; // live
    fn name_for_address(&self, ip: IpAddr) -> Option<String>;              // per-name sink
    async fn serve_tcp(&self, io: BoxedIo, client: SocketAddr, destination: SocketAddr);
    async fn serve_tcp_via(&self, io: BoxedIo, client: SocketAddr, destination: SocketAddr,
                           gateway: &str);                // attributed through the gateway tag
    async fn shutdown(self) -> ShutdownReport;            // graceful; Drop stops listeners
}

// Plug-in points (all object-safe, Send + Sync)
trait FakeNetObserver { fn on_event(&self, e: FakeNetEvent); }      // Memory/Channel/Null
trait ArtifactSink   { fn store(&self, a: Artifact) -> BoxFuture<'_, Result<(), ArtifactError>>; }
trait SessionDirectory { fn lookup(&self, client: IpAddr) -> Option<SessionTag>;
    fn lookup_via(&self, client: IpAddr, gateway: Option<&str>) -> Option<SessionTag>; } // default: lookup
StaticSessions::register_gateway(&self, gateway: &str, tag: SessionTag);   // twin id → session
StaticSessions::unregister_gateway(&self, gateway: &str) -> Option<SessionTag>;
proxy::{parse(&[u8], max) -> ProxyParse, encode_v2(src, dst, tlvs) -> Option<Vec<u8>>,
        read_header(io, max, timeout).await -> Result<(ProxyHeader, Vec<u8>), ProxyReadError>};
trait Resolver { fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>>; }
trait Dialer   { fn dial<'a>(&'a self, target: SocketAddr, bind: Option<IpAddr>, t: Duration)
                     -> BoxFuture<'a, io::Result<BoxedIo>>; }   // must dial exactly `target`

// Fetch proxy, also usable on its own
FetchProxy::new(policy, resolver, dialer, artifacts, observer, env) -> Result<FetchProxy, FetchSetupError>;
FetchProxy::fetch(&self, req: FetchRequest, ctx: &EventContext) -> FetchOutcome; // Fetched | Refused(FetchRefusal)
fetch::check_address(IpAddr) -> Result<(), ForbiddenAddress>;   // the hard-rule table

// Sans-IO pieces
DnsResponder::new(DnsPolicy).respond(&[u8], Transport) -> DnsOutcome;
NtpResponder::new(NtpPersona).handle(&[u8], SystemTime) -> NtpOutcome;
sniff::sniff(&[u8]) -> SniffState;   dns::wire::{parse_message, Builder, Name, ...}
SinkTls::new(TlsConfig, env)?.accept(io, fallback_ip).await;   // also impl rsh_base::TlsUpgrader
```

**Events** (`FakeNetEvent`, serde tag `event`): `verdict` (one per DNS query, connection,
datagram, mail message and outbound attempt; `answer` is tagged `outcome`: `sinkholed`,
`nx_domain`, `fetched`, `refused`, `recorded`), `http_request`, `client_hello` (raw records
for JA3/JA4), `client_banner`, `credential` (`rsh_base::CapturedCredential`), `anomaly`,
`fetch` (every hop: URL, resolved addresses, dialled address, status, refusal reason).
Twins are identified through `SessionDirectory` (client IP → decoy and session). Traffic
from unknown clients is still served and recorded, but never fetched.

## Descriptor reference (`FakeNetConfig`, serde, unknown fields rejected)

See `tests/fixtures/illustrative-fakenet.yaml` for a complete example (illustrative, not
captured). Every attacker-visible text, code, ordering and timing below is configuration.
The defaults are bland RFC-generic placeholders, not a product profile.

- `listen`: `dns_udp`, `dns_tcp`, `ntp` (socket addresses); `tcp`, `udp` (address and port ranges like `"1-1024"`, plus `original_destination`: `local` (default), `netfilter` or `tproxy`, TCP and Linux only); `gateway` (`address`, `trusted_peers` (CIDRs, required), `header_timeout_ms`, `max_header_bytes`). A gateway connection from an untrusted peer, with a PROXY `LOCAL` command, a non-TCP transport or no addresses is closed.
- `tcp.rules[].lines` / `tcp.default_behaviour.lines` (`LineProfile`): `label`, `greeting`, `greet_after_first_line`, `rules` (`command` or `*`, `contains`, `reply`, `capture: [{var, arg}]`, `credential: {mechanism, user_arg | user_var, secret_arg}`, `close`), `default_reply`, `line_ending`, `vars`, `max_line_bytes`, `max_lines`, `max_reply_bytes`. Templates: `{1}`…`{9}`, `{cmd}`, `{rest}`, `{trailing}`, `{var}`; client values lose CR, LF and NUL.
- `tcp.rules[].dns: true`: DNS over TCP on that port, DNS over TLS when the client opens with TLS and the sink CA is enabled (typical: 53 for redirected TCP DNS, 853).
- `dns`: `ttl`, `negative_ttl`, `sink` (`{mode: fixed, v4, v6}` or `{mode: per_name, v4_pool, v6_pool, max_names}`), `nxdomain` (name patterns, `*.x` = x and subdomains), `overrides` (per-name v4/v6/txt/nxdomain), `templates` (mx, ns, soa, ptr), `txt`, `authoritative`, `recursion_available`, `edns_udp_payload`, `any_returns_addresses`, `refuse_rcode`.
- `tcp`: `sniff_timeout_ms`, `sniff_max_bytes`, `rules` (per-port `idle` service, `server_first`, `banner`, `label`), `default_behaviour`.
- `http`: `server_header`, `send_date`, `common_headers`, `rules` (methods, hosts, path prefixes and suffixes → response, `fetch`), `default_response`, `default_fetch`, error statuses, CONNECT reply, header, body and request limits; `h2` (`enabled`, `max_concurrent_streams`, `initial_window_size`, `max_frame_size`, `max_header_list_size`, `handshake_timeout_ms`); `doh` (`paths` (`["/dns-query"]`), response `headers`, `max_message_bytes`). Add `h2` to `tls.alpn` for HTTP/2 over TLS.
- `smtp`: `hostname`, `ehlo_lines`, `replies` (every reply text, with `{hostname}`/`{id}`), `accept_auth`, `starttls`, line, message, recipient and command limits.
- `tls`: `enabled`, `ca` (`{mode: generate, ...}` or `{mode: pem, cert_pem, key_pem}`), `key_algorithm`, leaf validity and backdating, `default_name`, `alpn`, `tls12`, `tls13`, cache sizes, `handshake_timeout_ms`.
- `ntp`: leap, stratum, reference id, precision, poll, root delay and dispersion, reference age.
- `fetch` (`FetchPolicy`): `enabled` (false), `decoys` and `sessions` (`none` by default, `all` or `{only: [...]}`), `schemes` (http and https only), `ports` ([80, 443]), `deny_hosts`, `deny_cidrs`, `allow_query` (false), `verify_tls` (true), `max_bytes`, `max_header_bytes`, `max_redirects`, `timeout_ms`, `connect_timeout_ms`, `rate_per_minute` and `burst` (global token bucket), `max_fetches_per_session`, `max_bytes_per_session`, `max_tracked_sessions`, `egress` (bind addresses, User-Agent, Accept, Accept-Language), `cache` (`max_entries` (256; 0 disables), `max_bytes`, `max_object_bytes`, `max_age_ms`; 2xx only; a hit takes no rate token but counts against the session quota; replacing the policy empties it; `fetch` events carry `cached: true`).
- `limits`: connections, idle and total time, record bytes, preview bytes, listeners, shutdown grace, ClientHello bytes, DNS-over-TCP queries, UDP datagram size, dispatch depth, `max_udp_events_per_sec`.

### Fetch hard rules (not configurable)

Checked on every hop, including redirects, on **each resolved address at connect time**.
One forbidden address refuses the whole hop. The dialler receives the checked `SocketAddr`,
so a DNS-rebinding window does not exist. Forbidden: unspecified, loopback, RFC 1918, CGNAT
100.64/10, link-local, multicast, broadcast, reserved 240/4, documentation, benchmarking,
6to4 relay, AS112, ULA, site-local, NAT64-embedded and IPv4-mapped, compatible and translated
forms of any of these, Teredo, 6to4, ORCHID, everything outside 2000::/3, and cloud metadata
addresses (169.254.169.254, 169.254.170.2, 100.100.100.200, 192.0.0.192, fd00:ec2::254).
Host names such as `localhost`, `metadata.google.internal` and `*.internal`, `*.local`,
`*.onion`, `*.home.arpa` are refused before resolution. URL user-info and fragments are
stripped. Only egress headers are sent (Host, User-Agent, Accept, optional Accept-Language,
Accept-Encoding: identity, Connection: close): no cookies, credentials, Referer or
forwarding headers, and TLS session resumption is off. Only a short allow-list of response
headers is replayed to the twin (content-type, -disposition, -language, last-modified,
etag, cache-control).

## Verified against a real system vs not

- **Verified by tests (local only, no internet):** DNS over UDP and TCP with real sockets; HTTP,
  TLS with SNI (the leaf chains to the sink CA, verified with rustls), CONNECT and TLS inside,
  SMTP with AUTH and STARTTLS, generic banner and IRC recording, per-name destination
  recovery; NTP and UDP catch-all; fetch default deny, redirect to loopback, private and
  metadata refused, names resolving to forbidden addresses refused before dialling,
  IPv4-mapped IPv6, size, redirect, rate and quota limits (a cache hit sends nothing out
  and takes no rate token; anything that would go out is still refused), deny lists, HTTPS with
  verification on and off; event budget; drop and shutdown. Property tests: DNS parser and
  responder, builder round trip, sniffer, NTP, ClientHello framing, address guard, and the
  full dispatcher on arbitrary streams.
- **Not verified against any reference system:** all default banners, reply texts and
  header orders (RFC-generic placeholders); DNS heuristics (SOA zone = last two labels,
  NODATA for HTTPS/SVCB/CNAME, TTLs); NTP field values; TLS leaf shape (extensions,
  validity, serial format); SMTP EHLO set. Twin-facing realism needs profiles captured per
  rule R1.

## Known gaps

- Nothing added this round has run: PROXY protocol, gateway listeners, `netfilter`/`tproxy`
  modes, DoT/DoH, HTTP/2, line profiles and the fetch cache (beyond a hit taking no rate
  token) are compiled only (macOS); the
  Linux-only code (`transparent.rs`, socket2) was not even compiled for Linux, because
  `ring`'s C build needs an aarch64-linux sysroot this machine lacks. No tests were written.
- No QUIC / HTTP/3. HTTP/2 streams are answered one at a time per connection (others wait in
  the stream limit); `h2c` upgrade (`Upgrade: h2c`) is not supported, only prior knowledge
  and ALPN. HTTP/2 request heads are reconstructed from decoded headers (HPACK order and
  pseudo-header order are only in the raw stream the caller records).
- The gateway listener trusts PROXY addresses from `trusted_peers`; a twin that reaches the
  gateway relay port directly can claim any destination (it still lands in the sink) and is
  attributed by the gateway's unique-id, not by the claimed source.
- Line profiles are a template engine, not an IRC server: no channel state, no numeric
  replies beyond what the profile lists. No captured IRC profile ships (rule R1).
- The fetch proxy counts refused attempts that got past the URL checks against the
  session's rate and quota (deliberate: probing is not free).
- Per-decoy fetch policies (`set_decoy_policy`, `set_decoy_policies`) are selected by the
  fetch's session tag; a fetch whose session names no decoy with a policy runs under the
  strictest policy, the meet of the node policy and every decoy policy (with two or more
  different decoy policies their selectors meet in nothing, so it is refused). The node
  policy's rate and burst stay a node-wide ceiling shared by every policy, while each decoy
  policy also has its own bucket; quotas stay per session. The response cache is keyed by
  policy scope, so a change to any policy clears it. Untested.
- The gateway listener carries relayed TCP streams only: a PROXY header naming UDP is refused,
  so twins' non-DNS UDP cannot reach the UDP sinks through it (see rsh-twin).
- Key generation and TLS handshake randomness come from `ring`, not `Env`; socket timeouts
  use tokio time.
- `rustls::crypto::ring::default_provider` is deprecated in rustls 0.23.48+. Ring was kept to
  match `rsh-tls` and avoid the aws-lc-rs C build; the call is wrapped in `tls::ring_provider`.
- Raw pcap and stream capture are the recorder's job (wrap `io`); this crate stores only
  bounded per-protocol captures.
