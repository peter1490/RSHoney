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
| Catch-all TCP | Sniffs the first bytes (bounded size and time), then dispatches: **HTTP** (persona rules, full request recording, bodies stored, CONNECT tunnels re-dispatched), **TLS** (on-the-fly leaf per SNI or IP from a generated or supplied sink CA, ClientHello captured raw, then sniff again inside), **SMTP** sink (accepts, stores, never relays; AUTH PLAIN/LOGIN/CRAM-MD5 captured; STARTTLS), **generic recorder** for IRC, SSH and anything else, with an optional banner. Server-first ports (SMTP, FTP banner…) are set per port. |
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
    async fn shutdown(self) -> ShutdownReport;            // graceful; Drop stops listeners
}

// Plug-in points (all object-safe, Send + Sync)
trait FakeNetObserver { fn on_event(&self, e: FakeNetEvent); }      // Memory/Channel/Null
trait ArtifactSink   { fn store(&self, a: Artifact) -> BoxFuture<'_, Result<(), ArtifactError>>; }
trait SessionDirectory { fn lookup(&self, client: IpAddr) -> Option<SessionTag>; } // StaticSessions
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

- `listen`: `dns_udp`, `dns_tcp`, `ntp` (socket addresses); `tcp`, `udp` (address and port ranges like `"1-1024"`).
- `dns`: `ttl`, `negative_ttl`, `sink` (`{mode: fixed, v4, v6}` or `{mode: per_name, v4_pool, v6_pool, max_names}`), `nxdomain` (name patterns, `*.x` = x and subdomains), `overrides` (per-name v4/v6/txt/nxdomain), `templates` (mx, ns, soa, ptr), `txt`, `authoritative`, `recursion_available`, `edns_udp_payload`, `any_returns_addresses`, `refuse_rcode`.
- `tcp`: `sniff_timeout_ms`, `sniff_max_bytes`, `rules` (per-port `idle` service, `server_first`, `banner`, `label`), `default_behaviour`.
- `http`: `server_header`, `send_date`, `common_headers`, `rules` (methods, hosts, path prefixes and suffixes → response, `fetch`), `default_response`, `default_fetch`, error statuses, CONNECT reply, header, body and request limits.
- `smtp`: `hostname`, `ehlo_lines`, `replies` (every reply text, with `{hostname}`/`{id}`), `accept_auth`, `starttls`, line, message, recipient and command limits.
- `tls`: `enabled`, `ca` (`{mode: generate, ...}` or `{mode: pem, cert_pem, key_pem}`), `key_algorithm`, leaf validity and backdating, `default_name`, `alpn`, `tls12`, `tls13`, cache sizes, `handshake_timeout_ms`.
- `ntp`: leap, stratum, reference id, precision, poll, root delay and dispersion, reference age.
- `fetch` (`FetchPolicy`): `enabled` (false), `decoys` and `sessions` (`none` by default, `all` or `{only: [...]}`), `schemes` (http and https only), `ports` ([80, 443]), `deny_hosts`, `deny_cidrs`, `allow_query` (false), `verify_tls` (true), `max_bytes`, `max_header_bytes`, `max_redirects`, `timeout_ms`, `connect_timeout_ms`, `rate_per_minute` and `burst` (global token bucket), `max_fetches_per_session`, `max_bytes_per_session`, `max_tracked_sessions`, `egress` (bind addresses, User-Agent, Accept, Accept-Language).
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
  IPv4-mapped IPv6, size, redirect, rate and quota limits, deny lists, HTTPS with
  verification on and off; event budget; drop and shutdown. Property tests: DNS parser and
  responder, builder round trip, sniffer, NTP, ClientHello framing, address guard, and the
  full dispatcher on arbitrary streams.
- **Not verified against any reference system:** all default banners, reply texts and
  header orders (RFC-generic placeholders); DNS heuristics (SOA zone = last two labels,
  NODATA for HTTPS/SVCB/CNAME, TTLs); NTP field values; TLS leaf shape (extensions,
  validity, serial format); SMTP EHLO set. Twin-facing realism needs profiles captured per
  rule R1.

## Known gaps

- No transparent-proxy original-destination lookup (SO_ORIGINAL_DST/TPROXY): the caller
  passes the destination to `serve_tcp`, or per-name sink addressing recovers it.
- No HTTP/2 or QUIC on the sink side. `tls.alpn` is empty by default, so clients fall back to
  HTTP/1.1; configuring `h2` would only get the stream recorded. No dedicated DNS-over-TLS
  or DNS-over-HTTPS service (DoH over HTTP/1.1 reaches the HTTP sink and is recorded).
- IRC and other line protocols are recorded, not answered.
- No fetch response cache (two twins fetching the same URL make two requests).
- The fetch proxy counts refused attempts that got past the URL checks against the
  session's rate and quota (deliberate: probing is not free).
- Key generation and TLS handshake randomness come from `ring`, not `Env`; socket timeouts
  use tokio time.
- `rustls::crypto::ring::default_provider` is deprecated in rustls 0.23.48+. Ring was kept to
  match `rsh-tls` and avoid the aws-lc-rs C build; the call is wrapped in `tls::ring_provider`.
- Raw pcap and stream capture are the recorder's job (wrap `io`); this crate stores only
  bounded per-protocol captures.
