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
| Twin gateways | `listen.gateway`: PROXY protocol v1/v2 listeners for streams relayed by rsh-twin's Docker gateway (twin address, original destination, twin id in the unique-id TLV, peers restricted to `trusted_peers`). A listener with `datagrams: true` instead takes the twin's relayed UDP (module `datagram`): DNS on port 53 and NTP on port 123 are answered, everything else is recorded, all attributed to the twin id. Catch-all listeners can also recover the original destination themselves: `original_destination: netfilter` (`SO_ORIGINAL_DST`) or `tproxy` (Linux). |
| UDP catch-all | Records every datagram; never answers. |
| h2c upgrade | Off unless `http.h2.upgrade_response` gives the `101` bytes. |
| NTP | Answers mode-3 client requests (v1–v4) from a persona; mode 6/7 (monlist-style) is flagged as a reflection probe and never answered; replies are never larger than requests. |
| Fetch proxy | Downloads a URL a twin asked for (via the HTTP sink, or called directly), stores the body by SHA-256 and serves it back as if from the origin. It leaves the farm only through the configured way out (`fetch_upstream`): an HTTP `CONNECT` proxy, or directly when the configuration says so. |
| Limits | Connection slots, idle and total deadlines, record caps, header and body caps, dispatch depth, events per second per UDP listener (floods are summarised, not dropped silently). |

## Public API

```rust
// Service
FakeNet::start(config: FakeNetConfig, deps: FakeNetDeps, env: Arc<dyn Env>)
    -> Result<FakeNetHandle, StartError>;
pub struct FakeNetDeps {               // Default: Null/Discard/StaticSessions/System/Direct
    pub observer: Arc<dyn FakeNetObserver>, pub artifacts: Arc<dyn ArtifactSink>,
    pub sessions: Arc<dyn SessionDirectory>, pub resolver: Arc<dyn Resolver>,
    pub dialer: Arc<dyn Dialer>,       // opens TCP connections; where to is configuration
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
datagram::{MAGIC, Datagram, encode(port, remote, payload) -> Option<Vec<u8>>,
           parse(&[u8], max_payload) -> FrameParse};
trait Resolver { fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>>; }
trait Dialer   { fn dial<'a>(&'a self, target: SocketAddr, bind: Option<IpAddr>, t: Duration)
                     -> BoxFuture<'a, io::Result<BoxedIo>>; }   // must dial exactly `target`
pub enum FetchUpstream { Refuse /* default */, Direct, ConnectProxy(ConnectProxy) }
pub struct ConnectProxy { pub address: SocketAddr, pub resolve: Resolution /* Local | Proxy */,
    pub credentials_file: Option<PathBuf>, pub max_response_bytes: usize }

// Fetch proxy, also usable on its own. A new proxy refuses every fetch.
FetchProxy::new(policy, resolver, dialer, artifacts, observer, env) -> Result<FetchProxy, FetchSetupError>;
FetchProxy::with_upstream(self, &FetchUpstream) -> Result<FetchProxy, ConfigError>; // reads credentials
FetchPolicy::bounded_by(&self, node: &FetchPolicy) -> FetchPolicy;  // never exceeds `node` in anything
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
`fetch` (every hop: URL, resolved addresses, dialled address, `via` proxy, status, refusal
reason).
Twins are identified through `SessionDirectory` (client IP → decoy and session). Traffic
from unknown clients is still served and recorded, but never fetched.

## Descriptor reference (`FakeNetConfig`, serde, unknown fields rejected)

See `tests/fixtures/illustrative-fakenet.yaml` for a complete example (illustrative, not
captured). Every attacker-visible text, code, ordering and timing below is configuration.
The defaults are bland RFC-generic placeholders, not a product profile.

- `listen`: `dns_udp`, `dns_tcp`, `ntp` (socket addresses); `tcp`, `udp` (address and port ranges like `"1-1024"`, plus `original_destination`: `local` (default), `netfilter` or `tproxy`, TCP and Linux only); `gateway` (`address`, `trusted_peers` (CIDRs, required), `header_timeout_ms`, `max_header_bytes`, `datagrams` (false)). A gateway connection from an untrusted peer, with a PROXY `LOCAL` command, a non-TCP transport or no addresses is closed.
- `tcp.rules[].lines` / `tcp.default_behaviour.lines` (`LineProfile`): `label`, `greeting`, `greet_after_first_line`, `rules` (`command` or `*`, `contains`, `reply`, `capture: [{var, arg}]`, `credential: {mechanism, user_arg | user_var, secret_arg}`, `close`), `default_reply`, `line_ending`, `vars`, `max_line_bytes`, `max_lines`, `max_reply_bytes`. Templates: `{1}`…`{9}`, `{cmd}`, `{rest}`, `{trailing}`, `{var}`; client values lose CR, LF and NUL.
- `tcp.rules[].dns: true`: DNS over TCP on that port, DNS over TLS when the client opens with TLS and the sink CA is enabled (typical: 53 for redirected TCP DNS, 853).
- `dns`: `ttl`, `negative_ttl`, `sink` (`{mode: fixed, v4, v6}` or `{mode: per_name, v4_pool, v6_pool, max_names}`), `nxdomain` (name patterns, `*.x` = x and subdomains), `overrides` (per-name v4/v6/txt/nxdomain), `templates` (mx, ns, soa, ptr), `txt`, `authoritative`, `recursion_available`, `edns_udp_payload`, `any_returns_addresses`, `refuse_rcode`.
- `tcp`: `sniff_timeout_ms`, `sniff_max_bytes`, `rules` (per-port `idle` service, `server_first`, `banner`, `label`), `default_behaviour`.
- `http`: `server_header`, `send_date`, `common_headers`, `rules` (methods, hosts, path prefixes and suffixes → response, `fetch`), `default_response`, `default_fetch`, error statuses, CONNECT reply, header, body and request limits; `h2` (`enabled`, `max_concurrent_streams`, `initial_window_size`, `max_frame_size`, `max_header_list_size`, `handshake_timeout_ms`, `upgrade_response` (none)); `doh` (`paths` (`["/dns-query"]`), response `headers`, `max_message_bytes`). Add `h2` to `tls.alpn` for HTTP/2 over TLS.
- `smtp`: `hostname`, `ehlo_lines`, `replies` (every reply text, with `{hostname}`/`{id}`), `accept_auth`, `starttls`, line, message, recipient and command limits.
- `tls`: `enabled`, `ca` (`{mode: generate, ...}` or `{mode: pem, cert_pem, key_pem}`), `key_algorithm`, leaf validity and backdating, `default_name`, `alpn`, `tls12`, `tls13`, cache sizes, `handshake_timeout_ms`.
- `ntp`: leap, stratum, reference id, precision, poll, root delay and dispersion, reference age.
- `fetch` (`FetchPolicy`): `enabled` (false), `decoys` and `sessions` (`none` by default, `all` or `{only: [...]}`), `schemes` (http and https only), `ports` ([80, 443]), `deny_hosts`, `deny_cidrs`, `allow_query` (false), `verify_tls` (true), `max_bytes`, `max_header_bytes`, `max_redirects`, `timeout_ms`, `connect_timeout_ms`, `rate_per_minute` and `burst` (global token bucket), `max_fetches_per_session`, `max_bytes_per_session`, `max_tracked_sessions`, `egress` (bind addresses, User-Agent, Accept, Accept-Language), `cache` (`max_entries` (256; 0 disables), `max_bytes`, `max_object_bytes`, `max_age_ms`; 2xx only; a hit takes no rate token but counts against the session quota; replacing the policy empties it; `fetch` events carry `cached: true`).
- `fetch_upstream`: the way out. `{mode: refuse}` (default: every fetch is refused,
  nothing is looked up or dialled), `{mode: direct}` (development only: origins see the
  farm's address), or `{mode: connect_proxy, address: "10.66.1.30:3128", resolve: local |
  proxy, credentials_file: /path, max_response_bytes: 8192}`. `address` is a literal.
  `resolve` has no default. The credentials file holds one line `user:password`; a missing
  or malformed one stops the start. The proxy must allow `CONNECT` to every port in
  `fetch.ports`, **port 80 included**: plain HTTP goes through `CONNECT` too.
- `limits`: connections, idle and total time, record bytes, preview bytes, listeners, shutdown grace, ClientHello bytes, DNS-over-TCP queries, UDP datagram size, dispatch depth, `max_udp_events_per_sec`.

### Relayed datagrams

After the PROXY header a `datagrams` listener expects `RUD1`, then frames: two bytes of
length (big-endian), type 1, address family 4 or 6, the twin's port, the remote port, the
remote address, the payload. Answers use the same frames. One stream takes a connection slot
and ends after `limits.idle_timeout_ms` without a byte, after `max_connection_ms`, on a
payload over `max_udp_datagram`, or on anything that is not the framing (the relay then
reconnects). Events follow `max_udp_events_per_sec` per stream; answers are sent even when
their event is suppressed. rsh-twin writes this framing (`udp_relay`); a test vector in both
crates keeps the two equal.

### h2c upgrade

With `upgrade_response` set (a whole `HTTP/1.1 101` head) and `h2.enabled`, a cleartext
HTTP/1.1 request without a body that names `Upgrade: h2c`, lists `Upgrade` and
`HTTP2-Settings` in `Connection` and carries one well-formed `HTTP2-Settings` is answered
with those bytes. The connection then speaks HTTP/2 and the request is answered as stream 1.
Anything else is answered as HTTP/1.1. The values in `HTTP2-Settings` are only checked for
shape: the client's own `SETTINGS` frame governs.

### Who checks the addresses

- `resolve: local`: the farm resolves, applies every rule below, and asks the proxy for the
  checked **address**. The farm needs DNS; there is no rebinding window.
- `resolve: proxy`: the farm resolves nothing and sends the **name**. Host-name rules,
  `deny_hosts` and, for address literals, the address rules and `deny_cidrs` still apply
  here. For names the proxy decides on addresses alone: what follows is then its duty, and
  `deny_cidrs` does not apply to them.

#### What the proxy must refuse with `resolve: proxy`

The proxy (or the firewall of the egress host) must apply this to the address it actually
connects to, after its own lookup, for every address the name has, so that a name cannot
rebind:

- IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`,
  `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.31.196.0/24`, `192.52.193.0/24`,
  `192.88.99.0/24`, `192.168.0.0/16`, `192.175.48.0/24`, `198.18.0.0/15`, `198.51.100.0/24`,
  `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`, and `168.63.129.16/32` (Azure's platform
  address, public in form).
- IPv6: everything outside `2000::/3` (`::/128`, `::1`, `100::/64`, `fc00::/7`, `fe80::/10`,
  `fec0::/10`, `ff00::/8`, `64:ff9b:1::/48` among it), and inside it `2001::/23` (Teredo
  included), `2001:db8::/32`, `2002::/16`, `2620:4f:8000::/48`, `3fff::/20`.
- IPv4 written as IPv6 (`::ffff:0:0/96`, `64:ff9b::/96`, `::/96`, `::ffff:0:0:0/96`): refuse,
  or judge by the IPv4 address inside.
- **The egress host's own addresses**, every interface, public ones included; the public
  addresses of the farm and the platform; and whatever its provider serves to it alone.
- Every port but those in `fetch.ports`. The farm sends `CONNECT` for port 80 as well as
  443 (plain HTTP is tunnelled like HTTPS), so the proxy must allow `CONNECT` to **80 and
  443** with the default ports; a proxy that allows it to 443 only breaks `http` fetches.

The proxy's answer must be a `2xx` HTTP/1.x status within `max_response_bytes` and
`connect_timeout_ms`, with nothing after the head. Anything else refuses the hop. There is
never a fallback to a direct connection.

### A policy change while a fetch runs

`set_policy`, `set_decoy_policy`, `set_decoy_policies` and `remove_decoy_policy` take effect
on fetches under way. One the new policy no longer allows (switched off, its decoy or session
not selected, its scheme, port, host or connected address refused) is abandoned at once: the
connection is closed and the body transfer stops. A narrower limit (size, redirects, ports,
deny lists) applies from the next hop, and before each connection the current deny lists are
read again, so an address denied during a name lookup is not dialled. A change never widens a
running fetch.

### Every outside request leaves a record

A `fetch` event is written when the fetch ends, however it ends: when the connection it was
for is cut (`limits.max_connection_ms`, shutdown) the record says it was abandoned, with its
hops and what each had done. A body that had arrived is stored even if the connection ends
while it is being stored.

### Fetch hard rules (not configurable)

Checked on every hop, including redirects, on **each resolved address at connect time**.
One forbidden address refuses the whole hop. The dialler receives the checked `SocketAddr`,
so a DNS-rebinding window does not exist. Forbidden: unspecified, loopback, RFC 1918, CGNAT
100.64/10, link-local, multicast, broadcast, reserved 240/4, documentation, benchmarking,
6to4 relay, AS112, ULA, site-local, NAT64-embedded and IPv4-mapped, compatible and translated
forms of any of these, Teredo, 6to4, ORCHID, everything outside 2000::/3, and the fixed
platform addresses of the large clouds (169.254.169.254, 169.254.170.2, 169.254.170.23,
100.100.100.200, 192.0.0.192, fd00:ec2::254, fd00:ec2::23, fd20:ce::254, and Azure's
168.63.129.16, the only one in public space).
`deny_cidrs` holds an address in every spelling: a denied IPv4 network is also denied as
IPv4-mapped, compatible, translated, NAT64, 6to4 or Teredo (the reverse for a block written
in mapped or NAT64 form). A mapped address is dialled as the IPv4 address it is. Allow lists
(`trusted_peers`) read only the mapped form as IPv4: reading an address that merely embeds
a trusted one as that peer would widen the list.
Host names such as `localhost`, `metadata.google.internal` and `*.internal`, `*.local`,
`*.onion`, `*.home.arpa` are refused before resolution. URL user-info and fragments are
stripped. Only egress headers are sent (Host, User-Agent, Accept, optional Accept-Language,
Accept-Encoding: identity, Connection: close): no cookies, credentials, Referer or
forwarding headers, and TLS session resumption is off. Only a short allow-list of response
headers is replayed to the twin (content-type, -disposition, -language, last-modified,
etag, cache-control).

The HTTP sink fetches only for a request that names exactly one URL: an absolute-form
target, or a target starting with `/` with a host made of name or address characters only.
The port of the `Host` header (or `:authority`) is part of the URL, so `fetch.ports` sees it.

## Verified against a real system vs not

- **Verified by tests (local only, no internet):** DNS over UDP, TCP and TLS; DNS over
  HTTPS; HTTP/1.x and HTTP/2 (prior knowledge and ALPN, limits, a client that leaves mid
  request); TLS with SNI (the leaf chains to the sink CA, verified with rustls), CONNECT and
  TLS inside, SMTP with AUTH and STARTTLS, generic banner, IRC recording and line profiles;
  NTP and UDP catch-all; gateway listeners (trusted and untrusted peers, attribution by twin
  id, bad, truncated, oversized and datagram headers, connection limit); datagram streams
  (attribution, DNS and NTP answers, wrong framing, size, event, idle and connection limits,
  untrusted peers); the h2c upgrade with raw HTTP/2 frames; fetch default deny,
  the address and name rules, limits, quotas (including concurrent fetches), cache and its
  invalidation, per-decoy policies under the node ceiling, denied networks in their IPv6
  spellings, policy changes under running fetches, records of abandoned fetches, HTTPS
  verification; the `CONNECT`
  dialer against a local fake proxy (hostile and broken answers, credentials); event budget,
  drop and shutdown. Property tests: DNS parser and responder, builder round trip, sniffer,
  NTP, ClientHello framing, address guard, proxy status line, datagram frames, upgrade
  requests, the dispatcher on arbitrary streams.
- **Verified on Linux inside a container with its own network namespace** (`tests/netns.sh`,
  `CAP_NET_ADMIN`, no network): `netfilter` mode after a `REDIRECT` rule (also an IPv4
  client on a dual-stack listener) and `tproxy` mode after a `TPROXY` rule. On the host only
  the unprivileged cases run (a `tproxy` listener then fails to start).
- **Not verified:** any real `CONNECT` proxy (tinyproxy in `deploy/`); IPv6 netfilter and
  TPROXY; a datagram stream from a real twin gateway (the code of rsh-twin's relay was run
  once by hand against the listener over loopback, which is not a test here; rsh-twin's
  container tests use a stand-in listener); the h2c upgrade from a real client.
- **Not verified against any reference system:** all default banners, reply texts and
  header orders (RFC-generic placeholders); DNS heuristics (SOA zone = last two labels,
  NODATA for HTTPS/SVCB/CNAME, TTLs); NTP field values; TLS leaf shape (extensions,
  validity, serial format); SMTP EHLO set. Twin-facing realism needs profiles captured per
  rule R1.

## Known gaps

- No QUIC / HTTP/3. HTTP/2 streams are answered one at a time per connection (others wait in
  the stream limit). No captured h2c `101` ships (rule R1), and an upgrade request with a
  body is answered as HTTP/1.1. HTTP/2 request heads are reconstructed from decoded headers (HPACK order and
  pseudo-header order are only in the raw stream the caller records).
- The gateway listener trusts PROXY addresses from `trusted_peers`; a twin that reaches the
  gateway relay port directly can claim any destination (it still lands in the sink) and is
  attributed by the gateway's unique-id, not by the claimed source.
- Line profiles are a template engine, not an IRC server: no channel state, no numeric
  replies beyond what the profile lists. No captured IRC profile ships (rule R1).
- The fetch proxy counts refused attempts that got past the URL checks against the
  session's rate and quota (deliberate: probing is not free).
- Per-decoy fetch policies (`set_decoy_policy`, `set_decoy_policies`) are selected by the
  fetch's session tag and held inside the node policy in everything (switch, selectors,
  schemes, ports, deny lists, query, certificate verification, sizes, redirects, timeouts,
  rates and quotas): a decoy policy can only narrow it.
  A fetch whose session names no decoy with a policy runs under the strictest policy, the
  meet of the node policy and every decoy policy (with two or more different decoy policies
  their selectors meet in nothing, so it is refused). The node policy's rate and burst stay
  a node-wide ceiling shared by every policy, while each decoy policy also has its own
  bucket; quotas stay per session. The response cache is keyed by policy scope and any
  policy change invalidates it, also for fetches already running.
- A fetch's bytes are reserved against the session quota when it starts and the rest is
  given back when it ends; a fetch cancelled half-way keeps its reservation.
- HTTP/2 streams that are still queued when the client closes the connection are not
  recorded by this crate (the recorder's raw stream has them).
- A gateway listener refuses a PROXY header naming UDP: relayed datagrams come in the framing
  above, on a TCP stream of a `datagrams` listener.
- Key generation and TLS handshake randomness come from `ring`, not `Env`; socket timeouts
  use tokio time.
- `rustls::crypto::ring::default_provider` is deprecated in rustls 0.23.48+. Ring was kept to
  match `rsh-tls` and avoid the aws-lc-rs C build; the call is wrapped in `tls::ring_provider`.
- Raw pcap and stream capture are the recorder's job (wrap `io`); this crate stores only
  bounded per-protocol captures.
