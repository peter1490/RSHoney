# rsh-netstack

A userspace TCP/IP stack for decoy addresses. The farm feeds it raw IP packets through a
layer-3 tunnel. It answers them as the operating system the decoy claims to be. Everything that
active OS detection (Nmap-style probing) and passive SYN-ACK analysis (p0f-style) measure comes
from a serde **`NetPersona`**, never from constants in code (design rule R1). The TCP state
machine is written here. Packet parsing and building are written here too, with no external
packet crates.

## Layers

| Module | Role |
|---|---|
| `wire` | Lossless IPv4 / IPv6 / TCP / UDP / ICMP / ICMPv6 parsing (raw headers and options kept verbatim) and exact building. IPv6 extension-header walk (bounded), fragment header, neighbour solicitation and advertisement. |
| `persona` | The persona model (below) and `NetPersona::validate`. |
| `surface` | Per-address port tables: open / closed / filtered, TCP and UDP. Filtered ports are silent or answer an ICMP unreachable code. |
| `stack` | Sans-IO core. `handle_packet(now, bytes)` and `poll(now)` return `Actions`. |
| `bridge` | Async driver task owning a `Stack` and a `PacketIo`. Streams implement `rsh_base::Io`. In-memory device for tests, Linux TUN device. |
| `osprobe` | The standard OS-detection probe sequence and the computation of its test lines, for tests and lab comparison. |
| `events` | Typed, serde-serialisable telemetry. |

## Public API sketch

```rust
// Sans-IO core. Time is passed in; randomness and wall clock come from rsh_base::Env.
let mut stack = Stack::new(StackConfig { hosts: vec![HostConfig { address, persona, surface,
    uptime_at_origin }], limits: StackLimits::default() }, env)?;
let a: Actions = stack.handle_packet(now, &packet); // a.transmit: Vec<Bytes>, a.events, a.app, a.next_poll
let a = stack.poll(now);                            // timers and pending output
stack.accept(port) -> Option<Accepted>;             // Accepted { conn, local, remote, client_syn }
stack.connect(now, local, remote) -> Result<ConnId, ConnError>;
stack.recv(id, &mut buf) / send(id, &data) / shutdown(id) / close(id) / abort(id);
stack.send_udp(local, remote, &payload); stack.take() -> Actions; stack.status(id) -> Option<ConnStatus>;
Stack::new_extended(config, ExtendedLimits::default(), env)?; // fragment, cookie, IPv6, SACK bounds
// Live changes: connections in progress are kept.
stack.set_surface(addr, surface) -> Result<(), StackError>;          // StackError::UnknownHost
stack.set_persona(addr, Arc<NetPersona>) -> Result<(), StackError>;  // new connections and replies
stack.add_host(HostConfig) -> Result<(), StackError>; stack.remove_host(addr) -> bool;
stack.surface(addr) -> Option<&Surface>; stack.conn_persona(id) -> Option<&Arc<NetPersona>>;
stack.set_nodelay(id, bool); stack.send_urgent(id, &data) -> Result<usize, _>; stack.recv_urgent(id) -> Result<Option<u8>, _>;

// Async bridge.
let (net, task) = NetStack::spawn(stack, device /* impl PacketIo */, env, observer, BridgeConfig::default());
let mut l: TcpListener = net.listen(80).await?;        // NetError::PortNotOpen / PortInUse
let s: TcpStream = l.accept().await?;                  // AsyncRead + AsyncWrite = rsh_base::Io
s.conn_info("decoy-id", "session-id") -> rsh_base::ConnInfo; s.client_syn() -> Option<&Arc<ClientSyn>>;
let h: AbortHandle = s.abort_handle(); // Clone; h.abort() sends a RST through the stack now,
h.reset_on_drop();                     // or RST instead of FIN when the stream is dropped
s.set_nodelay(true); s.take_urgent() -> Option<u8>;
net.set_surface(addr, surface).await?; net.set_persona(addr, persona).await?;
net.add_host(host).await?; net.remove_host(addr).await? -> bool; // NetError::Stack(StackError)
net.connect(local, remote).await?; net.bind_udp(53).await? /* recv(), send_to() */; net.shutdown().await;
MemPacketIo::pair(cap) / MemPacketIo::new(cap) -> (MemPacketIo, MemPeer);
TunPacketIo::open(name, mtu, queue) // cfg(target_os = "linux")

// Probe kit.
osprobe::standard_probes(&ProbeTarget) -> Vec<Probe>;
osprobe::run_against(&mut Stack, &ProbeTarget, start) -> Vec<ProbeResult>;
osprobe::fingerprint(&[ProbeResult]) -> OsFingerprint; // lines SEQ OPS WIN ECN T1..T7 U1 IE
```

`NetObserver::on_event(&NetEvent)` receives telemetry. Events:

- `ClientSyn`: every SYN, carrying IP and TCP headers verbatim plus decoded TTL, DF, IP ID, window, option layout, MSS, window scale, SACK, timestamps, ECN and malformation flags.
- `TcpProbe`: segments to ports without a connection.
- `Udp` and `Icmp`.
- `Established` and `Closed` (reason and byte counts).
- `Anomaly`: bad checksums, fragments (and overlaps, conflicting overlaps, timeouts, invalid fragments), IP options, reserved bits (for example Nmap's ECN probe), IPv6 when unserved, IPv6 extension headers and routing headers, unknown protocol, malformed options, conflicting TCP retransmissions, urgent data, data in a SYN, bad neighbour solicitations.
- `Limit`: which limit was hit.
- `EventsDropped`.

## Persona reference

YAML or JSON with `deny_unknown_fields`. In YAML, enums are single-key maps, read with
`serde_yaml_ng::with::singleton_map_recursive` (as `rsh-profile` does). Commented examples:
`tests/fixtures/illustrative-alpha.yaml` and `tests/fixtures/illustrative-beta.yaml`.

- `provenance`: `{kind: captured, reference, capture}` or `{kind: illustrative, note}`.
- `ip`
  - `ttl`, `df` (`set | clear | echo | invert`), `tos` (`zero | echo | {fixed: n}`).
  - `ip_id_generators`: named generators. Classes that share a name share a counter, which is how `SS` is shaped. Modes: `zero`, `constant`, `incremental` (`step`, `start`), `incremental_host_order` (wire increments of 256), `per_destination` (`step`, bounded `buckets`), `random`, `random_increment`, `echo`.
  - `per_class`: TTL, DF, TOS or generator per reply class: `syn_ack`, `established`, `open_port_reset`, `closed_port_reset`, `icmp_echo_reply`, `icmp_error`, `icmp_info_reply`, `udp`, `active_open`.
- `tcp`
  - `isn`: `random`, `hashed_clock{clock_hz}` (RFC 6528), `counter{step, clock_hz}`, `random_increment{min, max, multiple_of}`, `constant`.
  - `timestamps`: `{hz, offset: uptime | random_per_host | random_per_peer | random_per_connection}`. TSval is ticks since persona boot (`uptime_at_origin`) plus the offset; `hz: 0` makes TSval zero.
  - `syn_ack`
    - `window`: `fixed`, `mss_multiple{multiplier, source: peer|effective, fallback}`, or `table{cases: [{when, value}], default}`.
    - `window_scale`, `mss{value, clamp_to_peer}`.
    - `options`: an ordered list of `{when, emit}` items. `when` is a condition on the client SYN: `offered`, `not_offered`, `peer_mss_below`, `peer_mss_at_least`, `peer_window_scale_above`, `ecn_setup`, `all`, `any`, `not`. `emit` holds slots: `nop`, `eol`, `mss`, `window_scale`, `sack_permitted`, `timestamp`, `raw{kind, data}`, `bytes`. Padding is `eol` or `nop`.
    - `tsecr: echo|zero`, `ecn{setup_reply: "E"|""|..., mark_data_ect}`.
    - `quirks{x2 (reserved bits and NS), urgent}`.
    - `retransmit{timeouts_ms, on_exhausted: silent|reset}`.
  - `syn_validation`: `malformed_options: accept|silent|{reply}`, `max_window_scale`, `min_peer_mss`, `default_peer_mss`.
  - `open_port` (`syn_fin`, `syn_ack`, `null`, `ack`, `fin`, `xmas`, `other`) and `closed_port` (adds `syn`): each is `silent`, `handshake` (SYN classes on open ports only) or `{reply: {flags, seq: zero|probe_ack|probe_ack_plus1|random|isn, ack: zero|probe_seq|probe_seq_plus1|probe_seq_plus_len|probe_ack|random, window, options, padding, data, quirks, ip}}`.
  - `backlog`, `on_backlog_full`.
  - `connection`
    - Buffers, `initial_cwnd_segments`, `rto{initial_ms, min_ms, max_ms}`, `max_retransmits`, `on_retransmit_exhausted`.
    - `delayed_ack_ms`, `ack_every_segments`, `keepalive{idle_ms, interval_ms, probes, probe_byte}`.
    - `time_wait_ms`, `fin_wait2_timeout_ms`, `close_with_unread_data: fin|reset`, `challenge_ack` (RFC 5961).
    - `segment_options` (layout evaluated on what was negotiated), `reset_flags`, `reset_window`.
  - `active_open`: `window`, `options`, `padding`, `ecn_setup`, `retransmit`.
- `icmp`
  - `echo{respond, respond_to_nonzero_code, code: zero|echo|{fixed}, payload: echo|{truncate}|zero|empty, max_request_payload, rate_limit}`.
  - `unreachable`
    - `quote: {rule: header_plus, bytes} | {rule: up_to, max_reply_len}` and `unused`.
    - `returned`: `total_length`/`id` as `echo|byte_swapped|zero|{fixed}|{add}`, `ip_checksum`/`udp_checksum` as `echo|zero|recompute|invalid`, `payload: echo|zero`.
    - `rate_limit{burst, per_second, scope: global|per_destination}`.
  - `timestamp_reply`, `address_mask_reply`, `protocol_unreachable`.
- `udp.closed_port`: `port_unreachable | silent`.

Added fields (all optional; omitted they keep the earlier behaviour):

- `ip.fragments`: `{timeout_ms, overlap, time_exceeded, min_fragment_payload}`. Absent: fragments are dropped with an anomaly. `overlap` is `first | last | discard | {rules: {new_starts_before, same_start_new_longer, same_start_new_not_longer, new_starts_after}}`, each `old | new` (the Novak/Paxson overlap cases). `time_exceeded` answers a timed-out datagram whose first fragment arrived with ICMP time exceeded (code 1).
- `tcp.syn_data`: `discard` (default) `| queue` (held, delivered when the handshake completes) `| accept` (acknowledged in the SYN-ACK).
- `tcp.syn_cookies`: `{when: overflow | always, mss_table, counter_bits, mss_bits, period_ms, valid_periods, syn_ack_options, options_in_timestamp}`. Cookie layout: counter in the top `counter_bits`, MSS index below it, keyed hash below that. `syn_ack_options` replaces the SYN-ACK layout of cookie replies; `options_in_timestamp` keeps window scale, SACK and ECN in the low 6 TSval bits, else a cookie connection negotiates none of them.
- `tcp.connection.reassembly`: the same overlap policies, applied to out-of-order TCP data.
- `tcp.connection.sack_recovery`: retransmit holes from received SACK blocks (RFC 6675 style). SACK blocks are sent whenever SACK was negotiated and the layout has the new `sack_blocks` slot in `segment_options`.
- `tcp.connection.nagle`: RFC 896 coalescing of small segments (the bridge's `set_nodelay` turns it off).
- `tcp.connection.urgent`: `{pointer: after_last | at_last, out_of_band}` (RFC 6093 conventions; `out_of_band` holds the urgent byte apart, read with `recv_urgent`).
- `ipv6`: `{hop_limit, traffic_class, flow_label: zero | echo | per_flow | random, per_class, mss, echo, errors: {max_reply_len, unused, rate_limit}, unknown_next_header, neighbor: {router, override_flag, link_address, answer_dad}, fragments}`. Needed to serve an IPv6 address.

`ExtendedLimits` (serde, with defaults) bounds fragment queues, fragments per datagram and fragment bytes, the client-SYN cache of cookie handshakes, IPv6 extension headers walked, and SACK ranges remembered.

`StackLimits` (serde, with defaults) bounds:

- Connections: global and per source.
- Half-open connections: global and per source (SYN-flood resistance).
- TIME-WAIT entries.
- Reassembly segments.
- Total buffered bytes.
- Events and packets per call.
- Rate-limiter buckets.

Per-connection buffers come from the persona.

## How the persona covers active OS detection

Every Nmap test line is driven by persona data. The tests check each field on two personas:

- `SEQ`: `isn`, `timestamps`, and the generators per class (`TI`, `CI`, `II`, `SS`).
- `OPS` and `WIN`: conditional layouts and window rules.
- `ECN`: `ecn`, `quirks`.
- `T1`–`T7`: SYN-ACK plus the probe tables.
- `U1`: `unreachable`.
- `IE`: `echo` and DF per class.

Passive SYN-ACK fields are also covered: TTL, DF, IP ID zero or non-zero, window, scale, option order, padding, trailing option bytes (`bytes` slot), reserved bits, and urgent pointer without URG.

Not expressible today:

- PSH or other extra flags on the SYN-ACK.
- Per-class TCP options on resets beyond fixed slots.
- IP options in replies.
- IPv6 OS-detection lines (`osprobe` sends IPv4 probes only).
- Timing signatures beyond the retransmission schedules and rate limits.
- `SP` variance shaping beyond the ISN modes provided.

## Verified, and not verified

**Verified:**

- Real Nmap 7.98 (`nmap -O`) scanned the stack over a Linux TUN device in Docker, using `scripts/nmap-lab.sh`. For both illustrative personas it reported exactly the configured values in every line.
- Nmap's output is stored verbatim in `tests/fixtures/nmap-7.98-*.txt`. A test checks that `osprobe` computes the same fields: at least 80 per persona, with `ISR` within jitter.
- So the engine reproduces a persona faithfully, and `osprobe` agrees with Nmap's own computations.
- The Linux TUN backend builds and runs: `cargo clippy --target aarch64-unknown-linux-gnu`, plus the lab run above.

**Not verified:**

- No persona has been compiled from a capture of a real reference system. The two fixtures are illustrative and written from memory. Their headers say so, and Nmap found no exact OS match for either.
- p0f and other passive tools have not been run.
- TCP dynamics (RTO, congestion control, delayed ACK, keep-alive timings) are RFC-shaped, not measured against real stacks.
- `osprobe` omits `SP`, the `SCAN` line and hop-distance correction.

## Spike S3: what remains for a provable match

Steps:

1. Capture each reference system in the Golden Lab: run Nmap `-O -d`, collect p0f SYN-ACK signatures, and record pcaps of the same probe set (`osprobe::standard_probes` can replay it).
2. Compile those captures into a `provenance: captured` persona.
3. Scan the decoy and the reference side by side with `scripts/nmap-lab.sh`, and diff the lines.

The machinery is in place and proven on illustrative values. The open questions are behaviours the model lacks, listed above. Field order and timing realism need the captures.

## Known gaps

- The new mechanisms (fragment and TCP overlap policies, SACK, SYN cookies, Nagle, urgent data, SYN data, IPv6) compile and are wired, but have no tests of their own yet, and no persona has values for them captured from a real system.
- IPv6: no router or redirect handling, no path-MTU (packet too big) on output, no IPv6 option processing (hop-by-hop options are walked, not interpreted). ICMPv6 errors quote as much as fits `errors.max_reply_len`. ICMPv6 destination-unreachable codes are mapped from the surface's ICMPv4 filter code.
- SYN cookies: no SYN-ACK retransmission (inherent), and the client SYN of a cookie handshake is kept only in a bounded cache (`max_cookie_syns`).
- `set_persona` applies to new connections and stateless replies; connections in progress keep their persona. Listeners are not opened or closed by `set_surface`: the application listens on newly opened ports.
- The bridge exposes urgent receive (`take_urgent`) but not urgent send; `Stack::send_urgent` exists.
- The observer is called synchronously in the driver task, so it must be quick.
- A write before the handshake completes returns `ConnError::NotConnected` (non-blocking-socket semantics). The bridge's `connect` waits for the handshake.
