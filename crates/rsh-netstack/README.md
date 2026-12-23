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
| `osprobe` | The standard OS-detection probe sequence, the computation of its test lines, and a p0f-style reading of a SYN-ACK, for tests and lab comparison. |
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
s.set_nodelay(true); s.send_urgent(&data).await? -> usize; s.take_urgent() -> Option<u8>;
net.set_surface(addr, surface).await?; net.set_persona(addr, persona).await?;
net.add_host(host).await?; net.remove_host(addr).await? -> bool; // NetError::Stack(StackError)
net.connect(local, remote).await?; net.bind_udp(53).await? /* recv(), send_to() */; net.shutdown().await;
MemPacketIo::pair(cap) / MemPacketIo::new(cap) -> (MemPacketIo, MemPeer);
TunPacketIo::open(name, mtu, queue) // cfg(target_os = "linux")

// Probe kit.
osprobe::standard_probes(&ProbeTarget) -> Vec<Probe>;
osprobe::run_against(&mut Stack, &ProbeTarget, start) -> Vec<ProbeResult>;
osprobe::fingerprint(&[ProbeResult]) -> OsFingerprint; // lines SCAN SEQ OPS WIN ECN T1..T7 U1 IE
osprobe::passive_signature(&ip_packet) -> Option<String>; // SYN-ACK in p0f 3 raw_sig layout

// IPv6 option examination, as used by the stack.
wire::ipv6::check_options(&Ipv6Packet, max_headers, recognised) -> OptionVerdict;
```

`NetObserver::on_event(&NetEvent)` receives telemetry. Events:

- `ClientSyn`: every SYN, carrying IP and TCP headers verbatim plus decoded TTL, DF, IP ID, window, option layout, MSS, window scale, SACK, timestamps, ECN and malformation flags.
- `TcpProbe`: segments to ports without a connection.
- `Udp` and `Icmp`.
- `Established` and `Closed` (reason and byte counts).
- `Anomaly`: bad checksums, fragments (and overlaps, conflicting overlaps, timeouts, invalid fragments), IP options, reserved bits (for example Nmap's ECN probe), IPv6 when unserved, IPv6 extension headers, refused options and routing headers, unknown protocol, malformed options, conflicting TCP retransmissions, urgent data, data in a SYN, bad neighbour solicitations.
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

- `ip.mtu` (at least 68; absent: nothing is split): a longer datagram leaves as IPv4 fragments without DF, all with one identification, and TCP segments are kept within it.
- `ip.path_mtu`: `{min_mtu, lifetime_ms, clear_df_below_min, udp_any_port}` (absent: ICMP "fragmentation needed" is ignored). A report is believed when it quotes an echo reply, a UDP datagram (from any port, or only an open one) or TCP data in flight from the host. It lowers the MTU to that peer for `lifetime_ms`, never raises it; TCP resends what is in flight and every connection to the peer uses the smaller segments. A report below `min_mtu` counts as `min_mtu` and may clear DF. Quotes of echo replies and UDP datagrams are easy to forge: as on Linux, anyone can bring the MTU to a peer down to `min_mtu` for `lifetime_ms`, and no further.
- `ip.fragment_ip_id`: the IP ID generator of datagrams that leave as fragments (absent: the class's; one that always gives 0 makes a peer mix up fragments of different datagrams).
- `ip.fragments`: `{timeout_ms, overlap, time_exceeded, min_fragment_payload}`. Absent: fragments are dropped with an anomaly. `overlap` is `first | last | discard | discard_partial | {rules: {new_starts_before, same_start_new_longer, same_start_new_not_longer, new_starts_after}}`, each `old | new` (the Novak/Paxson overlap cases). `discard_partial` ignores a fragment lying within one run of bytes already held and drops the datagram on any other overlap; runs grow only by appending, as in Linux. `time_exceeded` answers a timed-out datagram whose first fragment arrived with ICMP time exceeded (code 1).
- `tcp.syn_data`: `discard` (default) `| queue` (held, delivered when the handshake completes) `| accept` (acknowledged in the SYN-ACK).
- `tcp.syn_cookies`: `{when: overflow | always, mss_table, counter_bits, mss_bits, period_ms, valid_periods, syn_ack_options, options_in_timestamp}`. Cookie layout: counter in the top `counter_bits`, MSS index below it, keyed hash below that. `syn_ack_options` replaces the SYN-ACK layout of cookie replies; `options_in_timestamp` keeps window scale, SACK and ECN in the low 6 TSval bits, else a cookie connection negotiates none of them.
- `tcp.connection.reassembly`: the same overlap policies, applied to out-of-order TCP data. Under the discarding ones, the in-order head of a segment that runs into held data is still taken, so a stream cannot stall.
- `tcp.connection.sack_recovery`: retransmit holes from received SACK blocks (RFC 6675: an acknowledgment reporting newly SACKed data counts as a duplicate whatever its window). SACK blocks are sent whenever SACK was negotiated and the layout has the new `sack_blocks` slot in `segment_options`.
- `tcp.connection.newreno` (default false): where SACK recovery is not used, recover as RFC 6582 does (further duplicates let new data out, each partial acknowledgment retransmits the next segment). Off, the third duplicate retransmits one segment and that is all.
- `tcp.connection`, where systems differ (each default keeps the earlier behaviour; what Linux does is in the table below):
  - `data_after_close: ack | reset`, `old_ack_limit: none | max_window | max_window_acked`.
  - `half_open: {ack_unacceptable, reset_on_syn, challenge_rst}` (SYN-RECEIVED), `ignore_data_after_fin`, `silent_rst_in_time_wait`.
  - `half_window_segments_above`: with a peer window above this many bytes, a segment is at most half the largest window seen.
- `tcp.connection.nagle`: RFC 896 coalescing of small segments (the bridge's `set_nodelay` turns it off).
- `tcp.connection.urgent`: `{pointer: after_last | at_last, out_of_band}` (RFC 6093 conventions; `out_of_band` holds the urgent byte apart, read with `recv_urgent`).
- `ipv6`: `{hop_limit, traffic_class, flow_label: zero | echo | per_flow | random, per_class, mss, echo, errors: {max_reply_len, unused, rate_limit}, unknown_next_header, neighbor: {router, override_flag, link_address, answer_dad}, fragments, path_mtu_discovery, options: {recognised}}`. Needed to serve an IPv6 address.
  - `path_mtu_discovery` (default false): a Packet Too Big quoting data in flight lowers that connection's send MSS and the data is resent. An MTU below 1280 is ignored; so is the code (RFC 4443 §3.2).
  - `fragment_errors` (default false): a fragment that cannot be reassembled (a length that is no multiple of 8 with more to follow, or an end past 65,535) is answered with a parameter problem (RFC 8200 §4.5).
  - `options` (default absent: options are not looked at): Hop-by-Hop and Destination Options other than Pad1, PadN and `recognised` are skipped, dropped or answered with a parameter problem as their two high bits say; a late Hop-by-Hop header is refused.
  - Router advertisements and redirects are never acted on (they appear as `Icmp` events).

Not persona-controlled: the sender never cuts a short segment out of queued data while data is in flight (RFC 9293 §3.8.6.2.1).

`ExtendedLimits` (serde, with defaults) bounds fragment queues, fragments per datagram and fragment bytes, the client-SYN cache of cookie handshakes, IPv6 extension headers walked, SACK ranges remembered, and path MTUs remembered per host (1024, oldest forgotten).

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

**Against the Linux kernel** (`cargo test --test linux_stack`; kernel 7.2.15, x86_64). The test builds `examples/linux_lab` statically and runs it in one throwaway `alpine:3` container with its own network namespace and a TUN device; it skips without Docker, the image, `/dev/net/tun` or a static C library. `RSH_NETLAB_ONLY=<name>` runs some scenarios only.

- Transfers in both directions over IPv4 and IPv6 with two personas; `ping` and `ping6` up to 4000 bytes (the requests arrive fragmented); UDP, port unreachable included.
- Fragment overlaps: 13 sets over IPv4 and IPv6 are delivered or dropped exactly as Linux does under `discard_partial`. Fragment timeouts are answered as Linux counts them.
- TCP segment overlaps: under the `rules` table the lab uses (new data wins except for a same-start segment that is not longer), the stack reads what Linux reads in the cases exercised.
- SACK in both directions with four lost segments: no timeout, and Linux retransmits from the stack's blocks.
- A link MTU of 1000 and then a reported 700: the kernel reassembles the stack's fragments and a 200,000-byte download arrives whole in the smaller segments.
- SYN cookies (IPv4, IPv6, overflow), Nagle on and off, urgent data both ways, data on a SYN (TCP Fast Open without cookie) under all three policies, tiny and closing windows, resets, a small MSS, keep-alive probes.
- IPv6 options and a misplaced Hop-by-Hop header: 11 cases delivered, dropped or answered (code and pointer) as Linux does, with only router alert listed as recognised.
- At the end of a run the kernel has counted no checksum or header error beyond the packets sent to be refused.

**Against real tools** (second test of `linux_stack`; needs `docker build -t rsh-netstack-scan:lab - < scripts/scan.Dockerfile`):

- Nmap 7.99 `-O` and `osprobe` agree on 114 (alpha) and 92 (beta, without its random sequence statistics) fields, `SP` and the target part of `SCAN` included.
- p0f 3.09b and `passive_signature` agree on the stack's own SYN-ACK and on 21 crafted variants of it (window forms, option layouts, quirks). The scan run prints each packet with p0f's reading; those are the TCP vectors of `rsh-fingerprint`.
- The stored Nmap 7.98 captures (`tests/fixtures/nmap-7.98-*.txt`, taken with `scripts/nmap-lab.sh`) are also compared in `tests/osdetect.rs`.

**Without Docker** (`tests/mechanisms.rs`, `tests/hostile.rs`): loss recovery, window handling, overlap policies, SYN-cookie forgeries and expiry, a SYN flood inside its budgets, SYN data, urgent data, packet too big, IPv4 fragmentation and path MTU, NewReno, ignored router advertisements and redirects, and arbitrary input with every optional mechanism switched on.

### What Linux 7.2 was seen to do

Side by side, the same crafted packets to a Linux 7.2.15 socket and to the stack (a scratch probe in the same kind of container; `linux_stack` does not repeat these comparisons). Setting these values gave the same answers:

| Linux | Persona value |
| --- | --- |
| Data arriving after the application closed is answered with RST | `data_after_close: reset` |
| An ACK older than `SND.UNA - min(largest window, bytes acknowledged)` drops the segment and draws a challenge ACK | `old_ack_limit: max_window_acked` |
| SYN-RECEIVED: a segment out of window with a good ACK (a replayed SYN+ACK too) draws an ACK; an in-window SYN with another sequence number is reset and dropped; an inexact in-window RST draws a challenge ACK | `half_open: {ack_unacceptable: true, reset_on_syn: true, challenge_rst: true}` |
| CLOSE-WAIT, LAST-ACK: data and FIN beyond the peer's FIN are ignored | `ignore_data_after_fin: true` |
| TIME-WAIT: an inexact RST is dropped silently | `silent_rst_in_time_wait: true` |
| Windows under 2×MSS: segments of half the window (window 1000: 500+500), once the largest window exceeds 536 | `half_window_segments_above: 536` |
| IPv6 fragment of 13 bytes with M=1, or ending past 65,535: parameter problem code 0 (pointer at the length, or at the offset field, which wins when both apply) | `ipv6.fragment_errors: true` |
| Echo and UDP replies above the MTU: fragments of multiples of 8 bytes, in order, without DF, one ID; the last one fills the MTU when it can (MTU 552: 528+532 bytes, not 528+528+4) | `ip.mtu` |
| Fragmentation needed quoting an echo reply, data in flight, or any UDP datagram of its own (even from a port with no socket) is believed; quotes of an echo request, of TCP without a connection or of another protocol are not | `ip.path_mtu`, `udp_any_port: true` |
| A reported MTU below 552 (0 too) is taken as 552 and DF is cleared; a larger report later changes nothing; TCP retransmits at once; SYN-ACKs still advertise the link's MSS | `min_mtu: 552`, `clear_df_below_min: true`, `lifetime_ms: 600000` (the kernel's `mtu_expires`, not waited for) |

Differences seen and left: Linux sets PSH every few segments, counts its congestion window in segments and resegments in buffers of two segments, delays and piggybacks ACKs on its own schedule, and keeps the first 8 bytes of a 13-byte first IPv4 fragment with MF (the stack drops it). It believes a TCP quote of the next byte it will send, not only of data in flight; the same report in the second half of its life renews it (here it always ends `lifetime_ms` after the first); a first IPv6 fragment too short for the UDP header gets parameter problem code 3, pointer 0 (here code 0, or nothing when it is empty).

**Not verified:**

- No persona has been compiled from a capture of a real reference system. The fixtures are illustrative and written from memory. Their headers say so, and Nmap found no exact OS match.
- Packet too big and fragmentation needed are tested with built messages only, not behind a real router.
- NewReno is tested against RFC 6582 by hand-written acknowledgments, not compared with a real stack.
- TCP dynamics (RTO, congestion control, delayed ACK, keep-alive timings) are RFC-shaped, not measured against real stacks.
- The hop-distance correction of `T` is never exercised beyond one hop.
- Nothing was run on aarch64 in this round.

## Spike S3: what remains for a provable match

Steps:

1. Capture each reference system in the Golden Lab: run Nmap `-O -d`, collect p0f SYN-ACK signatures, and record pcaps of the same probe set (`osprobe::standard_probes` can replay it).
2. Compile those captures into a `provenance: captured` persona.
3. Scan the decoy and the reference side by side with `scripts/nmap-lab.sh`, and diff the lines.

The machinery is in place and proven on illustrative values. The open questions are behaviours the model lacks, listed above. Field order and timing realism need the captures.

## Known gaps

- No persona has captured values for the optional mechanisms (overlap policies, SACK, SYN cookies, Nagle, urgent data, SYN data, IPv6).
- IPv6 datagrams are never fragmented on the way out, and over IPv6 a Packet Too Big lowers one connection only; nothing is remembered per destination.
- A SYN-ACK advertises the persona's MSS whatever `ip.mtu` says: keep them consistent.
- Challenge ACKs are not rate limited.
- PSH placement, delayed-ACK and quick-ACK timing and Linux's segment-counted congestion window are not modelled.
- ICMPv6 errors quote as much as fits `errors.max_reply_len`. ICMPv6 destination-unreachable codes are mapped from the surface's ICMPv4 filter code.
- SYN cookies: no SYN-ACK retransmission (inherent), and the client SYN of a cookie handshake is kept only in a bounded cache (`max_cookie_syns`).
- `set_persona` applies to new connections and stateless replies; connections in progress keep their persona. Listeners are not opened or closed by `set_surface`: the application listens on newly opened ports.
- The observer is called synchronously in the driver task, so it must be quick.
- A write before the handshake completes returns `ConnError::NotConnected` (non-blocking-socket semantics). The bridge's `connect` waits for the handshake.
