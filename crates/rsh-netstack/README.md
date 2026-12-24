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
| `observe` | What a system does on the wire: an observation document, its decoding, the compiler from an observation to a persona (`compile::persona`) and the comparison of two observations (`compare::compare`). |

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
s.set_nodelay(true); s.send_urgent(&data).await? -> usize; s.take_urgent() -> Option<u8>; // a read stops at the urgent mark under `read_stops_at_mark`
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

// Option examination, as used by the stack.
wire::ipv6::check_options(&Ipv6Packet, max_headers, recognised) -> OptionVerdict;
wire::ipv6::check_options_with(&Ipv6Packet, max_headers, &OptionRules) -> OptionVerdict;
wire::ipv6::walk_until(payload, max_headers, unprocessed_headers); // AH and others as upper layer
wire::ipv4::check_options(options) -> Result<bool /* source route */, usize /* bad byte */>;
wire::udp::covered(source, datagram) -> Option<&[u8]>; // the bytes the UDP length field covers
```

`NetObserver::on_event(&NetEvent)` receives telemetry. Events:

- `ClientSyn`: every SYN, carrying IP and TCP headers verbatim plus decoded TTL, DF, IP ID, window, option layout, MSS, window scale, SACK, timestamps, ECN and malformation flags.
- `TcpProbe`: segments to ports without a connection.
- `Udp` and `Icmp`.
- `Established` and `Closed` (reason and byte counts).
- `Anomaly`: bad checksums, fragments (and overlaps, conflicting overlaps, timeouts, invalid fragments), IP options, reserved bits (for example Nmap's ECN probe), IPv6 when unserved, IPv6 extension headers, refused options and routing headers, unknown protocol, malformed options, segments refused for their TCP options, conflicting TCP retransmissions, urgent data, data in a SYN, bad neighbour solicitations.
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
  - `fragment_errors` (default false): a fragment that cannot be reassembled (a length that is no multiple of 8 with more to follow, or an end past 65,535) is answered with a parameter problem (RFC 8200 §4.5), whatever the data of a later fragment holds; only a packet or first fragment that is an ICMPv6 error draws none.
  - `options` (default absent: options are not looked at): Hop-by-Hop and Destination Options other than Pad1, PadN and `recognised` are skipped, dropped or answered with a parameter problem as their two high bits say; a late Hop-by-Hop header is refused.
  - Router advertisements and redirects are never acted on (they appear as `Icmp` events).

Fields the captured Linux persona needs (all optional; omitted they keep the earlier behaviour):

- `ip`
  - `tos: internet_control` (ICMP errors: the quoted packet's low bits under internetwork control).
  - `ip_id_generators`: `per_destination_ticks{hz, buckets}` (a counter per destination that also jumps with idle time) and `per_flow{step, buckets}`.
  - `fragments.trim_unaligned`, `path_mtu.{quote_next_byte, renew_after_half, advertise_learned}`; `per_class.minisocket` (segments of half-open and TIME-WAIT connections).
- `ipv6`: `mtu` (outbound IPv6 fragmentation), `path_mtu` (a Packet Too Big remembered per destination, instead of `path_mtu_discovery`), `header_chain_errors` (RFC 7112 parameter problem, code 3).
- `tcp`
  - `syn_validation.ignore_wrong_sized_options`, `ecn.refuse_ect_syn`, `syn_cookies.established_window`, `active_open.window_rule`; window rule `whole_segments{limit}`.
  - `connection.rto.{variance_min_ms, sample_handshake}`.
  - `connection`: `quick_acks`, `ack_on_read`, `interactive_ack`, `delay_fin_ack`, `invalid_ack_interval_ms` (the challenge-ACK rate limit), `ignore_unsent_ack`, `dsack`.
  - `connection`: `tail_loss_probe`, `probe_floor_ms`, `push_every_segments`, `nagle_minshall`.
  - `connection`: `window_growth{per_segment, ceiling, capacity, min_segment, quick_ack}`, `unscaled_window_in_segments`.
  - `connection`: `reset_window_current`, `reset_with_options`, `keepalive_timeout_resets`.
  - `connection.half_open.reset_on_rst`, `connection.urgent.{zero_is_first, read_stops_at_mark}`, `neighbor.bare_unicast_reply`.

Fields for what a system refuses, and for how it takes loss, congestion and odd input (all optional; omitted they keep the earlier behaviour; `linux-6.18` sets every one):

| Field | Meaning |
| --- | --- |
| `tcp.option_filter{min_remaining, drop_kinds, drop_bad_length}` | A pass over every segment's options before any port or connection: what it refuses gets no answer, not even a reset (Linux's look for MD5 and TCP-AO) |
| `tcp.syn_ack.ecn.echo_congestion` | Data marked CE is answered with ECE until the peer sends CWR |
| `tcp.syn_ack.ecn.cwr_on_repeated_data` | A CWR on data that arrives again, ending where the last acknowledgment did or later, ends that echo too |
| `tcp.syn_ack.ecn.window_on_echo_percent` | An ECE cuts the congestion window to this share, once a window; CWR on the next new data |
| `tcp.syn_ack.ecn.retransmissions_not_ect` | Retransmitted data leaves without ECT |
| `tcp.connection.window_grows_by_acked` | The congestion window grows by what an acknowledgment covers, in slow start and congestion avoidance |
| `tcp.connection.retransmit_into_zero_window` | Data in flight when the peer closes its window is retransmitted on timeout, not replaced by probes |
| `tcp.connection.undo_spurious_recovery` | Recovery is undone by an echoed timestamp older than the first retransmission (RFC 3522) |
| `tcp.connection.accept_straddling_window` | A segment that starts inside the window is taken whole |
| `tcp.connection.half_open_icmp_aborts`, `half_open_icmp6_aborts` | `[type, code]` errors quoting the SYN-ACK that drop a half-open connection |
| `ip.drop_source_routed`, `ip.report_bad_options` | IPv4 source routes dropped, and then whatever is wrong with an option after the route is not reported; malformed options answered with a parameter problem |
| `icmp.silent_protocols` | Protocol numbers taken without a protocol-unreachable |
| `ipv6.silent_next_headers`, `ipv6.unprocessed_headers` | Next headers taken without a word; extension headers treated as an unknown upper layer |
| `ipv6.silent_routing_types` | Routing types dropped in silence while segments are left; others draw a parameter problem |
| `ipv6.options.{max_padding, zero_padding, max_options, report_small_jumbo}` | Limits on padding and option count, and the small Jumbo payload report |

Fields for odd input and for what differs between the address families (all optional; omitted they keep the earlier behaviour; `linux-6.18` sets every one):

| Field | Meaning |
| --- | --- |
| `tos: echo_dscp` | The request's type of service without its two ECN bits |
| `ip.fragments.{empty_discards, combine_ecn}` (and under `ipv6`) | A fragment without data drops its queue; Not-ECT mixed with ECT or CE fragments drops the datagram, a CE among ECT ones marks it |
| `ip.path_mtu.keep_df_on_syn_ack` | A new SYN-ACK keeps DF where `clear_df_below_min` clears it on data |
| `tcp.connection.slow_start_after_idle` | The congestion window is halved for each timeout the connection was idle, no further than the initial one |
| `tcp.connection.{reset_at_sack_edge, reset_after_peer_fin}` | A reset at the end of the data held, or one before the next byte after the peer's FIN, closes |
| `tcp.connection.sack_covers_fin` | An out-of-order or repeated FIN counts in SACK and D-SACK blocks |
| `tcp.connection.hold_window_limited` | With nothing in flight, a segment larger than the peer's window waits for the persist timer, which sends what fits |
| `tcp.connection.half_open.{check_tsecr, ack_echoes_dscp}` | The last ACK of a handshake has to echo a timestamp that was sent; its answers copy the DSCP |
| `ipv6.flow_label: per_connection` | A label per connection, a new one with each repeated SYN-ACK and each retransmission timeout (not into a closed window); ICMPv6 messages are labelled by type and code |
| `ipv6.{default_peer_mss, cookie_mss_table}` | IPv6 values where the IPv4 ones of `tcp.syn_validation` and `tcp.syn_cookies` differ |
| `tcp.syn_validation.zero_mss_is_absent` | An MSS option of value 0 counts as none |
| `tcp.connection.half_open.ack_number_first` | A half-open connection judges segments as a listener does: a wrong acknowledgment number (reset) first, then timestamps and window for any flags, then resets and SYNs |

Fields for the end of an answer and for segments received twice (all optional; omitted they keep the earlier behaviour; `linux-6.18` sets every one):

| Field | Meaning |
| --- | --- |
| `tcp.connection.fin_on_last_data` | The FIN travels on the last data segment when data is still unsent as the application closes and the window takes both |
| `tcp.connection.retransmit_as_sent` | A retransmission timeout repeats one segment as it was first sent, never with unsent data; the loss probe repeats the last segment sent |
| `tcp.connection.retransmit_collapse` | With `retransmit_as_sent`: a short retransmitted segment takes the following ones, and the FIN, with it while all fit in the MSS |
| `tcp.connection.ts_recent_from_duplicates` | Data or a FIN received again, ending where the last acknowledgment did or later, updates the timestamp to echo (not in TIME-WAIT) |

`Stack::close` queues the FIN; like written data it leaves at the next `poll` or packet, stamped with that time.

A connection that a reset or an error closed gives up its addresses at once, whether or not the application has released it: what arrives for them afterwards is answered as for no connection.

Each field is documented in the rustdoc of `rsh_netstack::persona`.

Always done, whatever the persona: a SYN whose option runs past the header is taken as malformed (what follows is `syn_validation.malformed_options`), and a UDP datagram is cut to its length field (longer than the packet or shorter than the header: dropped).

Not persona-controlled: the sender never cuts a short segment out of queued data while data is in flight (RFC 9293 §3.8.6.2.1); data the peer reports out of order counts as a round-trip sample and restarts the retransmission timer, as does a fast retransmission. Data and a FIN that cannot be accepted are always answered (`invalid_ack_interval_ms` limits the rest). The ACK of the peer's last FIN is sent as a segment of the connection, not of its TIME-WAIT entry (which decides its IP ID under `per_class.minisocket`), while the application holds the connection or when that FIN is also the one that acknowledged the stack's.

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

## Captured persona: Linux 6.18

`profiles/tcpip/linux-6.18/` holds a `provenance: captured` persona of Debian's `linux-image-6.18.15+deb13-cloud-amd64`, compiled from an observation of that kernel, with the observation, the provenance of every field and the check report (`profiles/tcpip/README.md`). It loads with `serde_yaml_ng::with::singleton_map_recursive`, as `rsh-farm` loads `netstack` descriptors.

- **Observe** (`scripts/tcpip-observe.sh [--vm] OUTPUT.json`): `examples/tcpip_lab` runs a listening application on one side and a prober that writes its own packets on the other, 696 conversations over IPv4 and IPv6 (SYN option sets, probes to open and closed ports, ICMP errors and their rate, retransmission schedules, data transfers, FIN and reset handling, keep-alive, fragments, path MTU, urgent data, malformed and refused TCP options, UDP lengths, ECN, protocol numbers, IPv6 extension headers, IPv4 options, ICMP errors to half-open connections, zero windows, loss without SACK, data past the window, the end of an answer and what is sent again when the prober stays silent, segments received twice, foreign timestamp echoes on half-open connections, FINs held beyond a hole, data after a close, an MSS of 0, two source routes, IPv6 flow labels and defaults, ECN bits on probes and fragments, empty fragments, idle restart, reopened windows, SYN cookies over several MSS values, nmap `-O` and p0f). `--vm` boots the pinned kernel in a QEMU guest (two namespaces, a veth pair); without it two containers on an internal Docker network observe the host's kernel.
- **Compile** (`cargo run --example tcpip_lab -- compile --observation O --out DIR --name NAME`): every value comes from the observation or from the kernel settings it records; what neither shows is marked `assumed` in `provenance.json`.
- **Check** (`scripts/tcpip-check.sh PERSONA.yaml REFERENCE.json CHECK.json`): serves the persona on a TUN device inside the same guest, observes it with the same programs and tools, and lists what differs. `RSH_KEEP_WORK=1` keeps the observation of the stack.
- **Comparison** (`compare::compare`): a conversation is `Identical`, or differs by the first of timing, PSH bits, when pure ACKs are sent, window values, how the same bytes are cut into segments, the number of packets, or anything else. `Segmentation` and `AckPacing` still require the same data ranges, header values, flags, option kinds, last acknowledgment and retransmissions. Which of the prober's timestamps a segment echoes is compared as well (`Different` on a mismatch) where the two sides answer packet for packet and had seen the same prober packets, and for data and FIN only when both left some time after the last of them.
- **Tests**: `tests/captured.rs` replays every recorded probe into the stack without a network and requires the kernel's answers, except the conversations its `EXPECTED` table names with their reason. The replayed application writes when the observed one did (at once where the command came with a closed window, which hides that time), and the prober's timestamp echoes are translated to the stack's. Flow labels are compared by which packets of a conversation share one. It also requires the same flights around an ECE, about as many PSH marks and pure ACKs as the kernel sent, that each rule of the end of a connection and of repeated segments is needed (with it off, its conversation replays differently), and that the persona is what the compiler makes of the observation. `tests/edges.rs` and `tests/linux_rules.rs` send built packets for each behaviour in the tables above; `tests/observe.rs` damages observations and packets.

## Verified, and not verified

**Against the Linux kernel** (`cargo test --test linux_stack`; kernel 7.2.15, x86_64). The test builds `examples/linux_lab` statically and runs it in one throwaway `alpine:3` container with its own network namespace and a TUN device; it skips without Docker, the image, `/dev/net/tun`, a static C library or a kernel with IPv6. `RSH_NETLAB_ONLY=<name>` runs some scenarios only.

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

Differences seen and left, against the 6.18 capture (each is a conversation of `tests/captured.rs`'s `EXPECTED` table):

- PSH inside a long write: the kernel's positions change from one run of the same scenario to the next. The stack marks every `push_every_segments`th full segment (5, the mean of the long writes) and the end of the data; in first flights and in writes into a small window the kernel was often seen to mark every second one.
- The kernel cuts some short segments inside long writes (at the end of a small window) and, after a path MTU report, resegments each buffered pair or triple of segments on its own; both vary with how the data was buffered.
- The window of pure ACKs can be a unit or a few lower while the application has not read yet, and with nothing read it shrinks faster than the bytes held (memory accounting by receive buffer).
- After an ECE, CUBIC grows by less than a segment a round trip and the stack by a whole one: the fourth flight after it has 17 segments against 16.
- In a SYN-cookie connection without window scaling and a jumbo MSS (8940), the kernel's window returns to the 62580 it offered; the stack keeps the edge it had, 7 bytes lower.
- IPv4 options are judged as the kernel judges them but not repeated in the answer (`ipopt4/more-*`).
- In the answer of an application that writes and closes (`close*/answer-*`, `close4/head-body`, `close4/window-exact`, `quiet4/w3000` and others), PSH sits on other segments, as inside any long write.
- A reopened window: the replay's round trip is shorter than the guest's, so in `window/reopen-128` the stack probes the closed window once more than the kernel did.
- The emulated guest's own delays show in the reference. In `zerowin*/closed-partial` and `ecn4/retransmit` the kernel's tail loss probe and separate acknowledgment are missing where two other captures of the same conversation have them, as the stack does; in `ecn6/retransmit` its retransmission timeout holds a round trip measured inside the guest, which the prober cannot see (300 to 410 ms in three captures, 268 ms for the stack).

The earlier differences with Linux 7.2 about a 13-byte first IPv4 fragment, a quote of the next byte, path MTU renewal and a first IPv6 fragment too short for UDP are options of the persona now (`trim_unaligned`, `quote_next_byte`, `renew_after_half`, `header_chain_errors`).

**Not verified:**

- The illustrative fixtures under `tests/fixtures/` are written from memory; their headers say so, and Nmap found no exact OS match for them. Only `profiles/tcpip/linux-6.18` is captured, and only from a virtual Ethernet link under emulation: timers are those of an emulated guest, and offload behaviour is that of `veth`. The window scale a kernel offers follows its memory (the guest has 8 GB): a decoy that should look like a smaller machine needs a smaller `tcp.syn_ack.window_scale`.
- Fields `provenance.json` marks `assumed` (the delayed-ACK timer, reassembly order, SACK recovery, the SYN cookie's counter and MSS table, the bucket scope of ICMP rate limits and others) are not shown by the observation.
- Packet too big and fragmentation needed are tested with built messages only, not behind a real router.
- NewReno is compared with the kernel for one partial acknowledgment without SACK (`zerowin*/nosack-*`); the rest of RFC 6582 is tested by hand-written acknowledgments.
- Congestion control is measured for the first flights and one ECE only; under loss on a long path it is RFC-shaped.
- The hop-distance correction of `T` is never exercised beyond one hop.
- Nothing was run on aarch64 in this round.

## Spike S3: what remains for a provable match

Done for Linux 6.18 (above): capture, compile, serve and compare. For another system (a Windows or BSD reference): run `examples/tcpip_lab`'s prober against it, compile, and check as above; `scripts/tcpip-observe.sh` covers Linux only.

## Known gaps

- One captured persona (Linux 6.18); no Windows or BSD persona.
- A SYN-ACK advertises the persona's MSS whatever `ip.mtu` says (a learned path MTU lowers it under `advertise_learned`): keep them consistent.
- Congestion control is Reno-shaped: after a reduction Linux's CUBIC departs from the stack's growth within a few round trips (the fourth flight after an ECE: 17 segments against 16). No RACK and no F-RTO: loss is detected by duplicate acknowledgments and SACK counts, and a spurious timeout is not undone.
- A retransmission timeout that backed off stays backed off until a new segment has been timed (Karn); Linux, with timestamps, takes a sample from the next acknowledgment.
- The echoed TCP timestamp moves where Linux's does not: after a bare ACK for data not sent yet, and after new data in TIME-WAIT.
- IPv4 options of a datagram are never repeated in the reply to it.
- Linux also draws a new IPv6 flow label when it sees the same data again or the peer's label change; the stack only on its own timeouts and repeated SYN-ACKs.
- A ping to the all-nodes address `ff02::1` is not answered (Linux answers it).
- After requests of more than about 1000 bytes the kernel announces another window than the stack (after one of 1300 bytes: 67 units against 63). Not modelled: how the receive buffer is charged for what arrives.
- On a connection that has grown its congestion window and then only trades small messages, the next long answer started with 29 to 30 segments from the kernel and 64 from the stack. Not modelled: the kernel reducing a window its application does not fill.
- A SYN cookie's timestamp carries the options of the SYN in the low bits of the value sent; Linux encodes them before adding its per-connection offset. Both are invisible without the key.
- ICMPv6 destination-unreachable codes are mapped from the surface's ICMPv4 filter code.
- SYN cookies: no SYN-ACK retransmission (inherent), and the client SYN of a cookie handshake is kept only in a bounded cache (`max_cookie_syns`).
- `set_persona` applies to new connections and stateless replies; connections in progress keep their persona. Listeners are not opened or closed by `set_surface`: the application listens on newly opened ports.
- The observer is called synchronously in the driver task, so it must be quick.
- A write before the handshake completes returns `ConnError::NotConnected` (non-blocking-socket semantics). The bridge's `connect` waits for the handshake.
