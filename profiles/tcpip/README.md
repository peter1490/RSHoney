# Captured TCP/IP personas

Stack personas (`rsh-netstack` `NetPersona`) compiled from what a real system did on the wire.
They answer for a decoy address through `rsh-farm`'s tunnel front end: name the file as a
`netstack` descriptor (`catalog.descriptors.netstack.<name>`, or copy it to
`<catalog.descriptors_dir>/netstack/<name>.yaml`) and select it with
`frontend.tunnel.stack_personas`.

```yaml
catalog:
  descriptors:
    netstack:
      linux-6.18: profiles/tcpip/linux-6.18/persona.yaml
```

## `linux-6.18/`

| file | what |
|---|---|
| `persona.yaml` | the compiled persona; `provenance: captured`, ISNs `hashed_clock` (RFC 6528) |
| `observation.json` | the observation it was compiled from: every packet of 625 conversations, the kernel settings read, and the lines nmap 7.95 `-O` and p0f 3.09b printed |
| `provenance.json` | for every persona field, the conversation or kernel setting it comes from; fields that neither shows are marked `assumed` |
| `source.yaml` | the reference system, the date and the commands |
| `check.json` | the persona served on a TUN device and observed the same way, compared with `observation.json` |

**Reference.** Debian `linux-image-6.18.15+deb13-cloud-amd64` (trixie-backports), booted in a
QEMU guest built by `crates/rsh-netstack/scripts/vm.Dockerfile` from a pinned
`debian:trixie-slim` image (digest in `source.yaml`); two network namespaces joined by a veth
pair, IPv4 and IPv6. Emulated (TCG), so timer values are those of an emulated guest. The guest
has 2 virtual CPUs and 8192 MB of memory: the window scale a kernel offers (10 here) follows its
receive-buffer limits, which it derives from its memory, so a decoy that should look like a
smaller machine needs a smaller `tcp.syn_ack.window_scale`.

The observation is made of three runs of the same image and kernel (`source.yaml` says when):
399 conversations from the first; from a second one the 124 added since with `fin4/peer-first`
and `fin6/peer-first`, whose scenario changed; from a third the 102 of
`examples/tcpip_lab/more.rs` (IPv6 flow labels and defaults, ECN bits on probes and fragments,
empty fragments, IPv4 options, idle restart, reopened windows, resets and FINs, SYN cookies over
several MSS values). The host was busy during the later runs, which shows in some of their
timings. Retaking it (below) records all of them in one run, and the values and differences
listed here would have to be read again.

**Retake** (from `crates/rsh-netstack`; needs Docker and a Rust toolchain):

```sh
P=../../profiles/tcpip/linux-6.18
sh scripts/tcpip-observe.sh --vm $P/observation.json
cargo run --example tcpip_lab -- compile --observation $P/observation.json --out $P --name linux-6.18
sh scripts/tcpip-check.sh $P/persona.yaml $P/observation.json $P/check.json
cargo test --test captured
```

## Check result

625 conversations: **568 identical**, 57 differ (`check.json`; the counts move by a few from run
to run). Nmap `-O` over IPv4 prints the same lines for the kernel and the persona (`Linux 4.15 -
5.19`); over IPv6 it only guesses, `4.X|3.X (88%)` for the kernel and `3.X|4.X (87%)` for the
persona. p0f prints the same signatures; in this run it also read a clock of 1050 Hz from one of
the persona's connections, a rate it measures from packet arrival times.

| conversations | difference | why |
|---|---|---|
| `ndp/dad`, `ndp/solicit` | the neighbour advertisement has no link-layer address option | a TUN device has no link layer; set `ipv6.neighbor.link_address` for a deployment on Ethernet (`tests/captured.rs` does, and then they are identical) |
| `ecn4/echo`, `ecn6/echo` | the fourth flight after an ECE has 17 segments against 16 | the kernel's CUBIC grows by less than a segment a round trip after a reduction, the stack by a whole one |
| `ipopt4/more-ts-overflow14`, `more-ts-full-*`, `more-ts-room-flag5`, `more-cipso-*` | the answer does not repeat the IP options | not implemented; which options are refused, and at which byte, is the same (`tests/captured.rs`) |
| `rto4/fin` | one more retransmission of the FIN inside the observed time | in that run the stack's timeout started at 222 ms against the kernel's 244 ms |
| `rate6/unreach-flood` | 19 of 150 datagrams answered against 16 | the flood took 1.4 s to send in that run against 0.9 s, and the allowance refills with time |
| 6 conversations: `rto4/data`, `isn4/ports`, `isn6/ports`, `ecn4/retransmit`, `ecn6/retransmit`, `cookie4/data-nomss` | times between packets | an emulated guest on a busy host: timeouts follow a round trip it measured unevenly |
| 22 conversations: `data4/*`, `data6/push-large`, `cookie4/connect`, `cookie4/data-ts`, `cookie6/connect`, `idle4/*`, `idle6/*`, `rto4/data-nots`, `window/zero`, `zerowin*/closed`, `zerowin4/nosack-*` | PSH on other segments of a long write | the kernel's positions change between runs of the same scenario |
| `data4/push-blocks`, `push-smallwin`, `push-win14600`, `push-writes-20000`, `pmtu4/tcp`, `pmtu4/tcp-below-floor`, `pmtu6/tcp` | the same bytes cut into segments elsewhere | the kernel cuts a short segment at the end of a small window and resegments each buffered pair or triple on its own after a path MTU report; what is queued at a given moment differs between runs |
| `zerowin4/closed-partial`, `zerowin6/closed-partial` | a tail loss probe the kernel did not send | two other captures of the conversation have it where the stack sends it |
| `cookie6/data-mss8940`, `data-mss9000` | the window is 7 bytes lower | without window scaling and with a jumbo MSS the kernel returns to the window it offered; the stack keeps the edge it had |
| `ack/full`, `ack/pairs`, `window/fill` | the window of pure ACKs is a few units apart | the kernel's window dips while its application has not read yet, and with nothing read it charges whole receive buffers (driver-dependent) |
| `challenge4/data-old`, `fin4/then-data` | one pure ACK more from the kernel | its application answered or closed after the ACK had left |
| `window/reopen-128` | one probe of the closed window more from the stack | its timeout was shorter than the guest's, and the window reopened later than it |

The explanations of the PSH, segmentation, timing, count and window rows are inferences from the
packets, not read in the kernel.

## A second kernel

The first 399 conversations (the others were not run there) were observed between two
containers on a host with Linux 6.18.44 (a Firecracker guest kernel; IPv4 only, one of the four
persona variants) and compared with the 6.18.15 capture: of the 233 conversations it could take,
209 are identical and 20 differ in ACK pacing, PSH or segmentation. Four differ otherwise:

| conversation | 6.18.15 capture (the persona) | 6.18.44 containers |
|---|---|---|
| `syn4/badlen` (a SYN with an option of length 0) | no reply | SYN-ACK with the MSS option only |
| `synrcv/rst-inwindow` (an in-window reset during the handshake) | the half-open connection is gone: later data is answered with a reset | it survives: a challenge ACK, then the later data is served |
| `frag4/timeout-first` | time exceeded after the timeout | nothing arrives (a host bridge sits between the containers) |
| `rto4/fin` | | one more retransmission of the FIN inside the observed time |

The causes were not determined. Nmap has no exact match for that kernel (`SEQ` reports
`TS=21` instead of `TS=A`). The persona is therefore one of this kernel build, not of every
6.18.

## Not verified

- The persona is captured from one kernel build on a virtual Ethernet link; checksum and
  segmentation offload, and timer precision, differ on real hardware.
- Congestion control is measured for the first flights and one ECE only.
- The 16 of 187 fields `provenance.json` marks `assumed`, among them the delayed-ACK timer,
  reassembly order, SACK recovery, the SYN cookie scheme and the bucket scope of ICMP rate
  limits.
- The check serves the persona on a TUN device in the guest, not through `rsh-farm`'s tunnel
  front end.
