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
| `observation.json` | the observation it was compiled from: every packet of 399 conversations, the kernel settings read, and the lines nmap 7.95 `-O` and p0f 3.09b printed |
| `provenance.json` | for every persona field, the conversation or kernel setting it comes from; fields that neither shows are marked `assumed` |
| `source.yaml` | the reference system, the date and the commands |
| `check.json` | the persona served on a TUN device and observed the same way, compared with `observation.json` |

**Reference.** Debian `linux-image-6.18.15+deb13-cloud-amd64` (trixie-backports), booted in a
QEMU guest built by `crates/rsh-netstack/scripts/vm.Dockerfile` from a pinned
`debian:trixie-slim` image (digest in `source.yaml`); two network namespaces joined by a veth
pair, IPv4 and IPv6. Emulated (TCG), so timer values are those of an emulated guest.

**Retake** (from `crates/rsh-netstack`; needs Docker and a Rust toolchain):

```sh
P=../../profiles/tcpip/linux-6.18
sh scripts/tcpip-observe.sh --vm $P/observation.json
cargo run --example tcpip_lab -- compile --observation $P/observation.json --out $P --name linux-6.18
sh scripts/tcpip-check.sh $P/persona.yaml $P/observation.json $P/check.json
cargo test --test captured
```

## Check result

399 conversations: **368 identical**, 31 differ (`check.json`; an earlier run gave 370 and 29,
so some of the PSH, segmentation and timing entries come and go). Nmap `-O` over IPv4 prints the
same lines for the kernel and the persona (`Linux 4.15 - 5.19`). Over IPv6 its guess is
`Linux 3.X|4.X (89%)` for the persona and `4.X|3.X (88%)` for the kernel, and p0f, which names
neither, measured a 980 Hz timestamp clock beside the kernel's 1000 Hz (the earlier run had
neither difference).

| conversations | difference | why |
|---|---|---|
| `ndp/dad`, `ndp/solicit` | the neighbour advertisement has no link-layer address option | a TUN device has no link layer; set `ipv6.neighbor.link_address` for a deployment on Ethernet (`tests/captured.rs` does, and then they are identical) |
| `rto4/fin` | one more retransmission of the FIN inside the observed 30 s | both double a timeout taken from the measured round trip, which the emulated guest makes uneven; the eighth copy falls just before or just after the end |
| `rto4/data`, `window/grow`, `isn4/ports`, `isn6/ports` | times between packets | same: an emulated guest |
| `data4/*`, `data6/push-large`, `cookie4/connect`, `cookie6/connect`, `rto4/data-nots` (13) | PSH on other segments of a long write | the kernel's positions change between runs of the same scenario |
| `data4/push-blocks`, `data4/push-smallwin`, `data4/push-win14600`, `pmtu4/tcp`, `pmtu6/tcp` | the same bytes cut into segments elsewhere, or PSH with them | the kernel cuts a short segment at the end of a small window, and resegments each buffered pair or triple on its own after a path MTU report; both vary with how the data was buffered |
| `ack/full`, `ack/pairs`, `window/fill`, `window/zero` | the window of pure ACKs is a few units apart | the kernel's window dips while its application has not read yet, and with nothing read it charges whole receive buffers (driver-dependent) |
| `challenge4/data-old`, `fin4/then-data` | one pure ACK more from the kernel | its application answered or closed after the ACK had left |

The explanations of the PSH, segmentation and window rows are inferences from the packets,
not read in the kernel.

## A second kernel

The same observation was run between two containers on a host with Linux 6.18.44 (a
Firecracker guest kernel; IPv4 only, one of the four persona variants) and compared with the
6.18.15 capture: of the 233 conversations it could take, 209 are identical and 20 differ in ACK
pacing, PSH or segmentation. Four differ otherwise:

| conversation | 6.18.15 capture (the persona) | 6.18.44 containers |
|---|---|---|
| `syn4/badlen` (a SYN with an option of length 0) | no reply | SYN-ACK with the MSS option only |
| `synrcv/rst-inwindow` | the half-open connection survives | it is gone: later data is answered with a reset |
| `frag4/timeout-first` | time exceeded after the timeout | nothing arrives (a host bridge sits between the containers) |
| `rto4/fin` | | one more retransmission of the FIN inside the observed time |

The causes were not determined. Nmap has no exact match for that kernel (`SEQ` reports
`TS=21` instead of `TS=A`). The persona is therefore one of this kernel build, not of every
6.18.

## Not verified

- The persona is captured from one kernel build on a virtual Ethernet link; checksum and
  segmentation offload, and timer precision, differ on real hardware.
- The 22 of 154 fields `provenance.json` marks `assumed`, among them the delayed-ACK timer,
  reassembly order, SACK recovery, the SYN cookie scheme and the bucket scope of ICMP rate
  limits.
- The check serves the persona on a TUN device in the guest, not through `rsh-farm`'s tunnel
  front end.
