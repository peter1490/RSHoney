# 02 — Architecture

## 1. Overview

The platform is split into seven parts with deliberately narrow connections between them.

```mermaid
flowchart LR
  ATT["Attackers and scanners"]

  subgraph EDGE["Edge sensors"]
    S["Sensor<br/>owns decoy IPs<br/>layer-3 tunnel only"]
  end

  subgraph FARM["Honeyfarm (data plane)"]
    NS["Netstack persona<br/>TCP/IP"]
    TLS["TLS persona"]
    PE["Protocol engines<br/>HTTP, SMTP, SSH, RDP, SMB, IKE"]
    RT["Profile runtime<br/>(Replica)"]
    TR["Twin relay"]
    REC["Recorder"]
  end

  subgraph TWINS["Twin farm"]
    VM["Disposable VMs<br/>real software or dressed twins"]
    FI["Fake internet<br/>and fetch proxy"]
  end

  subgraph DATA["Data platform"]
    BUS["Event bus"]
    WK["Enrichment and<br/>analytics workers"]
    CH[("Events store")]
    PG[("State store")]
    OBJ[("Object store")]
  end

  subgraph CTRL["Control plane"]
    API["API and orchestrator"]
    REG["Profile registry"]
  end

  subgraph LAB["Golden Lab (isolated)"]
    REF["Reference systems"]
    RIG["Capture rig, compiler, differ"]
  end

  UI["Admin console"]
  EXT["SIEM, CTI, EDR,<br/>firewall feeds, ticketing"]

  ATT --> S
  S -- "raw packets" --> NS
  NS --> TLS --> PE --> RT
  RT -- "miss" --> TR --> VM
  VM --> FI
  PE --> REC
  REC --> BUS
  BUS --> WK --> CH
  WK --> PG
  REC --> OBJ
  API --> PG
  REG -- "signed profiles" --> RT
  RIG --> REG
  REF --> RIG
  BUS -- "replay requests" --> RIG
  UI --> API
  API --> CH
  WK --> EXT
```

| Part | Role | Trust |
|---|---|---|
| **Edge sensors** | Own the public or internal addresses of decoys. Forward packets unmodified through a tunnel. Hold no profile and no data. | Untrusted, disposable |
| **Honeyfarm** | Terminates TCP and TLS as the persona, speaks each protocol, serves Replica responses, records everything. | Processes hostile input; holds no long-lived secrets |
| **Twin farm** | Runs real software and dressed twins in disposable VMs behind a fake internet. | Assumed compromised |
| **Data platform** | Event bus, enrichment, storage. | Trusted; receives data one way |
| **Control plane** | API, orchestration, profile registry. | Trusted |
| **Golden Lab** | Reference installations, capture rig, profile compiler, differ. | Isolated; no internet |
| **Admin console** | The security team's interface. | Trusted; behind single sign-on |

## 2. Components

### 2.1 Edge sensor (`rsh-edge`)

A sensor does one thing: it receives every packet addressed to its decoy IPs and sends it, unmodified, through a WireGuard tunnel to the farm. Replies come back through the same tunnel and leave from the decoy IP.

The tunnel is at layer 3 on purpose. If the sensor accepted TCP connections and proxied them, the attacker would see the sensor's own TCP/IP stack and a TCP handshake much faster than the application's first byte. Both are fingerprints. With a layer-3 tunnel the farm performs the handshake, so the stack fingerprint is the persona's and the round-trip time is consistent from SYN to last byte.

A sensor is a small virtual machine or a container with a network capability. Losing one loses nothing but reachability.

### 2.2 Netstack persona (`rsh-netstack`)

A userspace TCP/IP stack whose observable behaviour is data-driven: initial TTL, window sizes, TCP option order, initial sequence number generation, IP identifier behaviour, timestamps, replies to the unusual probes used for operating-system detection, behaviour of closed ports. Each operating-system family (Windows Server, FortiOS, PAN-OS, FreeBSD-based appliances, common Linux distributions) gets a descriptor learned from the reference systems.

This is the last layer to be built (phase 6). Until then the farm uses the host kernel with tuned parameters and packet-filter rules, which covers the common cases.

### 2.3 TLS persona (`rsh-tls`)

A TLS server whose handshake is data-driven: supported versions, cipher preference order, extension set and order, session resumption behaviour, alerts sent on bad input, ALPN, plus a certificate factory that issues certificates matching the product's defaults (a FortiGate factory certificate does not look like an IIS self-signed one). The target is equality with the reference on active and passive server fingerprints.

Whether this is built on a patched existing library or on a purpose-built handshake layer is decided by a technical spike in phase 0. See [08 §3](08-roadmap.md#3-technical-spikes).

### 2.4 Protocol engines

One engine per protocol, each with control over the exact bytes sent.

| Engine | Notes |
|---|---|
| HTTP/1.x (`rsh-http`) | A purpose-built codec. General-purpose HTTP libraries normalise header order, casing and framing, and reject malformed input uniformly. Real servers differ precisely on those points. |
| HTTP/2 | Server settings, frame ordering and error behaviour per product |
| NTLM / Negotiate | Challenge generation with persona-consistent target information; used by HTTP, SMTP, RDP, SMB |
| SMTP, IMAP, POP3 | Banners, capability lists, authentication mechanisms, error codes |
| SSH | Version string, key-exchange proposal, host keys, authentication behaviour; attaches to a CLI emulator or a twin |
| RDP | Negotiation, TLS and network-level authentication up to credential capture; full sessions go to a twin |
| SMB | Dialect negotiation, session setup, share listing; file access through the per-actor filesystem |
| IKE / IPsec | Vendor identifiers, proposals, retransmission timing |
| SNMP, DNS, LDAP, FTP, Telnet, database protocols | Added with the catalog waves that need them |

### 2.5 Profile runtime (`rsh-profile`, `rsh-script`)

Executes profiles. A profile contains routes (matcher and response template), state machines for multi-step flows, generators for variable fields, vuln packs, and small handlers for logic that templates cannot express. Handlers are WebAssembly modules run in a sandbox with no ambient access: they receive the request and the persona fact sheet and return a response.

### 2.6 Twin relay and twin farm (`rsh-twin`)

Keeps a pool of warm VMs restored from snapshots. On a qualified miss, or when a session crosses from protocol emulation into code execution, the relay pins the session to a VM, forwards traffic, and records at the boundary. When the session ends or times out, the VM is destroyed and replaced from the snapshot.

- Linux twins run on Firecracker micro-VMs, which restore from a memory snapshot fast enough to do it per session.
- Windows twins (IIS, Exchange with its domain controller) and vendor images run on QEMU/KVM with memory snapshots.
- All twin egress goes to the *fake internet*: a DNS sinkhole, catch-all HTTP, SMTP and other listeners, and a *fetch proxy* that can retrieve a second-stage payload from the real internet on the twin's behalf, store it as an artifact, and hand it over, under policy.

Twins are scarce. A *qualification policy* decides which sessions get one, so that a scanner cannot exhaust the pool. Default: sessions that reach an exploit's trigger stage, authenticate with a honey credential, or come from a watched actor.

### 2.7 Recorder (`rsh-recorder`)

Writes full packet capture per session to the object store, emits decoded transaction events to the bus, stores request and response bodies by hash, and logs TLS session keys so that captures can be decrypted later. Every stored object is hashed at capture time.

### 2.8 Data platform

- **Event bus** — carries events from the farm to workers; buffers when storage is down.
- **Workers** (`rsh-workers`) — normalise, enrich, sessionise, attribute, cluster, score, raise alerts, publish outputs. See [06](06-data-pipeline-and-intelligence.md).
- **Stores** — a column store for events, a relational store for configuration and case state, an object store for captures, bodies and samples.

### 2.9 Control plane (`rsh-api`)

The API behind the console and all automation. Holds the desired state of the fleet. Farm nodes and sensors pull their configuration and signed profiles; the control plane never opens a connection towards them.

### 2.10 Golden Lab (`rsh-lab`)

Reference installations, the capture rig, the profile compiler and the differ. Described in [03](03-fidelity-engine.md).

## 3. Request lifecycle

```mermaid
sequenceDiagram
  participant A as Attacker
  participant E as Edge sensor
  participant F as Farm engine
  participant R as Replica
  participant T as Twin
  participant B as Event bus

  A->>E: Packet to decoy IP
  E->>F: Same packet through layer-3 tunnel
  F->>F: TCP and TLS handshake as the persona
  F->>R: Parsed request with session and actor state
  alt Exact route in the profile
    R-->>F: Response from corpus or template
  else Miss, session qualified, twin available
    F->>T: Relay request
    T-->>F: Response from the real software
    F->>B: Learn event (request and response pair)
  else Miss, no twin
    R-->>F: Class-rule response, flagged degraded
    F->>B: Lab replay request
  end
  F-->>A: Response bytes, timed to the reference distribution
  F->>B: Transaction event and capture references
```

## 4. Deployment topologies

| Topology | Edge | Use case | Notes |
|---|---|---|---|
| **T1 External, unattributed** | Small VMs at several hosting providers and regions | UC1 | Diversity of networks and regions matters more than capacity. Provider acceptable-use policies checked first. |
| **T2 External, branded** | Spare public addresses of the organisation, or addresses with names resembling it | UC2 | Decision D3: these will be visible to rating vendors and attack-surface tools. Kept on a separate sensor group and tagged in our own tools. |
| **T3 Internal** | A sensor VM per site or network segment with several addresses, optionally claiming unused addresses | UC3 | Personas registered in DNS and the directory as needed. Coordinated with the network team. The tunnel to the farm is the only flow, initiated by the sensor. |
| **T4 Cloud-native** | Honey resources in cloud accounts: storage buckets, access keys, exposed services | UC3, UC4 | Later wave |

The farm, the twin farm and the data platform run in one location for the first version, in a provider account with no link to corporate infrastructure.

## 5. Technology choices

| Concern | Choice | Reason |
|---|---|---|
| Data plane (edge, farm, engines, recorder) | **Rust**, asynchronous runtime | Exact control of wire output; memory safety in parsers of hostile input; predictable latency |
| Profile handlers | **WebAssembly** | Sandboxed, deterministic, hot-reloadable, language-neutral |
| Twins | **Firecracker** (Linux), **QEMU/KVM** (Windows, vendor images) | Fast snapshot restore for Linux; Windows needs a full virtual machine monitor |
| Tunnels | **WireGuard** | Simple, fast, key-based |
| Event bus | **NATS JetStream** | Light to operate, persistent streams, built-in key-value store for session and actor state |
| Events store | **ClickHouse** | Fast aggregation and search on billions of rows at low cost |
| State store | **PostgreSQL** | Configuration, fleet state, cases, audit |
| Object store | **S3-compatible** | Captures, bodies, samples, profile artifacts |
| Control API | **Rust** (same workspace), OpenAPI | One language for shared types and the event schema |
| Console | **TypeScript and React** | Mature component and visualisation ecosystem |
| Analytics and malware tooling | Rust on the hot path, **Python** for clustering and analysis tools | Reuse of existing analysis libraries |
| Traffic labelling | **Suricata** with public rule sets, on a mirror of decoy traffic | Free attribution of known exploits |
| Malware sandbox | **CAPE** or equivalent | Automated dynamic analysis |
| Infrastructure | **OpenTofu** and **Ansible**; Kubernetes for the control and data platforms; plain services for edge and farm, which need raw network access | |
| Observability | OpenTelemetry, Prometheus, Grafana | |

**Build or reuse.** Existing honeypots are reused as comparison points and as sources of ideas, not as components: their fingerprints are known, and R1 needs control of every byte. The rest of the stack is deliberately standard.

## 6. Repository layout

```
RSHoney/
├── Cargo.toml              workspace
├── crates/
│   ├── rsh-core/           shared types, event schema, configuration
│   ├── rsh-netstack/       TCP/IP persona
│   ├── rsh-tls/            TLS persona and certificate factory
│   ├── rsh-http/           HTTP/1.x codec, HTTP/2 persona
│   ├── rsh-proto-*/        one crate per other protocol
│   ├── rsh-profile/        profile format, compiler, runtime
│   ├── rsh-script/         WebAssembly host for handlers
│   ├── rsh-twin/           twin relay and VM pool
│   ├── rsh-recorder/       packet and transaction capture
│   ├── rsh-farm/           data-plane binary
│   ├── rsh-edge/           sensor binary
│   ├── rsh-api/            control-plane API
│   ├── rsh-workers/        enrichment, attribution, alerting
│   ├── rsh-lab/            capture rig, differ, fidelity scoring
│   └── rsh-cli/            command line
├── console/                admin web interface
├── profiles/               profile sources (private: contains vendor material)
├── personas/               persona and world definitions
├── lab/                    reference system definitions, corpora
├── deploy/                 infrastructure as code
└── docs/                   this plan
```

`profiles/` and `lab/` hold captured vendor pages and assets. If the code is ever shared outside the organisation, they live in a separate private repository.

## 7. Profile bundle (illustrative)

The format is settled in phase 1. This shows the intent.

```yaml
profile: microsoft-iis
product_version: "10.0"
platform_build: "windows-server-2019"
source:
  reference: lab/ref/win2019-iis10
  captured: 2026-12-01
  corpus: [http-core@12, iis@7]

netstack_persona: windows-server-2019
surfaces:
  - { proto: http,  ports: [80] }
  - { proto: https, ports: [443], tls_persona: schannel-win2019-default }

http:
  server_header: "Microsoft-IIS/10.0"
  header_order: learned            # per response class, from captures
  front_end_errors: httpsys        # errors emitted before the request reaches IIS

variables:                         # normalisation registry for this profile
  date:           { generator: http-date }
  etag:           { generator: iis-etag, from: persona.file.mtime }
  aspnet_session: { generator: aspnet-session-id }

routes:      routes/*.yaml         # compiled matcher -> response template
flows:       flows/*.yaml          # state machines (login, multi-step APIs)
handlers:    handlers/*.wasm
vuln_packs:  [iis-shortname-enum, cve-2015-1635]

fidelity_gate: { tool_parity: 1.0, byte_parity: 1.0, detector_hits: 0 }
```

A persona is a separate document: host name, domain, addresses, certificates, users, content, install date, patch level, uptime. The runtime combines the two.

## 8. State, scale and failure behaviour

- **Session state** lives in the farm node handling the connection.
- **Actor state** (what this attacker uploaded, created or was told) lives in a replicated key-value store, keyed by actor cluster, with an expiry. Default is a private overlay per actor. A shared mode, where attackers see each other's leftovers as on a real compromised server, is available per decoy for studying webshell hijacking.
- **Scale-out** is by adding farm nodes. Sensors spread flows by source address so that a source always reaches the same node.
- **Failure of the control plane** changes nothing for running decoys.
- **Failure of the data platform** makes the farm buffer events on disk.
- **Failure of the recorder or of containment** stops twin sessions (fail closed). Replica traffic continues.

## 9. Configuration and secrets

- Desired state is declarative and versioned. The console and the API write it; nodes converge on it.
- Profiles and binaries are signed; nodes verify before loading.
- Sensors hold a tunnel key and nothing else. Farm nodes hold a write-only credential for the bus.
- Honeytoken secrets are generated per decoy and stored in the control plane so that any later use can be traced to where the token was planted.
