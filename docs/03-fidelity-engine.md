# 03 — Fidelity engine

How rule R1 is met: a decoy's responses are exact to the real system.

## 1. Principle

**Emulate from evidence.** No response is written from memory, documentation or guesswork. Every byte a decoy sends either was captured from the real product at a pinned build, was derived from such captures by a rule that has been tested against the real product, or comes from the real product itself at that moment.

The corollary is that fidelity is an engineering pipeline with a lab at its centre, and most of the effort of the project goes there rather than into the honeypot code proper.

## 2. What an attacker can observe

Ten layers. A decoy is only as convincing as its weakest one, but the layers are not equally used by attackers, so they are not built in numeric order (see [08](08-roadmap.md)).

| | Layer | What is visible | How honeypots get caught | How RSHoney matches it | Verified with |
|---|---|---|---|---|---|
| L1 | Port surface | Open, closed and filtered ports; reset or silence; ICMP replies | A set of open ports no real product has | The persona declares the exact surface, including closed-port behaviour | Port-scan comparison |
| L2 | TCP/IP stack | TTL, window, option order, sequence numbers, timestamps | Operating-system detection says "Linux" under a "Windows" banner | Netstack persona per operating-system family | Active and passive OS detection |
| L3 | TLS | Versions, cipher preference, extension order, alerts, resumption, certificate | Server fingerprint of a generic library; implausible certificate | TLS persona and certificate factory | Active and passive TLS server fingerprints, certificate comparison |
| L4 | Protocol grammar | Status lines, header order and casing, framing, behaviour on malformed input, SSH proposals, SMTP capabilities, IKE vendor identifiers and retransmission timing | Service-detection probes; malformed requests that every generic server answers the same way | Engines with raw-byte control; front-end and kernel error behaviour modelled separately | Service detection, protocol scanners, malformed corpus |
| L5 | Content | Pages, static assets, icons, error pages, version strings | Icon and asset hashes; version inference from entity tags and modification dates | Assets served byte-identical from the captured corpus | Hash comparison, web technology identifiers |
| L6 | State and logic | Login flows, cookies, tokens, redirects, lockouts, multi-step APIs | Cookies with the wrong format or entropy; every password accepted; no lockout | State machines; generators that reproduce format and randomness | Flow replays |
| L7 | Vulnerability behaviour | The answer to a scanner's check and to each stage of an exploit | "Not vulnerable" on a version that should be; vulnerable to everything at once | Vuln packs built by running the exploit against the reference build | Verdict parity with scanners and public proofs of concept |
| L8 | Post-exploitation world | Shell, filesystem, processes, network | Empty or fake system behind the shell | Twin or dressed twin: real execution | Internal red-team review |
| L9 | Time and consistency | Uptime, clock, patch level, the same identity on every protocol | Uptime of 400 days with last month's patch; different host names on HTTP and SMB | One persona fact sheet feeds all engines; consistency checker | Automated cross-protocol check |
| L10 | Context | Network, reverse DNS, neighbours, history in search engines, latency | A corporate mail server alone on a cheap hosting range; handshake faster than the application | Hosting and DNS strategy; layer-3 tunnel | Open-source review |

## 3. Three sources of response

| | Replica | Twin | Dressed twin |
|---|---|---|---|
| What it is | Emulation compiled from captures | The real software in a disposable VM | A contained Linux or BSD VM dressed as an appliance's operating system |
| Exactness | Exact on the tested corpus; rule-derived beyond it | Exact by construction | Real execution, approximate environment |
| Cost per session | Negligible | High (memory, licences, revert time) | Medium |
| Used for | Nearly all traffic: scans, checks, first exploit stages | Misses on qualified sessions; anything after code execution, for products we can run | Post-exploitation on closed appliances |
| Risk | Low | Real code execution by an attacker; needs containment | Same as Twin |

**Which products get which source.**

| Product type | Protocol-level responses | After code execution |
|---|---|---|
| Open-source stacks (WordPress, Apache, nginx, PHP, OpenSSH…) | Replica as a cache in front of a live Twin | Live Twin |
| Microsoft server software (IIS, Exchange, SharePoint) | Replica; live Windows Twin for qualified sessions | Windows Twin |
| Closed appliances (firewalls, VPN gateways, load balancers) | Replica compiled from lab appliances | Dressed twin |

The appliance row reflects decision D4. Running a deliberately vulnerable vendor image on the internet raises licence and safety questions, so appliances stay in the lab as capture-only oracles unless Legal clears a specific product.

## 4. Golden Lab

### 4.1 Reference inventory

For each profile, real installations at pinned builds, installed from vendor media: a default configuration, a typical enterprise configuration, and, where a vuln pack needs it, the affected and the fixed build. Each is a set of snapshots. Appliances are vendor virtual images under licence, or owned hardware.

The lab has no internet access. DNS, time, directory and certificate services are simulated inside it.

### 4.2 Capture rig

Runs a corpus of probes against a reference system from controlled clients and records packets at both ends, TLS keys, and server-side logs.

### 4.3 Variability analysis

The step that makes "byte-identical" achievable. Every probe is captured several times under controlled changes:

| Change between captures | Bytes that differ are… | Become… |
|---|---|---|
| Nothing (immediate repeat) | Random or counter-based | A generator reproducing format, length, alphabet and randomness |
| Time (hours later, after reboot) | Time-derived | A clock, uptime or date generator |
| Persona (second installation with different host name, domain, certificate, content) | Identity-derived | A binding to a persona fact |
| Client (different source address, different client hello) | Client-derived | A reflection rule |
| Prior requests (same session, different history) | State-derived | A state-machine transition |

Bytes that never differ are literals. Bytes that differ for a reason the analysis cannot classify **block the profile** until an engineer explains them. This is the main defence against the subtle tells that get honeypots identified: the session cookie whose "random" part is constant, the request identifier with the wrong structure, the date in the wrong format.

### 4.4 Profile compiler

Turns classified captures into a profile: routes, response templates, state machines, generators, and a coverage report listing what the corpus exercised and what it did not.

## 5. Probe corpus

The corpus defines what "tested" means, so it is versioned and reviewed like code.

| Source | Content |
|---|---|
| Attacker tooling | Service-detection probes, scripts and templates of common scanners for the product; fingerprinters for web technology, TLS, SSH and IKE; check and exploit stages of public exploit modules, run against the affected build in the lab |
| Vendor clients | Recorded flows of real clients: Outlook, ActiveSync, the VPN clients of each firewall vendor, browsers |
| Malformed and edge input | Invalid methods and versions, oversized and duplicated headers, bad framing, pipelining, missing host, absolute URIs, slow and partial requests. Real servers diverge most here, and this is where a careful attacker looks |
| Property-based generation | Randomised requests within a class (any unknown path, any unknown header), compared decoy against reference to validate class rules |
| The decoys themselves | Every request seen in production that missed, replayed in the lab. See §9 |

## 6. Replica runtime

**Matching.** A request is canonicalised, then matched in order: exact route, parametric route, class rule. A class rule captures behaviour that a real server applies to a whole family of input ("any path with no handler returns this 404 with the path reflected here"). Class rules are what keep an unknown URL from being a miss; each is validated by property-based comparison against the reference.

**Layered servers.** Real stacks answer from different layers, each with its own style. On Windows, some malformed requests are rejected by the kernel HTTP driver with its own server header and page, before IIS sees them. Behind IIS, ASP.NET produces different errors again. The Replica models each layer and the conditions that select it, because scanners use those differences.

**State.** Flows such as login, token issue and multi-step APIs are state machines. State is held per session and per actor.

**Variables.** Each variable field is produced by its generator. Generators draw from the persona fact sheet, the clock, secure randomness, or session state.

## 7. Vulnerability packs

A vuln pack makes a decoy behave like a build affected by one flaw. It is built by running public scanners' checks and public exploit code against the affected reference build in the lab and capturing each stage.

| Part | Content |
|---|---|
| Identity | Identifier, affected builds, advisory, date added to the known-exploited catalog |
| Detect stage | What the affected build answers to scanner checks |
| Trigger stage | What it answers to the exploit request itself |
| Outcome | What the attacker obtains: a file read, a session, command execution |
| Hand-off | Where the session continues: per-actor filesystem, CLI emulator, Twin, dressed twin |
| Signature | How the pipeline recognises the attempt, for attribution |
| Seeded content | Honeytokens placed in whatever the flaw discloses |

Three families need specific treatment:

- **File read and information disclosure.** The disclosed file exists in the persona's generated filesystem and is full of honeytokens: a configuration with credentials, a session table, a password file. Any later use of those values is traced back to this decoy and this session.
- **Memory disclosure.** The decoy returns synthetic memory with the structure the real leak has, seeded with session tokens that are honeytokens.
- **Memory corruption.** Faithful emulation of arbitrary corruption is not possible. The pack reproduces observable outcomes: the crash-and-restart signature for a malformed trigger, and hand-off to a dressed twin when the payload matches a known working exploit shape. The payload is captured in every case.

**Coherence.** A decoy that is vulnerable to everything is as recognisable as one that is vulnerable to nothing. Each decoy gets a plausible patch level, and its version strings, modification dates and enabled packs agree with it.

## 8. Post-authentication and post-exploitation depth

Attackers who get in look around, and access brokers come back days later to confirm that what they are selling still works.

| Situation | What the decoy provides |
|---|---|
| Login with a seeded honey credential on a web application we can run (wp-admin, webmail) | The real interface on a Twin, with generated content: mailboxes with history, posts, users, plugins |
| Login to an appliance's web interface | The captured interface over a generated configuration: interfaces, policies, VPN users, directory servers, all consistent with the persona's world |
| Login to an appliance's command line over SSH | A CLI emulator: the vendor's command grammar, help and error text captured from the lab; output rendered from the same generated configuration. Configuration dumps are the most common first action, and they contain honeytokens |
| Webshell upload or command execution | A Twin or dressed twin with a realistic filesystem, process list, users and history, and a network that looks like an internal segment (other decoys) |
| Return visit | The same state as before: the account created, the file dropped, the password changed |

Honey credentials are per persona and per decoy. They are weak enough to be found by the wordlists attackers use against that product, and never "anything works".

## 9. Miss, twin, learn

```mermaid
flowchart TD
  REQ["Request"] --> M{"Exact or<br/>parametric route?"}
  M -- yes --> OK["Respond: exact"]
  M -- no --> C{"Validated<br/>class rule?"}
  C -- yes --> OK
  C -- no --> Q{"Session qualified<br/>and twin available?"}
  Q -- yes --> TW["Relay to Twin<br/>respond: real"]
  Q -- no --> DG["Nearest class rule<br/>respond: degraded"]
  TW --> L["Record pair"]
  DG --> RQ["Queue for lab replay"]
  RQ --> LAB["Replay against reference<br/>in the isolated lab"]
  LAB --> L
  L --> CMP["Compiler proposes<br/>new route or rule"]
  CMP --> DIFF["Differ and gate"]
  DIFF --> REL["Next profile release"]
```

Every response is tagged with its source (`exact`, `real`, `degraded`). The miss rate and the time to close a miss are tracked per profile and shown in the console. A session that received a degraded answer is marked, because the attacker may have noticed.

Replaying attacker requests in the lab is safe by design: the lab has no egress and the reference is reverted afterwards. It also answers a question the SOC cares about: what would this request have done to a real device?

## 10. Differential testing and the fidelity gate

The differ runs the corpus against a candidate decoy and its reference from the same network position and compares.

| Check | Comparison |
|---|---|
| Tool verdicts | Product, version and vulnerability findings reported by each tool in the reference toolset |
| Bytes | Status line, header names in order with exact casing, header values, body, framing — after applying the normalisation registry |
| Variables | Each generated value against the format, length, alphabet and randomness of the reference's values |
| Fingerprints | TLS, SSH, TCP, HTTP/2 server fingerprints |
| Flows | Multi-step sequences, including failure paths and lockouts |
| Timing | Distribution of response times per route class |
| Detectors | Public honeypot-detection tools and an in-house checklist |
| Consistency | Persona facts as seen through every protocol |

**Gate for release:** tool parity 100 %, byte parity 100 % of the corpus, fingerprints equal, zero detector hits, zero consistency contradictions, timing test passed. The differ runs in continuous integration on every change to an engine or a profile, and nightly against the lab.

Releases go to a canary decoy before the fleet.

## 11. Timing

Processing time per route class is measured on the reference. The decoy pads its own processing time up to a value drawn from that distribution. Slow paths are reproduced too: the extra time a real server spends on a failed login, on a first request after idle, on a large directory listing. Network delay is not faked; the layer-3 tunnel keeps it consistent.

## 12. Anti-detection checklist

Applied to every decoy before deployment, automatically where possible.

- Nothing left at a default value that the real product generates per installation: keys, certificates, identifiers, salts.
- No value shared between decoys that should be unique: host keys, certificates, cookies, "random" identifiers, content.
- No answer on a protocol or port the product does not offer.
- Authentication fails like the real product, with its delays and lockouts.
- Version strings, asset dates, patch level, uptime and certificate dates agree.
- The decoy is not vulnerable to more than a real host of that patch level would be.
- Resource-limit behaviour is real: maximum header size, body size, connection counts, timeouts.
- Hosting network, reverse DNS and neighbouring addresses are plausible for the persona.
- Public search engines are checked periodically for how they tag each decoy. A honeypot tag triggers rotation.

## 13. Drift

Vendors ship updates, and real populations of devices move with them. Each profile pins a build. The lab watches vendor releases; a new build is installed, captured and compared with the previous profile, and the difference becomes a new profile version. The fleet's version mix is steered to resemble what is seen on the internet for that product, including a realistic share of outdated builds.

## 14. Where language models are allowed

| Use | Allowed | Condition |
|---|---|---|
| Generating persona content: posts, mail, documents, device configurations, user lists | Yes | Generated at build time, reviewed, then frozen. Never generated per request |
| Helping engineers generalise captures into routes and rules | Yes | Output must pass the differ like any other change |
| Output of rare commands inside an emulated shell when no twin is attached | Optional | Flagged `synthetic`; the session is marked |
| Any response at layers L1 to L7 | No | A generated answer is by definition not captured from the real system |

## 15. Known limits

Stated plainly, because R1 is absolute and engineering is not.

- **Beyond the corpus, the Replica converges on exactness; it does not start there.** Only the Twin is exact by construction. The design answer is the miss loop and the Twin, and the measure is the miss rate.
- **Closed appliances after compromise.** A dressed twin approximates an appliance's internals. An operator who knows the product deeply will notice eventually. The objective there is to capture tooling, payloads and intent before that point, and to know from the session record when it probably happened.
- **Memory-corruption exploits** are reproduced at the level of observable outcome only.
- **TLS and TCP personas are research-heavy.** Their feasibility is tested by spikes before commitment, and the fallback for TLS is pass-through to a Twin with capture on the Twin side.
- **Network path.** Some hosting networks alter packets (TTL, options). Sensor placement is validated by fingerprinting from outside.
- **Fidelity stops where safety starts.** A real compromised server would let the attacker send spam, scan and pivot. A decoy lets them believe it worked for as long as that can be simulated, and no longer.
