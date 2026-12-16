# RSHoney — high-fidelity honeypot platform

**Master plan** · version 0.1 · 14 December 2026 · status: proposal for review

RSHoney is a deception platform. It exposes decoys that answer like real production systems — Microsoft Exchange, IIS, WordPress, and the edge devices attackers hit first (FortiGate, PAN-OS, Cisco ASA, Ivanti, Citrix NetScaler and others) — and it turns everything that touches those decoys into intelligence a security team can act on the same day.

This folder is the plan to build it. The state of the implementation is in the [repository README](../README.md).

## The two rules

Everything in the plan follows from two rules.

| | Rule | How the plan answers it | How we prove it |
|---|---|---|---|
| **R1** | A decoy's responses are exact to the real system. | Responses are never written from memory or imagination. They are either compiled from captures of the real product at a pinned build (the *Replica*), or produced by the real software itself running in a disposable sandbox (the *Twin*). | A differential test harness fires the same probes at the real system and at the decoy, then compares the bytes and the verdicts of attacker tools. A profile ships only at 100 % parity on its corpus. See [03](03-fidelity-engine.md). |
| **R2** | The admin backend is fully exploitable by a security team. | Every interaction is captured in full, attributed, searchable, replayable, correlated with our real exposure, exportable to the SOC's existing tools, and actionable in one step. The platform itself is operated from the same console and API. | Acceptance is workflow-based: seven named SOC workflows must be completable end to end from the console. See [05](05-admin-backend.md). |

> **Reading of R2.** This plan reads "the admin backend is fully exploited for a security team" as: the platform's own back office must let a security team extract full value from what the decoys capture. The other possible reading — that the decoys' *own* admin interfaces (wp-admin, the FortiGate GUI and CLI, Exchange ECP) must be deep enough for an attacker to work in — is covered too, under post-authentication depth in [03 §8](03-fidelity-engine.md#8-post-authentication-and-post-exploitation-depth) and per product in [04](04-system-catalog.md). If R2 meant something else, document 05 is the one to revise.

## The idea in one page

1. **The real system is the only source of truth.** A *Golden Lab* holds real installations of every emulated product at pinned builds. Profiles are compiled from what those installations actually send on the wire.
2. **Three sources of response.** The *Replica* serves compiled captures and handles almost all traffic cheaply. The *Twin* is the real software in a disposable VM and answers what the Replica cannot answer exactly. The *Dressed twin* is a contained VM made to look like a closed appliance's operating system, used for post-exploitation when the real appliance cannot be exposed.
3. **Fidelity is measured, not asserted.** Ten observable layers, from the TCP/IP stack to cross-protocol consistency, each with a named detection technique and a test. A fidelity gate blocks release below target.
4. **Every miss makes the decoy better.** A request with no exact answer goes to the Twin live, or is replayed in the lab afterwards. The response is learned and the next profile release covers it.
5. **Persona and profile are separate.** A *profile* is how a product at a given build behaves. A *persona* is who the host pretends to be: name, domain, certificates, content, history. One fact sheet feeds every protocol, so a host never contradicts itself.
6. **Thin edge, central farm.** Sensors own IP addresses and forward packets through a layer-3 tunnel. All emulation runs in one protected farm.
7. **Assume every decoy gets compromised.** Containment is designed in: no route to corporate networks, default-deny egress, a fake internet for callbacks, snapshot-and-revert, kill switches.
8. **One event model.** Every packet, request, credential, file and keystroke lands in one schema, attributed to an actor, a tool, a CVE and an ATT&CK technique where possible.
9. **A console built around SOC workflows**, API-first, wired into the tools the team already uses.
10. **The catalog grows in waves**, ordered by what the organisation actually runs and by known-exploited vulnerabilities.

## Document map

| Doc | Contents |
|---|---|
| [01 — Vision and requirements](01-vision-and-requirements.md) | Use cases, adversary classes, the two rules turned into testable contracts, requirements, non-goals, success metrics |
| [02 — Architecture](02-architecture.md) | Components, request lifecycle, deployment topologies, technology stack, repository layout, profile format |
| [03 — Fidelity engine](03-fidelity-engine.md) | How responses are made exact: layers, Golden Lab, Replica and Twin, vulnerability packs, differential testing, known limits |
| [04 — System catalog](04-system-catalog.md) | Which systems, in what order, with which fidelity markers and vulnerability packs; how a new system is added |
| [05 — Admin backend](05-admin-backend.md) | Console modules, SOC workflows, roles, API, data model, alert severity |
| [06 — Data pipeline and intelligence](06-data-pipeline-and-intelligence.md) | Event schema, enrichment, attribution, novelty detection, malware pipeline, retention, outputs |
| [07 — Security, safety and legal](07-security-safety-legal.md) | Threat model of the platform, containment, hardening, operational security, legal and privacy points, risk register |
| [08 — Roadmap](08-roadmap.md) | Phases with exit criteria, technical spikes, team, first 30 days, project risks |

## Decisions to confirm

The plan makes a recommendation on each of these and proceeds on it. They are listed here because each one changes scope, cost or risk.

| # | Decision | Recommendation | Why it matters |
|---|---|---|---|
| D1 | Reading of R2 | SOC back office, as stated above | Scope of document 05 |
| D2 | Language of the data plane | Rust | Byte-level control of what goes on the wire, and memory safety in code that parses hostile input all day |
| D3 | Exposure scope and order | Unattributed threat-intel farm first, internal tripwires second, branded external decoys third | Branded decoys change how third parties (security-rating vendors, insurers, attack-surface tools) see the organisation |
| D4 | Twin policy | Live twins for software we can run ourselves (WordPress, IIS, Exchange). Vendor appliances stay in the lab as capture-only oracles | Licensing terms and safety |
| D5 | Hosting | Dedicated provider accounts and IP space with no technical or billing link to corporate infrastructure; farm in one EU region | Containment and attribution |
| D6 | Integrations | The plan assumes Sekoia.io (SIEM/CTI), HarfangLab (EDR), FortiGate threat feeds, the EASM platform and n8n, as seen in this workspace's tooling | Drives the connectors built in phases 2 and 3 |
| D7 | Attempted passwords | Stored encrypted, visible to one restricted role; matching usernames against the directory on; checking password validity off until Legal and the DPO approve | Attackers replay real leaked employee passwords against decoys |
| D8 | Legal track | Start the privacy impact assessment, the vendor-licence review and the hosting acceptable-use review in phase 0 | Longest lead time in the project |
| D9 | Team and budget | Four to five people, see [08](08-roadmap.md) | Every duration in the roadmap is indicative until this is confirmed |

## Glossary

| Term | Meaning |
|---|---|
| **Profile** | A versioned bundle describing how one product at one pinned build behaves on the wire |
| **Persona** | The fictional identity of a host: names, domain, certificates, users, content, install date, patch level |
| **Decoy** | A persona plus one or more profiles, reachable on an address |
| **Sensor** (edge) | A node that owns decoy IP addresses and tunnels their traffic to the farm |
| **Farm** | The cluster where protocol engines and Replicas run |
| **Replica** | Emulation compiled from captures of the real product |
| **Twin** | The real software running in a disposable, contained VM |
| **Dressed twin** | A contained VM dressed as a closed appliance's operating system, for post-exploitation |
| **Golden Lab** | Isolated lab of reference installations, plus the capture and comparison tooling |
| **Corpus** | The set of probes replayed against reference and decoy to measure parity |
| **Vuln pack** | A toggleable bundle that makes a decoy behave like a build affected by a given vulnerability |
| **Miss** | A request for which the Replica has no exact answer |
| **Fidelity gate** | The parity thresholds a profile must meet to be released |
| **KEV** | CISA's Known Exploited Vulnerabilities catalog |
