# 08 — Roadmap

Seven phases. Each ends with something running and a measurable exit criterion. Durations assume the team of §4 and are indicative until decision D9 is confirmed; they are sized from scope, not from measured velocity.

## 1. Sequencing logic

- **Fidelity core before breadth.** One profile at full gate proves the method. Ten profiles at 80 % prove nothing.
- **The lab comes first.** The capture rig and differ are built before the first protocol engine is finished, so that every engine is written against measurements.
- **Attacker-visible layers in order of use.** HTTP and TLS fidelity first: almost every scanner and exploit touches them. The TCP/IP persona last: few attackers check it, and it is the most expensive.
- **The backend grows with the data.** A minimal pipeline exists from phase 1 so that every later phase has real events to build the console on.
- **Exposure in steps.** Lab only, then a small internet pilot, then the fleet, then internal networks, then branded decoys.
- **Legal runs in parallel from day one.** It has the longest lead time and can block exposure.

## 2. Phases

| Phase | Theme | Weeks | Exposure at the end of the phase |
|---|---|---|---|
| 0 | Foundations and spikes | 1–3 | None |
| 1 | Fidelity core and IIS | 4–11 | Lab only |
| 2 | Console MVP, Exchange, WordPress | 12–19 | Internet pilot on a handful of unattributed sensors |
| 3 | Edge devices | 20–27 | Unattributed fleet |
| 4 | High interaction and malware | 28–34 | Unattributed fleet, with twins |
| 5 | Internal deception | 35–40 | Plus two internal pilot segments |
| 6 | Network persona, scale, hardening | 41–46 | Plus branded decoys, if approved |

The legal and privacy track runs alongside from week 1 and must have delivered its positions by week 11, before the internet pilot.

### Phase 0 — Foundations and spikes (3 weeks)

**Goal:** remove the unknowns that could invalidate the design, and get the decisions.

- Decisions D1 to D9 confirmed.
- Legal track opened: privacy impact assessment, licence register, hosting terms.
- Repository, workspace, continuous integration, signing, coding and review rules.
- Lab infrastructure: isolated network, virtualisation hosts, first Windows Server reference.
- Event schema version 0; threat model reviewed.
- The six technical spikes of §3.

**Exit:** each spike has a written result and a go, no-go or fallback. Architecture adjusted accordingly.

### Phase 1 — Fidelity core and first profile (8 weeks)

**Goal:** one product, exact, end to end. IIS 10 is the target because it is simple in content and demanding in protocol detail.

- HTTP/1.x engine with raw-byte control.
- TLS persona, first version, for the Windows TLS stack.
- Profile format, compiler and runtime, with generators and class rules.
- Golden Lab: capture rig, variability analysis, differ, fidelity scoring.
- Core HTTP corpus and IIS corpus.
- Recorder, bus, events store, minimal ingest; a command-line tool to query.
- Edge sensor and layer-3 tunnel.

**Exit:** the IIS profile passes the full fidelity gate. Three engineers who did not build it fail to distinguish it from the reference in a blind test with standard tooling. A decoy runs on a lab address with events landing in the store.

### Phase 2 — Console MVP, Exchange, WordPress (8 weeks)

**Goal:** a security team can use it; two more profiles, one of them a live Twin.

- Control API, authentication, roles, audit log.
- Console: overview, live feed, session search and view, fleet management.
- Enrichment, client fingerprints, first attribution signatures; SIEM forwarding.
- NTLM and SMTP engines; Exchange profile with the three public exploit chains as vuln packs.
- Twin farm, first version: Linux micro-VMs, fake internet, fetch proxy; WordPress as live Twin with Replica cache.
- Persona model and first content generation.
- **Internet pilot:** IIS decoys on a handful of unattributed sensors, then Exchange and WordPress.

**Exit:** Exchange passes the gate. WordPress twins revert cleanly after each session and no outbound packet leaves the fake internet in a test campaign. An analyst can go from a SIEM alert to the session, read the raw bytes and download the capture. External penetration test of the exposed surface done.

### Phase 3 — Edge devices (8 weeks)

**Goal:** the profiles with the highest intelligence value.

- FortiGate (completing wave 1), then PAN-OS, Cisco ASA, Ivanti Connect Secure, Citrix NetScaler.
- SSH engine and CLI emulator framework; IKE and SNMP engines.
- Generated device configurations seeded with honeytokens.
- Vuln packs for the known-exploited flaws of each product; memory-disclosure packs.
- Console: exploit intelligence with exposure correlation; actors and campaigns; credential intelligence; blocking feeds with guard rails.
- Novelty scoring, first version.
- Rapid-response process exercised once on a real disclosure.

**Exit:** five edge profiles pass the gate. Workflows W1, W2 and W4 completable. A feed is consumed by a firewall in a test policy.

### Phase 4 — High interaction and malware (7 weeks)

**Goal:** depth after compromise.

- Windows twins for IIS and Exchange with memory snapshots.
- Dressed twins for the edge products.
- Twin qualification policy; live follow of a session; terminal replay.
- Malware pipeline: static analysis, sandbox, extraction.
- Console: artifacts, cases, detection-content factory, reports.
- Miss queue and lab replay in the console; profile studio.

**Exit:** a full exploit chain against Exchange ends in a webshell on a Windows twin, recorded and replayable, with containment verified. Workflows W5, W6 and W7 completable. Red-team "find the honeypot" exercise on the wave 1 and 2 profiles, findings fixed.

### Phase 5 — Internal deception (6 weeks)

**Goal:** tripwires inside.

- Internal sensor package and deployment procedure with the network team.
- SMB, RDP, LDAP and database engines; file-server, workstation-management and internal-application personas.
- World builder aligned with internal naming; directory and DNS registration.
- Honeytokens: management, planting, production detection rules in the SIEM.
- Console: honeytoken module; internal alert handling.
- Remaining wave 2 products (SonicWall, Check Point, F5, Sophos).

**Exit:** internal decoys in two pilot segments. Workflow W3 completable, including a token trip detected in production logs. Legal position on internal monitoring documented.

### Phase 6 — Network persona, scale, hardening (6 weeks)

**Goal:** close the remaining fidelity layers and make it routine.

- Netstack persona for the operating-system families in use.
- HTTP/2 personas.
- Multi-region sensors; capacity tests; autoscaling of Replica nodes.
- Drift monitoring against vendor releases; version-mix steering.
- MCP server and automation-platform connector.
- Second penetration test; second red-team exercise including layers L2 and L10.
- Runbooks complete and tested; kill-switch test on schedule.
- Branded decoys (decision D3), if approved.

**Exit:** all deployed profiles at gate on all ten layers. Every success metric of [01 §9](01-vision-and-requirements.md#9-success-metrics) measured and reported.

### Continuous — after phase 6

- Catalog waves 3 and 4, one to two systems per sprint with the Twin farm in place.
- Rapid response to known-exploited additions, at the service level of [04 §7](04-system-catalog.md#7-rapid-response-to-a-newly-exploited-vulnerability).
- Weekly miss review; monthly fidelity report; quarterly red-team check.

## 3. Technical spikes

Each is two to five days in phase 0, with a written result.

| | Question | Success looks like | Fallback |
|---|---|---|---|
| S1 | Can a configurable TLS server match the active and passive server fingerprints of the Windows TLS stack and of one appliance? | Fingerprints equal to the lab reference for both | TLS pass-through to a Twin for the affected products, with capture on the Twin side; reduced set of appliance profiles until solved |
| S2 | Does an existing HTTP library give enough control of bytes, or is a purpose-built codec needed? | A decision, with a list of behaviours the library cannot reproduce | Purpose-built codec (the plan's assumption) |
| S3 | Can a userspace TCP/IP stack match operating-system detection for Windows Server and one appliance? | Detection tools report the target system | Kernel tuning and packet-filter shaping; L2 fidelity declared partial |
| S4 | How fast does a Windows twin with Exchange restore from a memory snapshot, and what does a warm pool cost? | Restore in seconds; pool sizing known | Exchange twins reserved for watched actors; longer session reuse |
| S5 | Does variability analysis classify every variable byte on a real product without manual work? | IIS and one appliance login flow fully classified automatically | Manual classification tooling; more engineering time per profile |
| S6 | Do the candidate hosting providers deliver packets unmodified and allow the layer-3 tunnel with source addresses preserved? | External fingerprinting matches from each provider | Drop the providers that alter packets |

S1 and S3 are the two places where the plan depends on research rather than engineering.

## 4. Team

| Role | Load | Main work |
|---|---|---|
| Technical lead, systems and protocols | Full time | Architecture, TLS and netstack personas, engine reviews |
| Protocol engineer | Full time, two people | Protocol engines, profiles, vuln packs, lab tooling |
| Backend and data engineer | Full time | Pipeline, stores, API, integrations |
| Front-end engineer | Full time from phase 2 | Console |
| Security analyst (SOC or CTI) | Half time | Requirements, signatures, attribution, workflow acceptance, alert tuning |
| Infrastructure engineer | Half time | Lab, farm, twins, deployment, observability |
| Legal and DPO | As needed, concentrated in phase 0 | Reviews of [07 §6](07-security-safety-legal.md#6-legal-and-compliance-questions) |
| Red team | Per exercise | "Find the honeypot" reviews |

Around five full-time equivalents. With that team the seven phases add up to about 46 weeks. A smaller team should cut breadth (fewer wave 2 products, internal deception later), not the lab or the gate.

## 5. First 30 days

1. Confirm decisions D1 to D9; name owners for the risk register.
2. Open the legal track with the three questions that can block exposure: personal data, vendor licences, hosting terms.
3. Create the repository and workspace; continuous integration with dependency audit and signing.
4. Stand up the isolated lab network and one virtualisation host; install Windows Server with IIS as the first reference.
5. Run spikes S1 to S6; write up results.
6. Draft the event schema and the profile format; review both with a SOC analyst.
7. Assemble the core HTTP corpus: tool probes, malformed input, first property generators.
8. Capture IIS and run the first variability analysis by hand, to learn what the tooling must automate.
9. Prototype the HTTP engine far enough to serve the IIS default site and compare it byte for byte.
10. Choose hosting providers for the pilot and verify them with spike S6.

## 6. Project risks

| Risk | Sign that it is happening | Response |
|---|---|---|
| Fidelity effort per profile is far above estimate | Phase 1 overruns; variability analysis needs constant manual work | Invest in lab automation before adding profiles; narrow each profile's surface to what attackers actually hit, using pilot data |
| TLS or TCP persona not achievable to full equality | Spikes S1 or S3 fail | Documented fallbacks; declare the layer partial; prioritise products where the fallback is exact |
| Legal blocks or delays exposure | No position by the end of phase 1 | Continue in the lab and on internal test ranges; escalate with the list of what is blocked |
| Decoys identified quickly in the pilot | Traffic collapses to scanners only; public tagging | Treat as the most valuable test result available; fix, rotate, and add the detection method to the checklist |
| Twin cost too high | Pool exhaustion or hosting bill | Tighten qualification; more Replica coverage; dressed twins instead of full twins where acceptable |
| Console lags behind the data | Analysts query the store by hand | Protect front-end capacity; build workflows in the order W1, W2, W4, then the rest |
| Team lacks protocol or systems depth | Slow engine work, fragile parsers | Pair on the first engine; bring in a specialist for the TLS and netstack spikes |
| Scope creep in the catalog | Requests for "one more product" before the gate is reached | The definition of done in [04 §6](04-system-catalog.md#6-adding-a-system-definition-of-done) is the only way in |
| A safety incident | Unexpected outbound traffic | Kill switch; runbook; no exposure resumes without a written cause and fix |

## 7. What "done" means for the plan as a whole

- Wave 1 and wave 2 profiles deployed at full fidelity gate.
- The seven SOC workflows accepted by the analysts who will run them.
- Containment verified by an external test.
- Legal positions recorded for every question in [07 §6](07-security-safety-legal.md#6-legal-and-compliance-questions).
- The success metrics of [01 §9](01-vision-and-requirements.md#9-success-metrics) reported monthly.
