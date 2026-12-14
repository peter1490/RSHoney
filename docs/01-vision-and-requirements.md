# 01 — Vision and requirements

## 1. Why build this

A security team cannot get three things from its own production telemetry:

1. **What is being exploited right now** against the products it runs, with the actual payloads, before its own devices are hit.
2. **Who is aiming at the organisation specifically**, as opposed to the internet at large.
3. **A tripwire with almost no false positives** inside the network. Nothing legitimate ever talks to a decoy.

Existing open-source honeypots (Cowrie, Dionaea, Conpot, the T-Pot bundle) do not deliver this against a competent adversary. They are low or medium interaction, their fingerprints are public, and internet search engines tag them as honeypots. Skilled actors skip them, and what remains is commodity noise. Rule R1 exists to fix that. Rule R2 exists because captured data nobody can use is worth nothing.

## 2. Use cases

| | Use case | Where | What the team gets |
|---|---|---|---|
| UC1 | Threat-intel farm | Internet, unattributed IP space | Exploitation trends, payloads, early warning on n-day and possible 0-day exploitation of products we run |
| UC2 | Branded external decoys | Internet, addresses and names resembling the organisation | Detection of targeted reconnaissance and attack; detection of leaked employee credentials |
| UC3 | Internal tripwires | Server VLANs, DMZ, sites and stores, cloud networks | Detection of lateral movement with near-zero false positives |
| UC4 | Honeytokens | Seeded in decoys, optionally in real systems | Detection of credential theft and reuse; tracking one actor across decoys |
| UC5 | Detection engineering | Lab and farm | Real attack traffic to write and regression-test Sigma, Suricata and YARA rules |
| UC6 | Exercises | Internal | Purple-team scenarios and a measurable deception coverage |

## 3. Who touches a decoy, and what they check

Fidelity priorities come from this table. Each class looks at different things before deciding whether a host is worth its time.

| Class | Behaviour | How it detects a honeypot | Consequence for the design |
|---|---|---|---|
| Internet-wide scanners and search engines (Shodan, Censys, security-rating vendors) | Banner grabs, product and version tagging | Signature lists of known honeypots, banner anomalies | The decoy must be tagged as the real product and never as a honeypot |
| Mass exploiters and botnets | Spray n-day exploits, then check the response for proof of success | Little checking | Vuln packs must return the vulnerable answer and accept the payload |
| Access brokers and ransomware affiliates | Target edge devices, stuff credentials on VPN and webmail, return by hand hours or days later | Version checks, validation of gained access, a look around after login | State must persist; post-authentication depth; credentials that keep working |
| Advanced actors | Careful fingerprinting; sparing use of valuable exploits | TLS and TCP fingerprints, timing, cross-protocol inconsistencies, sandbox checks after compromise | All ten fidelity layers; twin realism; operational security |
| Intruder already inside | Scans internal ranges, queries the directory, tries shares and remote desktop | Names and hosts that do not fit the environment | Internal personas consistent with directory, DNS and naming conventions |
| Researchers and our own tooling | Benign scans, including our vulnerability scanner and attack-surface platform | Not applicable | Classify and suppress; tag our own tools |

## 4. R1 as a testable contract

"Exact" is defined for a decoy pinned to product *P*, build *B*, persona *X*. The contract has seven clauses.

| | Clause | Target |
|---|---|---|
| C1 | **Tool parity.** Every fingerprinting and vulnerability-scanning tool in the reference toolset returns the same verdict against the decoy and against the reference system. | 100 % |
| C2 | **Byte parity.** For every probe in the corpus, the decoy's response is byte-identical to the reference after normalisation. Normalisation covers only fields registered as legitimately variable (dates, nonces, session identifiers), and each has a generator that reproduces its format and statistical properties. | 100 % of the corpus |
| C3 | **Open-world parity.** A request outside the corpus is answered either by the real software (Twin) or by a rule derived from the real software, in which case it is flagged `degraded` and queued for replay in the lab. | Degraded answers under 1 % of requests per profile after 90 days in service; each miss closed within 5 working days |
| C4 | **Consistency.** Persona facts are identical across every protocol and stable over time. | Zero contradictions |
| C5 | **Non-detection.** No public or in-house honeypot detector flags the decoy. | Zero hits |
| C6 | **Vulnerability behaviour.** A declared vuln pack makes the decoy answer like the affected build through every stage of the exploit that the reference build exhibits. | Verdict parity with scanners and public proofs of concept |
| C7 | **Timing.** Response-time distributions are statistically indistinguishable from the reference at an equivalent network position. | Passes a two-sample test per route class |

One honest boundary, developed in [03 §15](03-fidelity-engine.md#15-known-limits): for arbitrary input, only the real software is exact by construction. The Replica is exact on what has been captured and tested, and the Twin covers the rest. That is why the architecture has both.

## 5. R2 as a testable contract

For every interaction with a decoy, the backend must make it:

| | Property | Meaning |
|---|---|---|
| B1 | Captured | Full packets, decoded transactions, credentials, files, commands, with integrity hashes |
| B2 | Attributed | Source infrastructure, client fingerprints, tool, CVE, exploit stage, ATT&CK technique, actor cluster |
| B3 | Searchable | Any field, 90 days of history, answer in seconds |
| B4 | Replayable | Step through a session as the attacker saw it; replay it in the lab against the reference system |
| B5 | Correlated | With other decoys, with honeytokens, with threat intelligence, and with the organisation's real exposure to the same product or flaw |
| B6 | Exportable | To SIEM, CTI platform, EDR, firewall feeds, ticketing, in standard formats |
| B7 | Actionable | Block, hunt, open a case, generate a detection rule — one step, with an audit trail |
| B8 | Operable | Deploy, rotate, tune and kill decoys from the same console and API |

Acceptance is by workflow, not by feature list. The seven workflows are specified in [05 §3](05-admin-backend.md#3-soc-workflows-acceptance-tests-for-r2).

## 6. Functional requirements

**Decoys**
- FR-01 Deploy a decoy from a persona and one or more profiles onto one or more addresses, from the console, API or infrastructure-as-code.
- FR-02 Run several profiles on one persona (for example Exchange on 443, SMTP on 25, RDP on 3389) with shared identity.
- FR-03 Give each decoy a coherent patch level; toggle vuln packs individually.
- FR-04 Keep per-actor state so that an attacker who returns finds what they left (uploaded file, created account).
- FR-05 Rotate or retire a decoy without losing its history.

**Fidelity**
- FR-10 Compile profiles from lab captures; no hand-written response reaches production without passing the differ.
- FR-11 Measure parity per layer and gate releases on it.
- FR-12 Route a miss to a Twin or to the lab replay queue, and learn from the result.
- FR-13 Detect drift between a profile and its reference when the vendor ships an update.
- FR-14 Check every persona for cross-protocol contradictions before deployment.

**Capture**
- FR-20 Record full packet capture for every session, plus decoded transactions.
- FR-21 Record credentials, uploaded or fetched files, commands and keystrokes.
- FR-22 Record which source produced each response (Replica, Twin, degraded).
- FR-23 Hash and timestamp evidence at capture time.

**Intelligence**
- FR-30 Enrich sources (network, geography, reputation, CTI) and fingerprint clients (TLS, SSH, HTTP, TCP).
- FR-31 Attribute requests to known exploits and tools; score the novelty of the rest.
- FR-32 Cluster sources into actors and campaigns.
- FR-33 Extract indicators and publish feeds with confidence and expiry.
- FR-34 Analyse dropped files statically and in a sandbox.
- FR-35 Correlate observed exploitation with the organisation's own assets.
- FR-36 Manage honeytokens and detect their use anywhere, production included.

**Administration**
- FR-40 Single sign-on, multi-factor authentication, role-based access, full audit log.
- FR-41 Everything available in the console is available through the API.
- FR-42 Alert rules, routing, suppression and maintenance windows.
- FR-43 Case handling or synchronisation with the existing case tool.
- FR-44 Scheduled and on-demand reports.

**Safety**
- FR-50 Default-deny egress from every decoy; controlled fetch of second-stage payloads.
- FR-51 Kill switch per decoy, per sensor and global, effective within 60 seconds.
- FR-52 Automatic revert of twins after each session or time limit.
- FR-53 Two-person approval for exposing a decoy to the internet and for loosening an egress policy.

## 7. Non-functional requirements

Numbers are initial targets, to be revised with measurements from phase 1.

| Area | Requirement |
|---|---|
| Throughput | One farm node sustains 2,000 requests per second and 20,000 concurrent connections on Replica traffic |
| Latency | Added processing time stays below the fastest response time of the emulated product, so that the timing model can always pad up to the reference distribution |
| Freshness | An event is visible in the console within 5 seconds of the packet |
| Search | Interactive queries over 90 days return in under 2 seconds at the expected volume |
| Availability | Decoys 99.5 %; the data platform 99.9 %. A control-plane outage does not take decoys down |
| Scale | Hundreds of decoys and thousands of addresses per farm; horizontal scaling by adding nodes |
| Security | The platform is treated as a hostile-input system: sandboxed handlers, no secrets on the edge, one-way data flow. See [07](07-security-safety-legal.md) |
| Privacy | Retention limits per data class; field-level encryption for attempted passwords |
| Observability | Metrics, logs and traces for every component; health visible in the console |
| Portability | Linux on x86-64 and arm64 for the edge and farm; twins need hardware virtualisation |
| Supply chain | Reproducible builds, signed profiles and binaries, dependency audit in CI, software bill of materials |

## 8. Non-goals

- **No hack-back.** The platform observes and contains. It never attacks, probes or implants anything on an attacker's infrastructure.
- **No production role.** A decoy never carries real traffic, real data, real credentials or a trust relationship with a production system.
- **No offensive tooling.** Vuln packs reproduce what a vulnerable server answers. They do not contain exploits.
- **No public redistribution of vendor material.** Profiles contain captured vendor pages and assets and stay private to the organisation.
- **No replacement for the SIEM or the EDR.** RSHoney feeds them.

## 9. Success metrics

| Metric | Target at general availability |
|---|---|
| Profiles at full fidelity gate | 100 % of deployed profiles |
| Decoys tagged as honeypots by public search engines | 0 |
| Median time from first sighting of a new exploit to an alert in the SIEM | Under 5 minutes |
| Time from a KEV addition to a vuln pack in production, for a product in the catalog | 72 hours |
| Share of sessions with a tool or exploit attribution | Over 85 % |
| Miss rate per profile after 90 days | Under 1 % |
| Internal decoy alerts that were real policy violations or intrusions | Over 95 % |
| Indicators published to blocking controls with a false-positive report | Under 0.1 % |
| Detection rules produced from decoy traffic per quarter | Tracked, no fixed target |
