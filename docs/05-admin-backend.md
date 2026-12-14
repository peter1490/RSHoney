# 05 — Admin backend

How rule R2 is met: the admin backend is fully exploitable by a security team.

The backend is the product. Decoys are only the collection mechanism; the value is what an analyst can do with a session five seconds, five days and five months after it happened.

## 1. Who uses it

| Role | Comes to the console to… |
|---|---|
| SOC analyst | Triage alerts, read a session, decide whether it concerns the organisation, block, escalate |
| Threat-intelligence analyst | Follow actors and campaigns, extract and share indicators, write reports |
| Detection engineer | Turn attack traffic into rules and test them |
| Deception engineer | Build personas, deploy and rotate decoys, watch fidelity, close misses |
| Incident responder | Use internal tripwire hits and honeytoken trips as evidence in a case |
| Security manager | See what the platform found and what it changed |
| Auditor | Read the audit log and the evidence chain |

## 2. Modules

### 2.1 Overview
What is happening now and what changed since yesterday: sessions by product and by exploit, new and novel activity, top actors, internal hits, honeytoken trips, exposure call-outs ("this flaw is being exploited and we run 14 affected devices"), decoy health, fidelity status.

### 2.2 Live feed
Streaming view of sessions as they happen, filterable by decoy, product, exploit, severity, actor. A session in progress can be followed live, including the attacker's shell on a twin. Any session or actor can be pinned for notification.

### 2.3 Sessions
- **Search** with a query language over every field of the event schema, saved searches, export.
- **Session view**: timeline of transactions; raw request and response bytes in text and hex; decoded protocol view; which source answered (Replica, Twin, degraded); attribution; credentials; files.
- **Replay**: step through HTTP exchanges; terminal replay for SSH, CLI and webshell command streams; screen replay for remote desktop (later).
- **Evidence**: packet-capture download with decryption keys; integrity hashes.
- **Actions**: replay in the lab against the reference system; create a detection rule from this; open a case; block the source; add to a watchlist.

### 2.4 Actors and campaigns
An actor is a cluster of sources that share fingerprints, behaviour, payloads or honeytokens. The actor page shows infrastructure (addresses, networks, hosting), client fingerprints, tools, decoys touched, a timeline, an ATT&CK view of observed techniques, honeytokens taken and reused, and linked threat-intelligence objects. Campaigns group activity in time around an exploit or a payload family. Analysts can merge, split, name and annotate clusters.

### 2.5 Exploit intelligence
One page per vulnerability: first seen, volume over time, sources, payload variants grouped by similarity, furthest exploit stage reached, sample requests, linked detection rules.

- **Exposure correlation**: the organisation's real assets running the affected product and version, taken from the attack-surface platform, the asset inventory and the vulnerability scanner. This turns "it is being exploited" into "it is being exploited and these are ours".
- **Novel candidates**: the queue of high-novelty requests on pre-authentication surfaces, awaiting triage.

### 2.6 Credential intelligence
- User names and passwords attempted, by decoy and by product; spraying and stuffing patterns.
- **Directory match**: attempted user names compared with the real directory (names only). Hits on real, privileged or executive accounts are flagged.
- **Honey credentials**: where each was planted, where it was used.
- **Validity check** (off by default, decision D7): whether an attempted pair is a currently valid corporate credential.
- Attempted passwords are encrypted at field level. Analysts see a keyed hash by default; clear text needs a specific role and is audited.

### 2.7 Artifacts and malware
Everything dropped or fetched: files, scripts, webshells, payload URLs. Static analysis (hashes, signatures, capability extraction), sandbox detonation, family and configuration extraction, links to sessions and actors. Safe download in an encrypted archive. Push to the CTI platform.

### 2.8 Honeytokens
Create and manage tokens: credentials, API keys, URLs, DNS names, documents, configuration secrets, session cookies. See where each is planted, and every trip: on another decoy, or in production through a SIEM rule. A graph shows the path of a token from the decoy where it was taken to where it was used.

### 2.9 Fleet
Decoys, sensors, farm nodes and the twin pool. Wizards to deploy, rotate and retire. Campaign templates ("ten FortiGate personas across three regions for 30 days"). Health, burn status, map and network views. Changes that expose a decoy to the internet require a second approver.

### 2.10 World builder
The fictional organisations and their hosts: names, domains, naming conventions, users, content, certificates. Content generation, consistency checker, and an exportable fact sheet per persona.

### 2.11 Profile studio and fidelity lab
- Profile registry with versions and signatures.
- Fidelity scorecard per profile and per layer.
- Difference viewer: reference bytes beside decoy bytes.
- Corpus manager.
- **Miss queue**: requests that had no exact answer, with one-step replay in the lab and the proposed new route.
- Vuln-pack toggles per decoy.
- Release pipeline: development, canary, fleet. Drift alerts when a vendor ships a new build.

### 2.12 Detection and alerting
- Alert rules on events, actors, tokens and exposure, with the severity model of §6.
- Routing to the SIEM, chat, e-mail, paging and webhooks. Suppression, known-scanner lists, maintenance windows.
- **Detection-content factory**: draft Sigma, Suricata and YARA rules from a session or a payload cluster, test them against stored traffic (true positives on the cluster, false positives on everything else), export to the rule repository.

### 2.13 Cases
A light case object (alerts, sessions, artifacts, notes, timeline) for teams without a case tool, and two-way synchronisation with the existing one for teams that have it. Evidence is exported with hashes and a custody record.

### 2.14 Intelligence sharing
Feeds of addresses, URLs, hashes and client fingerprints, each with confidence, first and last seen, expiry and context. Allow-lists for known research scanners, content-delivery networks and shared egress addresses. Formats: plain lists for firewall external feeds, STIX over TAXII, MISP. A disclosure package builder for reporting a suspected new flaw to a vendor or a CERT.

### 2.15 Reports
Weekly SOC digest, monthly management report, per-vulnerability and per-actor reports. Scheduled or on demand, as a page or a file.

### 2.16 Administration
Single sign-on and multi-factor authentication, roles, API keys, audit log, retention and privacy settings, integrations, safety controls (kill switches, egress policy, twin qualification policy), licence register, backups.

## 3. SOC workflows (acceptance tests for R2)

R2 is met when each of these can be completed from the console without leaving it, except to act in the target tool.

**W1 — A flaw in a product we run is being exploited.**
A FortiGate decoy receives a request matching a newly added vuln pack. An alert reaches the SIEM within minutes, already carrying the exposure correlation: affected devices of ours, their versions, their owners. The analyst opens the session, reads the payload, sees the second-stage URL the fetch proxy retrieved and the sandbox verdict, pushes the source addresses and the payload host to the firewall feed, and opens a case assigned to the network team with the list of devices to patch.

**W2 — Real identities are being tried.**
An Exchange decoy sees a burst of logins. Credential intelligence shows the user names match real employees, several of them privileged, from a small set of residential proxies. The analyst sees which accounts, exports the list to the identity team, and creates a SIEM hunt for the same sources and the same accounts on the real VPN and webmail in the same window.

**W3 — An internal decoy is touched.**
A file-server decoy in a store network receives an SMB session from a workstation. Critical alert. The analyst sees the source host, the account used, the shares listed and files opened, and pivots to the EDR for that workstation. If a honey credential from that share is later used on a real system, the token trip joins the same case automatically.

**W4 — Stand up decoys for a new threat.**
A new flaw in an edge product is published. The deception engineer picks the product profile, enables the new vuln pack on a campaign template, generates personas, requests approval, and deploys to twelve addresses in three regions. The fidelity gate is shown before the approval is granted.

**W5 — A decoy is burned.**
The burn monitor finds a decoy tagged as a honeypot by a public search engine, or sees traffic to it drop to scanners only. The engineer opens the session that most likely identified it (the last one that received a degraded answer), sends the request to the lab, and rotates the decoy to a new address and persona. The miss becomes a profile fix.

**W6 — Malware is dropped.**
A webshell upload is followed by a download-and-execute. The artifact page shows static and sandbox results and extracted command-and-control addresses. The analyst pushes hashes to the EDR's indicator list and addresses to the firewall feed, searches the SIEM for prior contact with those addresses, and shares the bundle with the CTI platform.

**W7 — A request nobody has seen before.**
The novelty queue shows a pre-authentication request on a VPN portal that matches no signature and no known template, from three sources that sent nothing else. The analyst replays it in the lab against the patched and unpatched reference. If the reference misbehaves, this is a candidate unknown flaw: the console builds the disclosure package, and a temporary detection rule is generated and tested.

## 4. Roles and permissions

| Capability | Viewer | Analyst | Intel | Detection | Deception | Admin | Auditor |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Read dashboards, sessions, actors | ● | ● | ● | ● | ● | ● | ● |
| Download captures and artifacts | | ● | ● | ● | ● | ● | |
| See attempted passwords in clear | | | ○ | | | ○ | |
| Open and edit cases | | ● | ● | ● | | ● | |
| Publish to blocking feeds | | ● | ● | | | ● | |
| Edit actor clusters and reports | | | ● | | | ● | |
| Create and export detection rules | | | | ● | | ● | |
| Manage personas and profiles; close misses | | | | | ● | ● | |
| Deploy internal decoys | | | | | ● | ● | |
| Expose a decoy to the internet | | | | | ◐ | ◐ | |
| Change egress or twin policy | | | | | | ◐ | |
| Trigger a kill switch | | ● | | | ● | ● | |
| Manage users, integrations, retention | | | | | | ● | |
| Read the audit log | | | | | | ● | ● |

● allowed · ○ allowed with a named grant, every access audited · ◐ needs a second approver

Anyone who can see an attack can stop a decoy. Making the platform more exposed takes two people.

## 5. API and automation

- **REST API with an OpenAPI description.** The console uses the same API; nothing is console-only.
- **Streaming** endpoint for the live feed.
- **Webhooks** on alerts, token trips, new artifacts, fidelity events.
- **Command line** (`rsh`) for engineers and for pipelines.
- **Infrastructure as code**: declarative fleet definitions, applied through the API.
- **MCP server** exposing read-only tools — search sessions, look up an address, get exploit activity, get an actor — so that the SOC's AI assistants can use decoy intelligence during alert analysis, next to the SIEM and EDR tools they already call.
- **Automation platform**: triggers and actions for the existing workflow tool.

### Integrations

| Target | Direction | What flows |
|---|---|---|
| SIEM | Out | Alerts and selected events in the SIEM's intake format |
| SIEM | In | Honeytoken trips detected in production logs |
| CTI platform | Both | Indicators and reports out; context on addresses and actors in |
| EDR | Out | Hashes and addresses to indicator lists; pivot links to hosts |
| Firewalls | Out | External threat feeds of addresses and URLs |
| Attack-surface platform, asset inventory, vulnerability scanner | In | Products and versions in the real estate, for exposure correlation. Decoys are declared to these tools so they are tagged, not reported as findings |
| Directory | In | User names and privilege flags for directory matching |
| Case and ticketing tools | Both | Cases and status |
| Chat, e-mail, paging | Out | Notifications |
| Reputation and enrichment services | In | Context on sources |

## 6. Alert severity

| Severity | Raised when |
|---|---|
| **Critical** | Any interaction with an internal decoy that is not a declared scanner · a honeytoken used on a production system · an attempted credential confirmed valid · a confirmed novel exploit · a containment breach |
| **High** | Targeted activity on a branded decoy · an exploit that reached code execution followed by manual activity · a previously unseen malware family · exploitation of a flaw for which we have exposed assets |
| **Medium** | Known exploit attempts against products we run · credential attacks using real user names · a new novel candidate awaiting triage |
| **Low** | Known exploits against products we do not run · brute force with generic word lists |
| **Informational** | Commodity scanning, known research scanners |

Internet-facing decoys produce large volumes of low and informational events. The SIEM receives medium and above by default; everything stays searchable in the console.

## 7. Data model

```mermaid
erDiagram
  PERSONA ||--o{ DECOY : "is deployed as"
  PROFILE_VERSION ||--o{ DECOY : "defines behaviour of"
  SENSOR ||--o{ DECOY : exposes
  DECOY ||--o{ SESSION : receives
  SESSION ||--o{ TRANSACTION : contains
  SESSION }o--|| ACTOR : "attributed to"
  ACTOR }o--o{ CAMPAIGN : "takes part in"
  SESSION ||--o{ ARTIFACT : yields
  SESSION ||--o{ CREDENTIAL_ATTEMPT : yields
  HONEYTOKEN ||--o{ TOKEN_TRIP : triggers
  SESSION ||--o{ TOKEN_TRIP : "may cause"
  SESSION ||--o{ ALERT : raises
  CASE ||--o{ ALERT : groups
  VULN_PACK }o--o{ DECOY : "enabled on"
  TRANSACTION }o--o| VULN_PACK : "matches"
```

Sessions, transactions and credential attempts live in the events store. The rest lives in the state store. Captures and artifacts live in the object store, referenced by hash.

## 8. Console design principles

- **Raw bytes are always one step away.** Every decoded view links to the exact bytes on the wire.
- **Everything has a URL.** Any view, filter or session can be pasted into a ticket or a chat.
- **Everything exports.** Tables to CSV and JSON, sessions to packet capture, reports to a file.
- **Fast enough to explore.** Search is interactive over 90 days; slower queries say so and run in the background.
- **Noise is managed in the product.** Known scanners, our own tools and repeated commodity activity collapse by default and expand on request.
- **Honest about uncertainty.** Attribution carries a confidence; degraded responses and synthetic content are marked wherever a session is shown.
