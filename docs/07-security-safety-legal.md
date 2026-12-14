# 07 — Security, safety and legal

A honeypot invites attackers onto infrastructure the organisation is responsible for. This document covers how that stays safe, and the non-technical questions that must be answered before a decoy faces the internet.

> The legal section lists questions and a recommended position. It is not legal advice. Each point needs validation by Legal and the data protection officer.

## 1. What can go wrong

| Attacker goal | Example | Main controls |
|---|---|---|
| **Use the decoy as a launch pad** | Scan, exploit, send spam or join a denial-of-service attack from a twin | Default-deny egress, fake internet, rate limits (§2) |
| **Pivot into the organisation** | Reach corporate networks from the farm or from an internal sensor | No route exists; separate accounts and address space (§2, §3) |
| **Escape the sandbox** | Break out of a twin VM to its host | Dedicated hosts, minimal VM monitor, assume-breach zoning (§2.3) |
| **Compromise the platform** | Exploit a parser bug in a protocol engine | Memory-safe language, per-engine sandbox, fuzzing, no secrets on the data plane (§4) |
| **Steal or tamper with collected data** | Read captured credentials; delete evidence | One-way flow, write-only credentials, encryption, sealed evidence (§4) |
| **Poison the intelligence** | Feed false indicators to get a legitimate address blocked | Guard rails on feeds, allow-lists, expiry, human review above a threshold ([06 §9](06-data-pipeline-and-intelligence.md#9-outputs)) |
| **Exhaust it** | Flood decoys; consume the twin pool | Rate limits, twin qualification policy, autoscaling of Replica only |
| **Identify it** | Fingerprint decoys and publish the list | Rule R1; burn monitoring; rotation ([03](03-fidelity-engine.md)) |
| **Embarrass the organisation** | Deface a branded decoy; cite it as a breach | Decision D3; communication plan (§5.5) |

## 2. Containment

### 2.1 Zones

```mermaid
flowchart LR
  subgraph Z0["Z0 Exposure"]
    S["Edge sensors"]
  end
  subgraph Z1["Z1 Farm"]
    F["Engines, Replica, recorder"]
  end
  subgraph Z2["Z2 Twins"]
    T["Twin VMs"]
    FI["Fake internet"]
  end
  subgraph Z3["Z3 Platform"]
    D["Bus, stores, API"]
  end
  subgraph Z4["Z4 Lab"]
    L["Reference systems"]
  end
  Z5["Z5 Admin access"]
  CORP["Corporate networks"]

  S -- "tunnel" --> F
  F -- "relay" --> T
  T --> FI
  F -- "events, write-only" --> D
  F -. "pulls config" .-> D
  L -- "signed profiles" --> D
  Z5 -- "SSO, MFA" --> D
  CORP x-- "no route" --x F
  CORP x-- "no route" --x T
```

| Zone | Rule |
|---|---|
| Z0 Exposure | Sensors forward packets and nothing else. They hold a tunnel key only. |
| Z1 Farm | Processes hostile input. May write events to Z3 and pull configuration from it. No other outbound flow. |
| Z2 Twins | Assumed compromised at all times. Reachable only from the farm's relay. All outbound traffic terminates in the fake internet. |
| Z3 Platform | Never initiates a connection to Z0, Z1 or Z2. |
| Z4 Lab | No internet access in either direction. Receives replay requests and returns profiles through a controlled transfer. |
| Z5 Admin | Console and API behind single sign-on with multi-factor authentication, reachable from the corporate network or a zero-trust gateway. |
| Corporate networks | **No route to or from Z0, Z1 or Z2, ever.** Internal sensors are the single exception in direction only: a sensor initiates its tunnel outwards to the farm, and nothing comes back except replies to decoy traffic. |

The platform runs in provider accounts and address space with no technical link to corporate infrastructure: no shared identity provider on the data plane, no peering, no shared DNS zones, separate billing where attribution matters.

### 2.2 Egress

- **Default deny** from the farm and from twins.
- **Fake internet** answers what an attacker's tooling expects: DNS resolves everything to sinkholes, HTTP and HTTPS return plausible content, SMTP accepts and stores mail, common callback ports accept connections. Everything is logged.
- **Fetch proxy**: when a twin tries to download a second stage, the proxy can retrieve it from the real internet, store it as an artifact and serve it to the twin. Policy controls which sessions get this, from which decoys, with size and rate limits. The fetch comes from an address unrelated to the decoy.
- **Nothing else leaves.** Outbound scans, exploitation, mail, and volumetric traffic are dropped and recorded as attacker actions. Where realism needs it, the fake internet simulates success.
- **Controlled callback** (optional, off by default, two-person approval): letting a reverse shell reach the attacker's real server so that manual activity can be observed. Time-boxed, rate-limited, single destination, recorded.

### 2.3 Twin isolation

- Hardware-virtualised VMs on dedicated hosts that run nothing else.
- Minimal VM monitor for Linux twins; hardened configuration for full VMs.
- Destroyed and restored from a clean snapshot after every session or at a time limit.
- No credentials, keys or data of any real system inside a twin image.
- Per-session limits on CPU, memory, disk and bandwidth.
- Host-level monitoring for escape indicators; a hit freezes the pool.

### 2.4 Kill switches

| Scope | Effect | Who |
|---|---|---|
| Session | Drops one session, destroys its twin | Any analyst |
| Decoy | Withdraws the decoy's addresses | Any analyst |
| Sensor or sensor group | Takes the tunnel down | Analyst, deception engineer |
| Twin farm | Freezes all twins; Replica continues | Automatic on containment or recorder failure; any engineer |
| Global | All sensors down | Admin, on-call |

Target: effective within 60 seconds. Tested monthly.

## 3. Internal decoys

Internal tripwires sit inside networks the organisation cares about, so the constraints are stricter.

- An internal sensor is a forwarder. It runs no emulation and stores nothing.
- It initiates one outbound tunnel. The firewall rule is exactly that.
- Decoy traffic that would go "back into" the internal network from a twin (an attacker pivoting from a decoy file server) terminates in the fake internet's internal-segment simulation, populated by other decoys.
- Honey accounts in the real directory, if used, are disabled for interactive logon or have no rights at all, and every authentication attempt on them is alerted.
- The network, directory and endpoint teams know which names and addresses are decoys. Monitoring and scanning tools have them declared.

## 4. Hardening the platform

| Area | Measure |
|---|---|
| Parsers of hostile input | Memory-safe language; no unsafe code in parsers without review; continuous fuzzing of every protocol engine; strict resource limits per connection |
| Process isolation | Engines run unprivileged, in separate processes with system-call filtering and a read-only filesystem. A compromised engine can reach its own sessions and the write-only bus credential, nothing else |
| Profile handlers | WebAssembly sandbox, no ambient capabilities, bounded CPU and memory |
| Secrets | None on sensors beyond the tunnel key. Farm nodes hold a write-only bus credential and short-lived certificates |
| Data flow | Events are validated on ingest; malformed events are quarantined, not parsed further |
| Data at rest | Encryption everywhere; field-level encryption for attempted passwords with keys held outside the events store |
| Evidence | Hash at capture; append-only audit log; sealed export for cases |
| Access | Single sign-on, multi-factor authentication, least privilege, two-person rule for exposure and egress changes, every sensitive read audited |
| Supply chain | Pinned and audited dependencies, signed builds, signed profiles verified at load, software bill of materials |
| Testing | External penetration test of the platform before internet exposure; internal "find the honeypot" red-team exercise before each wave is released |
| Operations | Patch policy for hosts and VM monitors; backups of state and configuration; restore tested |

## 5. Operational security

### 5.1 Attribution
Unattributed decoys (UC1) must not be traceable to the organisation: separate provider accounts, registrant details, DNS, certificates, payment method, administration paths. Persona content is fictional and checked against real company and personal names.

### 5.2 Branded decoys
Decoys that resemble the organisation (UC2) will be seen by security-rating vendors, cyber-insurers' scanners, attack-surface tools and journalists exactly as attackers see them: as vulnerable systems belonging to the organisation. Before deploying any:

- decide which names and address ranges are used, and keep them clearly separable from production;
- declare them to the rating vendors that offer a dispute or exclusion process, and to the insurer if relevant;
- declare them in our own attack-surface and vulnerability tools;
- prepare the communication line of §5.5.

This is why the recommended order (decision D3) puts branded decoys last.

### 5.3 Not fooling ourselves
Our own scanners, attack-surface platform and penetration testers will hit decoys. Their source addresses are declared, their traffic is tagged, and decoys are tagged in their inventories. Red-team exercises are the exception by design, agreed in advance with whoever runs them.

### 5.4 Secrecy of the catalog
The list of decoy addresses, personas and profiles is restricted. A leaked list ends the usefulness of every decoy on it.

### 5.5 Communication
A short prepared statement, agreed with communications and Legal, for the day someone publicly claims to have breached a system that is in fact a decoy.

## 6. Legal and compliance questions

| Topic | Question | Recommended position |
|---|---|---|
| **Personal data** | Source addresses, attempted credentials and internal user activity are personal data. On what basis, for how long, with what safeguards? | Legitimate interest in network security; privacy impact assessment in phase 0; retention per [06 §8](06-data-pipeline-and-intelligence.md#8-storage-and-retention); access restricted by role |
| **Attempted passwords** | Attackers replay real leaked passwords of real people, employees included. May they be stored and checked? | Store encrypted with restricted access; validity checking off until explicitly approved, and then only through a process designed with the identity team |
| **Employees** | Internal decoys record what an employee's workstation and account did. Does this count as employee monitoring? | Review with Legal and, where required, employee representatives; document purpose limitation: security incident detection only |
| **Vendor licences** | Do licence terms allow running vendor software and images as reference systems, and as twins? Do they allow reproducing vendor pages and assets in a Replica? | Lab use under proper licences; appliances capture-only (decision D4); profiles stay private; record the position per product in a licence register |
| **Trademarks and look-alikes** | Decoys display vendor logos and login pages. | Internal defensive use, no public redistribution, no use to collect credentials from legitimate users. Decoys are never linked from anything a real user would follow |
| **Hosting terms** | Do the providers' acceptable-use policies permit honeypots and the inbound attack traffic they attract? | Choose providers whose terms allow it; inform their abuse desks where they ask for it |
| **Liability for outbound harm** | What if a decoy is used to attack a third party? | Technical prevention (§2.2) is the answer; document it |
| **Evidence** | Can captures support a complaint or legal action? | Hash at capture, custody record on export; involve Legal before any external use |
| **Malware** | Possession and handling of malicious code. | Restricted storage and access; analysis in isolation; sharing only with established security partners |
| **Discovered flaws** | A decoy captures exploitation of an unknown flaw in a vendor product. | Coordinated disclosure to the vendor and the national CERT through a defined process |
| **Jurisdictions** | Sensors in several countries. | Limit sensor locations to jurisdictions reviewed by Legal; keep storage in the EU |
| **Entrapment and hack-back** | | The platform is passive. It never induces an attack on a real system and never acts against an attacker's systems |

## 7. Runbooks to write before go-live

1. Containment breach suspected (twin escape, unexpected outbound flow).
2. Platform component compromised.
3. Internal decoy hit.
4. Honeytoken used in production.
5. Decoy burned.
6. Candidate unknown flaw.
7. Abuse complaint received from a provider or a third party.
8. Public claim of breach involving a decoy.
9. Kill-switch test.
10. Evidence export for a case.

## 8. Risk register

| Risk | Likelihood | Impact | Mitigation | Owner |
|---|---|---|---|---|
| Decoy used to harm a third party | Low | High | Default-deny egress; fake internet; monitoring; kill switch | Platform lead |
| Path from decoy infrastructure to corporate network | Very low | Critical | Separate accounts and address space; no routes; external review of the network design | Platform lead, network team |
| Twin escape | Very low | High | Dedicated hosts; minimal VM monitor; patching; assume-breach zoning | Platform lead |
| Collected credentials leaked from the platform | Low | High | Field encryption; restricted role; retention limits | Platform lead, DPO |
| False indicator blocks legitimate traffic | Medium | Medium | Feed guard rails; allow-lists; expiry | SOC lead |
| Branded decoy harms security ratings or reputation | Medium | Medium | Decision D3; declarations; prepared statement | CISO |
| Licence dispute with a vendor | Low | Medium | Licence register; capture-only appliances; Legal review | Legal |
| Privacy complaint | Low | Medium | Impact assessment; retention; purpose limitation | DPO |
| Decoy list leaked | Low | High | Restricted access; rotation capability | Platform lead |
| Alert fatigue | High | Medium | Severity model; noise classes; SIEM receives medium and above only | SOC lead |
