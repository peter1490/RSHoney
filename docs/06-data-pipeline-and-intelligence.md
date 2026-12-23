# 06 — Data pipeline and intelligence

From packets to something a security team can act on.

## 1. What is captured

| Level | Content | Kept as |
|---|---|---|
| Packets | Every packet of every session, both directions | Capture file per session in the object store, with TLS keys |
| Transactions | One decoded exchange per protocol unit: an HTTP request and response, an SMTP command, an SSH authentication, a CLI command | Events |
| Bodies | Request and response bodies | Object store, addressed by hash |
| Credentials | User name, password or hash, method, result | Events; password encrypted at field level |
| Files | Uploads, and anything a twin fetched through the fetch proxy | Object store, addressed by hash |
| Interactive streams | Keystrokes and output on shells and CLIs; twin process and file activity | Events and replay streams |
| Decoy metadata | Which decoy, persona and profile version; which source answered; fidelity flag | On every event |

## 2. Event schema

Events follow the Elastic Common Schema field names where one exists, with an `rshoney.*` namespace for the rest, and a published mapping to OCSF. Reusing a common schema keeps SIEM parsing simple.

Illustrative transaction event (addresses from documentation ranges):

```json
{
  "@timestamp": "2026-12-14T03:12:44.218Z",
  "event": { "dataset": "rshoney.http", "category": ["network", "web"], "kind": "event" },
  "source": {
    "ip": "203.0.113.57", "port": 51844,
    "as": { "number": 64500, "organization": { "name": "Example Hosting" } },
    "geo": { "country_iso_code": "NL" }
  },
  "destination": { "ip": "198.51.100.20", "port": 443 },
  "network": { "transport": "tcp", "protocol": "http" },
  "tls": { "client": { "ja3": "…", "ja4": "…" }, "server": { "ja3s": "…" } },
  "http": { "request": { "method": "POST" }, "response": { "status_code": 200 } },
  "url": { "path": "/remote/hostcheck_validate" },
  "rshoney": {
    "decoy":   { "id": "dcy_7Q2…", "persona": "fw-edge-02", "profile": "fortinet-fortigate@7.2.4" },
    "session": { "id": "ses_9KD…" },
    "actor":   { "id": "act_41F…", "confidence": 0.82 },
    "response": { "source": "replica", "fidelity": "exact" },
    "attribution": {
      "vuln": ["CVE-2024-21762"], "stage": "trigger",
      "technique": ["T1190"], "tool": null, "confidence": 0.95
    },
    "novelty": 0.07,
    "capture": { "pcap": "obj://captures/ses_9KD…", "request_body_sha256": "…" }
  }
}
```

## 3. Pipeline stages

```mermaid
flowchart LR
  I["Ingest"] --> N["Normalise"] --> E["Enrich"] --> S["Sessionise"] --> A["Attribute"] --> C["Cluster and score"] --> R["Raise alerts"] --> P["Publish"]
  E -.-> ST[("Stores")]
  A -.-> ST
  C -.-> ST
```

| Stage | What it does |
|---|---|
| **Ingest** | Reads from the bus; validates against the schema; rejects and quarantines malformed events (the farm handles hostile input, so the pipeline does not trust it blindly) |
| **Normalise** | Decodes encodings, canonicalises paths and headers for matching while keeping the raw form |
| **Enrich** | Network and geography; reverse DNS; hosting, proxy, VPN and Tor classification; reputation services; the CTI platform; known research scanners; our own scanners |
| **Sessionise** | Groups transactions into sessions and sessions into visits across decoys |
| **Attribute** | Client fingerprints; tool identification; exploit and stage identification; ATT&CK technique; intent |
| **Cluster and score** | Actor and campaign clustering; novelty score; severity |
| **Raise alerts** | Evaluates alert rules; deduplicates; suppresses declared noise |
| **Publish** | SIEM, feeds, CTI platform, webhooks |

## 4. Attribution

### 4.1 Client fingerprints

| Fingerprint | From |
|---|---|
| TLS client hello | JA3 and JA4 |
| HTTP client | Header order and casing, user agent, accepted encodings, HTTP/2 settings |
| SSH client | Version string and key-exchange proposal (HASSH) |
| TCP client | Initial packet options and window |
| Behaviour | Request order, timing between requests, paths tried, reaction to errors |

The extended JA4 family (HTTP, SSH, TCP, certificate variants) is under a separate licence from the base TLS fingerprint; terms are checked before use.

### 4.2 Tools
A library of signatures for common scanners, exploit frameworks and their default settings, built from the same lab runs that produce the corpus: the tools are run against the reference systems, so their traffic is known exactly.

### 4.3 Exploits and stages
Three sources, combined:
1. Each vuln pack ships its own signature, so anything that triggers a pack is attributed with certainty.
2. A network intrusion-detection engine with public rule sets runs on a mirror of decoy traffic.
3. Public scanner templates are indexed in reverse: a request that matches a template's request shape is labelled with that template's vulnerability.

The stage reached (check, trigger, payload delivery, execution, interactive) is recorded, because "scanned for" and "exploited" are different events.

### 4.4 Source classes

| Class | Typical signs | Default handling |
|---|---|---|
| Research scanner | Published ranges, identifying reverse DNS or user agent | Informational, collapsed |
| Our own tooling | Declared source addresses | Tagged, suppressed |
| Commodity bot | High volume, one behaviour, many targets, known tool fingerprint | Low |
| Exploit sprayer | One exploit, many targets, automatic follow-up | By exposure |
| Hands-on operator | Irregular timing, adaptation to responses, interactive commands | High |
| Targeted | Only touches branded decoys, uses organisation-specific names or credentials | High or critical |

## 5. Novelty detection

The purpose is to notice exploitation of a flaw nobody has published yet.

A request scores high when it:
- targets a **pre-authentication surface** of a profile, especially an edge device;
- was a **miss**: no exact route, no validated class rule;
- matches **no signature** in vuln packs, intrusion-detection rules or scanner templates;
- has **exploit-like traits**: traversal sequences, over-long fields, serialised objects, shell metacharacters, unusual encodings, binary data where text is expected;
- comes from **few sources that did little else**, as opposed to a scanner walking a list;
- is **followed by** behaviour that presumes success: a second request to a path that would only exist if the first had worked.

High-novelty requests enter the triage queue (workflow W7 in [05](05-admin-backend.md)). The decisive step is the lab replay against patched and unpatched reference builds. Most candidates turn out to be new variants of known flaws or broken scanners, and the queue is tuned on that feedback.

## 6. Actor and campaign clustering

Sources are linked by evidence of decreasing strength:

1. **Honeytoken reuse** — a secret handed to one source and used by another. Near-certain link.
2. **Shared artifacts** — same payload hash, same webshell password, same command-and-control address.
3. **Shared fingerprints** — rare TLS, SSH or HTTP client fingerprints in combination.
4. **Shared behaviour** — same request sequence and timing.
5. **Shared infrastructure** — same small network, same hosting pattern.

Links are stored with their type and strength, so an analyst can see why two sources were joined and split them if the reason is weak.

## 7. Malware pipeline

```mermaid
flowchart LR
  F["File or fetched payload"] --> H["Hash and deduplicate"] --> T["Type and unpack"] --> ST["Static: signatures,<br/>capabilities, strings"] --> SB["Sandbox detonation<br/>(isolated)"] --> X["Extract configuration<br/>and indicators"] --> L["Link to session,<br/>actor, campaign"]
```

Scripts and webshells are the bulk of what decoys collect, so they get dedicated handling: deobfuscation, extraction of embedded addresses and credentials, family matching by structure. Detonation runs in the lab's isolated network. Samples never leave the platform unencrypted.

## 8. Storage and retention

Defaults, to be set with the privacy review (see [07](07-security-safety-legal.md)).

| Data | Hot | Then | Notes |
|---|---|---|---|
| Events | 90 days, interactive | 365 days in all, slower tier, then aggregated | Source addresses are personal data in many jurisdictions |
| Packet captures | 30 days for all sessions | Kept for sessions that are flagged, linked to a case, or above low severity | Largest volume |
| Bodies and artifacts | Kept, deduplicated by hash | | Small after deduplication |
| Attempted credentials | 90 days | User names kept in aggregate; passwords deleted | Field-level encryption; restricted role |
| Internal decoy events | As events | Subject to rules on employee data | Sources are internal hosts and accounts |
| Audit log | 13 months minimum | | Append-only |
| Case evidence | Life of the case plus the legal period, 365 days from the closure | | Hash-sealed |

## 9. Outputs

| Output | Content | Consumer |
|---|---|---|
| Alerts | Medium and above, with context and a link back | SIEM, chat, paging |
| Blocking feeds | Addresses, URLs, domains with confidence and expiry | Firewalls, proxies |
| Indicator sets | Hashes, addresses, fingerprints | EDR, CTI platform |
| Structured intelligence | Actors, campaigns, techniques, indicators, relationships | CTI platform |
| Detection content | Network, log and file rules, tested | Detection repository |
| Exposure notices | Exploited flaw plus our affected assets | Vulnerability management |
| Reports | Weekly, monthly, per subject | Team and management |
| Disclosure packages | Request, lab result, affected builds | Vendor, CERT |

**Guard rails on blocking feeds.** An address is published for blocking only when it reached an exploit stage or used a honey credential, never for a single probe. Entries expire. Research scanners, content-delivery networks, large shared egress points and anything on the allow-list are excluded. Every published entry links to the sessions that justify it.

## 10. Indicators of the pipeline's own health

| Indicator | Why it matters |
|---|---|
| End-to-end delay, packet to console | Freshness |
| Share of sessions attributed | Quality of signatures |
| Share of events from collapsed classes | Noise management is working |
| Novelty queue size and time to triage | Analyst load |
| Miss rate per profile | Fidelity (see [03](03-fidelity-engine.md)) |
| Feed entries reported as false positives | Trust in blocking |
| Dropped or quarantined events | Pipeline integrity |
