# 04 — System catalog

Which systems RSHoney emulates, in what order, and what each needs in order to pass for the real thing.

> The vulnerability identifiers below are initial candidates chosen for their history of mass exploitation. Each is checked against the vendor advisory and the known-exploited catalog when its pack is built. This document is not a vulnerability reference.

## 1. Selection criteria

A system enters the catalog, and is ordered within it, by:

1. **We run it.** Early warning matters most for the products in the organisation's own estate.
2. **Attackers want it.** Presence in the known-exploited catalog, role as an initial-access vector, volume seen on existing decoys.
3. **It is reachable.** Internet-facing by nature (mail, VPN, web) before internal-only.
4. **Cost of fidelity.** Availability of a reference installation and of a Twin.

## 2. Waves

| Wave | Theme | Systems |
|---|---|---|
| **1** | Proves the engine | Microsoft IIS 10 · Microsoft Exchange 2016/2019 · WordPress on Apache and nginx · Fortinet FortiGate (SSL-VPN and administration) |
| **2** | Edge devices | Palo Alto PAN-OS (GlobalProtect, management) · Cisco ASA/FTD (AnyConnect WebVPN) · Ivanti Connect Secure · Citrix NetScaler ADC/Gateway · SonicWall (SonicOS, SMA) · Check Point (Mobile Access, Gaia) · F5 BIG-IP · Sophos Firewall |
| **3** | Enterprise applications | SharePoint · Remote Desktop Web and Gateway · ADFS · VMware vCenter and ESXi · Confluence and Jira · GitLab · Jenkins · managed file transfer (MOVEit, CrushFTP, GoAnywhere) · remote-support tools · Zimbra and Roundcube · SAP NetWeaver · backup servers · Tomcat and WebLogic · phpMyAdmin · Drupal, Joomla, Magento |
| **4** | Infrastructure and internal | SSH on common Linux personas · RDP · SMB file servers · SQL Server, MySQL, PostgreSQL · Redis, Elasticsearch, MongoDB · LDAP and domain-controller façade · SNMP devices · printers · NAS · out-of-band management cards · WatchGuard, Zyxel, Juniper, pfSense/OPNsense, MikroTik · container and orchestrator APIs |

Wave 1 is chosen to exercise every hard part once: Windows web stack with a kernel front end (IIS), a large multi-protocol application with NTLM (Exchange), a live Twin (WordPress), and a closed appliance with non-HTTP protocols (FortiGate).

## 3. Wave 1 sheets

### 3.1 Microsoft IIS

| | |
|---|---|
| **Builds** | IIS 10.0 on Windows Server 2016, 2019, 2022; IIS 8.5 on 2012 R2 as an "old server" persona |
| **Surfaces** | 80, 443; optionally WebDAV, FTP |
| **Source of truth** | Windows reference in the lab. Replica in production; Windows Twin for qualified sessions |
| **Fidelity markers** | Default site files byte-identical · response header order per response class · entity-tag format derived from file time · two error styles: kernel HTTP driver (own server header, terse pages for bad host, bad URL, oversized request) and IIS (numbered sub-status pages) · `OPTIONS` and `TRACE` behaviour · short-name (tilde) probing responses · ASP.NET error page with framework version line, session cookie format, view-state fields · HTTP/2 settings · Schannel TLS fingerprint for the Windows build |
| **Vuln packs** | Short-name enumeration · CVE-2015-1635 (HTTP.sys range) · CVE-2021-31166 and CVE-2022-21907 (HTTP protocol stack) at outcome level · CVE-2017-7269 on an IIS 6 legacy persona · view-state deserialisation with a known machine key · Telerik UI CVE-2019-18935 and CVE-2017-9248 on an application persona |
| **Depth** | Hosted application personas (a line-of-business ASP.NET site, a file upload form). Webshell upload lands on a Windows Twin |

### 3.2 Microsoft Exchange

| | |
|---|---|
| **Builds** | Exchange 2016 CU23; Exchange 2019 at several cumulative updates; Subscription Edition when it becomes common in the wild |
| **Surfaces** | 443: OWA, ECP, EWS, Autodiscover, ActiveSync, MAPI over HTTP, RPC over HTTP, OAB, remote PowerShell · 80 redirect · 25 and 587 SMTP · optionally IMAP and POP |
| **Source of truth** | Exchange with its domain controller in the lab. Replica in production; Windows Twin pair for qualified sessions |
| **Fidelity markers** | Redirect chain from `/owa/` to the logon page with its exact query string · build number exposed in logon-page asset paths, in the OWA version header and in the ECP export-tool manifest, all agreeing · front-end server name header · per-endpoint authentication offers (Negotiate, NTLM, Basic with realm) · NTLM challenge target information: NetBIOS and DNS names of host and domain, operating-system build, consistent with the persona · back-end routing cookies and request-identifier headers · SMTP banner format and extended capability list · IIS markers of 3.1 underneath |
| **Vuln packs** | ProxyLogon chain (CVE-2021-26855, CVE-2021-27065) · ProxyShell chain (CVE-2021-34473, CVE-2021-34523, CVE-2021-31207) · ProxyNotShell (CVE-2022-41040, CVE-2022-41082) · CVE-2020-0688 (static validation key) · CVE-2021-42321 (post-authentication) |
| **Behaviours** | Password spraying and stuffing on OWA, EWS, ActiveSync and Autodiscover, with real failure timing · user enumeration side channels as on the real build |
| **Depth** | Honey mailboxes with generated history and seeded honeytokens, usable through OWA on the Twin · webshell landing paths used by the public chains, continuing on the Windows Twin |

### 3.3 WordPress

| | |
|---|---|
| **Builds** | Current core and the two previous branches; a rotating set of popular plugins and themes, some at vulnerable versions |
| **Stack personas** | Apache with PHP module on Debian/Ubuntu · nginx with PHP-FPM · shared-hosting style with a control-panel footprint |
| **Surfaces** | 80, 443; SSH and FTP on hosting personas |
| **Source of truth** | Live Twin: real WordPress in a micro-VM. The Replica acts as a cache for anonymous requests. Exact by construction |
| **Fidelity markers** | Come free with the real software: generator tag, `readme.html`, asset versions and hashes, REST index, XML-RPC method list, login cookies, author redirects, plugin readme files, feeds, sitemaps. The work is in the *site* persona: a believable organisation, posts with a publishing history, users, media, comments, a theme that is not the default |
| **Vuln packs** | Real vulnerable plugins installed in the Twin, no emulation: File Manager CVE-2020-25213 · WP Automatic CVE-2024-27956 · Essential Addons for Elementor CVE-2023-32243 · Really Simple Security CVE-2024-10924 · LiteSpeed Cache CVE-2024-28000 · plus weak administrator password per persona |
| **Behaviours** | Login brute force, XML-RPC multicall amplification, user enumeration through REST and author archives |
| **Depth** | Real wp-admin; real PHP execution in the micro-VM; outbound traffic to the fake internet |

### 3.4 Fortinet FortiGate

| | |
|---|---|
| **Builds** | FortiOS 6.4, 7.0, 7.2, 7.4 at pinned patch levels; hardware personas (desktop and mid-range models) and VM |
| **Surfaces** | SSL-VPN portal and administration interface on 443, 8443, 10443 as configured · SSH 22 · FGFM 541 · IKE on UDP 500 and 4500 · SNMP |
| **Source of truth** | Licensed VM and owned hardware in the lab, capture only. Replica in production; dressed twin after code execution |
| **Fidelity markers** | Factory certificate with the device serial number as common name and the vendor's issuing chain · the SSL-VPN daemon's distinctive response headers · login page and static assets byte-identical, with entity tags and dates that match the build (public research maps these to versions) · language-file and login-check endpoints · administration interface and its API error format · SSH version string and key-exchange proposal · IKE vendor identifiers and retransmission timing · SNMP system description and object identifier |
| **Vuln packs** | CVE-2018-13379 (path traversal disclosing session file) · CVE-2022-40684 (administrative API authentication bypass) · CVE-2022-42475 and CVE-2023-27997 (SSL-VPN pre-authentication, outcome level) · CVE-2024-21762 (SSL-VPN out-of-bounds write, outcome level) · CVE-2024-23113 (FGFM) · CVE-2024-55591 (administrative websocket authentication bypass) |
| **Behaviours** | Credential stuffing on the SSL-VPN login, with the real failure responses and lockout |
| **Depth** | Administration interface and CLI emulator over a generated configuration consistent with the persona's world. Configuration backup and `show` commands return honeytokens: administrator hashes, pre-shared keys, directory bind credentials, VPN user list |

## 4. Wave 2 summary

All are closed appliances: lab oracle for capture, Replica in production, dressed twin after code execution, CLI emulator where the product has one.

| Product | Primary surfaces | Fidelity markers that matter most | Initial vuln packs |
|---|---|---|---|
| **Palo Alto PAN-OS** | GlobalProtect portal and gateway; management web interface; SSH | Portal and pre-login responses; static-asset dates and entity tags used for version inference; certificate defaults; management login page | CVE-2024-3400 (GlobalProtect file creation to command injection) · CVE-2024-0012 with CVE-2024-9474 (management authentication bypass and escalation) · CVE-2025-0108 (management authentication bypass) |
| **Cisco ASA / FTD** | Clientless and AnyConnect WebVPN; ASDM; SSH; IKE; SNMP | Portal paths and cookies; AnyConnect XML exchange and its headers; self-signed certificate defaults; IKE fingerprint | CVE-2018-0296 · CVE-2020-3452 (read-only path traversal) · CVE-2023-20269 (brute-force weakness) · CVE-2024-20353 and CVE-2024-20359 · CVE-2025-20333 and CVE-2025-20362 |
| **Ivanti Connect Secure** | Web portal; REST API; IF-T/TLS | Welcome page and asset hashes that reveal the version; session cookies; API error format | CVE-2019-11510 (file read) · CVE-2023-46805 with CVE-2024-21887 (bypass and command injection) · CVE-2024-21893 · CVE-2025-0282 and CVE-2025-22457 (outcome level) |
| **Citrix NetScaler ADC / Gateway** | Gateway logon page; management interface; SSH | Logon-point assets and their hashes; cookie names and formats; FreeBSD-based stack fingerprint | CVE-2019-19781 (traversal to code execution) · CVE-2023-3519 · CVE-2023-4966 (memory disclosure of session tokens) · CVE-2025-5777 (memory disclosure) |
| **SonicWall SonicOS / SMA** | SSL-VPN portal; management; SonicOS API | Portal pages; API authentication responses; certificate defaults | CVE-2021-20016 (SMA 100) · CVE-2024-40766 (access control) · CVE-2024-53704 (SSL-VPN authentication bypass) |
| **Check Point** | Mobile Access portal; Gaia portal | Portal pages; server headers; certificate chain from the internal authority | CVE-2024-24919 (file read) |
| **F5 BIG-IP** | Traffic management interface; iControl REST; SSH | Login page; persistence cookie format; REST error format | CVE-2020-5902 · CVE-2021-22986 · CVE-2022-1388 · CVE-2023-46747 |
| **Sophos Firewall** | User portal; web administration | Login pages and controller endpoints; certificate defaults | CVE-2020-12271 · CVE-2022-1040 · CVE-2022-3236 |

Memory-disclosure packs (NetScaler, older FortiGate session file) are high-value: the "leaked" session tokens are honeytokens, and an actor who replays one identifies themselves on the second visit.

## 5. Waves 3 and 4

Sheets are written when the wave starts, from the same template. Notes that affect planning:

- **Applications we can install ourselves** — open-source ones, and commercial ones whose licence allows it — follow the WordPress model: live Twin, Replica as cache. They are cheap to add once the Twin farm exists.
- **SharePoint, Remote Desktop Web, ADFS** reuse the IIS, NTLM and Windows Twin work of wave 1.
- **vCenter and ESXi** need large reference VMs in the lab; Replica only in production.
- **Generic services** (SSH, RDP, SMB, databases) are mostly for internal tripwires. For these the persona matters more than the product: a file server named and populated like a real one in that segment.
- **Wave 4 firewalls** (WatchGuard, Zyxel, Juniper, pfSense/OPNsense, MikroTik) reuse the wave 2 method; they are ordered by what the organisation and its subsidiaries or suppliers run.

## 6. Adding a system: definition of done

1. Reference installation in the lab at pinned builds, with snapshots; licence position recorded.
2. Product corpus assembled: tool probes, vendor-client flows, product-specific malformed input.
3. Captures taken and variability analysis clean: no unclassified variable bytes.
4. Profile compiled; coverage report reviewed.
5. Persona template: what facts this product exposes and where.
6. Vuln packs for the flaws selected, each verified against scanner and proof-of-concept verdicts.
7. Post-authentication depth: generated configuration or content, CLI emulator or Twin image.
8. Fidelity gate passed; anti-detection checklist passed.
9. Attribution signatures and parsers added to the pipeline.
10. Canary deployment for two weeks; miss rate reviewed; then fleet release.
11. Sheet written in this document.

## 7. Rapid response to a newly exploited vulnerability

The moment a decoy pays for itself is the week a new edge-device flaw is exploited in the wild.

| When | Action |
|---|---|
| **Before disclosure** | Nothing to do: decoys of that product are already recording. Exploitation of an unknown flaw shows up as high-novelty requests on a pre-authentication surface. See novelty detection in [06 §5](06-data-pipeline-and-intelligence.md#5-novelty-detection) |
| **Disclosure, within 24 h** | Triage: is the product in the catalog, and do we run it? Search stored traffic backwards for the newly published indicators and request shapes |
| **Public check or proof of concept, within 72 h** | Product in catalog: vuln pack with detect and trigger stages built in the lab and released. The decoys now answer as vulnerable and capture the follow-up payloads |
| **Product not in catalog but we run it, within 5 working days** | Fast-track a surface-only profile: login page, version markers, the vulnerable endpoint |
| **Continuously** | Observed exploitation is correlated with our real exposure and pushed to the SOC. See workflow W1 in [05](05-admin-backend.md) |
