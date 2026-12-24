# Provenance: captured Suricata EVE records

Real alert records, one JSON object per line, as the sensor wrote them (nothing edited).

## Sensor

| file | sensor | package |
|---|---|---|
| `suricata-7.0.10.eve.json` | Suricata 7.0.10 RELEASE | Debian trixie `suricata` 1:7.0.10-1+deb13u4 |
| `suricata-8.0.8.eve.json` | Suricata 8.0.8 RELEASE | Debian trixie-backports `suricata` 1:8.0.8-1~bpo13+2 |

Images built from `capture/suricata/Dockerfile` (base `debian:trixie-20261123-slim`). Run
offline on recorded pcaps with `capture/suricata/run.sh`, which sets `HOME_NET` to the rig's
targets and turns on rule metadata and references in the alert records.

## Rules

* `capture/suricata/local.rules`, written for this project (sids 9000001 to 9000005).
* Emerging Threats open rules, `https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz`,
  fetched 2026-12-24, SHA-256
  `25becb71c0d2dd78852a8b793ac2e8ec9038bb9fcbab2e05d233b603fecd65ab`, all 53 296 rules of the
  two sets loading without error. Of the ET rules, the records here name only ones with sids
  2000000 to 2799999, which are under the BSD licence in `LICENSE-emerging-threats-BSD.txt`
  (Copyright (c) 2003-2026, Emerging Threats). The rule files are not copied.

## Traffic

Captured 2026-12-24 on the rig of `capture/up.sh` (an internal Docker network, no egress):

* `ids-a` of `capture/capture.sh`: five inert requests, one per local rule;
* `nuclei-cves` of `capture/capture.sh`: nuclei 3.11.1 with the `http/cves` and
  `http/vulnerabilities` templates of nuclei-templates v10.5.4 against nginx 1.30.9.

## Selection

From the alerts of the two pcaps, at most a few per form in which an alert can name a
vulnerability: all local rules; two ET rules with two CVEs in one metadata value; three with
one; two whose message or references name a CVE but the metadata does not; two with only a
technique; two naming nothing.

## What the records show

* `alert.metadata` holds lists of strings; a `cve` value may join several identifiers
  (`CVE_2021_35064_CVE_2021_36356`).
* Suricata 7.0.10 writes no rule references.
* Suricata 8.0.8 writes `alert.references` as URLs built from `reference.config`
  (`https://cve.mitre.org/cgi-bin/cvename.cgi?name=2021-44228`), not as `type,value`.
* HTTP transactions carry `http.url` (the request target) and `http.http_method`.
