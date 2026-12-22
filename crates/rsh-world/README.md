# rsh-world

Build-time generator and checker for the fictional worlds that sit behind RSHoney decoys:
organisation, sites, address plan, people, hosts, certificates, flows, partners and content
(mailboxes, file shares, CMS, network-device configuration, directory, DNS zones, shell
histories, process lists, logs). A world comes from a seed and a `WorldSpec`, is internally consistent,
is frozen into a versioned artefact with a content hash, and is checked so that nothing in it
contradicts itself or points at a real organisation or person.

The crate does nothing per request and opens no network connection. It calls no language
model: imported text enters through the `ImportedContent` path, with its origin and review
status recorded.

## Public API

```rust
// Generation: deterministic for a seed, spec, packs and catalogue.
let packs = Packs::builtin()?;                    // or Packs::replace(PackKind::…, yaml)
let catalog = Catalog::from_yaml_str(yaml)?;      // product facts, supplied by the caller (R1)
let world: World = rsh_world::generate(seed, &spec, &packs, &catalog)?;
let (world, report) = rsh_world::generate_with_report(seed, &spec, &packs, &catalog)?;

// Honeytokens: slots are planted at generation, filled by a minter, then traced.
pub trait TokenMinter { fn name(&self) -> &str; fn mint(&mut self, slot: &TokenSlot) -> Result<MintedToken, WorldError>; }
let n = fill_tokens(&mut world, &mut DeterministicMinter::new(b"key"))?;
let where_: Vec<TokenTrace> = trace_token(&world, "value-seen-in-the-wild");

// Personas for rsh-core, one per decoy host.
let persona: rsh_core::Persona = derive_persona(&world, &host_id)?;
let yaml: String = persona_yaml(&world, &host_id)?;
let all: Vec<rsh_core::Persona> = decoy_personas(&world)?;

// Checking.
let options = CheckOptions::from_packs(&packs);   // add DenyLists::from_yaml_str(…) to `deny`
let findings: Vec<Finding> = check(&world, &options);   // sorted, most severe first
assert!(!has_errors(&findings));

// Freezing, diffing, refreshing.
let frozen: FrozenWorld = freeze(&world)?;        // canonical JSON + SHA-256
let bytes = frozen.to_file_bytes();               // {"rsh_world":1,"sha256":"…","world":…}
let back: World = FrozenWorld::load(&bytes, freeze::DEFAULT_MAX_FROZEN_BYTES)?;  // verifies the hash
let d: Diff = diff(&old, &new)?;                  // entity by entity: Added / Removed / Changed
let (newer, report) = refresh(&world, later_now, &packs, &catalog)?;
let d = verify_refresh(&world, &newer)?;          // errors unless only additions (and `meta`)

// Imported content (written outside the crate, e.g. by an operator or a model).
let item = imported::pending(kind, lang, title, text, origin);
let id = imported::attach(&mut world, item)?;
imported::review(&mut world, &id, Review { … })?;
imported::apply(&mut world, &id, &ImportTarget::Document { … })?;   // approved items only
```

Modules: `rng` (own xoshiro256\*\* seeded per labelled stream through SHA-256), `calendar`
(zones, DST, holidays, working hours), `net` (IPv4 networks, allocation), `naming`, `text`
(template engine), `packs`, `catalog`, `spec`, `model`, `generate/*`, `tokens`, `persona`,
`check/*`, `freeze`, `refresh`, `imported`.

## Determinism

One RNG stream per labelled concern (`"people"`, `"share:dept-00003"`, …), derived from the
seed with SHA-256, so adding a generator does not shift the others. No `HashMap` ordering, no
floating point in the model or the canonical form, no library RNG, no clock. The golden hash
in `tests/fixtures/golden-world.sha256` pins the output across machines; regenerate it after
an intended generator change with `RSH_UPDATE_GOLDEN=1 cargo test --test determinism`.

## Inputs

### `WorldSpec` (serde)

`id`, `sector` (sector pack key), `country` (country pack code), `language` (defaults to the
country's first language), `people`, `sites`, `reference_time` (the world's "now", year
2000–2200), `organisation_name`, `domains`, `public_ranges`, `private_supernet` (inside
10/8, 172.16/12 or 192.168/16), `external_domains`, `products` (`product`, `role`, `count`,
`exposed`, `site`), `public_ca`, `naming` (override the naming pack to mirror an internal
convention), `content` (mailboxes 24, threads per mailbox 6, files per share 60, home
directories 12, CMS posts 18, log tail days 3, workstations, directory, background hosts 6,
turnover 120 ‰ a year; `dns_zones` and `network_devices` off), `ipv6` (absent: IPv4 only; see below) and `limits`
(people 20 000, hosts 40 000, sites 32, messages 50 000, files 100 000, log entries 200 000,
certificates 20 000, policies 2 000; every limit is capped at 1 000 000). `spec.validate()`
rejects anything outside these bounds before generation starts.

**Domains.** Generated domains are operator-supplied (`domains`, `external_domains`) or live
under the reserved example names of RFC 2606 / RFC 6761 (`.example`, `example.com`, …, listed
in `data/reserved.yaml`). The crate never invents a domain under a real public suffix, and the
checker's `NonFictionalDomain` rule reports any domain in the world that is neither.
Internal domains are `<label>.<public domain>`; documentation ranges (RFC 5737) are accepted
for public addresses with a warning.

**IPv6** (`ipv6: { prefix, public_prefix, servers, workstations, device_policies }`). Dual-stack worlds get
one /64 per subnet: sixteen per site carved in plan order from `prefix` (a unique-local
`fc00::/7` /48; a random RFC 4193 /48 when absent), and the public subnets' /64s from
`public_prefix` (operator-supplied; a /48 of the documentation prefix `2001:db8::/32` when
absent, which the checker flags like the IPv4 documentation ranges). Interface identifiers
follow `servers` and `workstations`: `v4_suffix` (`10.1.10.25` gives `::25`, the static
habit; the default for servers), `eui64` (from the MAC) or `random` (privacy addresses; the
default for workstations). Every interface gets `ip6`, exposed hosts `public_ip6`, device
interfaces and personas list both families. IPv6 is drawn from its own RNG stream after the
IPv4 plan, so turning it on changes nothing else.

**Switches that are off by default.** A specification that does not set them gives the same
bytes as before they existed (they are not serialised).

- `content.dns_zones`: `content.dns_zones` of the world holds `DnsZone { id, name, view:
  internal|public, host, records: [DnsRecord { name, data }] }` with `data` one of `a`,
  `aaaa`, `ptr`, `mx { preference, exchange }`, `cname`. Internal view: the directory domain
  (every host, the domain name itself at the domain controllers, service aliases), the
  organisation's side of its public domain (split horizon: DMZ servers and published names
  at private addresses, MX to the mail server), and reverse zones per /24 and /64. Public
  view: the published names and the mail exchanger at public addresses only. `host` is the
  domain controller that answers (absent for the public zone). SOA, NS, serials, timers and
  TTLs are not generated: they belong to the persona of the server that answers. Aliases,
  the MX preference and the roles behind the two domain names come from `dns` in the naming
  pack. A host that serves zones gets `dns-<zone>` content roots in its persona.
- `content.network_devices`: routers and switches get a `DeviceConfig` (interfaces, zones,
  default route, administrators with honeytoken password hashes, DNS/NTP, syslog, SNMP);
  switches list their site's VLANs, routers a route to each other site's subnets.
- `ipv6.device_policies`: firewall and VPN configurations get `addresses6`,
  `address_groups6` and `policies6` mirroring the IPv4 ones, numbered after them. The private
  prefix is unique-local, so policies towards the Internet are not mirrored; policies from
  outside reach the servers' public addresses; VPN pool rules have no IPv6 form.

**Background hosts.** Besides the decoys, `content.background_hosts` non-decoy servers (jump
hosts first, then a deterministic sample; never workstations, network devices or printers)
get shell histories, process lists, home-directory files and logs, so a pivot from a decoy
lands on lived-in hosts.

### Catalogue (`Catalog`, YAML)

Everything an attacker could fingerprint about a product comes from the catalogue the caller
supplies, never from the crate: product kind and family, editions, releases and patch
releases with dates, interface names, local admin account, services and ports, serial format,
certificate practice per role (issuer, key size, validity, renewal lead, SAN habits), shell
history and process templates, home-directory file templates (`shell.files`: `path`,
`mode`, `text`, `permille`, `people_only`, `requires`; `{token.ssh_key}` in `text` plants an
SSH private key slot whose context names the host the key opens), log descriptors, CMS
material (plugins, versions), plus `role_defaults` and `default_mac_ouis`. `Catalog::validate`
bounds every list and string (file paths relative, without `..`, octal modes).
`tests/fixtures/illustrative-catalog.yaml` is a **fictional, unverified** catalogue used only
by the tests (products named corvid-server, larkspur-linux, palisade-fw, tern-desktop,
quill-cms, kestrel-netos for switches and routers, wren-wlc and wren-ap for wireless,
plover-print for printers). Host roles include `wireless_controller`, `access_point` and
`printer` besides the servers, firewalls, VPN gateways, routers, switches and workstations.

### Data packs (`data/`, YAML, embedded; operator-replaceable)

`countries/{fr,gb,us}.yaml` (time-zone rule, holidays, working hours, given names, surnames,
cities, phone and postcode formats), `lang/{en,fr}.yaml` (mail, document, CMS, note and
weekday templates), `sectors.yaml` (department mixes, organisation name roots, partner
words), `roles.yaml` (host role profiles and thresholds, address layout), `naming.yaml`
(hostname and account conventions, and `firewall_objects`: the prefixes and suffix of the
address object names a generated configuration uses, required in a replacement naming pack),
`filetypes.yaml`, `reserved.yaml`, `placeholders.yaml`.
Provenance and licence: `data/NOTICE.md` — all written for this crate, names are short lists
of common names, reserved names come from the RFCs, no pack holds product facts. Replace any
pack with `Packs::replace(PackKind::Country | Sectors | Language | Roles | Naming |
FileTypes, yaml)`; packs are validated on load.

Template syntax: `{slot.path}` with slots such as `{to.given}`, `{org.name}`,
`{target.hostname}`, `{month}`; alternatives `[a|b|c]`; honeytoken markers
`{{token:slot-00001}}` are replaced by `fill_tokens`.

## Timelines

Founding, hires (accounts provisioned up to 14 days before), departures, password changes
bounded by the password policy, host install, patch (catalogue patch dates plus a lag) and
last boot inside the maintenance window, certificate chains renewed before expiry with the
practice's lead time, mail and documents in working hours in the organisation's time zone
(holidays and weekends excluded), logs ending 1–20 minutes before `reference_time`.

`refresh` advances `reference_time` (at most 400 days). It adds new threads and messages, new
log segments, renewed certificates (new entities with a `predecessor`), documents on the
department shares at each share's historical rate, and new hires (turnover from
`content.turnover_permille_per_year`, names unique per site so no directory name changes,
accounts created inside the window, a workstation each, department, site, staff and VPN group
memberships; and a mailbox, which joins the new mail threads, and a home directory, each in
the share the colleagues of the same standing have one). It also moves time forward on existing entities, after the previous reference
time only: departures (ordinary staff without administrative duty; account disabled, removed
from groups), logons and password rotations at expiry, patches (the newest patch of the
release line once the role's lag has passed, in a maintenance window) and reboots (with the
rebooted hosts' process lists rebuilt), and the directory entries that mirror all of this.
Once the logs reach `limits.max_log_entries`, a refresh rotates: the oldest segments go
(those past their stream's `rotation_days` × `retention` first), never the newest of a
stream, so a world can be refreshed for ever. Below the limit nothing is removed.
`verify_refresh` accepts only additions, such removals (from the old end of a stream that
goes on), the `meta` record and the fields in
`REFRESH_MUTABLE_FIELDS` (people: `left`, `disabled`, `last_logon`, `password_last_set`;
hosts: `patch`, `last_boot`; groups: `members`; file trees: `entries`; shells: `processes`;
directory: `attributes`; DNS zones: `records`, appended only), and checks that those only move forward: a departure is never
undone or backdated, a boot or logon never goes back, a share only gains entries (folders may
only see their modification time advance), processes change only on a reboot.

## Honeytokens

Slots (`password`, `password_hash`, `psk`, `snmp_community`, `ssh_key`, `api_key`, `url`,
`canary_email`) are planted in notes, shell histories, mail and device configurations, each
recorded with its location and context. `DeterministicMinter` produces synthetic values for
tests (`*.t.example`, `canary.example`). A production minter implements `TokenMinter` and
registers values with the tracing back end. `trace_token` maps a value seen in an attack back
to its slot, location and host.

## Personas

`derive_persona` maps a host to an `rsh_core::Persona`: identity (hostname, FQDN, NetBIOS
domain and forest when joined), OS facts from the catalogue, addresses with prefix and MAC,
current certificates as `CertificateSpec` (template = practice id), local admin, admin
relations, service accounts and honey accounts (from filled password slots aimed at the
host), and content roots `world:<world-id>/<collection>/<id>`. Tests validate every decoy
persona with `rsh_core::persona::check` (no errors) and a YAML round trip.

## Checker rules

Each finding carries a `Rule`, a `Severity` and an exact path such as
`file_trees[tree-00004].entries[Documentation/Runbook.txt]`. Rules: `FormatVersion`,
`DuplicateId`, `DanglingReference`, `DateOrder`, `FutureDate`, `BeforeFounding`,
`NamingConvention`, `DuplicateName`, `FqdnMismatch`, `MailDomain`, `AddressOutsidePlan`,
`AddressOverlap`, `DuplicateAddress`, `GatewayAssigned`, `ReservedRange`,
`DocumentationRange`, `PrivateSupernet`, `CertificateChain`, `CertificateName`,
`ImplausibleDistribution`, `Placeholder`, `DenyListed`, `NonFictionalDomain`, `TokenUnfilled`,
`TokenMarkerDangling`, `TokenPlacementOrphan`, `ImportedUnreviewed`, `ImportedHashMismatch`,
`ManagerCycle`, `DisabledActivity`, `LimitExceeded`, `Dns` (every inside host resolves,
addresses belong to a host on that side, PTR, MX and CNAME targets resolve, an alias stands
alone, zones are the organisation's own). One finding per rule and path (the most
severe wins), capped by `CheckOptions::max_findings`.

`Placeholder` matches the phrases of `placeholders.yaml` on whole words, case- and
accent-insensitively, in every name and free-text field, and its `sequences` as substrings.
The reserved example suffix that ends a domain name (`db01.corp.example`, `shop.test`,
`example.com`) is part of that name, not a word: it forms no phrase with the text around it,
so an SSH configuration with `HostName db01.corp.example` followed by `User alice` is not
"example user". The rest of the name is still read (`john.doe@corp.example` is "john doe"),
and a bare `example` or `test` outside a dotted name is an ordinary word. A sequence that
only occurs inside a planted secret (a password holding `%s`) is not residue.

Deny lists (`DenyLists::from_yaml_str`, ≤ 8 MiB): `organisations`, `people`, `domains`,
`address_ranges`, `words`. Matching is case- and accent-insensitive, on whole words, over
every name and every free-text field of the world. Operators should list their own company,
staff, customers and public figures.

## Verified and assumed

Verified by tests in this crate: determinism (repeat runs, four concurrent threads, golden hash,
different seeds differ), every naming pattern, no error-level finding on 300 random
seed/spec combinations (`RSH_WORLD_CASES=300 cargo test --test properties`), content refers
only to its own world, one mutation test per rule, deny lists and reserved names, token
slots filled and traced, personas accepted by rsh-core's checker, freeze/load/diff/refresh,
DNS zones, router/switch configurations and IPv6 policies (`tests/dns_devices.rs`, including
random seeds and sizes),
and bounds for 4 000 people / ~3 800 hosts (debug build: about 1 s to generate, under 50 MiB
peak; asserted at 30 s and 384 MiB).

**Not verified against any real system.** No product fact lives in the crate; the test
catalogue is fictional. Calendars, holidays, DST rules, name lists, organisation habits
(department mixes, mail volumes, working hours, renewal lead times, naming conventions) were
written for this crate from general knowledge and are plausible, not measured. Substitute
holidays are not modelled.

## Known gaps

- IPv6, background hosts, shell files with `ssh_key` slots, wireless and printer roles,
  refresh evolution, DNS zones and the new device configurations are tested against the
  fictional test catalogue only; no real catalogue has exercised them yet.
- DNS: no SRV, TXT or NS records, no delegation, no public reverse zones; only servers'
  and workstations' own names, the published names and the pack's aliases. Nothing here
  answers queries: an integration has to load the zones into a DNS decoy.
- Network devices have no routing protocols, ACLs or port assignments; there are no IPv6
  routes. Wireless controllers, access points and printers get addresses, names, patches and
  directory entries, but no device configuration, shell or log material.
- Device configurations do not change at a refresh.
- Refresh: departures leave mailboxes, home directories and workstations in place (as many
  organisations do) and never touch IT staff, heads or service-account owners; a release
  line never moves to a new major version; existing home directories and the IT notes do not
  grow. Generation itself still fails when the specification's history does not fit
  `limits.max_log_entries`, and so does a limit too small for one segment of each stream.
- Personas reference content by `world:` roots; the integration layer maps them to virtual
  filesystems, mail stores, directories and DNS servers.
- Directory attributes use neutral keys; mapping to a product schema belongs in the catalogue
  or the directory engine.
