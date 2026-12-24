# rsh-world

Build-time generator and checker for the fictional worlds that sit behind RSHoney decoys:
organisation, sites, address plan, people, hosts, certificates, flows, partners and content
(mailboxes, file shares, CMS, network-device configuration, directory, DNS zones, shell
histories, process lists, logs, and the operating-system files of lived-in hosts). A world comes from a seed and a `WorldSpec`, is internally consistent,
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

// The files of a lived-in host (hosts built from a captured operating-system image).
let fs: HostFs = HostFs::of(&world, &host_id)?;
for e in fs.entries() { /* path, kind, mode, uid, gid, size, mtime, target, content */ }
let text: Option<&str> = fs.read("/var/log/auth.log");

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
`check/*`, `freeze`, `refresh`, `imported`, and for captured systems `image` (packages,
files, users of a capture and its layers), `system` (what a host installed and when),
`logfmt` (line layouts), `hostfs` (the files of a host).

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
  `aaaa`, `ptr`, `mx { preference, exchange }`, `cname`, `ns`, `txt`, `srv { priority, weight,
  port, target }`. Internal view: the directory domain
  (every host, the domain name itself at the domain controllers, service aliases), the
  organisation's side of its public domain (split horizon: DMZ servers and published names
  at private addresses, MX to the mail server), and reverse zones per /24 and /64. Public
  view: the published names, the mail exchanger and the mail domain's texts at public addresses
  only. Inside zones name their server (NS at the domain controller), the directory domain and
  the mail domain have the SRV records of the services their roles offer, and the mail domain
  has SPF and DMARC texts in both views (`services`, `texts`, `name_servers` in the `dns`
  section of the naming pack). `host` is the domain controller that answers (absent for the
  public zone). SOA, serials, timers and TTLs are not generated: they belong to the persona of
  the server that answers. Aliases,
  the MX preference and the roles behind the two domain names come from `dns` in the naming
  pack. A host that serves zones gets `dns-<zone>` content roots in its persona.
- `content.network_devices`: routers and switches get a `DeviceConfig` (interfaces, zones,
  default route, administrators with honeytoken password hashes, DNS/NTP, syslog, SNMP);
  switches list their site's VLANs, routers a route to each other site's subnets.
- `ipv6.device_policies`: firewall and VPN configurations get `addresses6`,
  `address_groups6` and `policies6` mirroring the IPv4 ones, numbered after them, and every
  device `routes6` mirroring the IPv4 routes that have an IPv6 form. The private
  prefix is unique-local, so policies towards the Internet are not mirrored; policies from
  outside reach the servers' public addresses; VPN pool rules have no IPv6 form.

**Captured catalogue: Debian 13** (`catalogs/debian-13/`): a pinned `debian:trixie` image
with the usual server packages (openssh-server, rsyslog, cron, sudo and, one layer each,
postfix, vsftpd, samba, mariadb-server, postgresql, redis-server, apache2, nginx, slapd)
installed from a dated snapshot archive, booted with systemd and driven by clients;
`PROVENANCE.md` says where each part comes from, `NOTICE.md` the licences, and
`capture/` holds the scripts (`debian-13/capture.sh`, which also runs `started.sh`,
`cron.sh`, `history.py`, then
`python3 -I reduce.py CAPTURE HISTORY CRON catalogs/debian-13`; the reducer is reproducible:
the same captures give the same bytes). The traffic mix, shell histories, administrators' home
files (an SSH key, its client configuration) and which role gets which application are
written by the crate (`capture/debian_profile.py`). It is 1.7 MiB of
YAML; a 60-person world built from it stays under 16 MiB frozen.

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

**Optional fields for captured systems.** A catalogue without them builds the same world,
byte for byte, as before they existed.

- `image` on an operating system: the captured system (`base`: packages, files with mode,
  owner, size, time and text, users, groups, shadow line shapes), the capture reference and
  date, package version `history` (`[package, version, date]`, in date order per package) and
  the first lines its services sent (`banners`).
- `overlay` on an application: what installing it adds to that system (the same shape as
  `base`, plus `removed_packages`, the `requested` packages and, when the application's version
  is that of another one than the first of `requested`, `version_package`).
- `role_applications`: which application a server of each role runs.
- On a log descriptor: `layout` (how a line is written), `boot` (lines written at a start),
  `schedule` (lines at fixed minutes), `includes` (streams of any product that the same file
  also holds, such as `mail` in the system log), and on an event `follow` (lines that follow
  it, such as a session's end) and `account` (a real login account of the host).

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

## Lived-in hosts

For every decoy and background server whose operating system has an `image`, the world holds a
`HostSystem` (`content.host_systems`): which layers, the package runs (installation, each
application, upgrades) with the date whose versions each installed, the added accounts with
their groups, and local mail. `content.system_images` keeps the captured images those
hosts use, once, pruned to the packages they install.

`HostFs::of(world, host)` puts the files together, as a pure function of the world: the
captured tree (without bytes where the capture has none, but with its size, and with the
directories a daemon makes only when it first runs: the mail queues, for one), the accounts
(`passwd`, `group`, `shadow`, `gshadow`), homes with skeleton files, shell histories and the
files the catalogue's shell templates give an account (SSH keys and client settings), mail
spools in mbox form (welcome mail of each account, and on a mail server the organisation's
messages), file shares under `/srv/samba` and `/var/www` with their owners, `/etc/hostname`,
`hosts`, `resolv.conf`, `network/interfaces` (IPv4 and, on a dual-stack world, IPv6),
`machine-id`, `localtime`, `postfix/main.cf`, `samba/smb.conf`, `aliases`,
`debian_version`, the `dpkg` database (`status`, one `info/<package>.list` per package with
the paths the host has of it) with `dpkg.log` and `apt/history.log` for the runs, and
logs in each daemon's own line format, rotated by period (a period without lines is not
rotated, as with `notifempty`). A log descriptor without a path has no file of its own: its
lines reach the files whose descriptor `includes` it (the system log takes mariadb's and
slapd's start lines that way), and `clock` formats the time a daemon writes inside its own
message. Field templates of a log can also use `noepoch` and `revision`, the parts of the
package version, `boot_pid`, the process of the stream's daemon since the newest start of the
host, and `user8`, a login name padded as `sudo` writes it. The delivery lines of
`mail.log` (Postfix) or `exim4/mainlog` (hosts whose Exim was not replaced) are not log
entries of the world: `HostFs::of` writes them from the messages in the host's mailboxes. A
package named after its version (the kernel) gets the name and files of each version the
host has had, and keeps the older ones. Paths that are not absolute and
normalised are left out, and at most 100 000 entries are built.

Versions follow the runs: a package has the version that the history had on the date of the
newest run that installed or upgraded it. So `dpkg`, `apt` history, the service banners in the
persona (`facts.banners`, only while the package has the captured version) and
`InstalledSoftware` agree, and `/etc/debian_version` matches the patch level. What an
application brings includes what `apt` installs with it by default (recommended packages).

### How `rsh-farm` takes `world:` roots

`derive_persona` lists content roots `world:<world-id>/<collection>/<entity>`. For a host with
files it adds one named `system`, collection `host_systems`, mounted at `/`: build it with
`HostFs::of(&world, &host_id)` and map each `FsEntry` to the virtual filesystem (`user_name`
and `group_name` name the numbers; `content: None` is a file of `size` bytes whose content was
not captured). That tree already holds the host's shares, home directories, mail spools,
shell histories and logs, so a decoy that mounts `system` mounts no other file collection over
it. The other collections (`file_trees`, `mailboxes`, `shells`, `log_streams`, `directory`,
`principals`) are unchanged; log streams of captured hosts carry their `layout` (the same
placeholders as the farm's layouts) and `includes`. A stream with an empty `path` has no
file of its own, only the files that include it (today the farm warns that its path is not
absolute and leaves it out). Fill the token slots before
`HostFs::of`, as for every other collection: password hashes, keys and notes are slots.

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

On captured systems a refresh also applies the upgrade of a patch installed since the last
reference time (a `PackageRun`, which moves the versions in `dpkg`, the logs and the
applications; a patch installed after a newer point release leaves the newer level) and gives
the accounts, groups and mail of arrivals. Device configurations gain the VPN users of
arrivals and lose those of leavers. Active people's home directories gain files at the rate of
the past (at most eight a tree), and the IT share gets a new note about one time in two
months (the `it_share` templates, numbered when one exists).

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
addresses belong to a host on that side, PTR, MX, CNAME, NS and SRV targets resolve, texts fit
a record, an alias stands alone, zones are the organisation's own), `HostFiles` (the built
files of each lived-in host, at most 256 hosts: accounts, groups and shadow agree; every entry
has a directory, a known owner and no future time; each added account has its home and mail;
`dpkg` has the versions the host runs and each application its package, and `dpkg.log` installs
nothing before the date the history gives that version; the log lines of
every lived-in host fall between its installation and the reference time, and boot messages
agree with its last boot). One finding per rule and path (the most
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
DNS zones, router/switch configurations, IPv6 policies and routes (`tests/dns_devices.rs`,
including random seeds and sizes), the captured catalogue end to end (`tests/debian.rs`:
checker, determinism, bounds, versions against banners and applications, logs against install
and boot times, homes and mail, shell history commands existing on the host, dual stack,
refresh, random seeds, sectors, countries, sizes and ages, mutations the checker must find,
hostile host systems and damaged catalogues; a host for each of the nine applications, with
its daemon's runtime directories, start lines and configuration checksums),
and bounds for 4 000 people / ~3 800 hosts (debug build: about 1 s to generate, under 50 MiB
peak; asserted at 30 s and 384 MiB).

**Compared with a real system** (Debian 13, `capture/debian-13/verify.sh`, which lays the
files of one generated host of each application over the pinned image with that
application's package), run on 2026-12-24 on a 60-person world (seed 7, the hosts that
`examples/export-host.rs` writes):

| generated host | paths both systems have | differing kind, mode, owner or group | paths in package lists that no real list has | packages in both / with another version |
|---|---|---|---|---|
| postfix | 3037 | 0 | 0 of 2370 | 168 / 0 |
| samba | 3424 | 0 | 0 of 2644 | 245 / 0 |
| apache2 | 3393 | 0 | 0 of 2673 | 186 / 0 |
| nginx | 2531 | 0 | 0 of 2193 | 148 / 20 |
| postgresql | 3716 | 0 | 0 of 2649 | 197 / 30 |
| mariadb | 3114 | 0 | 0 of 2507 | 205 / 0 |
| redis | 2524 | 0 | 0 of 2185 | 151 / 0 |
| slapd | 2680 | 0 | 0 of 2316 | 163 / 0 |
| vsftpd | 2541 | 0 | 0 of 2202 | 152 / 19 |

This run was made before the kernel history, the redis log's owner and the mail changes of
the same day and was not repeated (on a host behind the newest point release the kernel
paths now carry an older version's name, which the real lists will not have).
A host with other versions is one or more point releases behind the pinned image. With the
generated files applied, `pwck`, `grpck`, `dpkg -l`, `sshd -t` and `ifup --no-act` succeed on
all nine, and so does the check of each daemon: `postfix check`, `testparm`, `apache2ctl
configtest`, `nginx -t` (without its IPv6 listener: the containers have no IPv6),
`pg_lsclusters` with a `postgresql.conf` present (that reads little of the configuration),
`mariadbd --help --verbose` (reads the option files), `slaptest`, and three seconds of
`redis-server` and `vsftpd` (IPv4 only) without them giving up. `dpkg --audit` reports the
missing `md5sums` files (see Known gaps). The programs judge the form and the agreement of
the files; nothing there shows that a generated history is likely.

**Captured** (`catalogs/debian-13/PROVENANCE.md`): packages and versions, files with owners,
modes, sizes and times, `/etc` text, users and groups, service banners, log line layouts.
**Assumed**: the traffic mix (which requests, logins and `sudo` commands; the size of each
access-log answer is Apache's captured one for `/`, the size of nginx's default page, or each
server's captured one for a missing page), shell histories and home
files, which role runs what,
application uids,
the `/etc/network/interfaces` stanzas and `resolv.conf`, `machine-id` form, the mbox and
welcome mail, the boot lines' order within a minute, that IPv4 is preferred to unique-local
IPv6 (so inside clients appear with IPv4 addresses). The fictional test catalogue is not
compared with anything, and calendars, holidays, DST rules, name lists, organisation habits
(department mixes, mail volumes, working hours, renewal lead times, naming conventions) and
the DNS record choices are written for this crate from general knowledge and are plausible,
not measured. Substitute holidays are not modelled.

## Known gaps

- Only Debian 13 has a captured catalogue. No other distribution, no embedded (OpenWrt) or
  appliance catalogue: wireless controllers, access points, printers, routers, switches,
  firewalls and the device configurations are still exercised by the fictional test
  catalogue only.
- Lived-in host files: no `/etc/fstab` (the image's is unconfigured) and no `/proc`, `/sys`
  or `/dev`; `wtmp`, `btmp`, `lastlog` and the journal have no records; the package database
  has no `md5sums` (`dpkg --audit` reports each package, `dpkg -V` has nothing to check) and
  no `Conffiles` in `dpkg -s`; host keys, certificates and binaries have a size but no bytes.
- What a running daemon writes besides its directories and logs (pid files, sockets, the
  copies postfix keeps in its chroot) is not built.
- Logs: samba, mariadb and slapd write only what their start says (samba to `log.smbd` and
  `log.nmbd`, the others to the system log); their logs have no lines for client activity.
  nginx's `error.log` stays empty.
  No `systemd-logind` session lines (a container numbers sessions differently);
  rotated logs are plain `.1`, never `.gz`. A quiet daemon's start lines can be in `.1`
  or, once two later batches exist, nowhere.
- The version history has one point per point release, so a security upload between two
  point releases shows from the later one.
- Logs of a captured host cover only `log_tail_days`; a quiet daemon's file can be empty.
- Mail logs hold one delivery per message in a mailbox, SMTP ones as submitted from
  localhost: no rejected clients, bounces or queue runs. `rsh-farm` writes logs from the
  world's log entries, so its `mail.log` has the daemon's start only.
- Kernels other than the captured one have its file names under their version, with its
  file sizes. The `linux-image-amd64` metapackage is not listed.
- A log line that is the same on every message of a kind (`delay=0.05`) stays so; `sudo`'s
  terminal is not tied to an ssh session.
- Weekly logs rotate on Thursdays (logrotate: Sunday); `dpkg.log` and apt's logs never
  rotate, although their rules say monthly.
- `dpkg.log` and apt's history have no removal (`Remove:`) or trigger lines, and `status` has
  none of `Source`, `Replaces`, `Recommends`, `Suggests`, `Breaks`, `Conflicts`, `Homepage` or
  the long description.
- The two process numbers of a `vsftpd` session (`CONNECT`, `LOGIN`) are unrelated.
- The process list and the logs give different pids for the same daemon (`ps` against
  `redis-server.log` or `mail.log`).
- A world file from the operator is not bounded in every way when a host's files are built
  from it: many thousand package runs take seconds (the work is runs times history rows), and
  every mail delivery is held with its own copy of the body before a mailbox is cut to 1 MiB
  (20 messages of 1 MB to 26 accounts: about 500 MB). In review nothing in the product built
  host files from a world it had not generated itself.
- The checker has no rule for mail logs against mailboxes, daemon process numbers, the order
  of a daemon's lines or log owners; `tests/debian.rs` asserts them on generated worlds.
- DNS: no delegation, no public reverse zones; nothing here answers queries: an integration
  has to load the zones into a DNS decoy.
- Network devices have no routing protocols, ACLs or port assignments.
- Refresh: departures leave mailboxes, home directories and workstations in place (as many
  organisations do) and never touch IT staff, heads or service-account owners; a release line
  never moves to a new major version; a device configuration changes only in its VPN users.
  Generation itself still fails when the specification's history does not fit
  `limits.max_log_entries`, and so does a limit too small for one segment of each stream.
- Personas reference content by `world:` roots; the integration layer maps them to virtual
  filesystems, mail stores, directories and DNS servers. `rsh-farm` does not yet take the
  `host_systems` collection.
- Directory attributes use neutral keys; mapping to a product schema belongs in the catalogue
  or the directory engine.
