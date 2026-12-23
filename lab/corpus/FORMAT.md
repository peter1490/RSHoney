# Probe corpus and target definition — formats 1 and 2

This file is the reference for the files under `lab/corpus/` and `lab/refs/`. The loader and
linter live in `crates/rsh-lab` (`rsh-lab corpus lint`). Plan background: `docs/03-fidelity-engine.md` §4–§5, §10.
Format 2 (§2.1) extends format 1; the loader reads both. Every set of `lab/corpus/` is format 1
today, and the published profiles are bound to the SHA-256 of their (format 1) set: new probes
go into a new set version, written in format 2 when they need its features.

## 1. Layout

```
lab/
├── corpus/
│   ├── FORMAT.md                 this file
│   └── <set>/                    one directory per probe set, named after the set
│       ├── baseline.yaml         any number of files; each holds ONE probe set document
│       └── malformed.yaml        every file in the directory declares the same `set` and `version`
├── refs/
│   └── <ref>/target.yaml         one reference instance (or candidate decoy): services, variant, persona facts
└── captures/                     capture output (git-ignored), see crates/rsh-lab/FORMATS.md
```

Files are read in file-name order. A set is the union of the probes of all its files. `version`
must be the same in every file of a set and is bumped whenever a probe is added, removed or
changed; a profile records the corpus it was gated against as `<set>@<version>`.

## 2. Probe set document

```yaml
set: http-core            # must equal the directory name; kebab-case
version: 1                # positive integer; same in every file of the set
description: Core HTTP/1.x probes
defaults: { transport: tcp, service: http }   # applied to every probe of THIS file that does not override them
probes:
  - id: get-root          # kebab-case, unique in the set (across all its files)
    description: Plain GET of the root
    tags: [baseline, "class:root"]
    # transport: tls      # optional per-probe override of defaults.transport
    # service: https      # optional per-probe override of defaults.service
    steps:                # one connection, executed in order
      - send: "GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n"
      - recv: { until: idle, idle_ms: 1500, max_bytes: 1048576, timeout_ms: 10000 }
      - sleep_ms: 200
      - starttls: {}
      - close: { mode: fin }
```

### Top-level fields

| Field | Required | Meaning |
|---|---|---|
| `set` | yes | Set name, kebab-case, equal to the directory name |
| `version` | yes | Integer ≥ 1 |
| `format` | no | Corpus format, `1` (default) or `2`; the same in every file of the set |
| `held_out` | no | `true`: a held-out set (§2.2); the same in every file of the set |
| `description` | no | Free text |
| `defaults.transport` | no | `tcp` (default), `tls` (TLS from the first byte, permissive client) or `udp` |
| `defaults.service` | no | Service name, resolved through the target definition (`services:` in `target.yaml`) |
| `probes` | yes | List of probes, at least one |

### Probe fields

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | kebab-case (`[a-z0-9]+(-[a-z0-9]+)*`), unique in the set |
| `description` | no | Free text |
| `tags` | no | Free labels. Conventions: `baseline`, `malformed`, `class:<route-class>` (groups probes for the timing test and for class rules), `tool:<name>` (probe taken from a tool, e.g. `tool:nmap`), `vuln:<id>`, `body-not-sent` (the request announces a body it does not send) |
| `transport`, `service` | no | Override the file defaults |
| `steps` | yes | At least one step; each step is a map with exactly one key |

A probe with no `service` after defaults are applied is an error. Unknown keys at the probe or
set level are reported by `rsh-lab corpus lint` as warnings (they are kept, not interpreted).

### Steps

| Step | Value | Effect |
|---|---|---|
| `send` | string | Bytes to write: the string with escapes decoded and placeholders expanded |
| `send_hex` | string | Bytes as hexadecimal; spaces, tabs, newlines and `:` between bytes are ignored. No placeholders |
| `send_b64` | string | Bytes as standard base64 (padding optional). No placeholders |
| `recv` | map | Read the response, see below |
| `sleep_ms` | integer | Wait. Bytes arriving meanwhile are recorded and belong to the next `recv` |
| `starttls` | map | Upgrade the connection to TLS in band (permissive client). Optional `sni: <name>`; default SNI as for `transport: tls`. TCP only |
| `close` | map | `mode: fin` (default; half-close and then wait up to `linger_ms`, default 1000, for the server to close) or `mode: rst` (abortive close, TCP only) |

`recv` fields (all optional):

| Field | Default | Meaning |
|---|---|---|
| `until` | `idle` | `close`: until the server closes. `idle`: until no byte for `idle_ms` after the first byte of this step. `bytes`: until `bytes` bytes. `delimiter`: until `delimiter` has been received |
| `idle_ms` | 1500 | Idle gap for `until: idle` |
| `max_bytes` | 1048576 | Hard cap for this step (bounded memory); reaching it ends the step |
| `timeout_ms` | 10000 | Hard cap on the step duration; also the wait for a first byte in `idle` mode |
| `bytes` | — | Required with `until: bytes` |
| `delimiter` | — | Required with `until: delimiter`; escapes decoded, no placeholders |

Every `recv` step ends on: its condition, server FIN, server RST, `max_bytes` or `timeout_ms`;
the end reason is recorded. With `transport: udp`, `send` sends one datagram per step and `recv`
collects datagrams (each datagram is one recorded chunk); `until: close` behaves as `idle`.

### Escapes in `send` and `delimiter`

rsh-lab decodes these escapes itself, **after** YAML parsing:

| Escape | Byte(s) |
|---|---|
| `\r` `\n` `\t` `\0` | CR, LF, TAB, NUL |
| `\\` `\"` `\'` | backslash, double quote, single quote |
| `\xNN` | the byte 0xNN (two hex digits) |

Any other backslash sequence is an error. Characters outside ASCII are sent as their UTF-8 bytes.

**YAML quoting.** In a YAML *double-quoted* string YAML itself decodes `\r`, `\n`, `\t` — that is
harmless — but it also turns `\x80`–`\xFF` into the Unicode characters U+0080–U+00FF, which are
then sent as **two** UTF-8 bytes. For raw bytes ≥ 0x80 use a single-quoted string
(`'...\xff...'`), a block scalar, or `send_hex`. The linter warns when a `send` contains a
character in U+0080–U+00FF.

### Placeholders in `send`

Expanded per probe run, after escapes; recorded with their values and byte offsets in the
capture so the analysis can recognise reflections.

| Placeholder | Value |
|---|---|
| `{{target.host}}` | The service's `vhost`, else the target's `host`, else the service's `host` |
| `{{target.addr}}` | The IP address actually connected to |
| `{{target.port}}` | The service port |
| `{{client.addr}}` | The local (source) IP address of the connection |
| `{{client.port}}` | The local (source) port of the connection |
| `{{rand.alnum:N}}` | N characters from `[A-Za-z0-9]`, fresh per occurrence and per run |
| `{{rand.hex:N}}` | N characters from `[0-9a-f]` |
| `{{rand.digits:N}}` | N characters from `[0-9]` |
| `{{rand.<kind>:N#name}}` | Same, but every occurrence with the same `#name` in one probe run has the same value |

`N` is 1–4096. Two named placeholders with the same `#name` must have the same kind and length.
To send a literal `{{`, write `\x7b\x7b`.

## 2.1 Format 2

A file with `format: 2` may use everything of format 1 plus the features below; using any of
them in a format-1 file is an error.

**Variables from an earlier response.** A `recv` step may extract values from the bytes it
received; a later `send` inserts them with `{{var.<name>}}`:

```yaml
- send: "GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n"
- recv: { until: idle, extract: { etag: '(?m)^ETag: ("[^"\r\n]*")' } }
- send: "GET / HTTP/1.1\r\nHost: {{target.host}}\r\nIf-None-Match: {{var.etag}}\r\n\r\n"
- recv: {}
```

`extract` maps variable names (`[A-Za-z0-9_-]+`) to regular expressions (Rust `regex` syntax over
bytes, at most 1024 bytes, compiled with a 1 MiB size limit). The value is capture group 1 when
the expression has a group, else the whole match; the first match counts. Each extraction is
recorded in the capture (`extractions`: variable, step, offset and length in the received
stream). A variable must be extracted by a `recv` step before the step that uses it (linted). At
run time a `send` whose variable was not extracted (no match) sends nothing and records the
error in its step.

**Persona facts.** `{{fact.<dotted.path>}}` inserts a fact of the target definition (§3, the
flattened key); `{{fact.<path>.<n>}}` picks element `n` (from 0) of a list fact. A list fact
without an index, or a missing fact, is a run-time error of that step. The value is recorded
as an expansion (`fact.<path>`), so the analysis treats it as a request value and the
compiler can tell it is persona-specific.

**Computed lengths.** Regions of sent bytes are delimited by `{{begin:<name>}}` and
`{{end:<name>}}` (no bytes); `{{len:<name>}}` writes the region's length in decimal,
`{{len.hex:<name>}}` in lower-case hex (chunk sizes), and `{{len.u8:…}}`, `{{len.u16be:…}}`,
`{{len.u16le:…}}`, `{{len.u24le:…}}`, `{{len.u32be:…}}`, `{{len.u32le:…}}` as fixed-width binary
integers. A region may span later `send` steps of the probe; the steps up to its end are then
expanded when the length is (so they may use only variables extracted before it). A
fixed-width length may lie inside a region, its own included (PostgreSQL message lengths); a
decimal or hex length may not (its width depends on its value). Each region begins once and
ends once, after it begins.

```yaml
- send: "POST /xmlrpc.php HTTP/1.1\r\nHost: {{target.host}}\r\nContent-Length: {{len:body}}\r\n\r\n"
- send: "{{begin:body}}<methodCall><methodName>pingback.ping</methodName>…<string>http://{{target.host}}/</string>…{{end:body}}"
- recv: {}
```

**Fresh server.** `fresh_server: true` on a probe says that its answer depends on the
server's state since start (host caches, penalty lists, connection counters). Before every run
of such a probe the capture runs the target's restart command (`product.deployment.restart`,
§3) and waits until the service accepts connections; without a restart command the probe is
skipped and listed in the capture manifest's `skipped`.

**Half-close, then read.** The step `shutdown: {}` half-closes the client's sending side
(TCP FIN, TLS close_notify); later `recv` steps read what the server sends after it. Nothing can
be sent after `shutdown`; `close: {mode: fin}` after it waits for the server's close without
a second FIN.

```yaml
- send: "GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n"
- shutdown: {}
- recv: { until: close }
```

## 2.2 Held-out sets

A set with `held_out: true` holds requests no compiled set sends. `rsh-lab compile` refuses
its captures; `rsh-lab build --held-out` replays them against the compiled profile, so that the
gate's `generalisation` check measures what the profile does with requests it was not built
from. A held-out probe that sends the same steps over the same transport as a compiled probe is
refused (`rsh-lab build`, and `gen-corpus.py` for the generated sets). Do not move a held-out
request into a compiled set to make the check pass: add a new held-out request instead.

## 3. Target definition (`lab/refs/<ref>/target.yaml`)

One file per reference instance. A second installation of the same product with a different
persona is a second directory with another `variant` label. A candidate decoy is described the
same way.

```yaml
ref: nginx-default            # identifier (aliases accepted: reference, name, id); defaults to the directory name
variant: A                    # variant label of this instance: A, B, …
description: nginx 1.27.3 on Alpine, default configuration
product: { name: nginx, version: 1.27.3 }   # free-form, recorded in captures
host: www.example.test        # optional: value of {{target.host}} for every service
services:
  http: 10.20.0.5:80          # short form "host:port" ("[v6]:port" for IPv6)
  https:                      # long form
    host: 10.20.0.5
    port: 443
    sni: www.example.test     # optional TLS server name (default: vhost/host when it is a DNS name)
    vhost: www.example.test   # optional: {{target.host}} for this service
facts:                        # persona facts of THIS instance (aliases accepted: persona, persona_facts)
  hostname: web01
  fqdn: web01.corp.example
  site_title: Corp intranet
  addresses: [10.20.0.5]      # lists are allowed: every element is a fact value
  tls: { cn: www.example.test }   # nested maps are flattened to dotted keys: tls.cn
```

`product.deployment.restart` (optional) is the command that restarts the reference for
`fresh_server` probes: a list of strings run without a shell (for instance
`[docker, restart, rshlab-mysql-8-4-13-db-1]`), with optional `restart_timeout_ms` (default
120000), `restart_ready_ms` (default 60000: how long the service may take to accept connections
again) and `restart_settle_ms` (default 500) beside it.

Facts are what the variability analysis binds varying bytes to ("persona-derived"), directly or
through an encoding (lower/upper case, hex, base64, URL encoding, first DNS label). Give every
identity-bearing value of the instance: host names, domain, site title, addresses, certificate
names, install identifiers you know of. Fact values shorter than 4 characters are only bound when
a whole varying field equals them. Unknown top-level keys are kept and reported by the linter.
