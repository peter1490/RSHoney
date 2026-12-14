# Probe corpus and target definition — format v1

This file is the reference for the files under `lab/corpus/` and `lab/refs/`. The loader and
linter live in `crates/rsh-lab` (`rsh-lab corpus lint`). Plan background: `docs/03-fidelity-engine.md` §4–§5, §10.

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
| `description` | no | Free text |
| `defaults.transport` | no | `tcp` (default), `tls` (TLS from the first byte, permissive client) or `udp` |
| `defaults.service` | no | Service name, resolved through the target definition (`services:` in `target.yaml`) |
| `probes` | yes | List of probes, at least one |

### Probe fields

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | kebab-case (`[a-z0-9]+(-[a-z0-9]+)*`), unique in the set |
| `description` | no | Free text |
| `tags` | no | Free labels. Conventions: `baseline`, `malformed`, `class:<route-class>` (groups probes for the timing test and for class rules), `tool:<name>` (probe taken from a tool, e.g. `tool:nmap`), `vuln:<id>` |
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

Facts are what the variability analysis binds varying bytes to ("persona-derived"), directly or
through an encoding (lower/upper case, hex, base64, URL encoding, first DNS label). Give every
identity-bearing value of the instance: host names, domain, site title, addresses, certificate
names, install identifiers you know of. Fact values shorter than 4 characters are only bound when
a whole varying field equals them. Unknown top-level keys are kept and reported by the linter.
