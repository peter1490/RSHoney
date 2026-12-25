# `ldap` service — LDAP, LDAPS and CLDAP (feature `svc-directory`)

This service turns the `rsh-proto-ldap` engine into the directory surface of a decoy. The
farm owns everything around the engine: sockets, TLS, cancellation, the account table and the
event bus. Everything a client can see comes from catalogue documents named by a descriptor
(rule R1). There are no protocol constants here.

| Surface protocol | Transport | Served as |
|---|---|---|
| `ldap` | TCP | LDAP, with StartTLS when the persona offers it |
| `ldaps` | TCP | TLS from the first byte, then LDAP |
| `ldap` or `cldap` | UDP | CLDAP through `CldapResponder`, within the amplification budget |

## Modules

- `mod.rs`: the `Service` and the per-surface build (`prepare`, `build_stream`,
  `build_cldap`), plus `LdapInstance`, which runs one session.
- `descriptor.rs`: `LdapDescriptor` (catalogue kind `ldap`).
- `auth.rs`: `LdapAuth`, which maps bind names to the decoy persona's accounts. It is the
  `AuthPolicy` given to the engine and to NTLM.
- `telemetry.rs`: turns `LdapEvent` into bus events.
- `cldap.rs`: `CldapInstance`, which handles datagrams, the amplification backstop and
  aggregation.
- The helpers it shares with the `kerberos` service live in `src/shared/`: facts and
  `{{placeholder}}` substitution (`facts`), TLS (`tls`), the event pump (`pump`), honeytoken
  places (`honeytokens`), datagram aggregation (`window`) and `SeededEnv` (`env`); see
  `SERVICES.md`, "Shared helpers".

## Descriptor reference (`catalog.descriptors.ldap.<profile>`)

```yaml
persona: <ldap-persona name>        # root entry, texts, limits, binds, SASL, controls, paging, referrals, CLDAP
directory: <ldap-directory name>    # schema, naming contexts, entries, honeytokens
shapes: <ldap-shapes name>          # optional; default: the engine's heuristic shape table
facts:                              # values of {{name}} in the persona and the directory
  base_dn:   { derived: { from: host.dns_domain, transform: dn_lower } }   # upper|lower|dn_upper|dn_lower|first_label
  host_fqdn: { decoy_fact: host.fqdn }    # a path in the decoy's fact tree (paths under accounts are refused)
  domain_id: { kept: { octets: 16 } }     # random hex, generated once per decoy and kept (catalog.persistent)
  other:     { value: literal }
by_port: { 3268: { persona: ..., directory: ..., tls: ... } }   # optional per-port documents
tls: { tls_persona: <tls persona>, certificate: <persona certificate id> }  # the surface tls block wins
ntlm_persona: <ntlm persona>        # required when the persona offers SASL or vendor token exchanges
accounts:
  dn_attribute: uid                 # DN binds: the entry attribute that names the account
  names: { "cn=admin,dc=corp,dc=example": admin }  # DNs that are no entry (a rootdn) -> account
  domains: { "{{netbios}}": "{{netbios}}", "{{dns_domain}}": "{{netbios}}" }  # as written -> account domain
  tokens: { svc-backup: ht-krb-spn-backup }   # an accepted bind trips that honeytoken
basis: synthetic                    # rshoney.response.basis
bridge: { event_queue: 1024 }
node: { events: { window_ms, max_sources, max_kinds_per_source, burst, per_sec } }  # CLDAP aggregation
world:                              # optional: the entries of the persona's generated world
  roots: [directory]
  attributes:                       # neutral key -> attribute, in wire order; others are left out
    - { from: account, to: uid }
    - { from: display_name, to: displayName }
  classes:                          # object classes by entry kind; a kind without is left out,
    domain: [top, domain]           # and every kind above a kept one has to be kept
    organizational_unit: [top, organizationalUnit]
    group: [top, group]
    user: [top, person, account]
    computer: [top, computer]
    service_account: [top, person, serviceAccount]
  object_class: objectClass
  time: "%Y%m%d%H%M%S.0Z"           # or filetime
  booleans: ["TRUE", "FALSE"]
```

**Content from a generated world** (`SERVICES.md`). The world's DNs are rewritten from its own
domain to the naming context of the directory descriptor, which has to be that domain
(`dc=…` of the world's internal domain; otherwise the build fails). The attribute that names an
entry is added whatever `attributes` says. A kind without `classes` is left out, but an entry whose
parent is left out, and is not in the descriptor's own directory, fails the build and names the
entry: the organisational units and the domain above the users need classes too. The class names
are the directory product's (the ones above belong to the invented test schema). The descriptor's
own entries win. At most 100,000 entries.

Each of the following is a build error that names the document or the field at fault:

- a missing descriptor, persona, directory, shapes table, TLS persona or NTLM persona;
- an unknown field;
- a placeholder with no fact, or a fact that cannot be resolved;
- LDAPS without TLS, or StartTLS offered without TLS;
- token exchanges without `ntlm_persona`;
- a UDP surface whose persona has no `cldap` section.

These produce warnings instead:

- naming contexts that do not match the directory;
- a `dn_attribute` that is not in the schema;
- a CLDAP `max_amplification` above the node ratio.

## Accounts and credentials

Passwords live only in the decoy persona's account table (`HoneyAuth`). The service itself
never reads them:

- **Simple binds** go through `HoneyAuth::decide` after name mapping (the identity of a DN
  bind stays the DN, which the persona's `privileged_principals` name):
  - a DN named by `accounts.names` resolves to that account;
  - another DN resolves through the directory to the `dn_attribute` value;
  - `DOMAIN\user` and `user@domain` resolve through `accounts.domains`.
- **NTLM**: the engine's token exchanges call `known_password` through the same mapping.
- **A password outside a bind** is a credential of its own, with `*` in its place in the
  event of the operation: written or set by a password modify (`ldap-password-write`),
  deleted (`ldap-password-delete`), compared (`ldap-password-compare`), asserted in a filter
  or a control (`ldap-password-filter`). A password the server generated for a password
  modify is `new_password` on that operation's credential.
- **A password written to the directory** is the new one for its author alone: the actor, or
  the source address when the node names no actor.

## Events emitted

- `rshoney.ldap` for every operation:
  - bind, search (filter attributes, sensitive or password attributes requested, enumeration
    shapes, paging, controls);
  - compare, extended operations, password modify, writes (to the overlay), abandon, unbind;
  - `cldap` (outcome answered, refused or amplification_bounded).

  Responses are annotated with `rshoney.response.basis`.
- `rshoney.credential` for every bind, NTLM exchange and password sent outside a bind. It carries
  `honey_account` and the mapped `account`.
- `rshoney.honeytoken`:
  - `emitted` when a honeytoken value is returned (`planted_in` = `<via>/<dn>/<attr>`);
  - `tripped` when a client binds as a token entry (`ldap/bind/<dn>`);
  - `tripped` when a bind succeeds with an account listed in `accounts.tokens`
    (`ldap/bind/account/<name>`, same keyed value hash as the emission, so a password cracked
    from a Kerberos roast links back).
- `rshoney.anomaly` for protocol deviations (with the raw bytes in hex), and
  `reply_over_node_amplification` when CLDAP replies are dropped.
- CLDAP events are aggregated per source and window. Credentials and honeytokens are always
  published. Window summaries are `rshoney.ldap` with `operation: cldap` and `extra.aggregate`.

## Limits

- Every protocol limit comes from the engine persona.
- The node adds a CLDAP backstop: replies to one datagram never exceed the node's
  `limits.datagram.amplification_ratio` × request size (no allowance). Above it, nothing is
  sent and `datagram_amplification_refused` is counted.
- The node also bounds the event queue (`bridge.event_queue`) and the aggregation state.
- `ctx.cancel` ends a session at once (`close_reason: cancelled`).

## Verified against a real client

- OpenLDAP `ldapsearch` (macOS `/usr/bin/ldapsearch`):
  - an anonymous root-DSE read;
  - a simple bind plus subtree search;
  - the test skips when the tool is absent.
- The protocol client in the tests (`tests/it/svc_directory_support`) and the `rsh-proto-ntlm`
  client. These are our own clients, not reference implementations.

The personas and directory under `tests/fixtures/svc-directory/` named `illustrative-*` were
not captured from a real directory server.

**OpenLDAP 2.6.10** (`tests/it/svc_ldap_captured.rs`): the farm serves the captured persona
and directory of `rsh-proto-ldap` with the captured OpenLDAP TLS persona of `profiles/tls`,
read in place. The 667 scenarios are replayed over TCP (LDAP, StartTLS and LDAPS), and every
frame equals what the engine gives in process. The farm therefore matches the reference
wherever the engine does: all of them but `search-then-abandon-pipelined`, where a search
abandoned in the same packet is answered anyway. Timing and TLS bytes are not compared. The
persona, certificate and service descriptor around the captured documents are illustrative.

## Gaps
- `by_port` is parsed and used, but no test exercises a global-catalogue port.
- Kerberos-backed SASL (GSSAPI) is not wired: the engine offers only what the persona's
  token exchange provides (NTLM).
- The CLDAP backstop ignores the node's `amplification_allowance_bytes`, and its budget is per
  datagram, not per source over time.
