# `kerberos` service — KDC and kpasswd (feature `svc-directory`)

This service turns the `rsh-proto-kerberos` engine into the KDC of a decoy:

- the AS and TGS exchanges, over TCP and UDP;
- kpasswd, when the persona serves it.

Everything a client can see comes from the KDC persona and the principal directory that the
descriptor names (rule R1): the realm, encodings, error table, limits, pacing and
principals. Keys come from two places:

- **Honey account passwords**: the decoy persona's account table, through `HoneyAuth`.
- **The decoy's own ticket-granting keys**: derived from a seed that the node generates once
  per decoy and keeps in `catalog.persistent` (`kerberos/<decoy>-tgs-seed`).

| Surface protocol | Transport | Served as |
|---|---|---|
| `kerberos` | TCP | `serve_connection` (length-prefixed records) |
| `kerberos` | UDP | `KdcDatagram` (sans-IO), with the node amplification backstop |
| `kpasswd` | TCP or UDP | `serve_kpasswd_connection` / `KdcDatagram::kpasswd`; the persona must have `served.kpasswd` |

## Modules

- `mod.rs`: the `Service`, the build, and the stream and datagram handlers:
  - datagram events reach the right sender through a task-local collector;
  - stream sessions stop when `ctx.cancel` fires.
- `descriptor.rs`: `KerberosDescriptor` (catalogue kind `kerberos`).
- `auth.rs`: `KerberosAuth`, which maps realms to account domains. It also registers one
  `ProofVerifier` per encryption type (`kerberos-pa-enc-timestamp-<etype>`). The verifier
  derives the key from the honey password and the salt, then decrypts the PA-ENC-TIMESTAMP.
  Derived keys sit in a small bounded cache.
- `telemetry.rs`: turns `KdcEvent` into bus events. A request and its reply become one
  `rshoney.line` event. Its `raw_hex` has the encrypted timestamps cut that a credential event
  of the request reports: they can be cracked, and reading them there takes a reveal.

The shared helpers (facts, the event pump, TLS, aggregation, honeytoken places, `SeededEnv`)
are in `src/shared/` (`facts`, `pump`, `tls`, `window`, `honeytokens`, `env`); see
`SERVICES.md`, "Shared helpers".

## Descriptor reference (`catalog.descriptors.kerberos.<profile>`)

```yaml
persona: <kerberos-persona name>    # realm, accepted realms, referrals, error table, limits, datagram, pacing
directory: <kerberos-directory name> # realm, principals, SPNs, pre-auth flags, bait
facts:                               # values of {{name}} in the persona and the directory
  realm: { derived: { from: host.dns_domain, transform: upper } }
  netbios_host: { decoy_fact: host.netbios_name }
  partner_realm: { value: PARTNER.EXAMPLE }
accounts:
  domains: { "{{realm}}": "{{netbios}}", "{{dns_domain}}": "{{netbios}}" }  # realm as written -> account domain
basis: synthetic
bridge: { event_queue: 1024 }
node:
  max_reply_delay_ms: 2000           # cap on persona pacing before a datagram reply (at most 60000)
  events: { window_ms, max_sources, max_kinds_per_source, burst, per_sec }   # datagram aggregation
world:                               # optional: principals of the persona's generated world
  roots: [principals]
  users: { name_type: 1, preauth_required: true, etypes: [18, 17], kvno: 3 }   # each kind optional
  services: { name_type: 1, preauth_required: true, etypes: [18, 17], kvno: 2, spns: ["{name}/{fqdn}"] }
  computers: { name_type: 1, preauth_required: true, etypes: [18, 17], kvno: 9, spns: ["host/{fqdn}"] }
```

**Content from a generated world** (`SERVICES.md`). `users` are the world's people and
administration accounts and the persona's accounts that list `kerberos` or `*`; `services` its
service accounts; `computers` its domain-joined hosts (`HOST$`). `spns` take `{name}`,
`{fqdn}`, `{hostname}` and `{dns_domain}`. A principal the directory descriptor writes wins.
The KDC only has keys for planted principals: each honey account of the persona that lists
`kerberos` or `*` gets them from its password, so that what opens SMB or LDAP also gets a
ticket, and using it is a honeytoken trip (the planted value's token when the world planted
the password, else `ht-krb-<account>`). Other principals have no key, as the directory's
names without key material. At most 100,000 principals.

Bait principals in the directory use `password_from_auth_policy: true`, so their keys come
from the persona account of the same name (`CORP\svc-backup`).

Each of the following is a build error:

- a password written in the directory (`bait.password`). The message names the principal,
  never the password;
- a missing descriptor, persona or directory;
- an unknown field, or a placeholder with no fact;
- a `kpasswd` surface when the persona does not serve kpasswd;
- a persona that serves no KDC exchange.

These produce warnings instead:

- a directory realm that differs from the persona realm;
- a bait principal with no persona password.

## Credentials and honeytokens

- Every AS-REQ for a principal is a `rshoney.credential`:
  - without pre-authentication: `kerberos-as-req`, no secret;
  - with PA-ENC-TIMESTAMP: a `challenge_response` (salt and cipher), whose `crackable` form
    is `$krb5pa$`.

  The table's verdict comes from `HoneyAuth::decide` and the registered verifier. The
  engine's own verdict is kept in `extra.engine_verdict`. When the two disagree, a
  `verdict_mismatch` anomaly is raised.
- Roasting bait:
  - an AS-REP for a principal without pre-authentication, or a TGS-REP for a bait SPN,
    is `rshoney.honeytoken` `emitted` (`planted_in` = `kerberos/as-rep/<principal>` or
    `kerberos/tgs-rep/<principal>`);
  - later use of the password is `tripped`:
    - over Kerberos: `kerberos/password/<principal>`;
    - over LDAP, through the LDAP descriptor's `accounts.tokens`, with the same keyed hash.
- Referrals (`wrong_realm_referral`), cross-realm requests and next-server hints are answered
  from the persona. They are never followed: the node opens no connection.

## Events emitted

- `rshoney.line` (`protocol: kerberos`, verb `AS-REQ`, `TGS-REQ`, `KPASSWD`, `OTHER` or
  `UNDECODABLE`). It carries:
  - the reply code and text;
  - request details (names, etypes, padata types, options);
  - reply details (bytes, delay, `too_big`, `dropped_amplification`).

  The response basis annotates replies.
- `rshoney.credential` and `rshoney.honeytoken`, as above.
- `rshoney.anomaly`:
  - engine anomalies;
  - `verdict_mismatch`;
  - `reply_over_node_amplification`.
- Datagram events are aggregated per source and window. Credentials and honeytokens are
  always published. The summaries are `rshoney.line` with verb `SUMMARY` and `extra.aggregate`.

## Limits

- Request sizes, rate limits, the UDP reply size and the `response_too_big` behaviour all
  come from the persona.
- Persona pacing is honoured up to `node.max_reply_delay_ms`.
- The node backstop drops any datagram reply larger than
  `limits.datagram.amplification_ratio` × the request.
- `ctx.cancel` ends TCP sessions at once (`close_reason: cancelled`).

## Verified against a real client

Nothing yet. The tests use the engine's own test toolkit (`rsh-proto-kerberos/tests/common`),
included by path. They check that:

- AS-REPs decrypt with the honey key (usage 3);
- service tickets decrypt with the bait account's key (usage 2).

MIT `kinit` and Impacket were not run (not installed here).

## Gaps

- No real-client test (`kinit`, `GetUserSPNs`, `GetNPUsers`). The KDC personas are
  illustrative.
- kpasswd builds and is wired, but no integration test covers it.
- The TCP and UDP instances of one decoy each hold their own `DecoyState`. Their
  ticket-granting keys are the same (same kept seed), but lockout and rate state are not
  shared.
- The TGS heuristics use the engine's shipped table (`HeuristicTable::shipped()`). A
  descriptor field to name another table is not there yet.
- The datagram backstop works per datagram and ignores `amplification_allowance_bytes`.
