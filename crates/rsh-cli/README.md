# rsh-cli — `rsh`, the RSHoney command line

`rsh` is a client of the RSHoney REST API and nothing else: no store, bus or node access.
Everything the console can do, `rsh api <operationId>` can do. Curated commands cover daily
work, including the SOC workflows W1–W7 of docs/05 §3, and `rsh fleet` manages sensors, farm
nodes, twin pools, profile versions, worlds, personas, decoys, campaigns and honeytokens from a
declarative definition with a plan/apply cycle.

The operation table comes from the contract. `contract/openapi.json` is a byte copy of
`schemas/openapi.json` embedded at build time, and a test fails when the two differ. To refresh
it: `RSH_UPDATE_CONTRACT=1 cargo test contract_copy`, then rebuild and review the diff.
Additions to the contract are tolerated. The table records methods, paths, parameters and their
schemas, bodies, success media types, ETags, `x-rsh-access`, `x-rsh-audit`, `x-rsh-error-codes`,
list operations (`x-rsh-fields`) and streams (`x-rsh-stream`).

## Configuration and credentials

| Variable | Meaning |
|---|---|
| `RSH_API_URL` (or `--url`) | Base URL. `https://` everywhere. `http://` only to `127.0.0.1`, `[::1]` or `localhost`, which is pinned to loopback and never resolved. URLs with user info, a query or a fragment are refused. |
| `RSH_API_KEY` | The API key. |
| `RSH_API_KEY_FILE` (or `--api-key-file`) | A file holding the key. It must be a regular file owned by the user running `rsh` that neither group nor others can read (`chmod 600`). Other modes and other owners are refused. On non-Unix systems key files are refused; use the variable. |
| `RSH_CA_FILE` (or `--ca-file`) | Extra trusted roots (PEM). Otherwise the platform verifier is used. |
| `RSH_PROXY` (or `--proxy`) | HTTP(S) proxy, `http://host:port`. Without it no proxy is used: `HTTPS_PROXY` and friends are ignored. Never used for a loopback API. Credentials in the URL are refused. |
| `RSH_NO_PROXY` | Hosts reached directly (comma-separated names, `.domain`, addresses, CIDR blocks). |
| `RSH_PROXY_CREDENTIALS` / `RSH_PROXY_CREDENTIALS_FILE` | Proxy credentials, `user:password` (Basic). The file follows the key-file rules. Setting both is an error. |
| `RSH_LOG` | Log filter (tracing syntax). Logs go to stderr; the default is `warn`. HTTP-library internals are capped at `info`. |

- The key is never read from argv. Setting both the variable and a file is an error (ambiguous).
- The key is read only after the URL has been accepted, so a refused URL never touches it.
- The key lives in a zeroized buffer whose `Debug` prints `ApiKey(<redacted>)`. It is sent only
  as `Authorization: Bearer …`, which is marked sensitive.
- Secrets the API shows once (`createApiKey`, `createHoneytoken`, `createWebhook`,
  `issueFarmNodeCredential`, `issueSensorCredential`, `revealCredentialSecret`,
  `revealHoneytokenValue`, `rotateNodeCredential`, `rotateWebhookSecret`; detected from the
  contract wording) are printed only with `--reveal`. `--out PATH` writes them to a mode 0600
  file instead.

## Global options

`-o table|json|jsonl` (default `table`), `--wide` (no cell clipping), `--timeout SECS` (default
30; for downloads and streams it is the idle-read timeout), `--max-response-mib N` (default 32),
`-y/--yes` (confirm without asking).

## Commands

```
rsh api --list [--module TAG]                     operations of the contract
rsh api --describe OPERATION                      parameters, body schema, access, problem codes
rsh api OPERATION [--path K=V]… [--query K=V]… [--header K=V]… [--body @FILE|-]
                  [--if-match ETAG] [--all [--max-items N]] [--out PATH [--force]]
                  [--reveal] [--no-body-check]
rsh whoami
rsh sessions search [-q FILTER] [--from T] [--to T] [--sort S] [--limit N] [--all]
rsh sessions get ID | custody ID
rsh sessions lab ID [--reference SHA256 --out PATH [--force]]
rsh sessions export [-q …] --format csv|jsonl --out PATH [--force]
rsh alerts ls|get ID|ack ID [--if-match]|close ID --reason R [--comment C] [--if-match]
rsh alerts link ID --case CASE [--if-match]
rsh decoys ls|get ID|deploy ID|pause ID|retire ID [--if-match]
rsh decoys rotate ID --address A [--address A]… [--persona P] [--reason R] [--sensor-group G] [--exposure X]
rsh fleet plan -f FILE [--prune] [--detailed-exitcode]
rsh fleet apply -f FILE [--prune] [--reason R]
rsh fleet schema
rsh fleet new-id sensor|world|persona|decoy
rsh kill-switch ls|get ID|engage --scope S [--target T] --reason R
rsh approvals ls|get ID
rsh approvals request --kind K --object ID [--change @FILE|-] --reason R [--ttl SECS]
rsh approvals approve ID [--comment C] | reject ID [--comment C] | execute ID
rsh feeds ls | add FEED --entries @FILE|-
rsh exploits ls | get VULN | exposure VULN
rsh hunt --session ID|--artifact SHA256|--directory-match ID [--from T] [--to T] [--print kql|lucene|values]
rsh cases ls|get ID | create --title T [--description D] [--severity S] [--assignee A] [--tag T]…
rsh cases update ID [--title|--description|--status|--resolution|--severity|--assignee|--tag …] [--if-match]
rsh cases add-item ID --kind alert|session|artifact|token_trip|note [--ref ID] [--text T]
rsh credentials attempts|matches [-q …] | export --list attempts|matches --format csv|jsonl --out PATH
rsh honeytokens ls|get ID|trips [-q …]
rsh profiles ls | scorecard NAME [--version V]
rsh campaigns templates | apply TEMPLATE --persona P… --reason R [--name-prefix N] [--vuln-pack V]… [--activate]
rsh misses ls | replay ID [--reference R] | close ID --resolution R [--fixed-in P] [--duplicate-of M] [--note N] [--if-match]
rsh artifacts ls|get SHA256 | download SHA256 --out PATH [--force]
rsh artifacts share SHA256 --destination D --tlp T --reason R [--case C] [--include-sample] [--if-match]
rsh artifacts destinations
rsh novelty ls [--include-closed] | get ID | triage ID --label L [--of X] [--tool T] [--note N] [--if-match]
rsh novelty example ID --out PATH [--force]
rsh disclosures ls|get ID | create --body @FILE|-
rsh actors operations ACTOR [--all] | operation AOP_ID | undo AOP_ID --reason R
rsh routes ls|get ID | create --spec @FILE|- | replace ID --spec @FILE|- [--if-match] | delete ID [--if-match]
rsh routes rate-limit ID --max N --per DUR [--overflow digest|drop] [--exempt-min-severity S] | --clear [--if-match]
rsh routes digest ID --every DUR [--immediate-min-severity S] [--max-items N] | --clear [--if-match]
rsh maintenance ls|get ID | replace ID --spec … | delete ID [--if-match]
rsh maintenance create --reason R --start T --end T [--decoy D]… [--sensor S]… [--sensor-group G]…
                       [--max-severity S] [--repeat-every DUR --until T | --at HH:MM --duration DUR
                       [--weekday W]… [--nth N]… [--day N]… [--month N]… [--utc-offset ±HH:MM]]
                       | --spec @FILE|-
rsh reports ls|get ID | create --kind K [--format html|markdown|json|pdf] [--subject S] [--title T] [--from T] [--to T] [--include-internals]
rsh reports download ID --out PATH [--force]
rsh reports schedules | schedule --name N --kind K --cadence daily|weekly|monthly --hour H [--format F]
                      [--weekday W] [--day-of-month N] [--recipient R]… [--subject S] [--include-internals] [--disabled]
rsh admin quarantines [--code C] [--limit N] | rebuild-rollups --from DAY --to DAY --reason R
```

Evidence and investigation commands:

- `sessions custody` shows the recording manifest (held, digest verified), its seal check,
  its chain position (does the previous manifest link back), the recorded artifacts and the
  session's audit trail, with a warning line for each failed check.
- `sessions lab` lists reference responses (length, bytes served, digest, comparison with the
  decoy, differences count), lab replays and their per-transaction comparisons. Reference
  bytes are never printed, not even in `-o json` (the `data_b64` members are removed, every
  other token kept). `--reference SHA256 --out PATH` decodes the one response with that digest
  and writes it raw to the path the operator names (mode 0600, no overwrite without
  `--force`, created before the request); a complete response is checked against its digest.
  Every read is audited by the API.
- `hunt` prints the KQL and Lucene queries verbatim (escaped only if a line holds a terminal
  control character, with a note); `--print kql|lucene|values` prints only that text, for a
  pipe.
- `novelty get` shows the candidate, its example preview and byte count and its verdict
  history; `novelty example` writes the example's raw bytes to a named file.
- `exploits get` shows the affected products with their version ranges; `exploits ls` shows the
  products; `artifacts ls` shows names, arrival channels and media type.
- `actors operation` shows a clustering request with its `engine_operation`; `actors undo`
  takes the request id (`aop_…`) only, refuses anything else before sending, and on `202`
  says how to follow the queued undo.
- `reports download` reads the report, refuses unless its rendering is `ready`, and fetches
  the output by its SHA-256 through `downloadObject` (digest checked) into the file named by
  `--out`; a name suggested by the server is never used.

Workflow coverage (docs/05 §3): W1 `exploits exposure`, `sessions get`, `feeds add`,
`cases create`, `alerts link`; W2 `credentials matches|export`; W3 `sessions get`,
`honeytokens trips`, `cases add-item`; W4 `profiles scorecard`, `campaigns apply`,
`approvals request`, `decoys deploy`; W5 `misses replay|close`, `decoys rotate`; W6
`artifacts get|download|share`, `feeds add`; W7 `novelty triage`, `disclosures create`. Steps
that act in another tool (EDR, SIEM, firewall) are outside `rsh`.

Every `-q` filter is checked against the contract's filter grammar (and its limits: 4096
bytes, depth 32, 128 terms, 512 bytes and 8 wildcards per value) before it is sent.

How `rsh api` behaves:

- Requests are checked against the contract before anything is sent: only declared path, query
  and header parameters; required ones present; values coerced and validated against their
  schemas (patterns, enums, bounds); no parameter given twice; `If-Match` present where the
  contract requires it; the body present, valid JSON and valid against its schema (skip the
  schema check with `--no-body-check`). Path values are percent-encoded, and `.`, `..` and
  empty values are refused.
- Bodies come only from a file (`@FILE`) or stdin (`-`), at most 16 MiB. Inline values are
  refused because they would show in the process list.
- `Authorization` and `If-Match` cannot be passed through `--header`.
- Every non-GET operation asks for confirmation (see below).
- `--all` follows `next_cursor`, with up to 10 000 pages and `--max-items`. A cursor that
  repeats stops the walk with exit 6.
- Exports (`format=csv|jsonl`) and binary answers (`downloadObject`) need `--out`. Streams
  (`x-rsh-stream`, such as `streamSessions`) print one line per event.

Confirmation: destructive or outward-facing commands (lifecycle changes, kill switches,
approvals, feed publication, fleet apply, actor undo, every change to notification routes and
maintenance windows, report schedules, roll-up rebuilds, any non-GET `rsh api` call) ask for a
typed `yes` on a
terminal. Off a terminal they need `--yes`; without it they stop with exit 2 before anything is
sent. Where the API asks for a reason, `--reason` is mandatory: alert close, kill switch,
approval requests, and fleet apply when it files approvals.

## Output

- `table`: strings are escaped. C0/C1 controls, DEL, bidi controls and isolates, zero-width and
  invisible formatting characters, line and paragraph separators, BOM and tag characters become
  `\u{…}`. Cells are clipped to 60 characters unless `--wide` is given. Notes and errors on
  stderr are escaped the same way.
- `json` / `jsonl`: the API's JSON as received. Key order, numbers (`1.50`, integers beyond
  64 bits) and escapes are kept token for token; only raw unsafe characters inside strings are
  rewritten as `\uXXXX` escapes, so the decoded value is unchanged. Lists print the page as
  received, or `{"items":[…]}` with `--all`; `jsonl` prints one row per line.
- Errors: in table mode, `error: <code> (HTTP n): <title>` followed by the detail, field errors,
  required permission, approval id, module and request id. In JSON modes, one line on stderr:
  `{"error":{"kind":"api|approval|usage|network|local",…},"exit_code":n}`.
- Downloads go only to the path the operator names. They are written to a temporary file in
  the same directory with mode 0600, size-capped, and checked against the `Digest: sha-256=`
  header and against the `{sha256}` the operator asked for. The file is renamed into place only
  after it verifies. Existing files are not overwritten without `--force`. Nothing downloaded
  is ever executed or opened.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. |
| 1 | Local failure (file exists, I/O error). |
| 2 | Usage: bad arguments, request outside the contract, missing or unsafe credential, refused URL, missing confirmation, bad fleet definition. |
| 3 | The API refused (problem code printed). |
| 4 | Approval pending: a two-person change was not made. Fleet apply filed or found the request; the id is printed when one exists. |
| 5 | Precondition failed: `If-Match` mismatch (412) or missing (428). |
| 6 | Network: connection, TLS, timeout, redirect, oversized or malformed answer, server error without a problem document. |
| 8 | `fleet plan --detailed-exitcode` found changes. |

## HTTP behaviour

- reqwest with rustls and the ring provider (no OpenSSL). Redirects are never followed (3xx
  gives exit 6). No proxy is used. Connect timeout is 10 s; the request timeout comes from
  `--timeout`. Bodies are capped by `--max-response-mib`.
- Problem documents (RFC 9457, `code`, `errors[]`, `approval_id`, `retry_after_seconds`) are
  parsed leniently and become typed errors. A 4xx without a problem document becomes
  `http_<status>`.
- Reads (GET) are retried at most twice, on 429/502/503/504 and on connection failures. They
  wait for `Retry-After` (or `retry_after_seconds`, or exponential backoff) and give up when the
  wait would exceed 60 s.
- Changes are never retried, and they use a connection pool without idle reuse. A change that
  fails with a 5xx, a timeout or a dropped connection was sent once, and its outcome is
  unknown: check before repeating it.
- Entity tags are normalised to the quoted form. Curated changes read the current tag
  (`get…`) unless `--if-match` is given.

## Fleet definitions

YAML (or JSON when the file ends in `.json`), at most 8 MiB. Get the JSON Schema from
`rsh fleet schema`; `tests/fixtures/illustrative-fleet.yaml` is an example.

```yaml
version: 1
sensors:     [ { id: sns_…, name, group, addresses, tunnel_public_key, state, … } ]   # Sensor
farm_nodes:  [ { name, max_sessions, state, … } ]                                     # FarmNode
twin_pools:  [ { name, hypervisor, image, image_sha256, min_warm, max_size, … } ]     # TwinPoolSpec
profiles:    [ { profile: name@version, bundle_sha256, channel, notes, signed_by } ]  # ProfileVersion
worlds:      [ { id: wrl_…, slug, organisation_name, sector, country, seed, … } ]     # WorldDefinition
personas:    [ { id: prs_…, persona, host, os, timezone, install_date, last_boot } ]  # Persona
decoys:      [ { id: dcy_…, persona, profiles, addresses, sensor_group, exposure, lifecycle } ] # Decoy
campaigns:   [ { template, personas: [prs_…], reason, name_prefix, activate, … } ]    # ApplyTemplate + template
honeytokens: [ { name, kind, placements, campaign, tags, description, state } ]       # NewHoneytoken + state
```

- Profile versions are keyed by `profile`. A new version is registered in `development` and
  promoted one channel at a time (`canary`, then `fleet`) through the fidelity gate; a gate
  refusal stops `apply` (overrides are two-person and stay in the console or `rsh api`).
  `withdrawn` is reached by a replace; a version never moves back.
- Worlds are keyed by `id` (`rsh fleet new-id world`). The API cannot delete them: `--prune`
  lists undeclared ones under "Not declared, kept".
- Campaigns are keyed by their template and personas and are applied once
  (`applyCampaignTemplate`). A campaign is in place when all its personas are on decoys of one
  campaign (label `rsh.campaign`); personas used elsewhere are refused. Its decoys are then
  managed as `decoys`. `reason` defaults to `apply --reason`. Approvals the API lists as needed
  are reported as pending (exit 4).
- Honeytokens are keyed by `name`. `name`, `description`, `campaign`, `tags` and `state`
  (`active`, `retired`) converge through `updateHoneytoken`; `kind`, `descriptor` and
  `expires_at` are fixed at creation (a difference is refused), and `placements` are used at
  creation only. `--prune` retires undeclared tokens instead of deleting them. The minted value
  in the creation response is dropped, never printed.

- Each object follows its contract schema. It is keyed by `id` (sensors, personas, decoys;
  `rsh fleet new-id` prints a fresh one) or by `name` (farm nodes, twin pools).
- Decoys may not declare `approvals`. Their `lifecycle` is `draft`, `active`, `paused` or
  `retired`; when omitted, nothing about the lifecycle is managed.
- Unknown members, duplicate keys and schema violations are refused before any request.
- Only the members a definition declares are managed. Members it omits keep the API's value,
  and the replace body is the API's object with the declared members overlaid. To clear a
  member, declare it empty.
- Comparison treats a missing member as equal to an empty value or the schema default. Numbers
  are compared by value, RFC 3339 timestamps and IP addresses after normalisation, arrays in
  order.

`plan` reads every declared kind (all pages) and prints the steps in the order they run:

1. Creates, then replaces (with `If-Match` on every replace).
2. Two-person requests.
3. Decoy lifecycle changes.
4. With `--prune` only, deletes, in reverse kind order and only for kinds the definition
   declares. A deployed decoy is retired before it is deleted.

`apply` makes the same plan, prints it, asks for confirmation and runs it. It stops at the
first refusal and reports what was applied (in JSON modes, `{"applied","failed","pending"}`).
Running it again against an unchanged API sends nothing.

Two-person changes are never worked around:

- Widening a decoy's exposure to `external_unattributed` or `external_branded`, or any change
  of its egress or twin policy, is filed as an approval request (`createApproval`, which needs
  `--reason`). The decoy's lifecycle change waits.
- A new decoy is created the way the API demands, as its own campaign templates do: `draft`,
  exposure `lab` when the target faces the internet, default egress and twin policy. The
  request follows.
- Requests for the same decoy are filed one at a time, because executing one makes the others
  stale.
- A later run finds the open request (`listApprovals`), files nothing new and reports it:
  pending, approved (execute it with `rsh approvals execute`), or conflicting (an open request
  for a different change).
- The run exits 4 while anything is pending.
- When the API itself answers `approval_required`, apply stops with exit 4 and sends nothing
  else.
- API keys cannot file requests (the API answers `human_required`). Apply then reports the
  change as pending with the `rsh approvals request …` command a person must run, and exits 4.

## What is verified and what is not

Nothing has been run against a real `rsh-api`. The tests (`cargo test`: 39 unit tests, 59
integration tests in one binary `tests/it/`) use an in-process HTTP/1.1 server on 127.0.0.1:0.
That server matches every request to a contract operation and records departures: unknown
route, undeclared or invalid parameters, missing `If-Match` or bearer credential, body outside
its schema. Most tests assert that no departures occurred. They cover:

- the canary key never appearing on stdout, stderr or in `RSH_LOG=trace` logs (subprocess and
  in process) across success, 401, 5xx, malformed JSON, timeout, refused connection, help, bad
  flags and refused URLs;
- key files readable by others being refused;
- `http://` off loopback being refused before the key is read;
- redirects not being followed;
- each change being sent exactly once on 429, 502, 503, 500 without a problem document, 504
  HTML, a dropped connection, a timeout and a truncated body;
- read retries following `Retry-After`, and giving up when the server asks for too long a wait;
- oversized bodies being refused;
- hostile strings being escaped in tables and kept exact in JSON (numbers verbatim);
- problem codes mapping to exit codes, with the JSON error line;
- confirmation being required off a terminal;
- contract checks that send nothing;
- secrets needing `--reveal` or `--out` (mode 0600);
- downloads: digest verified, mismatch discarded, no overwrite;
- paging with `--all` and a repeating cursor;
- event streams;
- fleet: create and converge (idempotent), `If-Match` on replaces, keeping undeclared members,
  stopping on 412, filing exactly one request for a widening and deferring the lifecycle, a
  second apply filing nothing, `--reason` required, an unexpected `approval_required` stopping
  without a workaround, `human_required`, egress requests, prune scope and retire-before-delete,
  definition validation;
- proptests: arbitrary raw responses, statuses, headers and bodies through every output mode
  (no panic, no unsafe character reaches the terminal, no key), arbitrary list rows (safe in
  tables, exact in JSON), the sanitiser, the JSON re-encoder and problem parsing.

The fleet fake (`tests/it/fake.rs`) reproduces the API behaviour described in the contract and
the rsh-api README (views, ETags, 428/412, decoy creation rules, `approval_required`,
lifecycle-only transitions, server defaults). It is not the real API. The fixture
`tests/fixtures/illustrative-fleet.yaml` is invented (`UNVERIFIED`), using documentation
addresses only. HTTPS is not exercised by the tests (there are no test certificates); the TLS
setup mirrors rsh-api's.

## Known gaps

- Proxies get Basic credentials only (no NTLM or Kerberos proxies).
- Filters are checked against the grammar, not against the list's field names (published at
  run time by `getListFields`): an unknown field is the API's `invalid_filter`. The client also
  filters the open-approval rows itself.
- A stream whose idle time exceeds `--timeout` ends with exit 6. Raise `--timeout` for quiet
  live streams.
- Personas read without `deception.manage` show `[redacted]` honey passwords, so a definition
  that declares them would differ forever. Declare accounts only with that permission.
- Fleet assumptions, from the contract text and not checked against a running API: a profile
  version's list `id` is its `name@version`; campaign decoys carry their campaign in the
  `rsh.campaign` label; honeytoken names are unique enough to key on (duplicates are refused).
  Honeytoken placements are not compared after creation (the list does not serve them).
- `rsh misses close` without `--if-match` reads the entity tag from `listMisses` with an
  `id:"…"` filter (the contract has no `getMiss`).
- Curated commands do not cover administration beyond quarantines and roll-up rebuilds (API
  keys, grants, integrations, SSO, retention), detection-rule drafts, report schedule changes
  and deletion, saved searches, artifact archives (their password would be an argument) or
  actor merge, split and pins: those go through `rsh api`.
- The embedded contract copy (`contract/openapi.json`) was refreshed from `schemas/` by a byte
  copy; `rsh api` covers every operation of that copy.
- `routes rate-limit|digest` read the route, change one member of its specification and
  replace it with `If-Match`; members this version of the contract does not know are kept as
  served. `--per`, `--every` and `--duration` are passed as written (the contract's duration
  syntax is checked by the body schema, not by `rsh`).
- `sessions lab` needs the whole answer in memory (the API caps it at 4 MiB); the response
  bytes are written as data and never opened.
- The commands added for custody, lab evidence, hunt queries, share destinations, actor
  operations, routes, maintenance windows, reports, quarantines and roll-up rebuilds, like the
  earlier new commands, fleet kinds, proxy path and filter checker, have no integration tests
  yet.
