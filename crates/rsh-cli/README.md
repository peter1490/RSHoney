# rsh-cli — `rsh`, the RSHoney command line

`rsh` is a client of the RSHoney REST API and nothing else: no store, bus or node access.
Everything the console can do, `rsh api <operationId>` can do. Curated commands cover daily
work, and `rsh fleet` manages sensors, farm nodes, twin pools, personas and decoys from a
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
| `RSH_API_KEY_FILE` (or `--api-key-file`) | A file holding the key. It must be a regular file that neither group nor others can read (`chmod 600`). Other modes are refused. On non-Unix systems key files are refused; use the variable. |
| `RSH_CA_FILE` (or `--ca-file`) | Extra trusted roots (PEM). Otherwise the platform verifier is used. |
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
rsh sessions get ID
rsh sessions export [-q …] --format csv|jsonl --out PATH [--force]
rsh alerts ls|get ID|ack ID [--if-match]|close ID --reason R [--comment C] [--if-match]
rsh decoys ls|get ID|deploy ID|pause ID|retire ID [--if-match]
rsh decoys rotate ID --address A [--address A]… [--persona P] [--reason R] [--sensor-group G] [--exposure X]
rsh fleet plan -f FILE [--prune] [--detailed-exitcode]
rsh fleet apply -f FILE [--prune] [--reason R]
rsh fleet schema
rsh fleet new-id sensor|persona|decoy
rsh kill-switch ls|get ID|engage --scope S [--target T] --reason R
rsh approvals ls|get ID
rsh approvals request --kind K --object ID [--change @FILE|-] --reason R [--ttl SECS]
rsh approvals approve ID [--comment C] | reject ID [--comment C] | execute ID
rsh feeds ls | add FEED --entries @FILE|-
rsh exploits ls | get VULN | exposure VULN
```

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
approvals, feed publication, fleet apply, any non-GET `rsh api` call) ask for a typed `yes` on a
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
personas:    [ { id: prs_…, persona, host, os, timezone, install_date, last_boot } ]  # Persona
decoys:      [ { id: dcy_…, persona, profiles, addresses, sensor_group, exposure, lifecycle } ] # Decoy
```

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

- No proxy support (requests go direct).
- No owner-uid check on the key file; only the mode is checked.
- The filter syntax used to find open approvals (`object_id:"…" kind:"…" (status:pending OR
  status:approved)`) follows the documented filter grammar but has not been checked against the
  API. The client also filters the rows itself.
- A stream whose idle time exceeds `--timeout` ends with exit 6. Raise `--timeout` for quiet
  live streams.
- Personas read without `deception.manage` show `[redacted]` honey passwords, so a definition
  that declares them would differ forever. Declare accounts only with that permission.
- Fleet definitions manage five kinds. Profiles, worlds, campaigns and honeytokens go through
  `rsh api`.
- Curated commands cover the brief's list. Everything else goes through `rsh api`.
