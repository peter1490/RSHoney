# Module `sessions` (docs/05 §2.3)

Search, saved searches, export and detail (unchanged), evidence download (hardened, below), plus
session actions and replay, which used to be stubs. Status: `complete`.

## Operations added

| Operation | Route | Permission | Notes |
|---|---|---|---|
| `runSessionAction` | `POST /api/v1/sessions/{id}/actions/{action}` | any of `cases.write`, `feeds.publish`, `detection.write`, `deception.manage`, `killswitch.trigger`, `data.read`; then the action's own (below) | Body `SessionActionBody` (`reason`, `format`, `title`, `ttl_seconds`, `transactions`, `note`); each action refuses options it does not take. 202 `SessionActionResult`. Audited as `sessions.action.<action>` before the effect. |
| `getSessionReplay` | `GET /api/v1/sessions/{id}/replay` | `data.read`, audited read | `kind=http|terminal`, `from`, `limit` (1–500). Frames carry bytes only as `data_b64` (`media_type: application/octet-stream`), cut at 64 KiB per frame, 4 MiB per page; `Content-Disposition: attachment`, `Cache-Control: no-store`, `nosniff`. |

| Action | Permission | Effect |
|---|---|---|
| `replay_in_lab` | `deception.manage` or `cases.write` | `LabReplayQueue` (named transactions must belong to the session) |
| `draft_rule` | `detection.write` | a rule draft of the detection module (conditions derived from the session) |
| `open_case` | `cases.write` | `CaseOpener` |
| `block_source` | `feeds.publish` | guard rails, then `BlockingFeed` |
| `watch` | `data.read` | a personal pin of the live module |
| `end_session` | `killswitch.trigger` | a session kill switch (the signed kill list), and `SessionControl::end` when a control channel is configured; `conflict` when the session is already being ended |
| `hand_over_to_twin` | `deception.manage` | only if the decoy's twin policy (two-person, fleet) is enabled; `SessionControl::hand_over` |

`end_session` and `hand_over_to_twin` are new values of `SessionAction` (the enum was closed).

`replay_in_lab` gives the lab the whole request as the client sent it
(`rshoney.capture.request_sha256`, `request_form: exact`, `request_truncated: false`), never
the body alone. A request that was not kept whole, was cut, or was rebuilt (HTTP/2) is not
replayed: `refused` names it with the reason (and the lab evidence repeats it), and when
nothing can be replayed the call answers `conflict` with that reason. Events from before the
farm kept whole requests have none. The replay view shows the whole request where there is one.

### `downloadObject` (`GET /api/v1/objects/{sha256}`, `evidence.download`, audited read)

Rule: **only the platform's own recordings and packages leave as raw bytes; captured content
never does, and an object is served only when it is positively identified.** Every response is `application/octet-stream`, `Content-Disposition: attachment;
filename="<sha256>.bin"`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`,
`Cross-Origin-Resource-Policy: same-origin`, `Digest: sha-256=…`, and a CSP starting with
`default-src 'none'` (the handler sets `default-src 'none'; sandbox; frame-ancestors 'none'`; the
edge layer currently replaces it with its own `default-src 'none'; frame-ancestors 'none'`).
Bytes are checked against the digest and the read is audited before anything is served.

| Object (first match wins) | Answer |
|---|---|
| Known as captured content by `ObjectCatalog` (a transaction's request or response body, an uploaded file), or a sample of the artifacts module's `ArtifactCatalog`, also when the captures bucket holds it | `policy_violation`, pointing to the session replay (bytes as base64 data) and the artifacts module's encrypted archive |
| Built from a marked sample (its archive) | `credentials.cleartext`, recorded as a reveal |
| A file the platform built (registered in `built_object`: archive, report, disclosure package, evidence export), or a profile bundle | served |
| A session's sealed manifest (the bytes name the session, and that session records their digest) | served |
| A capture (pcap, key log, notes) listed by the manifest of a session the server has read | served when that session holds nothing marked; else `credentials.cleartext`, recorded as a reveal |
| Anything else that looks runnable or renderable (PE, ELF, Mach-O, Java class, `#!`, PDF, WebAssembly, HTML, SVG, XML, `<script`/`javascript:` in the first 512 bytes) | `policy_violation` |
| Anything else, a body of a recorded session among it: what it is cannot be established (`owner_unknown`) | `credentials.cleartext`, recorded as a reveal |

No download searches the events. A session is "read" when its custody record, replay or lab
evidence was asked, or its manifest downloaded: its manifest and captures are then remembered
(`recording_object`, never its bodies; while that collection is full they stay
`owner_unknown`). The session detail remembers nothing. The console reads the custody record
before it offers a capture. What the platform builds is registered apart (`built_object`).

The custody record's audit trail holds the records of the session, of its manifest and of the
recording's other files (packet capture, key log, notes): a download of the capture is part of
the chain of custody. Bodies are left out, as their digest names the same bytes in any session.

Session detail links point the capture to `downloadObject` and the bodies to the replay. Refusals
are audited as `failed` by the framework. Tests: `downloads_never_hand_a_browser_something_to_run`,
`catalogued_captures_and_samples_are_refused_even_when_they_look_inert`.

## What holds a credential (`marks.rs`, tests in `tests/it/mod_marks.rs`)

The farm marks what it stores when it may hold a credential (`rsh-farm` README, "Access
mark"). Only who holds `credentials.cleartext` (a named grant) gets such bytes in clear, and
each time one `revealCredentialSecret` audit record is written first, with the grant; no record,
no bytes (503). Everyone else gets the metadata and `withheld` (the reason), never a part of
the bytes. The server decides from what it reads itself:

- **Marked**: a manifest artifact whose label ends in `;access=credential`; an event that says
  `access: credential` or `request_access: credential`, or that still holds passwords
  (`passwords_not_reported`, `passwords_uncounted`), and the objects it names.
- **Captures** (pcap, TLS key log, notes) and recorded frames of a session that holds anything
  marked, a credential event or only a marked request field, follow the same rule
  (`credential_session`).
- **Unreadable** manifest (missing, wrong digest, not one, another session's) or a session whose
  events are cut: everything of that session counts as marked (`recording_unreadable`).
- **A captured file** (archive, share): what the server remembers and the sessions the catalogue
  names are read; then one question to the events store, "is there one event that names this
  digest and carries a mark", between the file's first and last sighting, limit 1. The catalogue
  lists the newest sessions only: past its bound the first and the last sighting are asked for on
  their own, and the first is never later than the day the file was stored. The events store
  searches at most 400 days at once, so a longer time is asked window by window, newest first,
  five at most, within 10 s. When the question cannot be answered, or a session that names the
  file cannot be read, the file is withheld (`mark_unknown`). A holder of the permission is not
  asked it: the reveal is then recorded as `mark_unknown` and the archive is as closed as a
  marked one.
- **Secret headers**: the farm cuts only the passwords it reported, so for a marked request the
  values of `Cookie`, `Authorization` and `Proxy-Authorization` in its event read
  `[withheld: credential]` without the permission (names and order stay).

Ways bytes of a recording leave the API:

| Way | For a marked one |
|---|---|
| `downloadObject` | refused (`grant_required` or `forbidden`), or served and recorded as a reveal |
| `getSessionReplay` | frame with empty `data_b64` and `withheld` |
| `getSessionLabEvidence` | reference answer, differences and notes of the request left out, `withheld` |
| `getSession` | statement, command line and detail texts of an event that still holds a password are removed and `withheld` lists the transactions; secret header values are replaced; a holder's read is recorded |
| `getSessionCustody` | metadata only; each artifact says `withheld` |
| `getNoveltyCandidate`, `triageNoveltyCandidate` | the example request is left out, `example.withheld` |
| `createArtifactArchive`, `shareArtifact` with `include_sample` (also when approved) | need the grant; the archive is marked in turn |
| Lab worker's job input | unchanged: the worker replays the request against an isolated reference |
| Session search (`searchSessions`, global search, assistant) | without the permission, a filter over event text (`event.*`, free text) skips the events that say `access: credential` or still hold passwords, and reads secret headers as withheld |
| Test and backtest of a rule draft, a draft derived from a session | such text and secret header values are removed first, for every caller (a test run has none to ask) |
| Case evidence bundle, session and list exports, reports, live view, feeds | carry no recording bytes (summaries and indicators only) |

Limits: the mark is a lower bound (a secret nothing recognised stays unmarked). The replay view
of session B shows a body that is marked in session A and unmarked in B: the farm's contract
marks per session. A marked lab answer is remembered only once its session was read. A
disclosure package carries the request the caller pastes, not one read from the server. A
captured file seen over more than five windows is withheld.

## Safety rules (tests in `tests/mod_sessions.rs`)

- **Per-action permission**: one allowed and one refused role per action; refusals audited.
- **Blocking guard rails** (order and codes of `rsh_publish::FeedCompiler`, detail prefixed by the
  code): built-in protected ranges (private, loopback, link-local, CGNAT, documentation,
  benchmarking, multicast, reserved, ULA, IPv4-mapped forms) and the fleet's decoy addresses →
  `protected`; known scanners and operator allow-list entries → `allow_listed`; exploit stage
  below `trigger` → `insufficient_evidence`. Entries are one address, need a reason, always
  expire (default 7 days, 60 s–90 days). Nothing reaches the feed or the audit log on refusal.
- **Replay as data**: attacker markup never appears in the response text; every read audited.
- **Download**: captured content refused, only identified objects served, always as opaque
  attachments; viewer and auditor refused; audit present.

## Ports (in-memory default → crate that should implement it)

| Port | Default | Production |
|---|---|---|
| `dyn LabReplayQueue` | `MemoryLabReplayQueue` | `backend/lab.rs`: a lab job, worked by `rsh-lab serve` against a reference without network |
| `dyn CaseOpener` | `DirectoryCaseOpener` over the cases module's `CaseDirectory::create` (session attached) | the external case tool |
| `dyn BlockingFeed` | `PublicationBlockingFeed`: the oldest active internal blocking feed carrying addresses, through the sharing module's `PublicationEngine` (`no_feed` without one); `MemoryBlockingFeed` for tests | `PublicationEngine` over `rsh_publish::FeedCompiler` |
| `dyn AllowList` | `MemoryAllowList::with_shared`: the sharing allow-list (`network` entries), known scanners, in-process entries | same |
| `dyn SessionControl` | `MemorySessionControl` (every session runs until ended through it) | farm/sensor control channel; `rsh-twin` for hand-over |
| `dyn ObjectCatalog` | `SessionObjectCatalog` (registered kinds, else a scan of at most 10,000 sessions × 1,000 transactions of the session store) | object metadata kept by `rsh-store` when the recorder and workers store an object (kind, producer) |
| `dyn ReplaySource` | `MemoryReplaySource` (recorded frames, else rebuilt from transactions and object-store bodies) | `rsh-recorder` plaintext streams, notes and bodies |

## Assumed, not verified

The lab replay permission (`deception.manage` or `cases.write`: docs/05 §2.11 and scenario 111
show both engineers and analysts replaying); blocking requires stage ≥ `trigger` even for a
manual block (honey-credential evidence is not visible in session summaries).

## Gaps

- The default allow-list does not read the sharing module's allow-list (kept decoupled while
  that module changes); production wiring should pass one `AllowList` built over both.
- Lab evidence is written by the worker's results (`profiles::lab`). Each request is replayed on
  its own connection, without the session before it. The farm keeps request and response
  bodies, not whole messages: a request without its request line is listed with that reason, and
  a comparison with a body-only decoy answer compares bodies. `replay_in_lab` answers
  `not_configured` while no lab worker has a usable key. Its 202 carries
  `lab.worker_last_seen` (null: never). A replay waiting for a worker is shown on the session,
  also after a lapsed lease; it can be cancelled (`cancelLabJob`) and is given up after 7 days.
- Screen (RDP) replay is not modelled.
- The default `ObjectCatalog` scans the session store; production needs the object kind stored
  with the object. The magic-byte sniff only covers unidentified objects and is a backstop,
  not a classifier.
- Files stored before built files were registered (reports, disclosures, archives) are not
  identified: they need `credentials.cleartext`.
- The edge layer overwrites the handler's `sandbox` CSP (framework request in the report).
