# sharing

Intelligence sharing (docs/05 §2.14, docs/06 §9): feeds of addresses, networks, URLs, domains,
file hashes and client fingerprints with confidence, sightings, expiry and the sessions that
justify them; the allow-list; disclosure packages for vendors and CERTs. Status: `complete`.

## Operations

| Operation | Route | Permission | Answer |
|---|---|---|---|
| `listFeeds` | `GET /api/v1/feeds` | `read` | page of `FeedView` |
| `createFeed` | `POST /api/v1/feeds` | `feeds.publish` | 201 `FeedDetail`; an external feed is created `pending_approval` (people only) |
| `getFeed` | `GET /api/v1/feeds/{id}` | `read` | `FeedDetail` (entry count, delivery state), ETag |
| `decideFeedPublication` *(new)* | `POST /api/v1/feeds/{id}/decision` | `feeds.publish`, `If-Match` | the second person approves or rejects external publication |
| `listFeedEntries` | `GET /api/v1/feeds/{id}/entries` | `read` | page of `PublishedEntry` |
| `addFeedEntries` | `POST /api/v1/feeds/{id}/entries` | `feeds.publish` | **200** `SubmitReport`: accepted (or merged) and refused entries, each refusal with its reason (stub said 201: nothing is necessarily created) |
| `listAllowEntries` | `GET /api/v1/allow-list` | `read` | page of `AllowView` (`refused`: what the workers hold back, as on the feeds) |
| `createAllowEntry` | `POST /api/v1/allow-list` | `feeds.publish` | 201 `AllowView`; network and name in their one form or 422; at most 10,000 entries |
| `listDisclosures` | `GET /api/v1/disclosures` | `read` | page of `DisclosureView` |
| `createDisclosure` | `POST /api/v1/disclosures` | `intel.write` | 201 `DisclosureView`, pending approval (people only) |
| `getDisclosure` *(new)* | `GET /api/v1/disclosures/{id}` | `read` | `DisclosureView`, ETag |
| `decideDisclosure` *(new)* | `POST /api/v1/disclosures/{id}/decision` | `intel.write`, `If-Match` | the second person approves (then the channel delivers) or rejects |

## Publishing feeds (`serve.rs`, `keys.rs`, `edit.rs`)

| Operation | Route | Access | Notes |
|---|---|---|---|
| `getFeedList` | `GET /api/v1/feeds/{id}/list` | feed key (Bearer or Basic) | the live entries as the feed's format; an internal or approved feed only |
| `listFeedKeys` `createFeedKey` `revokeFeedKey` | `/api/v1/feeds/{id}/keys…` | `feeds.publish` | the secret is shown once, stored hashed; a revoked or expired key answers 401 |
| `updateFeed` `deleteFeed` | `/api/v1/feeds/{id}` | `feeds.publish`, `If-Match` | a deleted feed's list reads empty |
| `getFeedEntry` `updateFeedEntry` `withdrawFeedEntries` | `/api/v1/feeds/{id}/entries…` | `read` / `feeds.publish` | a withdrawn entry leaves the list at once; TAXII consumers get a revoked indicator |
| `updateAllowEntry` `deleteAllowEntry` | `/api/v1/allow-list/{id}` | `feeds.publish`, `If-Match` | published lists and TAXII leave out (or serve as revoked) what the allow-list, the protected ranges and the decoys cover at the time of the request |

STIX feeds are also collections of the TAXII server when `[taxii.server]` is set; its objects are
kept on the state store.

## Safety rules

- **Guard rails** (`guard.rs`, mirroring `rsh-publish::policy`): canonical value; protected
  values (24 built-in private, loopback, link-local, CGNAT, multicast, documentation and
  reserved ranges; decoy and sensor addresses; internal and special-use names and their
  parents; digests of empty input) always win; then the allow-list (research scanners, CDNs,
  shared egress, own organisation, partners, operators; a stored entry that cannot be read
  refuses what it might allow); kind; justification and evidence;
  source class; confidence; times; mandatory expiry (clamped to the feed's maximum); network
  breadth (/24, /48); evidence strength on blocking feeds (exploit stage at least `trigger` or a
  honey credential); caps. The publication engine applies them itself, whoever calls it, and
  refuses in a blocking feed what a known scanner in force lists, or might list when its record
  cannot be read (`source_class_excluded`).
- **Two people**: an external feed and a disclosure are requested by a person and decided by a
  different person holding the same permission before the request expires
  (`approval_ttl`). API keys can do neither (`human_required`); `self_approval_forbidden`,
  `approval_not_pending`, `approval_expired`. The default engine and channel send nothing.
- **Operational security** (`opsec.rs`, docs/07 §5): disclosures are scrubbed of decoy and
  sensor addresses, decoy, sensor and persona identifiers and names, internal host names and
  internal addresses unless `include_internals` is set by a caller holding `deception.manage`.
  Feeds have no override.

## Ports

| Port | In-memory implementation | Should be implemented by |
|---|---|---|
| `Repository<Feed>`, `Repository<AllowEntry>`, `Repository<Disclosure>` | `MemoryRepository` | the state store |
| `ports::PublicationEngine` | `MemoryPublicationEngine` (guard rails, merge by canonical key, cap by priority, no delivery) | `rsh-publish` (`PolicyEngine`, compilers, TAXII/MISP delivery) |
| `ports::DisclosurePackager` | `MemoryDisclosurePackager` (`report.md`, `request.txt`, `details.json`, `custody.json`, `rshoney-evidence/1` manifest) | `rsh-publish::package` |
| `ports::DisclosureChannel` | `HoldingDisclosureChannel` (records, sends nothing) | an outbound mail or upload adapter |
| `opsec::OpsecInventory` | `FleetOpsecInventory` (fleet decoys, sensors, personas plus a declared snapshot); `StaticOpsecInventory` for tests | the fleet state store |

## Assumptions

- No matrix row exists for "include decoy internals in outbound material": `deception.manage`
  is required (decision to confirm in docs/05 §4).
- External feeds and disclosures file a platform approval (`feed.external_publication`,
  `intel.disclosure`) decided through the module's decision routes or `/api/v1/approvals`.
  Audit of a request: the approval's record under the operation's name (`createFeed`,
  `createDisclosure`), the pending object under `sharing.feed.request_external` or
  `sharing.disclosure.request`; both name the approval.
- Disclosure packages are built before the audit record; an audit failure leaves an orphan
  package in the packager, never a disclosure.

## Gaps

- No update or delete of disclosures. MISP and CSV feed formats are not rendered by
  `getFeedList`.
- No firewall or SIEM product was tried as a consumer of the list, and no TAXII client.
