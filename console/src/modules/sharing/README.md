# Sharing (console module)

Feeds of indicators, the allow-list, and disclosure packages (docs/05 §2.12; W1, W6, W7) on the
`sharing` API module.

## Pages

| Route                      | Page                       | What it does                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| -------------------------- | -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/sharing` (`tab=feeds`)   | `SharingPage` › `FeedsTab` | Feeds with query and sort in the URL (`feeds.q`, `feeds.sort`), "Create a feed" (internal: active at once; external: names recipient and reason, created pending). With `ioc=<kind>:<value>` and `session=` it asks which feed should carry the indicators.                                                                                                                                                                                                 |
| `/sharing?tab=allow`       | `AllowListTab`             | The allow-list (`allow.q`), "Add to the allow-list"; hostile notes render as text.                                                                                                                                                                                                                                                                                                                                                                          |
| `/sharing?tab=disclosures` | `DisclosuresTab`           | Disclosure packages (`disclosures.q`), "Build a disclosure package"; `new=1&novelty=&session=` opens the builder filled in.                                                                                                                                                                                                                                                                                                                                 |
| `/sharing/feeds/:id`       | `FeedPage`                 | Rules, delivery, the two-person request of an external feed (approve or reject, confirmed, `If-Match`, 412 reloads), entries with confidence, first and last seen, expiry, stage, sessions and context (query `q`, API export). "Add entries" (`AddEntriesDialog`) reads the named sessions through `searchSessions` to build the evidence, submits, and shows the API's answer line by line (added, merged, refused with the guard-rail reason, warnings). |
| `/sharing/disclosures/:id` | `DisclosurePage`           | What the package contains (manifest, each file saved through `downloadObject`), what was withheld (redactions, internals, sessions behind it, novelty candidate), the two-person decision, the delivery state.                                                                                                                                                                                                                                              |

## Operations

Every `sharing` operation a person needs is called: feeds (create, read, `updateFeed`,
`deleteFeed`, publication decision), entries (`listFeedEntries`, `getFeedEntry`, add,
`updateFeedEntry`, `withdrawFeedEntries`), feed keys (`listFeedKeys`, `createFeedKey`,
`revokeFeedKey`), the allow-list (create, `updateAllowEntry`, `deleteAllowEntry`) and
disclosures. `getFeedList` and the TAXII operations are for machines (see `../../../COVERAGE.md`).
Also `searchSessions` (evidence), `downloadObject` (package files) and `createApproval` (below).

The feed page edits and deletes a feed (`If-Match`, confirmed), opens an entry to change or
withdraw it, and lists the keys firewalls read with: a key is shown once, at creation. An
allow-list row opens to change or remove it.

Two-person: the API carries external feeds and disclosures through their own decision
operations; the requester cannot decide (the button says why). Neither creation operation
declares `approval_required`; if the API answers it anyway, `approval.tsx` files a shared request
(`createApproval`, kinds `feed.external_publication` / `intel.disclosure`, or uses the one the API
names) and links to `paths.approval(id)`.

When the workers cannot read part of the known-scanner or allow lists (`lists_refused` on the
entries and feeds), a banner on the allow-list, feeds and feed pages says that values are held
back from the feeds the pipeline fills; the server keeps serving what is published. The banner
is read from the lists themselves, so a query that matches nothing keeps it, and an allow-list
write accepted meanwhile says it is not in force.

## Links in

Links (`src/app/paths.ts`): `paths.sharing`, `sharingTab(tab)`, `feed(id)`, `disclosure(id)`,
`publishIndicators(indicators, sessions)` (push from a session, actor or artifact),
`feedWithIndicators`, `newDisclosure({ novelty, sessions })`; `parsePushed` / `parseSessions`
read them back.

## Illustrative (mock)

`mock.ts` and `guard.ts`: six feeds (internal blocking lists, an indicator set, external feeds
pending, active and rejected), entries from world sessions, an allow-list (world research
scanners, `cdn.example`, a shared-egress range, own and partner names), three disclosures with
manifests. The guard rails follow the API's order and codes; documentation ranges count as
public in the mock. Approval requests expire after 72 h (assumed). Hostile strings appear in a
feed description, an entry URL, allow-list notes and a disclosure title.

## Gaps

- What a firewall receives from `getFeedList` is not shown: the console lists the entries.
- Package files are registered in the mock's object store, so the shared `downloadObject`
  handler serves them.
- `ListView`, `Banner` and `fieldErrorsOf` are shared now; a 409 `approval_required` shows
  `ApprovalNeeded` (`@/components/approval`). `TwoPersonPanel` stays: it decides the request a
  feed or disclosure carries (`decideFeedPublication`, `decideDisclosure`, with `If-Match`), not
  a shared approval request.
