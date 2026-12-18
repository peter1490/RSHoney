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

All twelve are used: `listFeeds`, `createFeed`, `getFeed`, `listFeedEntries`, `addFeedEntries`,
`decideFeedPublication`, `listAllowEntries`, `createAllowEntry`, `listDisclosures`,
`createDisclosure`, `getDisclosure`, `decideDisclosure`. Also `searchSessions` (evidence),
`downloadObject` (package files) and `createApproval` (below).

Two-person: the API carries external feeds and disclosures through their own decision
operations; the requester cannot decide (the button says why). Neither creation operation
declares `approval_required`; if the API answers it anyway, `approval.tsx` files a shared request
(`createApproval`, kinds `feed.external_publication` / `intel.disclosure`, or uses the one the API
names) and links to `paths.approval(id)`.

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

- The contract carries no TLP or marking on feeds or disclosures: the feed page says so.
- `createApproval` is declared for `decoys.expose` or `policy.change`, while the approvals mock
  maps `feed.external_publication` to `feeds.publish`: an analyst filing through the fallback
  would be refused (403).
- No update, pause or delete of feeds, entries or allow-list entries in the contract.
- Package files are registered in the mock's object store, so the shared `downloadObject`
  handler serves them.
- `ListView`, `Banner` and `fieldErrorsOf` are shared now; a 409 `approval_required` shows
  `ApprovalNeeded` (`@/components/approval`). `TwoPersonPanel` stays: it decides the request a
  feed or disclosure carries (`decideFeedPublication`, `decideDisclosure`, with `If-Match`), not
  a shared approval request.
