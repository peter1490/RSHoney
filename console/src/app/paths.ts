/**
 * Every route of the console, in one place. Links are built with these helpers so that a module
 * can move without breaking deep links pasted into tickets (docs/05 §8: everything has a URL).
 * Every identifier and query is encoded with `encodeURIComponent`, so an attacker-controlled value
 * can never change the route; query strings with several parameters drop empty values.
 *
 * Links that carry a value to another module (`attach=` for cases, `ioc=`/`session=` for sharing)
 * are written and parsed here, so the writer and the reader of a URL share one set of bounds.
 */

import type { CaseItemKind, IndicatorKind, ReportKind } from '@/api/schemas';
import type { EntityKind } from '@/domain/vocab';

const enc = encodeURIComponent;

/** `?k=v&…` from the non-empty values, or the empty string. */
function query(params: Record<string, string | null | undefined>): string {
  const q = Object.entries(params)
    .filter((e): e is [string, string] => typeof e[1] === 'string' && e[1] !== '')
    .map(([k, v]) => `${enc(k)}=${enc(v)}`)
    .join('&');
  return q ? `?${q}` : '';
}

/** `?tab=<tab>`, or nothing without a tab. */
const tabQuery = (tab?: string) => (tab ? `?tab=${enc(tab)}` : '');

// ---------------------------------------------------------------------------------------------
// Tabs and views named in URLs.

/** Tabs of the alert routing page (`?tab=`). */
export type RoutingTab = 'routes' | 'webhooks' | 'suppressions' | 'scanners' | 'windows';
/** Views of the approvals inbox (`?view=`). */
export type ApprovalsView = 'awaiting' | 'mine' | 'all';
/** Views of the honeytokens landing page (`?view=`). */
export type HoneytokenView = 'tokens' | 'trips';
/** Tabs of a honeytoken page (`?tab=`). */
export type TokenTab = 'placements' | 'trips' | 'path';
/** Views of the profile studio landing page (`?view=`). */
export type StudioView = 'registry' | 'misses' | 'corpora' | 'jobs' | 'workers';
/** Tabs of a profile page (`?tab=`). */
export type ProfileTab = 'scorecard' | 'diff' | 'release' | 'packs';
/** Tabs of the reports page (`?tab=`). */
export type ReportsTab = 'reports' | 'schedules';
/** Tabs of the sharing page (`?tab=`). */
export type SharingTab = 'feeds' | 'allow' | 'disclosures';
/** Tabs of a world page (`?tab=`). */
export type WorldTab = 'definition' | 'check' | 'content' | 'personas';

// ---------------------------------------------------------------------------------------------
// Items a link asks the cases module to attach (`attach=<kind>:<ref>`, W1, W3).

/** Kinds that name an object (notes are written in the case). */
export const ATTACHABLE_KINDS = ['alert', 'session', 'artifact', 'token_trip'] as const;
export type AttachableKind = (typeof ATTACHABLE_KINDS)[number];

/** An item named in the URL (`attach=<kind>:<ref>`). */
export interface AttachTarget {
  kind: AttachableKind;
  ref: string;
}

/** Longest reference the API accepts (`check_ref`). */
const MAX_REF = 128;

/** Parses `attach=<kind>:<ref>`; anything else (unknown kind, empty or long ref) is ignored. */
export function parseAttach(raw: string | null | undefined): AttachTarget | null {
  if (!raw) return null;
  const i = raw.indexOf(':');
  if (i <= 0) return null;
  const kind = raw.slice(0, i);
  const ref = raw.slice(i + 1).trim();
  if (!(ATTACHABLE_KINDS as readonly string[]).includes(kind)) return null;
  if (ref.length === 0 || ref.length > MAX_REF) return null;
  return { kind: kind as CaseItemKind as AttachableKind, ref };
}

const attachQuery = (kind: AttachableKind, ref: string) => `?attach=${enc(`${kind}:${ref}`)}`;

// ---------------------------------------------------------------------------------------------
// Indicators a link pushes to the sharing module (`ioc=<kind>:<value>`, `session=`, W1, W6).

export const INDICATOR_KINDS = [
  'address',
  'network',
  'url',
  'domain',
  'file_hash',
  'client_fingerprint',
] as const satisfies readonly IndicatorKind[];

/** An indicator named in the URL (`ioc=<kind>:<value>`). */
export interface PushedIndicator {
  kind: IndicatorKind;
  value: string;
}

/** Most indicators carried by a link, and the longest value (a URL). */
export const MAX_PUSHED = 100;
const MAX_VALUE = 2048;
const SESSION = /^ses_[0-7][0-9a-hjkmnp-tv-z]{25}$/;

/** A well-formed session identifier (`ses_` and a ULID). */
export const isSessionId = (s: string) => SESSION.test(s);

function pushQuery(indicators: readonly PushedIndicator[], sessions: readonly string[]): string {
  const p = new URLSearchParams();
  for (const i of indicators.slice(0, MAX_PUSHED)) p.append('ioc', `${i.kind}:${i.value}`);
  for (const s of sessions.slice(0, MAX_PUSHED)) p.append('session', s);
  return p.toString();
}

/** Indicators of a URL: known kinds only, non-empty bounded values, at most `MAX_PUSHED`. */
export function parsePushed(params: URLSearchParams): PushedIndicator[] {
  const out: PushedIndicator[] = [];
  for (const raw of params.getAll('ioc')) {
    const i = raw.indexOf(':');
    if (i <= 0) continue;
    const kind = raw.slice(0, i);
    const value = raw.slice(i + 1).trim();
    if (!(INDICATOR_KINDS as readonly string[]).includes(kind)) continue;
    if (value.length === 0 || value.length > MAX_VALUE) continue;
    out.push({ kind: kind as IndicatorKind, value });
    if (out.length >= MAX_PUSHED) break;
  }
  return out;
}

/** Session identifiers of a URL (the justification of pushed indicators). */
export function parseSessions(params: URLSearchParams): string[] {
  return [...new Set(params.getAll('session').filter((s) => SESSION.test(s)))].slice(0, MAX_PUSHED);
}

// ---------------------------------------------------------------------------------------------
// Routes.

export const paths = {
  root: '/',
  signIn: '/sign-in',
  overview: '/overview',

  // Live
  live: '/live',
  /** The live feed with a filter. */
  liveQuery: (q: string) => `/live?q=${enc(q)}`,
  /** The caller's pins. */
  pins: '/live/pins',
  /** The pins page with one pin open for editing. */
  pin: (id: string) => `/live/pins?pin=${enc(id)}`,

  // Detection & alerting
  /** The alert queue (the module's landing page). */
  alerting: '/alerting',
  alertsQuery: (q: string) => `/alerting?q=${enc(q)}`,
  alert: (id: string) => `/alerting/alerts/${enc(id)}`,
  alertRules: '/alerting/rules',
  alertRule: (id: string) => `/alerting/rules/${enc(id)}`,
  newAlertRule: '/alerting/rules?new=1',
  /** Notification routes, webhooks, suppressions, known scanners, maintenance windows. */
  alertRouting: (tab?: RoutingTab) => `/alerting/routing${tabQuery(tab)}`,
  /** The outbound queue (webhooks and notifications) and its dead letters. */
  deliveries: '/alerting/deliveries',
  /** Detection-content drafts. */
  ruleDrafts: '/alerting/drafts',
  ruleDraft: (id: string) => `/alerting/drafts/${enc(id)}`,
  /** A new draft from a session (`docs/05` W7). */
  ruleDraftFromSession: (sessionId: string) => `/alerting/drafts?from=${enc(sessionId)}`,

  // Sessions
  sessions: '/sessions',
  session: (id: string, tab?: string) => `/sessions/${enc(id)}${tabQuery(tab)}`,
  /** Sessions search pre-filled with a query. */
  sessionsQuery: (q: string) => `/sessions?q=${enc(q)}`,
  /** A session opened on one transaction (the session page reads `tx`). */
  sessionTransaction: (session: string, transaction: string | null | undefined) =>
    `/sessions/${enc(session)}${transaction ? `?tx=${enc(transaction)}` : ''}`,

  // Actors
  actors: '/actors',
  /** An actor, optionally on one of its tabs. */
  actor: (id: string, tab?: string) => `/actors/${enc(id)}${tabQuery(tab)}`,
  /** Actors that used a source address (the actors list filtered on `address`). */
  actorsBySource: (ip: string) => `/actors?q=${enc(`address:${ip}`)}`,
  campaigns: '/actors/campaigns',
  campaign: (id: string) => `/actors/campaigns/${enc(id)}`,

  // Artifacts
  artifacts: '/artifacts',
  /** Artifacts pre-filtered with a query. */
  artifactsQuery: (q: string) => `/artifacts?q=${enc(q)}`,
  /** The artifact page, optionally on one of its tabs. */
  artifact: (sha256: string, tab?: string) => `/artifacts/${enc(sha256)}${tabQuery(tab)}`,

  // Cases
  cases: '/cases',
  /** One case; `tab` is `items`, `timeline` or `evidence`. */
  case: (id: string, tab?: string) => `/cases/${enc(id)}${tabQuery(tab)}`,
  /** One evidence export of a case. */
  caseEvidenceExport: (id: string, exportId: string) =>
    `/cases/${enc(id)}?tab=evidence&export=${enc(exportId)}`,
  /** The cases list offering to open a new case with this item, or to attach it to one. */
  casesWithItem: (kind: AttachableKind, ref: string) => `/cases${attachQuery(kind, ref)}`,
  /** One case offering to attach this item. */
  caseWithItem: (id: string, kind: AttachableKind, ref: string) =>
    `/cases/${enc(id)}${attachQuery(kind, ref)}`,

  // Exploits
  exploits: '/exploits',
  /** A vulnerability page, optionally on one of its tabs. */
  exploit: (vuln: string, tab?: string) => `/exploits/${enc(vuln)}${tabQuery(tab)}`,
  /** The novelty queue (W7). */
  assetInventory: '/exploits/assets',
  novelty: '/exploits/novelty',
  noveltyCandidate: (id: string) => `/exploits/novelty/${enc(id)}`,

  // Credentials
  /** Credential attempts (the module's landing page). */
  credentials: '/credentials',
  credentialAttempt: (id: string) => `/credentials/attempts/${enc(id)}`,
  /** Attempts pre-filtered with a query. */
  credentialAttemptsQuery: (q: string) => `/credentials?q=${enc(q)}`,
  credentialPatterns: '/credentials/patterns',
  /** The pattern list with one pattern open. */
  credentialPattern: (id: string) => `/credentials/patterns?pattern=${enc(id)}`,
  credentialDirectory: '/credentials/directory',
  /** Directory matches pre-filtered with a query. */
  credentialDirectoryQuery: (q: string) => `/credentials/directory?q=${enc(q)}`,
  honeyCredentials: '/credentials/honey',
  validityChecks: '/credentials/validity',
  validityCheck: (id: string) => `/credentials/validity/${enc(id)}`,

  // Sharing
  /** Feeds (the module's landing page). */
  sharing: '/sharing',
  sharingTab: (tab: SharingTab) => (tab === 'feeds' ? '/sharing' : `/sharing${tabQuery(tab)}`),
  feed: (id: string) => `/sharing/feeds/${enc(id)}`,
  disclosure: (id: string) => `/sharing/disclosures/${enc(id)}`,
  /** The feeds list, asking which feed should carry these indicators (justified by `sessions`). */
  publishIndicators: (indicators: readonly PushedIndicator[], sessions: readonly string[] = []) =>
    `/sharing?${pushQuery(indicators, sessions)}`,
  /** One feed with its "Add entries" form pre-filled. */
  feedWithIndicators: (
    id: string,
    indicators: readonly PushedIndicator[],
    sessions: readonly string[] = [],
  ) => `/sharing/feeds/${enc(id)}?${pushQuery(indicators, sessions)}`,
  /** The disclosure builder, pre-filled from a novelty candidate and its sessions (W7). */
  newDisclosure: (prefill: { novelty?: string; sessions?: readonly string[] } = {}) => {
    const p = new URLSearchParams({ tab: 'disclosures', new: '1' });
    if (prefill.novelty) p.set('novelty', prefill.novelty);
    for (const s of (prefill.sessions ?? []).slice(0, MAX_PUSHED)) p.append('session', s);
    return `/sharing?${p.toString()}`;
  },

  // Reports
  reports: '/reports',
  reportSchedules: '/reports?tab=schedules',
  report: (id: string) => `/reports/${enc(id)}`,
  /** The schedules tab filtered on one schedule. */
  reportSchedule: (id: string) => `/reports?tab=schedules&schedules.q=${enc(`id:"${id}"`)}`,
  /** The "Produce a report" form for a kind and, for vulnerability and actor reports, a subject. */
  newReport: (kind: ReportKind, subject?: string) =>
    `/reports?new=${enc(kind)}${subject ? `&subject=${enc(subject)}` : ''}`,

  // Honeytokens
  honeytokens: '/honeytokens',
  /** The token list (default) or every trip (`view=trips`, optionally filtered by `tq`). */
  honeytokenList: (view: HoneytokenView = 'tokens', q?: string) =>
    `/honeytokens${query(view === 'tokens' ? { q } : { view, tq: q })}`,
  honeytoken: (id: string, tab?: TokenTab) =>
    `/honeytokens/${enc(id)}${query({ tab: tab === 'placements' ? null : tab })}`,

  // Fleet
  /** Decoys (the module's landing page). */
  fleet: '/fleet',
  decoy: (id: string) => `/fleet/decoys/${enc(id)}`,
  newDecoy: '/fleet/decoys/new',
  fleetHealth: '/fleet/health',
  desiredState: '/fleet/desired-state',
  killSwitches: '/fleet/kill-switches',
  killSwitch: (id: string) => `/fleet/kill-switches/${enc(id)}`,
  /** The kill switches page with the engage dialog proposing this scope and target. */
  engageKillSwitch: (scope: string, target?: string) =>
    `/fleet/kill-switches?engage=${enc(scope)}${target ? `&target=${enc(target)}` : ''}`,
  sensors: '/fleet/sensors',
  sensor: (id: string) => `/fleet/sensors/${enc(id)}`,
  farmNodes: '/fleet/farm-nodes',
  farmNode: (name: string) => `/fleet/farm-nodes/${enc(name)}`,
  honeypotTags: (q?: string) => `/fleet/honeypot-tags${query({ q })}`,
  twinPools: '/fleet/twin-pools',
  twinPool: (name: string) => `/fleet/twin-pools/${enc(name)}`,
  /** Enrolment credentials of sensors and farm nodes. */
  nodeCredentials: '/fleet/credentials',
  personas: '/fleet/personas',
  persona: (id: string) => `/fleet/personas/${enc(id)}`,
  profileVersions: '/fleet/profile-versions',
  profileVersion: (ref: string) => `/fleet/profile-versions/${enc(ref)}`,
  campaignTemplates: '/fleet/templates',
  internalRanges: '/fleet/internal-ranges',
  campaignTemplate: (name: string) => `/fleet/templates/${enc(name)}`,

  // World builder (world identifiers are `wrl_…`, so `personas` never collides)
  world: '/world',
  worldList: (q?: string) => `/world${query({ q })}`,
  worldDetail: (id: string, tab?: WorldTab, field?: string) =>
    `/world/${enc(id)}${query({ tab: tab === 'definition' ? null : tab, field })}`,
  personaFactSheet: (id: string) => `/world/personas/${enc(id)}`,

  // Profile studio (the miss queue and the corpora are views, so no profile name collides)
  profiles: '/profiles',
  profileStudio: (view: StudioView = 'registry') =>
    `/profiles${query({ view: view === 'registry' ? null : view })}`,
  /** The miss queue, optionally filtered (`mq`) and with one miss open (`miss`). */
  profileMisses: (q?: string, miss?: string) =>
    `/profiles${query({ view: 'misses', mq: q, miss })}`,
  profile: (name: string, tab?: ProfileTab, version?: string) =>
    `/profiles/${enc(name)}${query({ tab: tab === 'scorecard' ? null : tab, version })}`,
  /** The lab's job queue, optionally with one job open (`job`). */
  labJobs: (job?: string) => `/profiles${query({ view: 'jobs', job })}`,
  /** The page where a second person executes a pending gate override. */
  profileOverride: (name: string, version: string, to: string, request: string) =>
    `/profiles/${enc(name)}${query({ tab: 'release', version, to, override: request })}`,

  // Administration
  admin: '/admin',
  /** The approvals inbox, optionally on one view. */
  approvals: (view?: ApprovalsView) => `/admin/approvals${view ? `?view=${enc(view)}` : ''}`,
  /** One approval request (also the target of a 409 `approval_required`). */
  approval: (id: string) => `/admin/approvals/${enc(id)}`,
  adminChanges: '/admin/changes',
  adminChange: (id: string) => `/admin/changes/${enc(id)}`,
  apiKeys: '/admin/api-keys',
  apiKey: (id: string) => `/admin/api-keys/${enc(id)}`,
  auditLog: '/admin/audit',
  /** The audit log filtered with a query (build it with `quoteValue`). */
  auditQuery: (q: string) => `/admin/audit?q=${enc(q)}`,
  auditRecord: (id: string) => `/admin/audit/${enc(id)}`,
  grants: '/admin/grants',
  grant: (id: string) => `/admin/grants/${enc(id)}`,
  integrations: '/admin/integrations',
  integration: (id: string) => `/admin/integrations/${enc(id)}`,
  retention: '/admin/retention',
  licences: '/admin/licences',
  licence: (id: string) => `/admin/licences/${enc(id)}`,
  backups: '/admin/backups',
  backup: (id: string) => `/admin/backups/${enc(id)}`,
  sso: '/admin/sso',
  roleMatrix: '/admin/roles',
  maintenance: '/admin/maintenance',
} as const;

// ---------------------------------------------------------------------------------------------
// Entity pages.

/** The page of one record, for every kind of record that has a page of its own. */
const ENTITY_PAGES = {
  session: (id) => paths.session(id),
  actor: (id) => paths.actor(id),
  campaign: paths.campaign,
  artifact: (sha256) => paths.artifact(sha256),
  vulnerability: (vuln) => paths.exploit(vuln),
  novelty_candidate: paths.noveltyCandidate,
  case: (id) => paths.case(id),
  alert: paths.alert,
  alert_rule: paths.alertRule,
  rule_draft: paths.ruleDraft,
  pin: paths.pin,
  credential_attempt: paths.credentialAttempt,
  validity_check: paths.validityCheck,
  feed: paths.feed,
  disclosure: paths.disclosure,
  report: paths.report,
  honeytoken: (id) => paths.honeytoken(id),
  decoy: paths.decoy,
  kill_switch: paths.killSwitch,
  sensor: paths.sensor,
  farm_node: paths.farmNode,
  twin_pool: paths.twinPool,
  persona: paths.persona,
  profile_version: paths.profileVersion,
  campaign_template: paths.campaignTemplate,
  world: (id) => paths.worldDetail(id),
  persona_fact_sheet: paths.personaFactSheet,
  profile: (name) => paths.profile(name),
  approval: paths.approval,
  admin_change: paths.adminChange,
  api_key: paths.apiKey,
  audit_record: paths.auditRecord,
  grant: paths.grant,
  integration: paths.integration,
  licence: paths.licence,
  backup: paths.backup,
} as const satisfies Record<string, (id: string) => string>;

/** Every kind of record with a page of its own (`entityPath`). */
export type PageKind = keyof typeof ENTITY_PAGES;
export const PAGE_KINDS = Object.keys(ENTITY_PAGES) as readonly PageKind[];

/**
 * The page of one record. Every `EntityKind` of the shared vocabulary (`EntityLink`) is a
 * `PageKind`, so an entity link always has a page.
 */
export function entityPath(kind: PageKind | EntityKind, id: string): string {
  return ENTITY_PAGES[kind](id);
}
