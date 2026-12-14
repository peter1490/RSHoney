/**
 * Domain types of the console API.
 *
 * These are hand-written until the backend publishes its OpenAPI description; then they will be
 * generated (see console/README.md, "Swapping the mock for the real API"). Field names follow
 * docs/06 §2 (Elastic Common Schema plus the `rshoney.*` namespace) wherever an event field is
 * mirrored. Fields marked ASSUMED are not in the plan yet and must be confirmed with the API.
 */

import type {
  DecoyExposure,
  DecoyStatus,
  EntityKind,
  ExploitStage,
  Fidelity,
  ResponseSource,
  Severity,
  SourceClass,
} from '@/domain/vocab';
import type { FieldDescriptor, QueryError } from '@/lib/query';
import type { TerminalEvent } from '@/lib/terminal';

export type IsoTimestamp = string;

/** Content-addressed reference into the object store (docs/05 §7). */
export interface ObjectRef {
  sha256: string;
  size: number;
  contentType?: string;
  name?: string;
}

/** A count for the selected period and the period before it. */
export interface PeriodCount {
  current: number;
  previous: number;
}

// --- Fleet ------------------------------------------------------------------------------------

export interface DecoyRef {
  id: string;
  persona: string;
  /** Profile identifier, `vendor-product@build`. */
  profile: string;
  /** Display name of the product. ASSUMED field (`rshoney.decoy.product`). */
  product: string;
  exposure: DecoyExposure;
}

export interface Decoy extends DecoyRef {
  hostname: string;
  address: string;
  ports: number[];
  region: string;
  sensor: string;
  status: DecoyStatus;
  /** True when the persona carries the organisation's brand (docs/08 D3). */
  branded: boolean;
  /** Parity on the profile corpus, 0..1. */
  fidelityScore: number;
  /** Share of requests without an exact answer over the last 7 days, 0..1. */
  missRate: number;
  vulnPacks: string[];
  deployedAt: IsoTimestamp;
  lastSessionAt: IsoTimestamp | null;
}

// --- Actors -----------------------------------------------------------------------------------

export interface ActorRef {
  id: string;
  name: string;
  /** Attribution confidence, 0..1 (docs/05 §8: honest about uncertainty). */
  confidence: number;
}

export interface Actor extends ActorRef {
  sourceClass: SourceClass;
  firstSeen: IsoTimestamp;
  lastSeen: IsoTimestamp;
  sessionCount: number;
  sourceIps: string[];
  asns: number[];
  countries: string[];
  tools: string[];
  vulns: string[];
  techniques: string[];
  ja4: string[];
  honeytokensTaken: number;
  summary: string;
}

// --- Sessions ---------------------------------------------------------------------------------

export interface SessionSummary {
  id: string;
  startedAt: IsoTimestamp;
  endedAt: IsoTimestamp;
  durationMs: number;
  decoy: DecoyRef;
  source: {
    ip: string;
    port: number;
    asn: number;
    asOrg: string;
    country: string;
    /** Reverse DNS or, for internal sources, the inventory host name. */
    hostname: string | null;
  };
  destination: { ip: string; port: number };
  /** `network.protocol`. */
  protocol: string;
  transport: 'tcp' | 'udp';
  actor: ActorRef | null;
  sourceClass: SourceClass;
  severity: Severity;
  transactionCount: number;
  credentialCount: number;
  artifactCount: number;
  vulns: string[];
  /** Furthest exploit stage reached. */
  stage: ExploitStage | null;
  techniques: string[];
  tool: string | null;
  responseSources: ResponseSource[];
  /** Transactions answered with a degraded response (docs/03 §9). */
  degradedCount: number;
  /** Transactions answered with synthetic content (docs/03 §10). */
  syntheticCount: number;
  /** Highest novelty score of the session's requests, 0..1. */
  novelty: number;
  fingerprints: {
    ja3: string | null;
    ja4: string | null;
    hassh: string | null;
    userAgent: string | null;
  };
  /** Request paths seen (HTTP), first few. */
  paths: string[];
  /** User names attempted, first few. */
  usernames: string[];
  interactive: boolean;
  tags: string[];
}

/** One transaction event, shaped as docs/06 §2. */
export interface TransactionEvent {
  '@timestamp': IsoTimestamp;
  event: { dataset: string; category: string[]; kind: 'event' | 'alert'; action: string };
  source: {
    ip: string;
    port: number;
    as: { number: number; organization: { name: string } };
    geo: { country_iso_code: string };
  };
  destination: { ip: string; port: number };
  network: { transport: 'tcp' | 'udp'; protocol: string };
  tls?: { client: { ja3: string | null; ja4: string | null }; server: { ja3s: string | null } };
  http?: { request: { method: string }; response: { status_code: number } };
  url?: { path: string; query?: string };
  user_agent?: { original: string };
  user?: { name: string };
  process?: { command_line: string };
  file?: { name: string; size: number; hash: { sha256: string } };
  rshoney: {
    decoy: { id: string; persona: string; profile: string };
    session: { id: string };
    /** ASSUMED: transaction identity and order within the session. */
    transaction: { id: string; seq: number };
    actor: { id: string; confidence: number } | null;
    response: { source: ResponseSource; fidelity: Fidelity };
    attribution: {
      vuln: string[];
      stage: ExploitStage | null;
      technique: string[];
      tool: string | null;
      confidence: number;
    };
    novelty: number;
    capture: {
      pcap: string;
      /** ASSUMED: hashes of the raw request and response bytes in the object store. */
      request_sha256: string | null;
      response_sha256: string | null;
      request_body_sha256: string | null;
      /** ASSUMED: the reference system's answer, kept for degraded responses. */
      reference_response_sha256: string | null;
    };
  };
}

export interface Transaction {
  id: string;
  seq: number;
  timestamp: IsoTimestamp;
  /** One-line description, e.g. `POST /remote/logincheck → 200`. */
  summary: string;
  event: TransactionEvent;
  request: ObjectRef | null;
  response: ObjectRef | null;
  /** What the reference system answered, when the decoy's answer was degraded. */
  referenceResponse: ObjectRef | null;
  markers: { credential: boolean; file: boolean; stage: ExploitStage | null };
}

export type DirectoryMatch = 'none' | 'user' | 'privileged' | 'executive';

export interface CredentialAttempt {
  id: string;
  sessionId: string;
  timestamp: IsoTimestamp;
  decoy: DecoyRef;
  sourceIp: string;
  username: string;
  /** Keyed hash of the attempted secret (docs/05 §2.6); clear text needs a named grant. */
  secretHash: string;
  method: string;
  result: 'rejected' | 'accepted';
  directoryMatch: DirectoryMatch;
  /** Honeytoken id when the attempt used a planted honey credential. */
  honeytokenId: string | null;
}

export type ArtifactKind = 'webshell' | 'script' | 'binary' | 'archive' | 'document';
export type ArtifactVerdict = 'malicious' | 'suspicious' | 'clean' | 'pending';

export interface Artifact {
  sha256: string;
  fileName: string;
  size: number;
  mimeType: string;
  kind: ArtifactKind;
  family: string | null;
  verdict: ArtifactVerdict;
  firstSeen: IsoTimestamp;
  lastSeen: IsoTimestamp;
  sessionCount: number;
  sessionIds: string[];
  actorIds: string[];
  /** Where the decoy (or the fetch proxy) obtained it. */
  sourceUrl: string | null;
  /** Command-and-control addresses extracted by static or sandbox analysis. */
  c2: string[];
}

export type AlertStatus = 'new' | 'acknowledged' | 'escalated' | 'closed';

export interface Alert {
  id: string;
  severity: Severity;
  title: string;
  raisedAt: IsoTimestamp;
  status: AlertStatus;
  rule: string;
  sessionId: string | null;
  actor: ActorRef | null;
  decoy: DecoyRef | null;
}

export interface Evidence {
  pcap: ObjectRef & { uri: string };
  tlsKeys: ObjectRef | null;
  integrity: { label: string; algorithm: 'sha256'; value: string }[];
  custody: { at: IsoTimestamp; by: string; action: string }[];
}

export interface AttributionReason {
  /** Evidence types of docs/06 §6, strongest first. */
  kind: 'honeytoken' | 'artifact' | 'fingerprint' | 'behaviour' | 'infrastructure';
  strength: number;
  detail: string;
}

export interface SessionAttribution {
  actor: ActorRef | null;
  sourceClass: SourceClass;
  reasons: AttributionReason[];
  fingerprints: { kind: string; value: string }[];
  tools: string[];
  vulns: string[];
  techniques: string[];
  enrichment: {
    reverseDns: string | null;
    hosting: string;
    proxy: boolean;
    tor: boolean;
    reputation: string;
  };
}

export interface SessionDetail {
  session: SessionSummary;
  transactions: Transaction[];
  credentials: CredentialAttempt[];
  artifacts: Artifact[];
  alerts: Alert[];
  /** Recorded interactive stream, for shells and CLIs. */
  terminal: TerminalEvent[] | null;
  evidence: Evidence;
  attribution: SessionAttribution;
}

// --- Search -----------------------------------------------------------------------------------

export interface SortSpec {
  field: string;
  direction: 'asc' | 'desc';
}

export interface SessionSearchParams {
  query: string;
  /** Epoch milliseconds. */
  from: number;
  to: number;
  sort?: SortSpec;
  limit?: number;
  /** Include classes collapsed by default (known scanners, our own tooling). */
  includeCollapsed?: boolean;
}

export interface SessionSearchResult {
  rows: SessionSummary[];
  total: number;
  truncated: boolean;
  /** Sessions hidden because their source class is collapsed by default. */
  collapsed: number;
  tookMs: number;
  errors: QueryError[];
}

/** A field of a searchable dataset; `sortable` fields can be passed in `SortSpec.field`. */
export interface SearchField extends FieldDescriptor {
  sortable?: boolean;
}

export interface SavedSearch {
  id: string;
  scope: string;
  name: string;
  query: string;
  createdAt: IsoTimestamp;
  owner: string;
}

export interface GlobalSearchHit {
  kind: EntityKind | 'ip';
  id: string;
  label: string;
  detail: string;
}

// --- Overview ---------------------------------------------------------------------------------

export interface TimeSeries {
  bucketMs: number;
  series: { key: string; label: string }[];
  points: { t: number; values: Record<string, number> }[];
}

export interface AttackTechniqueCount {
  id: string;
  name: string;
  count: number;
}

export interface AttackMatrixData {
  tactics: { id: string; name: string; techniques: AttackTechniqueCount[] }[];
}

export interface ExposureCallout {
  vuln: string;
  title: string;
  product: string;
  sessions: number;
  maxStage: ExploitStage | null;
  affectedAssets: { name: string; version: string; owner: string }[];
}

export interface ProfileFidelity {
  profile: string;
  product: string;
  decoys: number;
  sessions: number;
  exactShare: number;
  degradedResponses: number;
  missRate: number;
}

export interface OverviewData {
  from: IsoTimestamp;
  to: IsoTimestamp;
  totals: {
    sessions: PeriodCount;
    exploitSessions: PeriodCount;
    credentialAttempts: PeriodCount;
    internalHits: PeriodCount;
    honeytokenTrips: PeriodCount;
    novelCandidates: PeriodCount;
    activeActors: PeriodCount;
  };
  /** Sessions hidden from counts because their class is collapsed (docs/05 §8). */
  collapsed: { researchScanners: number; ownTooling: number };
  sessionsByProduct: TimeSeries;
  topExploits: {
    vuln: string;
    product: string;
    sessions: number;
    previous: number;
    maxStage: ExploitStage | null;
  }[];
  topActors: { actor: ActorRef; sessions: number; sourceClass: SourceClass }[];
  internalHits: SessionSummary[];
  honeytokenTrips: TokenTrip[];
  exposure: ExposureCallout[];
  decoyHealth: { total: number; byStatus: Record<DecoyStatus, number>; attention: Decoy[] };
  fidelity: ProfileFidelity[];
  newActivity: {
    newVulns: { vuln: string; product: string; firstSeen: IsoTimestamp; sessions: number }[];
    newActors: (ActorRef & { firstSeen: IsoTimestamp })[];
    novelCandidates: SessionSummary[];
  };
  techniques: AttackMatrixData;
}

// --- Honeytokens ------------------------------------------------------------------------------

export type HoneytokenKind =
  'credential' | 'api_key' | 'url' | 'dns' | 'document' | 'config_secret' | 'cookie';

export interface Honeytoken {
  id: string;
  kind: HoneytokenKind;
  label: string;
  plantedOn: DecoyRef[];
  createdAt: IsoTimestamp;
  tripCount: number;
  lastTripAt: IsoTimestamp | null;
}

export interface TokenTrip {
  id: string;
  tokenId: string;
  tokenLabel: string;
  tokenKind: HoneytokenKind;
  at: IsoTimestamp;
  where: 'decoy' | 'production';
  sourceIp: string;
  sessionId: string | null;
  decoy: DecoyRef | null;
  /** Production system where the trip was detected (SIEM rule), when `where` is production. */
  system: string | null;
}

// --- Actions ----------------------------------------------------------------------------------

export type SessionAction =
  'replay_lab' | 'create_rule' | 'open_case' | 'block_source' | 'watchlist';

export interface ActionResult {
  ok: boolean;
  message: string;
  /** Identifier of what was created (case, rule, feed entry...). */
  ref: string | null;
}

export interface TimeWindow {
  from: number;
  to: number;
}
