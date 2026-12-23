/**
 * View model of a session: the API's transaction records and replay frames turned into what the
 * tabs show. Attacker strings stay plain strings (React renders them as text); attacker bytes
 * are decoded from base64 into `Uint8Array`s that only the byte viewers read.
 */

import type {
  AttackStage,
  CredentialDetail,
  ExposureClass,
  File as EventFile,
  OutboundVerdict,
  ReplayFrame,
  SessionDetail,
  TransactionRecord,
} from '@/api/schemas';
import type { TimelineItem } from '@/investigation';
import { decodeUtf8, fromBase64 } from '@/lib/bytes';
import {
  hostIndicatorOf,
  isIpAddress,
  uniqueIndicators,
  urlIndicatorOf,
  type Indicator,
} from '@/lib/indicators';
import type { TerminalEvent } from '@/lib/terminal';

export interface TxView extends TimelineItem {
  record: TransactionRecord;
  dataset: string;
  credential: CredentialDetail | null;
  file: EventFile | null;
}

const MAX_SUMMARY = 160;

function clip(text: string): string {
  return text.length > MAX_SUMMARY ? `${text.slice(0, MAX_SUMMARY - 1)}…` : text;
}

/** One line describing a transaction, from its event. */
export function summaryOf(record: TransactionRecord): string {
  const e = record.event;
  const rs = e.rshoney;
  if (e.http?.request || e.url) {
    const method = e.http?.request?.method ?? '';
    const target = e.url?.original ?? e.url?.path ?? '';
    const status = e.http?.response?.status_code;
    return clip(
      `${method} ${target}${status !== null && status !== undefined ? ` → ${status}` : ''}`.trim(),
    );
  }
  if (rs.credential)
    return clip(
      `login ${rs.credential.principal ?? '?'} (${rs.credential.service ?? 'unknown'}): ${rs.credential.result ?? 'unknown'}`,
    );
  if (e.process?.command_line) return clip(`$ ${e.process.command_line}`);
  return clip(e.event.action ?? e.event.dataset);
}

export function transactionsOf(detail: SessionDetail): TxView[] {
  return detail.transactions.map((record, i) => {
    const rs = record.event.rshoney;
    return {
      id: record.id,
      seq: i + 1,
      at: record.at,
      summary: summaryOf(record),
      source: rs.response?.source ?? null,
      fidelity: rs.response?.fidelity ?? null,
      markers: {
        credential: !!rs.credential,
        file: !!record.event.file,
        stage: rs.attribution?.stage ?? null,
      },
      record,
      dataset: record.event.event.dataset,
      credential: rs.credential ?? null,
      file: record.event.file ?? null,
    };
  });
}

/** A fetch the session triggered (the twin's outbound attempt, or an artifact fetched). */
export interface SecondStage {
  txId: string;
  at: string;
  url: string | null;
  verdict: OutboundVerdict | null;
  policyRule: string | null;
  bytesIn: number | null;
  /** The artifact the fetch produced, when one was stored. */
  sha256: string | null;
}

/** Outbound attempts and fetched artifacts, in time order (docs/05 W1: "the second-stage URL"). */
export function secondStagesOf(transactions: readonly TxView[]): SecondStage[] {
  const out: SecondStage[] = [];
  for (const t of transactions) {
    const rs = t.record.event.rshoney;
    const o = rs.outbound;
    const a = rs.artifact;
    const fetched = a && (a.origin === 'fetch' || !!a.source_url);
    if (!o && !fetched) continue;
    out.push({
      txId: t.id,
      at: t.at,
      url: o?.url ?? a?.source_url ?? t.record.event.url?.original ?? null,
      verdict: o?.verdict ?? null,
      policyRule: o?.policy_rule ?? null,
      bytesIn: o?.bytes_in ?? null,
      sha256: t.file?.hash?.sha256 ?? null,
    });
  }
  return out;
}

/** Indicators of a session for the feeds (W1): its source, second-stage URLs and hosts, files. */
export function indicatorsOf(detail: SessionDetail, transactions: readonly TxView[]): Indicator[] {
  const list: (Indicator | null)[] = [];
  if (detail.source_ip && isIpAddress(detail.source_ip))
    list.push({ kind: 'address', value: detail.source_ip });
  for (const s of secondStagesOf(transactions)) {
    if (!s.url) continue;
    list.push(urlIndicatorOf(s.url));
    list.push(hostIndicatorOf(s.url));
  }
  for (const t of transactions) {
    const sha = t.file?.hash?.sha256;
    if (sha) list.push({ kind: 'file_hash', value: sha.toLowerCase() });
  }
  return uniqueIndicators(list);
}

/** Account names presented in a session: user fields and credential principals. */
export function accountsOf(transactions: readonly TxView[]): string[] {
  const names = new Set<string>();
  for (const t of transactions) {
    const u = t.record.event.user;
    if (u?.name) names.add(u.domain ? `${u.domain}\\${u.name}` : u.name);
    const p = t.credential?.principal;
    if (p) names.add(p);
    if (names.size >= 200) break;
  }
  return [...names];
}

/** Account names without their domain prefix (for the SIEM's `user.name`). */
export function bareAccountsOf(transactions: readonly TxView[]): string[] {
  const names = new Set<string>();
  for (const t of transactions) {
    const u = t.record.event.user?.name;
    if (u) names.add(u);
    const p = t.credential?.principal;
    if (p) names.add(p.includes('\\') ? (p.split('\\').pop() ?? p) : p);
    if (names.size >= 200) break;
  }
  return [...names].filter((n) => n.length > 0);
}

/** One SMB operation of a session (W3: shares listed, files opened). */
export interface SmbAction {
  txId: string;
  at: string;
  command: string | null;
  share: string | null;
  path: string | null;
  action: string | null;
  status: string | null;
  pipe: string | null;
}

export function smbActionsOf(transactions: readonly TxView[]): SmbAction[] {
  const out: SmbAction[] = [];
  for (const t of transactions) {
    const s = t.record.event.rshoney.smb;
    if (!s) continue;
    if (!s.share && !s.path && !s.pipe && !s.file_action) continue;
    out.push({
      txId: t.id,
      at: t.at,
      command: s.command ?? null,
      share: s.share ?? null,
      path: s.path ?? t.file?.path ?? null,
      action: s.file_action ?? null,
      status: s.status ?? null,
      pipe: s.pipe ?? null,
    });
  }
  return out;
}

/** What the pipeline added about the source: autonomous system, geography, name. */
export interface SourceEnrichment {
  address: string | null;
  domain: string | null;
  asNumber: number | null;
  asOrganization: string | null;
  country: string | null;
  countryCode: string | null;
  region: string | null;
  city: string | null;
}

/** The first enrichment found on the session's events (the source is the same throughout). */
export function sourceEnrichmentOf(
  detail: SessionDetail,
  transactions: readonly TxView[],
): SourceEnrichment {
  const e: SourceEnrichment = {
    address: detail.source_ip ?? null,
    domain: null,
    asNumber: null,
    asOrganization: null,
    country: null,
    countryCode: null,
    region: null,
    city: null,
  };
  for (const t of transactions) {
    const s = t.record.event.source;
    if (!s) continue;
    e.address ??= s.ip ?? s.address ?? null;
    e.domain ??= s.domain ?? null;
    e.asNumber ??= s.as?.number ?? null;
    e.asOrganization ??= s.as?.organization?.name ?? null;
    e.country ??= s.geo?.country_name ?? null;
    e.countryCode ??= s.geo?.country_iso_code ?? null;
    e.region ??= s.geo?.region_iso_code ?? null;
    e.city ??= s.geo?.city_name ?? null;
  }
  return e;
}

/** A transaction that carries an attribution finding, with what matched. */
export interface AttributionEvidence {
  tx: TxView;
  vulns: string[];
  techniques: string[];
  tool: string | null;
  stage: AttackStage | null;
  confidence: number | null;
  /** Profile route (or class rule) that matched: why the decoy recognised the request. */
  route: string | null;
}

export function attributionEvidenceOf(transactions: readonly TxView[]): AttributionEvidence[] {
  const out: AttributionEvidence[] = [];
  for (const t of transactions) {
    const rs = t.record.event.rshoney;
    const a = rs.attribution;
    if (!a) continue;
    const vulns = a.vuln ?? [];
    const techniques = a.technique ?? [];
    if (vulns.length === 0 && techniques.length === 0 && !a.tool && !a.stage) continue;
    out.push({
      tx: t,
      vulns,
      techniques,
      tool: a.tool ?? null,
      stage: a.stage ?? null,
      confidence: typeof a.confidence === 'number' ? a.confidence : null,
      route: rs.response?.route ?? null,
    });
  }
  return out;
}

/** Exposure class of the decoy, read from the session's events. */
export function exposureOf(detail: SessionDetail): ExposureClass | null {
  for (const t of detail.transactions) {
    const x = t.event.rshoney.decoy?.exposure;
    if (x) return x;
  }
  return null;
}

function decode(frame: ReplayFrame): Uint8Array {
  return fromBase64(frame.data_b64) ?? new Uint8Array();
}

/** Terminal frames as a replayable stream (`i` typed by the client, `o` shown by the decoy). */
export function terminalEventsOf(frames: readonly ReplayFrame[]): TerminalEvent[] {
  return frames
    .filter((f) => f.kind === 'terminal' && !f.withheld)
    .map((f) => ({
      t: f.offset_ms,
      kind: f.direction === 'client_to_server' ? ('i' as const) : ('o' as const),
      data: decodeUtf8(decode(f)),
    }));
}
