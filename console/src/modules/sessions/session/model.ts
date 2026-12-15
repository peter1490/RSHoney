/**
 * View model of a session: the API's transaction records and replay frames turned into what the
 * tabs show. Attacker strings stay plain strings (React renders them as text); attacker bytes
 * are decoded from base64 into `Uint8Array`s that only the byte viewers read.
 */

import type {
  CredentialDetail,
  ExposureClass,
  File as EventFile,
  ReplayFrame,
  SessionDetail,
  TransactionRecord,
} from '@/api/schemas';
import type { TimelineItem } from '@/investigation';
import { decodeUtf8, fromBase64 } from '@/lib/bytes';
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

/** Exposure class of the decoy, read from the session's events. */
export function exposureOf(detail: SessionDetail): ExposureClass | null {
  for (const t of detail.transactions) {
    const x = t.event.rshoney.decoy?.exposure;
    if (x) return x;
  }
  return null;
}

export interface FramePair {
  request: Uint8Array | null;
  response: Uint8Array | null;
  truncated: boolean;
}

function decode(frame: ReplayFrame): Uint8Array {
  return fromBase64(frame.data_b64) ?? new Uint8Array();
}

/** HTTP frames grouped by transaction: request (client → decoy) and response bytes. */
export function httpFramesByTransaction(frames: readonly ReplayFrame[]): Map<string, FramePair> {
  const out = new Map<string, FramePair>();
  for (const f of frames) {
    if (f.kind !== 'http' || !f.transaction) continue;
    const pair = out.get(f.transaction) ?? { request: null, response: null, truncated: false };
    if (f.direction === 'client_to_server') pair.request ??= decode(f);
    else pair.response ??= decode(f);
    pair.truncated ||= f.truncated;
    out.set(f.transaction, pair);
  }
  return out;
}

/** Terminal frames as a replayable stream (`i` typed by the client, `o` shown by the decoy). */
export function terminalEventsOf(frames: readonly ReplayFrame[]): TerminalEvent[] {
  return frames
    .filter((f) => f.kind === 'terminal')
    .map((f) => ({
      t: f.offset_ms,
      kind: f.direction === 'client_to_server' ? ('i' as const) : ('o' as const),
      data: decodeUtf8(decode(f)),
    }));
}
