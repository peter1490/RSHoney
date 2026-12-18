/**
 * Referential integrity of the mock: every identifier an answer names must be known to the module
 * that owns that kind of record. The contract types identifiers by prefix (`dcy_…`, `prs_…`,
 * `apv_…`), so a walker can find them in any answer without knowing its schema, and resolve each
 * with the read of its owner. Used by tests that keep the module mocks on one world.
 */

import { OPERATIONS, type OperationId, type OperationMeta } from '@/api/contract';
import type { MockTransport } from '@/api/mock';

/**
 * The reads that find a record by its identifier, per identifier prefix: every read of the list
 * must find it, except for `ANY_OF` prefixes where one is enough.
 */
export const READ_BY_PREFIX: Readonly<Record<string, readonly OperationId[]>> = {
  act: ['getActor'],
  alr: ['getAlert'],
  /** Two-person requests: approvals, or administrative change requests (`requestAdminChange`). */
  apv: ['getApproval', 'getAdminChange'],
  aud: ['getAuditRecord'],
  bak: ['getBackup'],
  cas: ['getCase'],
  cmp: ['getCampaign'],
  cra: ['getCredentialAttempt'],
  dcy: ['getDecoy'],
  dsc: ['getDisclosure'],
  fed: ['getFeed'],
  grt: ['getGrant'],
  int: ['getIntegration'],
  key: ['getApiKey'],
  ksw: ['getKillSwitch'],
  lic: ['getLicence'],
  nov: ['getNoveltyCandidate'],
  pin: ['getPin'],
  /** Fleet keeps the persona; the world builder serves its fact sheet. */
  prs: ['getPersona', 'getPersonaFactSheet'],
  rdr: ['getRuleDraft'],
  rpt: ['getReport'],
  ses: ['getSession'],
  sns: ['getSensor'],
  tok: ['getHoneytoken'],
  vck: ['getValidityCheck'],
  wrl: ['getWorld'],
};

/** Prefixes resolved when any one of their reads finds the record. */
const ANY_OF: ReadonlySet<string> = new Set(['apv']);

const TYPED_ID = /^([a-z]{3})_[0-7][0-9a-hjkmnp-tv-z]{25}$/;
const SHA256 = /^[0-9a-f]{64}$/;
/** Where a digest names an artifact (the console links these to the artifact page). */
const ARTIFACT_AT = /\.(parent_sha256|file\.hash\.sha256)$/;
const PROFILE_REF = /^[a-z0-9][a-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9._+-]*$/;

export interface Reference {
  /** Operation whose answer named the identifier. */
  from: OperationId;
  /** JSON path of the value in that answer (array indices folded to `[]`). */
  at: string;
  id: string;
  read: OperationId;
  status: number | string;
}

/** Identifiers and profile references found anywhere in a value, with their JSON paths. */
export function referencesIn(
  value: unknown,
  at = '$',
  out: { id: string; at: string; reads: readonly OperationId[]; any?: boolean }[] = [],
) {
  if (typeof value === 'string') {
    const m = TYPED_ID.exec(value);
    const reads = m ? READ_BY_PREFIX[m[1]!] : undefined;
    if (reads) out.push({ id: value, at, reads, any: ANY_OF.has(m?.[1] ?? '') });
    else if (/profile|version|fixed_in/.test(at) && PROFILE_REF.test(value))
      out.push({ id: value, at, reads: ['getProfileVersion'] });
  } else if (Array.isArray(value)) {
    for (const v of value) referencesIn(v, `${at}[]`, out);
  } else if (value && typeof value === 'object') {
    const o = value as Record<string, unknown>;
    // An item that names an artifact by digest (case items, campaign indicators).
    if (o.kind === 'artifact')
      for (const k of ['ref_id', 'value'])
        if (typeof o[k] === 'string' && SHA256.test(o[k]))
          out.push({ id: o[k], at: `${at}.${k}`, reads: ['getArtifact'] });
    for (const [k, v] of Object.entries(o)) {
      const path = `${at}.${k}`;
      // A profile version without a channel is in the registry only: not registered for
      // deployment, so the fleet does not know it (`VersionSummary.channel`).
      if (k === 'profile' && o.channel === null) continue;
      if (typeof v === 'string' && SHA256.test(v) && ARTIFACT_AT.test(path))
        out.push({ id: v, at: path, reads: ['getArtifact'] });
      else referencesIn(v, path, out);
    }
  }
  return out;
}

function pathArgs(read: OperationId, id: string): Record<string, string> {
  const meta = OPERATIONS[read] as OperationMeta;
  const name = meta.pathParams[0] ?? 'id';
  return { [name]: id };
}

const isList = (id: OperationId) => (OPERATIONS[id] as OperationMeta).list;

/** GET operations under a record's path with the same single parameter (its items, trips…). */
function subReads(transport: MockTransport, read: OperationId): OperationId[] {
  const base = OPERATIONS[read] as OperationMeta;
  if (base.pathParams.length !== 1) return [];
  return [...transport.handled].filter((id) => {
    const m = OPERATIONS[id] as OperationMeta;
    return (
      id !== read &&
      m.method === 'GET' &&
      !m.stream &&
      m.requiredQuery.length === 0 &&
      m.pathParams.length === 1 &&
      m.pathParams[0] === base.pathParams[0] &&
      m.path.startsWith(`${base.path}/`)
    );
  });
}

async function status(transport: MockTransport, id: OperationId, args: object) {
  try {
    const call = transport.call as unknown as (
      id: OperationId,
      args: object,
    ) => Promise<{ status: number; body: unknown }>;
    const r = await call(id, args);
    return { status: r.status, body: r.body };
  } catch (e) {
    const err = e as { status?: number; code?: string };
    return { status: err.code ? `${err.status ?? '?'} ${err.code}` : String(e), body: null };
  }
}

export interface WalkOptions {
  /** Operations whose answers are not walked (huge or irrelevant). */
  skip?: ReadonlySet<OperationId>;
  /** Records read and walked per read operation, beyond the lists (default 12). */
  walkPerRead?: number;
}

/**
 * Calls every GET operation without path parameters that the mock answers (lists at their
 * largest page), then the read of every identifier their answers name, walking up to
 * `walkPerRead` of those answers per operation in turn. Returns the references that did not
 * resolve.
 */
export async function unresolvedReferences(
  transport: MockTransport,
  { skip = new Set(), walkPerRead = 12 }: WalkOptions = {},
): Promise<{ unresolved: Reference[]; resolved: number }> {
  const verdicts = new Map<string, number | string>();
  const walked = new Map<OperationId, number>();
  const unresolved: Reference[] = [];
  const queue: { op: OperationId; args: object }[] = [];
  for (const id of transport.handled) {
    const meta = OPERATIONS[id] as OperationMeta;
    if (meta.method !== 'GET' || meta.pathParams.length > 0 || meta.stream || skip.has(id))
      continue;
    if (meta.requiredQuery.length > 0) continue;
    queue.push({ op: id, args: meta.list ? { query: { limit: 500 } } : {} });
  }
  let resolved = 0;
  while (queue.length > 0) {
    const { op, args } = queue.shift()!;
    const res = await status(transport, op, args);
    if (typeof res.status !== 'number' || res.status >= 300) continue;
    for (const ref of referencesIn(res.body)) {
      const misses: Reference[] = [];
      for (const read of ref.reads) {
        const k = `${read}:${ref.id}`;
        let verdict = verdicts.get(k);
        if (verdict === undefined) {
          const args = { path: pathArgs(read, ref.id) };
          const r = await status(transport, read, args);
          verdict = r.status;
          verdicts.set(k, verdict);
          const n = walked.get(read) ?? 0;
          if (typeof verdict === 'number' && verdict < 300 && n < walkPerRead && !skip.has(read)) {
            walked.set(read, n + 1);
            queue.push({ op: read, args });
            for (const sub of subReads(transport, read))
              queue.push({
                op: sub,
                args: { ...args, ...(isList(sub) ? { query: { limit: 500 } } : {}) },
              });
          }
        }
        if (typeof verdict !== 'number' || verdict >= 300)
          misses.push({ from: op, at: ref.at, id: ref.id, read, status: verdict });
      }
      if (misses.length === 0 || (ref.any && misses.length < ref.reads.length)) resolved += 1;
      else unresolved.push(...misses);
    }
  }
  return { unresolved, resolved };
}

/** Unresolved references grouped as `from at → read (status) ×count: first id`. */
export function summarise(refs: readonly Reference[]): string {
  const groups = new Map<string, { n: number; id: string }>();
  for (const r of refs) {
    const k = `${r.from} ${r.at} → ${r.read} (${r.status})`;
    const g = groups.get(k);
    if (g) g.n += 1;
    else groups.set(k, { n: 1, id: r.id });
  }
  return [...groups].map(([k, g]) => `${k} ×${g.n}: ${g.id}`).join('\n');
}
