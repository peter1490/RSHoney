/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the honeypot tag operations (`crates/rsh-api/src/modules/fleet/tags.rs`): findings that
 * a decoy is publicly called a honeypot. A finding stands while it is not cleared and the decoy
 * still has one of the tagged addresses; standing findings mark the decoy burned in the health.
 */

import { listPage, problem, typedId, type ListSpec, type MockContext } from '@/api/mock/kit';
import type { MockHandlers } from '@/api/mock/kit';
import type * as S from '@/api/schemas';
import { HONEYPOT_TAG_CATALOG } from './catalog';
import type { FleetStore } from './mockStore';

/** A finding as stored: `standing` is worked out when it is served. */
export type TagFinding = Omit<S.HoneypotTagView, 'standing'>;

const MAX_WORD = 100;
const MAX_REFERENCE = 500;
const MAX_NOTE = 2000;
const MAX_IMPORT = 1000;
/** A finding observed further ahead than this is refused. */
const MAX_AHEAD_MS = 300_000;

const addressesOf = (store: FleetStore, id: string): readonly string[] => {
  const d = store.decoys.get(id)?.spec;
  return d && d.lifecycle !== 'retired' ? d.addresses : [];
};

const stands = (store: FleetStore, f: TagFinding): boolean =>
  !f.cleared_at && f.addresses.some((a) => addressesOf(store, f.decoy).includes(a));

const view = (store: FleetStore, f: TagFinding): S.HoneypotTagView => ({
  ...f,
  standing: stands(store, f),
});

/** The standing findings of a decoy, the latest observation first. */
export function standingTags(store: FleetStore, decoy: string): TagFinding[] {
  return [...store.honeypotTags.values()]
    .filter((f) => f.decoy === decoy && stands(store, f))
    .sort((a, b) => b.observed_at.localeCompare(a.observed_at) || a.id.localeCompare(b.id));
}

export const tagLabel = (f: TagFinding): string =>
  `${f.source}: ${f.tag} (${f.observed_at.slice(0, 10)})`;

/** The advice of `rotation_advice`: a public tag, or a decoy marked burned. */
export function rotationAdvice(
  d: S.Decoy,
  standing: readonly TagFinding[],
): S.RotationAdvice | null {
  if (d.lifecycle === 'retired' || d.lifecycle === 'rotating') return null;
  const since = standing.map((f) => f.observed_at).sort()[0];
  if (standing.length === 0 && d.lifecycle !== 'burned') return null;
  return {
    because: standing.length > 0 ? 'honeypot_tag' : 'marked_burned',
    ...(since ? { since } : {}),
    advice:
      'Rotate the decoy to new addresses and another persona, and send the session that most ' +
      'likely identified it to the lab.',
  };
}

const SPEC: ListSpec<S.HoneypotTagView> = {
  catalog: HONEYPOT_TAG_CATALOG,
  fields: {
    id: (t) => t.id,
    decoy: (t) => t.decoy,
    source: (t) => t.source,
    tag: (t) => t.tag,
    origin: (t) => t.origin,
    observed_at: (t) => t.observed_at,
    standing: (t) => t.standing,
  },
  freeText: (t) => [t.source],
  id: (t) => t.id,
};

const invalid = (field: string, message: string): never =>
  problem('validation_failed', `${field}: ${message}`, {
    errors: [{ location: 'body', field, message }],
  });

function word(field: string, value: string | undefined, max: number): string {
  const v = (value ?? '').trim();
  // eslint-disable-next-line no-control-regex
  if (!v || [...v].length > max || /[\u0000-\u001f\u007f-\u009f]/.test(v))
    invalid(field, `1 to ${max} printable characters`);
  return v;
}

const optional = (field: string, value: string | null | undefined, max: number) =>
  value?.trim() ? word(field, value, max) : null;

export function honeypotTagHandlers(
  store: FleetStore,
  ctx: MockContext,
): Pick<
  MockHandlers,
  'listHoneypotTags' | 'recordHoneypotTag' | 'importHoneypotTags' | 'clearHoneypotTag'
> {
  const rng = ctx.rng('honeypot-tags');
  const now = () => new Date(store.tick()).toISOString();

  interface Given {
    source: string;
    tag: string;
    observed_at?: string | null;
    reference?: string | null;
    note?: string | null;
  }

  const checked = (at: string, g: Given) => {
    const observed = g.observed_at ?? now();
    if (Date.parse(observed) - ctx.now > MAX_AHEAD_MS)
      invalid(`${at}observed_at`, 'is in the future');
    return {
      source: word(`${at}source`, g.source, MAX_WORD),
      tag: word(`${at}tag`, g.tag, MAX_WORD),
      observed_at: observed,
      reference: optional(`${at}reference`, g.reference, MAX_REFERENCE),
      note: optional(`${at}note`, g.note, MAX_NOTE),
    };
  };

  /** Records a finding, or refreshes the standing one that says the same. */
  const record = (
    decoy: string,
    addresses: string[],
    f: ReturnType<typeof checked>,
    origin: S.TagOrigin,
    by: string,
  ): { finding: TagFinding; isNew: boolean } => {
    const same = [...store.honeypotTags.values()].find(
      (t) =>
        t.decoy === decoy &&
        !t.cleared_at &&
        t.source.toLowerCase() === f.source.toLowerCase() &&
        t.tag.toLowerCase() === f.tag.toLowerCase() &&
        t.addresses.some((a) => addresses.includes(a)),
    );
    if (same) {
      const next: TagFinding = {
        ...same,
        observed_at: same.observed_at > f.observed_at ? same.observed_at : f.observed_at,
        addresses: [...new Set([...same.addresses, ...addresses])].sort(),
        reference: f.reference ?? same.reference ?? null,
        note: f.note ?? same.note ?? null,
      };
      store.honeypotTags.set(next.id, next);
      return { finding: next, isNew: false };
    }
    const finding: TagFinding = {
      id: typedId(rng, 'hpt'),
      decoy,
      addresses,
      ...f,
      origin,
      recorded_at: now(),
      recorded_by: by,
    };
    store.honeypotTags.set(finding.id, finding);
    return { finding, isNew: true };
  };

  return {
    listHoneypotTags: (req) =>
      listPage(
        req,
        [...store.honeypotTags.values()].map((f) => view(store, f)),
        SPEC,
      ),
    recordHoneypotTag: (req) => {
      const body = req.body;
      const d = store.decoys.get(body.decoy)?.spec;
      if (!d || d.lifecycle === 'retired') problem('not_found', 'no such decoy');
      if (body.address && !d.addresses.includes(body.address))
        invalid('address', 'the decoy has no such address');
      const addresses = body.address ? [body.address] : [...d.addresses];
      if (addresses.length === 0) invalid('decoy', 'it has no address');
      const { finding } = record(
        d.id,
        addresses,
        checked('', body),
        'analyst',
        req.principal?.id ?? 'unknown',
      );
      return { status: 201, body: view(store, finding) };
    },
    importHoneypotTags: (req) => {
      const items = req.body.items;
      if (items.length === 0 || items.length > MAX_IMPORT)
        invalid('items', `1 to ${MAX_IMPORT} findings`);
      // Every entry is checked before any is recorded.
      const findings = items.map((item, i) => ({
        address: item.address,
        finding: checked(`items.${i}.`, item),
      }));
      const out: S.HoneypotTagImport = { recorded: 0, refreshed: 0, unmatched: [] };
      const unmatched = new Set<string>();
      for (const { address, finding } of findings) {
        const decoys = store.decoys
          .specs()
          .filter((d) => d.lifecycle !== 'retired' && d.addresses.includes(address));
        if (decoys.length === 0) unmatched.add(address);
        for (const d of decoys) {
          const { isNew } = record(
            d.id,
            [address],
            finding,
            'import',
            req.principal?.id ?? 'unknown',
          );
          if (isNew) out.recorded += 1;
          else out.refreshed += 1;
        }
      }
      out.unmatched = [...unmatched].sort();
      return { status: 200, body: out };
    },
    clearHoneypotTag: (req) => {
      const current = store.honeypotTags.get(req.path.id);
      if (!current) problem('not_found', 'no such honeypot tag');
      if (current.cleared_at) problem('conflict', 'it was cleared already');
      const note = optional('note', req.body.note, MAX_NOTE);
      const next: TagFinding = {
        ...current,
        cleared_at: now(),
        cleared_by: req.principal?.id ?? 'unknown',
        note: note ?? current.note ?? null,
      };
      store.honeypotTags.set(next.id, next);
      return { status: 200, body: view(store, next) };
    },
  };
}
