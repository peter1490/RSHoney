/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `world` API module (crates/rsh-api/src/modules/world): fictional organisations,
 * their consistency check, content generation (202 job) and persona fact sheets. Structural
 * problems answer `validation_failed`; the world rules (`rules.ts`, the API's default policy)
 * refuse creating, replacing and generating with `policy_violation`, one field error per
 * error-level finding (`rule: message` at the finding's path). The slug cannot change. Honey
 * passwords on a fact sheet are shown to `deception.manage` holders only.
 */

import type { ListItem } from '@/api';
import { decidePermission } from '@/api/access';
import {
  checkIfMatch,
  defineMock,
  etagFor,
  iso,
  listPage,
  problem,
  typedId,
  type ListSpec,
  type MockPrincipal,
} from '@/api/mock/kit';
import { whoAmIFor } from '@/api/mock/mockTransport';
import type * as S from '@/api/schemas';
import { WORLD_CATALOG } from './catalog';
import { worldState, worldView, type WorldRecord, type WorldState } from './fixtures';
import { Rules, problems } from './rules';

type WorldView = ListItem<'listWorlds'>;

const DAY = 86_400_000;
const MAX_REFRESH_DAYS = 400;

const WORLD_SPEC: ListSpec<WorldView> = {
  catalog: WORLD_CATALOG,
  fields: {
    id: (v) => v.id,
    slug: (v) => v.spec.slug,
    organisation: (v) => v.spec.organisation_name,
    sector: (v) => v.spec.sector,
    country: (v) => v.spec.country,
    language: (v) => v.spec.language ?? null,
    people: (v) => v.spec.people,
    sites: (v) => v.spec.sites,
    reference_time: (v) => v.spec.reference_time,
    domain: (v) => v.spec.domains ?? [],
    product: (v) => (v.spec.products ?? []).map((p) => p.product),
    created_at: (v) => v.meta.created_at,
    created_by: (v) => v.meta.created_by,
    updated_at: (v) => v.meta.updated_at,
    updated_by: (v) => v.meta.updated_by,
  },
  freeText: (v) => [v.spec.organisation_name, v.spec.slug],
  id: (v) => v.id,
};

function invalid(field: string, message: string): never {
  problem('validation_failed', message, { errors: [{ location: 'body', field, message }] });
}

function claiming(state: WorldState, slug: string) {
  return [...state.personas.values()].filter((p) => p.world === slug);
}

/** The rules over a definition and every persona claiming it. */
function evaluate(state: WorldState, def: S.WorldDefinition): Rules {
  const rules = new Rules();
  rules.world(def);
  for (const p of claiming(state, def.slug)) rules.persona(p.facts);
  return rules;
}

function refuse(rules: Rules, what: string): void {
  const errors = rules.findings.filter((f) => f.severity === 'error').slice(0, 200);
  if (errors.length === 0) return;
  problem(
    'policy_violation',
    `a world never contains a real person or a real domain: ${what} is refused while error-level findings remain`,
    {
      errors: errors.map((f) => ({
        location: 'body' as const,
        field: f.path,
        message: `${f.rule}: ${f.message}`,
      })),
    },
  );
}

function validate(def: S.WorldDefinition): void {
  const p = problems(def);
  if (p.length > 0) problem('validation_failed', 'the definition is not valid', { errors: p });
}

function holds(principal: MockPrincipal | null, permission: S.Permission, now: number): boolean {
  return principal ? decidePermission(whoAmIFor(principal, now), permission, now).allowed : false;
}

export default defineMock((ctx) => {
  const state = worldState(ctx);
  const rng = ctx.rng('world-actions');
  let clock = ctx.now;
  const tick = () => (clock += 1000);
  const who = (p: MockPrincipal | null) => p?.id ?? 'anonymous';
  const found = (id: string): WorldRecord => {
    const rec = state.worlds.get(id);
    if (!rec) problem('not_found', 'no such world');
    return rec;
  };
  const tagged = (rec: WorldRecord) => {
    const view = worldView(rec);
    return { status: 200 as const, body: view, etag: view.meta.etag };
  };

  return {
    catalogs: { listWorlds: WORLD_CATALOG },
    handlers: {
      listWorlds: (req) => listPage(req, [...state.worlds.values()].map(worldView), WORLD_SPEC),

      createWorld: (req) => {
        const def = { ...req.body, id: req.body.id ?? typedId(rng, 'wrl') };
        validate(def);
        if ([...state.worlds.values()].some((w) => w.spec.slug === def.slug))
          problem('already_exists', `a world with the slug ${def.slug} exists`, {
            errors: [{ location: 'body', field: 'slug', message: 'already used by another world' }],
          });
        if (state.worlds.has(def.id))
          problem('already_exists', 'a world with this identifier exists');
        refuse(evaluate(state, def), 'saving the definition');
        const at = tick();
        const rec: WorldRecord = {
          spec: def,
          revision: 1,
          created: at,
          createdBy: who(req.principal),
          updated: at,
          updatedBy: who(req.principal),
          jobs: [],
          generated: null,
          lastCheck: null,
        };
        state.worlds.set(def.id, rec);
        const view = worldView(rec);
        return { status: 201, body: view, etag: view.meta.etag };
      },

      getWorld: (req) => {
        const rec = found(req.path.id);
        const view = worldView(rec);
        return {
          status: 200,
          body: {
            ...view,
            status: {
              generated: rec.generated,
              jobs: [...rec.jobs].reverse().slice(0, 10),
              last_check: rec.lastCheck,
              personas: claiming(state, rec.spec.slug).map((p) => ({
                id: p.facts.id,
                persona: p.sheet.persona,
                hostname: p.facts.hostname,
              })),
            },
          },
          etag: view.meta.etag,
        };
      },

      replaceWorld: (req) => {
        const rec = found(req.path.id);
        checkIfMatch(req, etagFor(`world:${rec.spec.id}`, rec.revision));
        const def = { ...req.body, id: req.body.id ?? rec.spec.id };
        if (def.id !== rec.spec.id) invalid('id', 'the identifier cannot change');
        if (def.slug !== rec.spec.slug)
          invalid('slug', 'the builder identifier cannot change (personas refer to it)');
        validate(def);
        refuse(evaluate(state, def), 'saving the definition');
        rec.spec = def;
        rec.revision += 1;
        rec.updated = tick();
        rec.updatedBy = who(req.principal);
        return tagged(rec);
      },

      checkWorld: (req) => {
        const rec = found(req.path.id);
        const rules = evaluate(state, rec.spec);
        for (const f of rec.generated?.findings ?? [])
          rules.push(f.rule, f.severity, f.path, f.message);
        const findings = rules.sorted();
        const errors = findings.filter((f) => f.severity === 'error').length;
        const check: S.WorldCheck = {
          world: rec.spec.id,
          revision: rec.revision,
          checked_at: iso(tick()),
          checked_by: who(req.principal),
          checker: 'recorded',
          findings,
          errors,
          warnings: findings.filter((f) => f.severity === 'warning').length,
          blocking: errors > 0,
          personas_checked: claiming(state, rec.spec.slug).length,
          frozen_sha256: rec.generated?.frozen_sha256 ?? null,
          truncated: rules.truncated,
        };
        rec.lastCheck = check;
        return { status: 200, body: check };
      },

      generateWorldContent: (req) => {
        const rec = found(req.path.id);
        const b = req.body;
        const kinds = [...new Set(b.kinds ?? [])].sort();
        if (b.refresh_to) {
          const to = Date.parse(b.refresh_to);
          const ref = Date.parse(rec.spec.reference_time);
          if (!(to > ref && to <= ref + MAX_REFRESH_DAYS * DAY))
            invalid(
              'refresh_to',
              `after \`reference_time\` and at most ${MAX_REFRESH_DAYS} days later`,
            );
        }
        const reason = b.reason?.trim() || null;
        if (reason && [...reason].length > 500) invalid('reason', 'at most 500 characters');
        refuse(evaluate(state, rec.spec), 'generating content');
        const job: S.ContentJob = {
          id: typedId(rng, 'cjb'),
          world: rec.spec.id,
          world_revision: rec.revision,
          slug: rec.spec.slug,
          seed: rec.spec.seed,
          kinds,
          reason,
          refresh_to: b.refresh_to ?? null,
          queued_at: iso(tick()),
          queued_by: who(req.principal),
          finished_at: null,
          state: 'queued',
          frozen_sha256: null,
          error: null,
        };
        rec.jobs.push(job);
        return { status: 202, body: job };
      },

      getPersonaFactSheet: (req) => {
        const p = state.personas.get(req.path.id);
        if (!p) problem('not_found', 'no such persona');
        const rules = new Rules();
        rules.persona(p.facts);
        const w = [...state.worlds.values()].find(
          (x) => x.spec.slug === p.world || x.spec.id === p.world,
        );
        const worldRules = w ? evaluate(state, w.spec) : null;
        const findings: S.FactFinding[] = rules.sorted().map((f) => ({
          code: f.rule,
          message: f.message,
          path: f.path,
          severity: f.severity,
        }));
        const clear = holds(req.principal, 'deception.manage', ctx.now);
        const lastBoot = Date.parse(p.sheet.last_boot);
        return {
          status: 200,
          body: {
            ...p.sheet,
            accounts: p.sheet.accounts.map((a) =>
              a.password && !clear ? { ...a, password: '[redacted]' } : a,
            ),
            findings,
            generated_at: iso(ctx.now),
            uptime_days: Math.max(0, Math.floor((ctx.now - lastBoot) / DAY)),
            world: {
              reference: p.world,
              organisation: p.facts.organisation,
              world: w?.spec.id ?? null,
              blocking:
                !w ||
                findings.some((f) => f.severity === 'error') ||
                (worldRules?.findings.some((f) => f.severity === 'error') ?? false),
            },
          },
        };
      },
    },
  };
});
