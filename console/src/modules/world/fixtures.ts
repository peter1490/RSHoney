/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Illustrative state of the world builder mock: one fictional organisation per persona
 * organisation of the shared mock world (`.example` domains, documentation ranges), plus one
 * whose notes carry hostile text, and the fact sheet of every persona of the shared world that
 * belongs to that organisation (`World.personas`: one per decoy plus spare ones, the identifiers
 * the fleet mock serves; host names from the shared world, accounts from its fictional directory). Sector and country
 * pack keys, content counts and builder findings are invented for the mock. Time comes from
 * `ctx.now`, everything else from the seed.
 */

import type { ListItem } from '@/api';
import { etagFor, fakeSha256, iso, typedId, type MockContext } from '@/api/mock/kit';
import { HOSTILE } from '@/api/mock/hostile';
import { PRODUCT_BY_KEY, type MockDecoy, type MockPersona } from '@/api/mock/world';
import { DIRECTORY, PERSONA_ORGS } from '@/api/mock/world/catalog';
import type * as S from '@/api/schemas';
import { createRng } from '@/lib/random';
import type { PersonaFacts } from './rules';

type WorldView = ListItem<'listWorlds'>;

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const LEAD = 'dev-deception-lead';

export interface WorldRecord {
  spec: S.WorldDefinition & { id: string };
  revision: number;
  created: number;
  createdBy: string;
  updated: number;
  updatedBy: string;
  jobs: S.ContentJob[];
  generated: S.GeneratedWorld | null;
  lastCheck: S.WorldCheck | null;
}

export interface PersonaRecord {
  facts: PersonaFacts;
  /** World it claims (slug). */
  world: string;
  sheet: Omit<S.PersonaFactSheet, 'findings' | 'generated_at' | 'uptime_days' | 'world'>;
}

export interface WorldState {
  worlds: Map<string, WorldRecord>;
  personas: Map<string, PersonaRecord>;
}

export function worldView(rec: WorldRecord): WorldView {
  return {
    id: rec.spec.id,
    spec: rec.spec,
    meta: {
      created_at: iso(rec.created),
      created_by: rec.createdBy,
      updated_at: iso(rec.updated),
      updated_by: rec.updatedBy,
      revision: rec.revision,
      etag: etagFor(`world:${rec.spec.id}`, rec.revision),
    },
  };
}

const SECTORS = ['logistics', 'retail', 'healthcare', 'utilities'];
const COUNTRIES = ['gb', 'fr', 'de', 'nl'];

function definition(
  id: string,
  org: { name: string; domain: string },
  i: number,
  products: S.WorldProduct[],
  now: number,
): S.WorldDefinition & { id: string } {
  const slug = org.domain.replace(/\.example$/, '');
  return {
    id,
    slug,
    organisation_name: org.name,
    sector: SECTORS[i % SECTORS.length] ?? 'logistics',
    country: COUNTRIES[i % COUNTRIES.length] ?? 'gb',
    language: null,
    people: 400 + i * 350,
    sites: 3 + i * 2,
    seed: 1000 + i,
    reference_time: iso(now - DAY),
    domains: [org.domain, `mail.${org.domain}`],
    external_domains: [`supplier-${i + 1}.example`],
    public_ranges: [`198.51.100.${i * 32}/27`],
    private_supernet: `10.${20 + i}.0.0/16`,
    public_ca: 'Example Public CA (illustrative)',
    products,
    content: { mailboxes: 40, threads_per_mailbox: 6, files_per_share: 80 },
    notes: 'Illustrative organisation for the mock.',
  };
}

/**
 * The fact sheet of a world persona (`World.personas`, shared with the fleet): one per decoy,
 * plus the spare personas no decoy presents yet.
 */
function personaFor(
  persona: MockPersona,
  decoy: MockDecoy | undefined,
  org: { name: string; domain: string },
  slug: string,
  now: number,
): PersonaRecord {
  const r = createRng(`world-persona:${decoy?.id ?? persona.id}`);
  const id = persona.id;
  const host = persona.host;
  const product = PRODUCT_BY_KEY.get(persona.productKey)?.product ?? persona.productKey;
  const [hostname = 'host'] = host.split('.');
  const accounts: S.FactAccount[] = [
    {
      username: 'admin',
      role: 'administrator',
      services: ['*'],
      disabled: false,
      honey: false,
      display_name: 'Administrator',
      email: null,
      domain: null,
      created: iso(now - 400 * DAY),
      password: null,
    },
    ...DIRECTORY.slice(0, 3).map((d, k) => ({
      username: d.username,
      role: (d.match === 'privileged' ? 'operator' : 'user') as S.AccountRole,
      services: ['ssh', 'https'],
      disabled: false,
      honey: k === 0,
      display_name: d.username
        .split(/[.-]/)
        .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
        .join(' '),
      email: `${d.username}@${org.domain}`,
      domain: org.domain,
      created: iso(now - r.int(30, 300) * DAY),
      password: k === 0 ? `Honey-${r.int(100000, 999999)}` : null,
    })),
  ];
  const certificates: S.FactCertificate[] = [
    {
      id: 'web',
      subject_cn: host,
      subject_alt_names: [host],
      issuer_cn: 'Example Public CA (illustrative)',
      key_algorithm: 'rsa',
      key_bits: 2048,
      not_before: iso(now - 200 * DAY),
      not_after: iso(now + 165 * DAY),
      days_left: 165,
      self_signed: false,
      usage: ['server_auth'],
    },
  ];
  return {
    world: slug,
    facts: {
      id,
      organisation: org.name,
      fqdn: host,
      dnsDomain: org.domain,
      forest: null,
      hostname,
      accounts,
      certificates,
    },
    sheet: {
      id,
      persona: persona.name,
      revision: 1,
      identity: {
        hostname,
        fqdn: host,
        dns_domain: org.domain,
        forest: null,
        netbios_domain: slug.split('-')[0]?.toUpperCase().slice(0, 15) ?? null,
        netbios_name: hostname.toUpperCase().slice(0, 15),
      },
      os: { family: 'linux', name: `${product} (illustrative)`, version: 'illustrative' },
      patch: { level: 'illustrative-2026-10', installed: iso(now - 40 * DAY), released: null },
      timezone: 'UTC',
      install_date: iso(now - r.int(300, 900) * DAY),
      last_boot: iso(now - r.int(2, 40) * DAY),
      addresses: persona.ip
        ? [{ ip: persona.ip, interface: 'eth0', prefix_len: 24, mac: null }]
        : [],
      accounts,
      certificates,
      content_roots: [
        { name: 'home', mount: '/home', source: `world:${slug}/home_directories/${hostname}` },
      ],
      decoys: decoy
        ? [
            {
              id: decoy.id,
              name: decoy.host,
              addresses: [decoy.ip],
              exposure: decoy.exposure,
              lifecycle: 'active',
            },
          ]
        : [],
      facts: decoy
        ? { sensor: decoy.sensorId, note: 'Illustrative product facts (mock data).' }
        : { note: 'Spare persona: no decoy presents it yet (mock data).' },
    },
  };
}

function build(ctx: MockContext): WorldState {
  const { world, now } = ctx;
  const root = ctx.rng('world');
  const worlds = new Map<string, WorldRecord>();
  const personas = new Map<string, PersonaRecord>();
  PERSONA_ORGS.forEach((org, i) => {
    const r = root.fork(`org${i}`);
    const id = typedId(r, 'wrl');
    const decoys = world.decoys.filter((d) => d.persona === org.name);
    const counts = new Map<string, number>();
    for (const d of decoys) counts.set(d.productKey, (counts.get(d.productKey) ?? 0) + 1);
    const products: S.WorldProduct[] = [...counts].map(([product, count]) => ({
      product,
      role: 'edge',
      count,
      exposed: true,
    }));
    const spec = definition(id, org, i, products, now);
    const created = now - (60 - i * 5) * DAY;
    const job: S.ContentJob = {
      id: typedId(r, 'cjb'),
      world: id,
      world_revision: 1,
      slug: spec.slug,
      seed: spec.seed,
      kinds: [],
      reason: 'Initial generation (illustrative).',
      refresh_to: null,
      queued_at: iso(created + HOUR),
      queued_by: LEAD,
      finished_at: iso(created + 2 * HOUR),
      state: 'succeeded',
      frozen_sha256: fakeSha256(`frozen:${id}:1`),
      error: null,
    };
    worlds.set(id, {
      spec,
      revision: 1,
      created,
      createdBy: LEAD,
      updated: created + HOUR,
      updatedBy: LEAD,
      jobs: [job],
      generated: {
        job: job.id,
        world: id,
        world_revision: 1,
        frozen_sha256: job.frozen_sha256 ?? fakeSha256(`frozen:${id}`),
        generated_at: job.finished_at ?? iso(created),
        counts: { people: spec.people, hosts: spec.sites * 12, messages: 40 * 6 * 3 },
        findings:
          i === 1
            ? [
                {
                  rule: 'mailbox_thread_gap',
                  severity: 'warning',
                  path: 'mailboxes.12',
                  message: 'A thread has no reply for 40 days (illustrative builder finding).',
                },
              ]
            : [],
      },
      lastCheck: null,
    });
    for (const persona of world.personas.filter((p) => p.organisation === org.name)) {
      const decoy = persona.decoyId ? world.decoy(persona.decoyId) : undefined;
      const p = personaFor(persona, decoy, org, spec.slug, now);
      personas.set(p.facts.id, p);
    }
  });

  // A world whose notes carry hostile text: its domain-shaped tokens fail the rules.
  const r = root.fork('hostile');
  const id = typedId(r, 'wrl');
  const spec = definition(
    id,
    { name: 'Harbour Point Analytics', domain: 'harbour-point.example' },
    4,
    [],
    now,
  );
  spec.notes = `Imported from a ticket: ${HOSTILE.markup}`;
  spec.public_ca = HOSTILE.template;
  worlds.set(id, {
    spec,
    revision: 1,
    created: now - 3 * DAY,
    createdBy: LEAD,
    updated: now - 3 * DAY,
    updatedBy: LEAD,
    jobs: [],
    generated: null,
    lastCheck: null,
  });
  return { worlds, personas };
}

const STATES = new WeakMap<MockContext, WorldState>();

/** The world mock state of one transport. */
export function worldState(ctx: MockContext): WorldState {
  let s = STATES.get(ctx);
  if (!s) {
    s = build(ctx);
    STATES.set(ctx, s);
  }
  return s;
}
