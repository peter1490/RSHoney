/**
 * UNVERIFIED — not captured from a reference system.
 *
 * In-memory fleet store of the mock, seeded deterministically from the shared world: one decoy
 * per world decoy (same identifiers, addresses, profiles and exposure, so sessions and the
 * overview link here), the world's personas (one per decoy plus spare ones), its sensors, farm
 * nodes, twin pools, profile versions, node credentials, kill switches and campaign templates.
 * Product names come from the world's catalogue; OS names and versions are labels derived from
 * the profile reference and marked illustrative, never banners written from memory.
 *
 * Changes are stamped with a mock clock that starts at `ctx.now` and moves one second per write,
 * so "changed since the last publication" stays meaningful under the fixed test clock.
 */

import { etagFor, fakeSha256, iso, typedId, type MockContext } from '@/api/mock/kit';
import { HOSTILE } from '@/api/mock/hostile';
import { PRODUCT_BY_KEY, type MockPersona } from '@/api/mock/world';
import type * as S from '@/api/schemas';
import type { Rng } from '@/lib/random';
import type { TagFinding } from './honeypotMock';
import { isDeployedState, isExposedState, isInternetFacing } from './vocab';
import { nodeNames, seedReports, type NodeReport } from './killSwitchMock';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

export interface View<T> {
  id: string;
  meta: S.ViewMeta;
  spec: T;
}

/** A revisioned collection keyed like the API (decoy id, sensor id, names, `name@version`). */
export class Table<T> {
  readonly rows = new Map<string, View<T>>();
  readonly kind: string;
  constructor(kind: string) {
    this.kind = kind;
  }

  get(id: string): View<T> | undefined {
    return this.rows.get(id);
  }
  values(): View<T>[] {
    return [...this.rows.values()];
  }
  specs(): T[] {
    return this.values().map((v) => v.spec);
  }
  /** Inserts or replaces, bumping the revision and the entity tag. */
  put(id: string, spec: T, by: string, at: number, created?: { at: number; by: string }): View<T> {
    const prev = this.rows.get(id)?.meta;
    const revision = (prev?.revision ?? 0) + 1;
    const view: View<T> = {
      id,
      spec,
      meta: {
        created_at: prev?.created_at ?? iso(created?.at ?? at),
        created_by: prev?.created_by ?? created?.by ?? by,
        updated_at: iso(at),
        updated_by: by,
        revision,
        etag: etagFor(`${this.kind}:${id}`, revision),
      },
    };
    this.rows.set(id, view);
    return view;
  }
  delete(id: string): void {
    this.rows.delete(id);
  }
}

export interface CredentialRecord {
  view: S.NodeCredentialView;
  revision: number;
}

export interface Publication {
  generation: number;
  issuedAt: number;
  issuedBy: string;
  keyId: string;
  audiences: string[];
  /** The state as published (for the signed node documents). */
  state: S.DesiredState;
}

export interface DecoyTelemetryRow {
  sessions24h: number;
  scanner24h: number;
  degraded24h: number;
  lastSession: number | null;
}

/** Generation of the kill list the seeded nodes report. */
const SEEDED_KILL_LIST = 4;

export interface NodeTelemetryRow {
  lastReport: number | null;
  applied: number | null;
  active: number;
  error: string | null;
}

/** A deleted or retired farm node that has not stopped (`leaving.rs`). */
export interface LeavingNode {
  node: string;
  deleted: boolean;
  since: number;
  /** Generation of the publication that tells it to stop, once made. */
  generation: number | null;
}

export interface FleetStore {
  decoys: Table<S.Decoy>;
  sensors: Table<S.Sensor>;
  farmNodes: Table<S.FarmNode>;
  twinPools: Table<S.TwinPoolSpec>;
  personas: Table<S.Persona>;
  versions: Table<S.ProfileVersion>;
  credentials: Map<string, CredentialRecord>;
  killSwitches: Map<string, S.KillSwitch>;
  /** Generation of the published kill list, and what each node last reported of it. */
  killGeneration: number;
  nodeReports: Map<string, NodeReport>;
  templates: Map<string, S.CampaignTemplate>;
  publication: Publication | null;
  decoyTelemetry: Map<string, DecoyTelemetryRow>;
  /** Findings that a decoy is publicly called a honeypot (see `honeypotMock.ts`). */
  honeypotTags: Map<string, TagFinding>;
  nodeTelemetry: Map<string, NodeTelemetryRow>;
  /** What each farm node last said it runs. */
  farmContent: Map<string, S.NodeContent>;
  /** Deleted or retired farm nodes whose machine may still run. */
  leaving: LeavingNode[];
  /** Farm nodes whose catalogue the last publication could not build. */
  staleCatalogues: string[];
  /** The mock clock: `ctx.now`, then one second later at every write. */
  tick(): number;
  rng: Rng;
}

/** The illustrative OS family of each product of the world catalogue. */
const OS_FAMILY: Record<string, string> = {
  fortigate: 'fortios',
  panos: 'panos',
  ivanti: 'linux',
  netscaler: 'freebsd',
  asa: 'asa',
  exchange: 'windows',
  wordpress: 'linux',
  iis: 'windows',
  openssh: 'linux',
  smb: 'windows',
};

const TIMEZONES = ['Europe/Paris', 'Europe/Berlin', 'America/New_York', 'Asia/Singapore'];

function base64(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

/** Surfaces of a world product: its ports, TLS on 443 (illustrative TLS persona names). */
function surfacesOf(productKey: string, host: string): S.Surface[] {
  const product = PRODUCT_BY_KEY.get(productKey);
  const out: S.Surface[] = [];
  for (const [protocol, port] of Object.entries(product?.ports ?? { http: 443 })) {
    out.push({
      protocol,
      port,
      transport: 'tcp',
      tls:
        port === 443
          ? { certificate: `${host.split('.')[0] ?? 'host'}-https`, tls_persona: `${productKey}` }
          : null,
    });
  }
  return out;
}

/** The fleet's record of a world persona (`World.personas`): identity from the world, the rest drawn. */
function personaFor(r: Rng, p: MockPersona, ip: string | null, now: number): S.Persona {
  const { host, profile, productKey } = p;
  const org = { name: p.organisation, slug: p.worldSlug };
  const [hostname = 'host', ...rest] = host.split('.');
  const product = PRODUCT_BY_KEY.get(productKey);
  const install = now - r.int(200, 900) * DAY;
  return {
    id: p.id,
    persona: p.name,
    host: { hostname, dns_domain: rest.join('.') || null, fqdn: host },
    os: {
      family: OS_FAMILY[productKey] ?? 'linux',
      name: `${product?.product ?? productKey} (illustrative)`,
      version: profile.split('@')[1] ?? 'unknown',
    },
    timezone: r.pick(TIMEZONES),
    install_date: iso(install),
    last_boot: iso(now - r.int(2, 60) * DAY - r.int(0, 23) * HOUR),
    addresses: ip ? [{ ip }] : [],
    accounts: [
      {
        username: 'admin',
        role: 'administrator',
        services: ['*'],
        honey: false,
      },
      {
        username: `svc-${org.slug.split('-')[0] ?? 'ops'}`,
        role: 'service',
        honey: true,
        password: `Illustrative-${r.id(8)}`,
        services: ['ssh', 'https-admin'],
      },
    ],
    world: { id: org.slug, organisation: org.name },
    facts: { illustrative: true },
  };
}

/** Builds the seeded store. Deterministic: depends only on the world and the seed. */
export function createFleetStore(ctx: MockContext): FleetStore {
  const { world, now } = ctx;
  const root = ctx.rng('fleet');
  let clock = now;
  const tick = () => (clock += 1000);
  const store: FleetStore = {
    decoys: new Table('decoy'),
    sensors: new Table('sensor'),
    farmNodes: new Table('farm_node'),
    twinPools: new Table('twin_pool'),
    personas: new Table('persona'),
    versions: new Table('profile_version'),
    credentials: new Map(),
    killSwitches: new Map(),
    templates: new Map(),
    publication: null,
    killGeneration: 0,
    nodeReports: new Map(),
    decoyTelemetry: new Map(),
    honeypotTags: new Map(),
    nodeTelemetry: new Map(),
    farmContent: new Map(),
    leaving: [],
    staleCatalogues: [],
    tick,
    rng: root.fork('writes'),
  };
  const lead = 'dev-deception-lead';
  const seedAt = (days: number) => now - days * DAY;

  // Sensors: one per world sensor; its group is its region. Each owns the addresses of its
  // decoys and six free documentation IPv6 addresses for new decoys and templates.
  // The world draws decoy addresses at random: a repeated one moves to a free address of its
  // sensor's range, so the seeded desired state validates.
  const groupOf = new Map<string, string>();
  const free = new Map<string, string[]>();
  const addressOf = new Map<string, string>();
  const taken = new Set<string>();
  world.decoys.forEach((d, i) => {
    const ip = taken.has(d.ip) ? `2001:db8:5ff::${(i + 1).toString(16)}` : d.ip;
    taken.add(ip);
    addressOf.set(d.id, ip);
  });
  world.sensors.forEach((s, i) => {
    groupOf.set(s.id, s.region);
    const r = root.fork(`sensor${i}`);
    const owned = world.decoys
      .filter((d) => d.sensorId === s.id)
      .map((d) => addressOf.get(d.id) ?? d.ip);
    const spare = Array.from(
      { length: 6 },
      (_, n) => `2001:db8:${(0x5e0 + i).toString(16)}::${(n + 1).toString(16)}`,
    );
    free.set(s.region, spare);
    store.sensors.put(
      s.id,
      {
        id: s.id,
        name: `edge-${s.region}`,
        group: s.region,
        region: s.region,
        provider: `Example Hosting ${String.fromCharCode(65 + i)} (illustrative)`,
        addresses: [...owned, ...spare],
        tunnel_public_key: base64(r.bytes(32)),
        state: 'active',
      },
      lead,
      seedAt(40),
    );
  });
  const groups = [...new Set(world.sensors.map((s) => s.region))];

  // Farm nodes and twin pools.
  const farms: S.FarmNode[] = [
    { name: 'farm-1', region: 'eu-west', max_sessions: 256, state: 'active' },
    { name: 'farm-2', region: 'eu-west', max_sessions: 256, state: 'active' },
    {
      name: 'farm-3',
      region: 'eu-central',
      max_sessions: 128,
      state: 'draining',
      labels: { role: 'canary' },
    },
  ];
  for (const f of farms) store.farmNodes.put(f.name, f, lead, seedAt(45));
  const pools: S.TwinPoolSpec[] = [
    {
      name: 'linux-web',
      hypervisor: 'firecracker',
      image: 'registry.example/twins/linux-web',
      image_sha256: fakeSha256('twin:linux-web'),
      min_warm: 2,
      max_size: 8,
      idle_timeout_seconds: 600,
      max_session_seconds: 3600,
      limits: { vcpus: 1, memory_mib: 512, disk_mib: 2048, bandwidth_kbps: 2048 },
      dressed: false,
      profile: 'wordpress@6.4.2',
    },
    {
      name: 'windows-file',
      hypervisor: 'qemu',
      image: 'registry.example/twins/windows-file',
      image_sha256: fakeSha256('twin:windows-file'),
      min_warm: 1,
      max_size: 4,
      idle_timeout_seconds: 900,
      max_session_seconds: 7200,
      limits: { vcpus: 2, memory_mib: 4096, disk_mib: 40960, bandwidth_kbps: 4096 },
      dressed: true,
      profile: 'windows-smb@2019',
    },
  ];
  for (const p of pools) store.twinPools.put(p.name, p, lead, seedAt(30));

  // Profile versions: the world's versions registered for deployment (`World.profileVersions`,
  // which the profile studio shows with their registry records).
  for (const v of world.profileVersions) {
    if (v.channel === null) continue;
    store.versions.put(
      v.key,
      {
        profile: v.key,
        bundle_sha256: v.bundleSha256,
        channel: v.channel,
        signed_by: v.channel === 'development' ? null : v.signedBy,
        notes: v.notes ?? `Illustrative ${v.channel} build (mock data).`,
      },
      lead,
      seedAt(v.ageDays),
    );
  }

  // Personas and decoys from the world.
  world.decoys.forEach((d, i) => {
    const r = root.fork(`decoy${i}`);
    const shared = world.persona(d.personaId);
    if (!shared) return;
    const persona = personaFor(r, shared, addressOf.get(d.id) ?? d.ip, now);
    const pid = persona.id ?? '';
    store.personas.put(pid, persona, lead, seedAt(50));
    const product = PRODUCT_BY_KEY.get(d.productKey);
    const internet = isInternetFacing(d.exposure);
    const lifecycle: S.LifecycleState =
      d.health === 'burned' ? 'burned' : d.health === 'down' ? 'paused' : 'active';
    const approvedAt = iso(seedAt(35));
    store.decoys.put(
      d.id,
      {
        id: d.id,
        name: d.host,
        persona: pid,
        profiles: [
          {
            profile: d.profile,
            surfaces: surfacesOf(d.productKey, d.host),
            vuln_packs: (product?.vulns ?? []).slice(0, 2).map((v) => v.id.toLowerCase()),
          },
        ],
        addresses: [addressOf.get(d.id) ?? d.ip],
        sensor_group: groupOf.get(d.sensorId) ?? 'eu-west',
        exposure: d.exposure,
        lifecycle,
        labels: { product: d.productKey },
        egress: { mode: 'deny_all' },
        approvals: internet
          ? [
              {
                approver: lead,
                scope: 'exposure',
                at: approvedAt,
                comment: 'Requested for the edge campaign (illustrative)',
              },
              { approver: 'dev-soc-lead', scope: 'exposure', at: approvedAt, comment: 'Approved' },
            ]
          : [],
      },
      lead,
      seedAt(i % 2 === 0 ? 20 : 3),
      { at: seedAt(40), by: lead },
    );
  });

  // The world may have no burned or paused decoy: mark one of each among the internet-facing
  // active ones (the second and the third, in world order) so every state can be shown.
  const force = (state: S.LifecycleState, index: number) => {
    if (store.decoys.values().some((v) => v.spec.lifecycle === state)) return;
    const v = store.decoys
      .values()
      .filter((x) => x.spec.lifecycle === 'active' && isInternetFacing(x.spec.exposure))[index];
    if (v) store.decoys.put(v.id, { ...v.spec, lifecycle: state }, lead, seedAt(2));
  };
  force('burned', 1);
  force('paused', 1);

  // Spare personas (rotation and campaign templates), the first one carrying hostile facts and
  // an inconsistent boot time, so the consistency checker has something to report.
  world.personas
    .filter((p) => p.decoyId === null)
    .forEach((shared, n) => {
      const r = root.fork(`spare${n}`);
      const p = personaFor(r, shared, null, now);
      if (n === 0) {
        p.facts = { note: HOSTILE.markup, path: HOSTILE.traversal, template: HOSTILE.template };
        p.last_boot = iso(Date.parse(p.install_date) - DAY);
      }
      store.personas.put(p.id ?? '', p, lead, seedAt(15));
    });
  const spare = store.personas.values().filter((p) => p.spec.persona.includes('-spare-'));

  // A draft with hostile strings in its name and labels, and a retired decoy.
  const westFree = free.get('eu-west') ?? [];
  const draftId = typedId(root.fork('draft'), 'dcy');
  store.decoys.put(
    draftId,
    {
      id: draftId,
      name: HOSTILE.markup,
      persona: spare[0]?.id ?? '',
      profiles: [
        { profile: 'wordpress@6.4.2', surfaces: surfacesOf('wordpress', 'wp-lab.example') },
      ],
      addresses: westFree.slice(0, 1),
      sensor_group: 'eu-west',
      exposure: 'lab',
      lifecycle: 'draft',
      labels: { note: HOSTILE.scriptUrl, owner: HOSTILE.attribute },
      egress: { mode: 'deny_all' },
      approvals: [],
    },
    lead,
    seedAt(1),
  );
  // A plain lab draft, ready to deploy or delete.
  const labId = typedId(root.fork('lab-draft'), 'dcy');
  store.decoys.put(
    labId,
    {
      id: labId,
      name: 'ssh-lab.example',
      persona: spare[2]?.id ?? '',
      profiles: [
        { profile: 'openssh@8.9p1+lab1', surfaces: surfacesOf('openssh', 'ssh-lab.example') },
      ],
      addresses: westFree.slice(1, 2),
      sensor_group: 'eu-west',
      exposure: 'lab',
      lifecycle: 'draft',
      labels: {},
      egress: { mode: 'deny_all' },
      approvals: [],
    },
    lead,
    seedAt(1),
  );
  const retiredId = typedId(root.fork('retired'), 'dcy');
  store.decoys.put(
    retiredId,
    {
      id: retiredId,
      name: 'files-old.lakeside-freight.example',
      persona: spare[1]?.id ?? '',
      profiles: [{ profile: 'windows-smb@2019', surfaces: surfacesOf('smb', 'files-old.example') }],
      addresses: ['198.51.100.199'],
      sensor_group: 'eu-west',
      exposure: 'internal',
      lifecycle: 'retired',
      labels: { product: 'smb' },
      egress: { mode: 'deny_all' },
      approvals: [],
    },
    lead,
    seedAt(25),
    { at: seedAt(80), by: lead },
  );

  // Node credentials: one per sensor and farm node, and a revoked one.
  const credRng = root.fork('credentials');
  const addCredential = (node: S.NodeRef, revoked: boolean) => {
    const id = typedId(credRng, 'ncr');
    store.credentials.set(id, {
      revision: 1,
      view: {
        id,
        node,
        created_at: iso(seedAt(revoked ? 120 : 30)),
        created_by: lead,
        expires_at: iso(revoked ? seedAt(30) : now + 60 * DAY),
        last_used_at: iso(revoked ? seedAt(31) : now - 2 * MINUTE),
        revoked_at: revoked ? iso(seedAt(32)) : null,
        etag: etagFor(`node_credential:${id}`, 1),
      },
    });
  };
  for (const s of store.sensors.values())
    addCredential({ kind: 'sensor', sensor_id: s.spec.id }, false);
  for (const f of store.farmNodes.values()) addCredential({ kind: 'farm_node', name: f.id }, false);
  addCredential({ kind: 'farm_node', name: 'farm-1' }, true);

  // What the nodes report of the published kill list.
  store.killGeneration = SEEDED_KILL_LIST;
  store.nodeReports = seedReports(nodeNames(store), SEEDED_KILL_LIST, now);

  // Kill switches: one engaged on a paused decoy, one released.
  // Their identifiers and the approval of the release come from the world
  // (`World.killSwitches`), so the approvals inbox names the same kill switches.
  const ksRng = root.fork('kill-switches');
  const [engagedSeed, releasedSeed] = world.killSwitches;
  const paused = store.decoys.values().find((v) => v.spec.lifecycle === 'paused');
  if (paused && engagedSeed) {
    const id = engagedSeed.id;
    store.killSwitches.set(id, {
      id,
      scope: 'decoy',
      target: paused.id,
      reason: 'Unexpected outbound attempt seen on the fetch proxy; contained pending review.',
      state: 'engaged',
      engaged_by: 'dev-soc-analyst',
      engaged_at: iso(now - 3 * HOUR),
      affected: [`decoy:${paused.id}`],
      previous: [{ object: `decoy:${paused.id}`, state: 'active' }],
      kill_list_generation: SEEDED_KILL_LIST - 1,
    });
  }
  const releasedId = releasedSeed?.id ?? typedId(ksRng, 'ksw');
  const lastGroup = groups[groups.length - 1] ?? 'eu-west';
  const releasedObjects = store.decoys
    .values()
    .filter((v) => v.spec.sensor_group === lastGroup)
    .slice(0, 3)
    .map((v) => `decoy:${v.id}`);
  store.killSwitches.set(releasedId, {
    id: releasedId,
    scope: 'sensor_group',
    target: lastGroup,
    reason: `Provider maintenance window ${HOSTILE.terminalEscape}`,
    state: 'released',
    engaged_by: 'dev-soc-analyst',
    engaged_at: iso(seedAt(9)),
    released_by: 'dev-admin',
    released_at: iso(seedAt(8)),
    release_approval: releasedSeed?.releaseApproval ?? null,
    affected: releasedObjects,
    previous: releasedObjects.map((object) => ({ object, state: 'active' })),
    kill_list_generation: SEEDED_KILL_LIST,
  });

  // Campaign templates (declared with the infrastructure, listed by the API).
  const templates: S.CampaignTemplate[] = [
    {
      name: 'edge-vpn-30d',
      description:
        'Ten edge VPN personas of one product across three regions for 30 days (illustrative).',
      profile: 'fortinet-fortigate@7.2.4',
      surfaces: [{ protocol: 'http', port: 443, transport: 'tcp' }],
      vuln_packs: ['cve-2024-21762'],
      exposure: 'external_unattributed',
      placements: [
        { sensor_group: 'eu-west', count: 4 },
        { sensor_group: 'eu-central', count: 3 },
        { sensor_group: 'us-east', count: 3 },
      ],
      addresses_per_decoy: 1,
      duration_days: 30,
      labels: { campaign: 'edge-vpn' },
    },
    {
      name: 'internal-files',
      description: `Internal file-server tripwires. ${HOSTILE.attribute}`,
      profile: 'windows-smb@2019',
      surfaces: [{ protocol: 'smb', port: 445, transport: 'tcp' }],
      vuln_packs: [],
      exposure: 'internal',
      placements: [{ sensor_group: 'eu-west', count: 2 }],
      addresses_per_decoy: 1,
      labels: { campaign: 'tripwire' },
    },
    {
      name: 'lab-ssh',
      description: 'One SSH decoy in the lab on a development build.',
      profile: 'openssh@8.9p1+lab1',
      surfaces: [{ protocol: 'ssh', port: 22, transport: 'tcp' }],
      vuln_packs: [],
      exposure: 'lab',
      placements: [{ sensor_group: 'eu-central', count: 1 }],
      addresses_per_decoy: 1,
      duration_days: 7,
    },
  ];
  for (const t of templates) store.templates.set(t.name, t);

  // Telemetry: sessions of the last 24 hours per decoy, scanner share, degraded answers and
  // public honeypot tags on burned decoys; node reports with one stale sensor and one farm node
  // lagging behind the published generation.
  const since = now - DAY;
  for (const s of world.sessions) {
    const id = s.summary.decoy_id;
    if (!id) continue;
    const t = store.decoyTelemetry.get(id) ?? {
      sessions24h: 0,
      scanner24h: 0,
      degraded24h: 0,
      lastSession: null,
    };
    if (t.lastSession === null || s.startedMs > t.lastSession) t.lastSession = s.startedMs;
    if (s.startedMs >= since) {
      t.sessions24h += 1;
      if (s.summary.source_class === 'research_scanner') t.scanner24h += 1;
      if ((s.summary.response_sources ?? []).includes('degraded')) t.degraded24h += 1;
    }
    store.decoyTelemetry.set(id, t);
  }
  const tagIds = root.fork('honeypot-seed');
  for (const d of world.decoys) {
    const t = store.decoyTelemetry.get(d.id);
    const spec = store.decoys.get(d.id)?.spec;
    const burned = d.health === 'burned' || spec?.lifecycle === 'burned';
    if (burned && spec && spec.addresses.length > 0) {
      const id = typedId(tagIds, 'hpt');
      store.honeypotTags.set(id, {
        id,
        decoy: d.id,
        addresses: [...spec.addresses],
        source: 'public search engine',
        tag: 'honeypot (illustrative)',
        observed_at: iso(now - 3 * DAY),
        recorded_at: iso(now - 2 * DAY),
        recorded_by: lead,
        origin: 'import',
        reference: 'https://scan.example/host/illustrative',
      });
    }
    if (d.health === 'degraded' && t) {
      t.sessions24h = Math.max(t.sessions24h, 24);
      t.scanner24h = t.sessions24h;
    }
  }
  const generation = 41;
  const sensorIds = store.sensors.values().map((v) => v.id);
  sensorIds.forEach((id, i) =>
    store.nodeTelemetry.set(id, {
      lastReport: i === 1 ? now - 25 * MINUTE : now - (i + 1) * MINUTE,
      applied: generation,
      active: 3 + i,
      error: null,
    }),
  );
  store.nodeTelemetry.set('farm-1', {
    lastReport: now - MINUTE,
    applied: generation,
    active: 41,
    error: null,
  });
  store.nodeTelemetry.set('farm-2', {
    lastReport: now - 2 * MINUTE,
    applied: generation - 1,
    active: 17,
    error: null,
  });

  // One decoy changed after the last publication (a pending change).
  const changed = store.decoys
    .values()
    .find((v) => v.spec.lifecycle === 'active' && v.spec.exposure === 'internal');
  if (changed) store.decoys.put(changed.id, { ...changed.spec }, lead, now - 40 * MINUTE);

  store.publication = {
    generation,
    issuedAt: now - 2 * HOUR,
    issuedBy: lead,
    keyId: 'fleet-signing-key-1',
    audiences: ['farm', ...groups.map((g) => `group:${g}`)],
    state: assemble(store, generation, now - 2 * HOUR),
  };

  // What the farm nodes say they run. farm-2 lacks a release and could not build a decoy;
  // farm-3 reads its own files.
  const served = [...store.decoys.values()]
    .filter((d) => isExposedState(d.spec.lifecycle))
    .map((d) => d.spec.id);
  const release = [...store.versions.values()][0]?.spec;
  const reportedAt = iso(now - 2 * MINUTE);
  const inUse = (decoys: string[]): S.ReleaseInUse[] =>
    release && decoys.length > 0
      ? [
          {
            profile: release.profile,
            bundle_sha256: release.bundle_sha256,
            source: 'delivered',
            decoys,
          },
        ]
      : [];
  store.farmContent.set('farm-1', {
    node: 'farm-1',
    reported_at: reportedAt,
    report: {
      desired_generation: generation,
      catalogue_generation: generation,
      releases: inUse(served.slice(0, 2)),
    },
  });
  store.farmContent.set('farm-2', {
    node: 'farm-2',
    reported_at: reportedAt,
    recorded_at: iso(now - 3 * MINUTE),
    unrecorded: 2,
    report: {
      desired_generation: generation - 1,
      catalogue_generation: generation - 1,
      releases: inUse(served.slice(2, 3)),
      problems: release ? [{ kind: 'release', name: release.profile, code: 'bad_signature' }] : [],
      failed: served[3] ? [{ decoy: served[3], code: 'content_unavailable' }] : [],
    },
  });
  store.farmContent.set('farm-3', {
    node: 'farm-3',
    reported_at: reportedAt,
    report: { desired_generation: generation, local_content: true, releases: [] },
  });
  return store;
}

/** Farm nodes in trouble, as their reports and the publication say it (fault `node_trouble`). */
export function troubleNodes(store: FleetStore, now: number): void {
  store.nodeReports.set('farm_node:farm-2', {
    generation: store.killGeneration,
    status: 'refused',
    reportedAt: now - MINUTE,
    stuck: true,
  });
  store.staleCatalogues = ['farm-2'];
  const content = store.farmContent.get('farm-3');
  if (content)
    store.farmContent.set('farm-3', {
      ...content,
      report: {
        ...content.report,
        desired_state_problems: ['bad_signature'],
        labelled_only: true,
      },
    });
  const farm = store.farmNodes.get('farm-3');
  if (farm)
    farm.spec = {
      ...farm.spec,
      labels: { ...farm.spec.labels, 'rsh.development-releases': 'fidelity tests (illustrative)' },
    };
}

/** The desired state the stores describe: deployed decoys, live nodes, every pool. */
export function assemble(store: FleetStore, generation: number, at: number): S.DesiredState {
  return {
    generation,
    issued_at: iso(at),
    decoys: store.decoys.specs().filter((d) => isDeployedState(d.lifecycle)),
    sensors: store.sensors.specs().filter((s) => s.state !== 'retired'),
    farm_nodes: store.farmNodes.specs().filter((n) => n.state !== 'retired'),
    twin_pools: store.twinPools.specs(),
  };
}

/** The desired-state validation (`DesiredState::validate`), the rules the mock reproduces. */
export function validateState(state: S.DesiredState): S.FleetFinding[] {
  const out: S.FleetFinding[] = [];
  const owner = new Map<string, string>();
  (state.sensors ?? []).forEach((s, i) => {
    for (const ip of s.addresses) {
      if (owner.has(ip))
        out.push({
          code: 'address_conflict',
          path: `sensors.${i}.addresses`,
          message: `${ip} is owned twice`,
        });
      else owner.set(ip, s.group);
    }
  });
  const groups = new Set((state.sensors ?? []).map((s) => s.group));
  const pools = new Set((state.twin_pools ?? []).map((p) => p.name));
  (state.twin_pools ?? []).forEach((p, i) => {
    if (p.min_warm > p.max_size)
      out.push({
        code: 'pool_size_inverted',
        path: `twin_pools.${i}.min_warm`,
        message: `${p.min_warm} warm VMs but at most ${p.max_size}`,
      });
  });
  const used = new Map<string, number>();
  (state.decoys ?? []).forEach((d, i) => {
    const path = `decoys.${i}`;
    if (d.addresses.length === 0)
      out.push({ code: 'empty', path: `${path}.addresses`, message: 'no address' });
    if (d.profiles.length === 0)
      out.push({ code: 'empty', path: `${path}.profiles`, message: 'no profile' });
    if (!groups.has(d.sensor_group))
      out.push({
        code: 'unknown_sensor_group',
        path: `${path}.sensor_group`,
        message: `no sensor in group \`${d.sensor_group}\``,
      });
    for (const ip of d.addresses) {
      const first = used.get(ip);
      if (first !== undefined)
        out.push({
          code: 'address_conflict',
          path: `${path}.addresses`,
          message: `${ip} is also used by decoys.${first}`,
        });
      else used.set(ip, i);
      if (owner.get(ip) !== d.sensor_group)
        out.push({
          code: 'address_not_owned',
          path: `${path}.addresses`,
          message: `${ip} is not owned by a sensor of group \`${d.sensor_group}\``,
        });
    }
    const approvers = new Set(
      (d.approvals ?? []).filter((a) => a.scope === 'exposure').map((a) => a.approver),
    );
    if (isInternetFacing(d.exposure) && isExposedState(d.lifecycle) && approvers.size < 2)
      out.push({
        code: 'exposure_not_approved',
        path: `${path}.approvals`,
        message: `${d.exposure} decoy needs two distinct exposure approvers`,
      });
    const tp = d.twin_policy;
    if (tp?.enabled && (!tp.pool || !pools.has(tp.pool)))
      out.push({
        code: 'unknown_twin_pool',
        path: `${path}.twin_policy.pool`,
        message: tp.pool ? `no pool \`${tp.pool}\`` : 'twins enabled without a pool',
      });
  });
  return out;
}
