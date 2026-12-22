/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `artifacts` API module over the shared world. The world names its captured files
 * (`World.artifacts`: digests the sessions' file events carry, and the sessions that dropped
 * each); this mock dresses each as an illustrative artifact (generic file types, families named
 * `illustrative-*`, indicators in documentation address ranges and `.example` names) sighted on
 * those sessions. No sample bytes exist: an archive is registered with the object store
 * (`ctx.objects`) as an illustrative document, which the shared `downloadObject` serves. Rules
 * follow crates/rsh-api artifacts/mod.rs: reason 10–1000 characters, case reference 1–128,
 * password of printable ASCII, a dev builder that writes ZipCrypto only, 409 when the platform does
 * not hold the bytes, sharing only to a configured partner at a marking it accepts, samples only with
 * `evidence.download` and to a partner that accepts them, and a CTI connector that is off by
 * default (422 "nothing was sent") unless a test turns it on.
 */

import { permissionModes } from '@/api/access';
import {
  checkIfMatch,
  defineMock,
  etagFor,
  fakeSha256,
  iso,
  listPage,
  problem,
  typedId,
  type ListSpec,
  type MockContext,
  type MockRequest,
  type ModuleMockFactory,
} from '@/api/mock/kit';
import { HOSTILE } from '@/api/mock/hostile';
import { illustrativeDocument } from '@/api/mock/objects';
import { MOCK_CAPABILITIES } from '@/api/mock/capabilities';
import {
  ARTIFACT_COUNT,
  HOSTILE_ARTIFACT_INDEX,
  artifactDigest,
  type MockSession,
} from '@/api/mock/world';
import type * as S from '@/api/schemas';
import { ARTIFACT_CATALOG, TLPS } from './catalog';

const DAY = 86_400_000;
const HOUR = 3_600_000;
const MAX_HISTORY = 20;

/** The artifact carrying the hostile fixtures (names, sighting, indicators). */
export const HOSTILE_ARTIFACT = HOSTILE_ARTIFACT_INDEX;
/** An artifact whose bytes the platform does not hold (every seventh, from index 6). */
export const NOT_HELD_ARTIFACT = 6;

/** SHA-256 of the illustrative artifact at `index` for a world seed (`World.artifacts`). */
export function artifactSha(seed: number, index: number): string {
  return artifactDigest(seed, index);
}

export type CtiMode = 'disabled' | 'enabled';

export interface ArtifactsMockOptions {
  /** CTI connector: `disabled` (the API's default, nothing is sent) or `enabled` (for tests). */
  cti?: CtiMode;
}

/** Illustrative sharing partners (deployment configuration in the real API). */
const PARTNERS = [
  {
    id: 'national-cert',
    name: 'National CERT (illustrative)',
    max_tlp: 'amber',
    allows_samples: true,
  },
  {
    id: 'sector-isac',
    name: 'Sector ISAC (illustrative)',
    max_tlp: 'green',
    allows_samples: false,
  },
] as const satisfies readonly {
  id: string;
  name: string;
  max_tlp: S.Tlp;
  allows_samples: boolean;
}[];

interface Template {
  file_type: string;
  mime: string | null;
  ext: string;
  family: string | null;
  capabilities: readonly string[];
  channel: S.ArrivalKind;
}

const TEMPLATES: readonly Template[] = [
  {
    file_type: 'script:sh',
    mime: 'text/x-shellscript',
    ext: 'sh',
    family: 'illustrative-loader-a',
    capabilities: ['downloader', 'persistence'],
    channel: 'fetch_attempt',
  },
  {
    file_type: 'elf',
    mime: 'application/x-executable',
    ext: 'bin',
    family: 'illustrative-botnet-b',
    capabilities: ['ddos', 'scanner'],
    channel: 'fetch_attempt',
  },
  {
    file_type: 'script:php',
    mime: 'text/x-php',
    ext: 'php',
    family: 'illustrative-webshell-c',
    capabilities: ['webshell', 'credential_access'],
    channel: 'upload',
  },
  {
    file_type: 'elf',
    mime: 'application/x-executable',
    ext: 'bin',
    family: 'illustrative-miner-d',
    capabilities: ['miner', 'persistence'],
    channel: 'fetch_attempt',
  },
  {
    file_type: 'script:sh',
    mime: 'text/x-shellscript',
    ext: 'sh',
    family: null,
    capabilities: ['reverse_shell'],
    channel: 'command_argument',
  },
  {
    file_type: 'zip',
    mime: 'application/zip',
    ext: 'zip',
    family: null,
    capabilities: [],
    channel: 'mail_attachment',
  },
];

const DETONATIONS: readonly S.DetonationState[] = [
  'completed',
  'completed',
  'completed',
  'queued',
  'completed',
  'failed',
  'running',
  'not_submitted',
];

function badText(value: string | null | undefined, min: number, max: number) {
  const v = value ?? '';
  const n = [...v.trim()].length;
  const control = [...v].some((ch) => {
    const c = ch.codePointAt(0) ?? 0;
    return c < 0x20 || (c >= 0x7f && c <= 0x9f);
  });
  return n < min || [...v].length > max || control;
}

function invalid(field: string, message: string): never {
  problem('validation_failed', `\`${field}\`: ${message}`, {
    errors: [{ location: 'body', field, message }],
  });
}

interface Stored {
  artifact: S.Artifact;
  revision: number;
  analysis: S.ArtifactAnalysis | null;
  sandbox: S.SandboxResult | null;
  sightings: S.ArtifactSighting[];
}

export function createArtifactsBackend(ctx: MockContext, options: ArtifactsMockOptions = {}) {
  const w = ctx.world;
  const cti: CtiMode = options.cti ?? 'disabled';
  const connectorConfigured = cti === 'enabled' && ctx.hasCapability('cti_sharing');

  const stored = new Map<string, Stored>();
  const order: string[] = [];

  for (let i = 0; i < ARTIFACT_COUNT; i++) {
    const r = ctx.rng(`artifact:${i}`);
    const t = TEMPLATES[i % TEMPLATES.length] ?? TEMPLATES[0];
    if (!t) continue;
    const sha256 = artifactSha(ctx.seed, i);
    const hostile = i === HOSTILE_ARTIFACT;
    const held = i % 7 !== NOT_HELD_ARTIFACT;
    const derivedFrom = i % 9 === 8 && i > 0 ? artifactSha(ctx.seed, i - 1) : null;

    // Sightings: the sessions of the world that dropped this file (`World.artifacts`, whose
    // file events name the same digest), newest first; the hostile file is the hostile session's.
    const picks: MockSession[] = (w.artifacts[i]?.sessionIds ?? [])
      .map((id) => w.session(id))
      .filter((s): s is MockSession => s !== undefined);
    const at = (s: MockSession) => Date.parse(s.summary.started_at);
    picks.sort((a, b) => Number(b.hostile) - Number(a.hostile) || at(b) - at(a));
    const n = (k: number) => 10 + ((i * 7 + k) % 240);
    const url = `http://198.51.100.${n(1)}/x${i}.${t.ext}`;
    const sightings: S.ArtifactSighting[] = picks.map((s, k) => ({
      observed_at: s.summary.started_at,
      channel: derivedFrom ? 'derived' : t.channel,
      channel_detail: hostile && k === 0 ? `http://192.0.2.10/${HOSTILE.bidiFileName}` : url,
      decoy_id: s.summary.decoy_id ?? null,
      session_id: s.summary.id,
      source_ip: s.summary.source_ip ?? null,
      original_name: hostile && k === 0 ? HOSTILE.bidiFileName : `x${i}.${t.ext}`,
      parent_sha256: derivedFrom,
    }));
    const times = picks.map(at);
    const last = times.length > 0 ? Math.max(...times) : ctx.now - r.int(1, 20) * DAY;
    const first = times.length > 0 ? Math.min(...times) : last - r.int(1, 5) * DAY;

    const detonation: S.DetonationState = held
      ? (DETONATIONS[i % DETONATIONS.length] ?? 'completed')
      : 'not_submitted';
    const verdict: S.Verdict | null =
      detonation === 'completed'
        ? t.family
          ? 'malicious'
          : r.pick<S.Verdict>(['suspicious', 'unknown', 'benign'])
        : null;
    const family = t.family;
    const confidence: S.Confidence | null = family
      ? r.pick<S.Confidence>(['high', 'medium'])
      : null;
    const size = t.ext === 'sh' || t.ext === 'php' ? r.int(300, 12_000) : r.int(40_000, 2_000_000);
    const c2 = `c2-${i}.example`;
    const c2ip = `203.0.113.${n(2)}`;

    const artifact: S.Artifact = {
      sha256,
      sha1: fakeSha256(`sha1:${sha256}`).slice(0, 40),
      md5: fakeSha256(`md5:${sha256}`).slice(0, 32),
      size,
      file_type: t.file_type,
      mime: t.mime,
      names: hostile ? [HOSTILE.bidiFileName, HOSTILE.markup] : [`x${i}.${t.ext}`],
      family,
      family_confidence: confidence,
      capabilities: [...t.capabilities].sort(),
      detonation,
      verdict,
      first_seen: iso(first),
      last_seen: iso(last),
      sightings: sightings.length,
      decoys: [...new Set(sightings.map((s) => s.decoy_id).filter((d): d is string => !!d))],
      source_ips: [...new Set(sightings.map((s) => s.source_ip).filter((d): d is string => !!d))],
      channels: [...new Set(sightings.map((s) => s.channel))],
      tags: hostile ? [HOSTILE.attribute] : i % 5 === 0 ? ['triaged'] : [],
      sample_held: held,
      tlsh: size > 50_000 ? `T1${fakeSha256(`tlsh:${sha256}`).slice(0, 70).toUpperCase()}` : null,
    };

    const indicators: S.ArtifactIndicator[] = [
      { kind: 'url', value: hostile ? HOSTILE.scriptUrl : url, count: 1 },
      { kind: 'domain', value: c2, count: r.int(1, 4) },
      { kind: 'ipv4', value: c2ip, count: r.int(1, 3) },
    ];
    const has = (cap: string) => t.capabilities.includes(cap);
    const analysis: S.ArtifactAnalysis | null = held
      ? {
          analyser: 'illustrative-analyser 0.1',
          rules_version: '2026.12-illustrative',
          layers: [
            {
              id: 0,
              depth: 0,
              parent: null,
              origin: 'root',
              file_type: t.file_type,
              sha256,
              size,
              truncated: false,
            },
            ...(t.ext === 'sh'
              ? [
                  {
                    id: 1,
                    depth: 1,
                    parent: 0,
                    origin: 'base64',
                    file_type: 'script:sh',
                    sha256: fakeSha256(`layer:${sha256}`),
                    size: Math.max(64, Math.floor(size / 3)),
                    truncated: false,
                  },
                ]
              : []),
          ],
          capabilities: t.capabilities.map((tag) => ({
            tag,
            rule: `illustrative.${tag}`,
            confidence: 'medium' as const,
            layer: 0,
          })),
          signatures: family
            ? [
                {
                  engine: 'illustrative-rules',
                  rule: `ILLUSTRATIVE_${family.toUpperCase().replace(/-/g, '_')}`,
                  family,
                  layer: 0,
                  tags: [...t.capabilities],
                },
              ]
            : [],
          family: family
            ? {
                family,
                confidence: confidence ?? 'medium',
                method: 'signature',
                reason: `signature ILLUSTRATIVE rule naming ${family} matched layer 0`,
                layer: 0,
                score: null,
              }
            : null,
          findings:
            t.ext === 'sh'
              ? [
                  {
                    code: 'encoded_payload',
                    message: 'base64-encoded script decoded as layer 1',
                    severity: 'medium',
                    layer: 0,
                  },
                ]
              : [],
          indicators,
          next_stages: has('downloader')
            ? [
                {
                  fetcher: 'wget',
                  url: hostile ? HOSTILE.scriptUrl : `http://${c2}/stage2.bin`,
                  saved_to: '/tmp/.cache',
                  made_executable: true,
                  executed: true,
                  layer: t.ext === 'sh' ? 1 : 0,
                },
              ]
            : [],
          persistence: has('persistence')
            ? [
                {
                  kind: 'cron',
                  rule: 'illustrative.persistence.cron',
                  target: hostile ? HOSTILE.traversal : '/etc/crontab',
                  layer: 0,
                },
              ]
            : [],
          credentials: has('webshell')
            ? [
                {
                  context: 'webshell_access',
                  secret_kind: 'password',
                  username: null,
                  rule: 'illustrative.webshell.password',
                  layer: 0,
                },
              ]
            : [],
          limits_hit: [],
        }
      : null;

    const sandbox: S.SandboxResult | null =
      detonation === 'not_submitted'
        ? null
        : detonation === 'completed'
          ? {
              state: 'completed',
              verdict,
              score: verdict === 'malicious' ? r.int(70, 99) : r.int(5, 60),
              sandbox: 'illustrative-sandbox',
              duration_ms: r.int(30, 180) * 1000,
              processes: r.int(1, 12),
              files: r.int(0, 40),
              signatures: has('downloader') ? ['spawns_shell', 'contacts_network'] : ['reads_proc'],
              network: [
                {
                  destination: c2,
                  port: 80,
                  protocol: 'http',
                  url: hostile ? HOSTILE.scriptUrl : `http://${c2}/stage2.bin`,
                  blocked: true,
                },
                { destination: c2ip, port: 4444, protocol: 'tcp', url: null, blocked: true },
              ],
            }
          : detonation === 'failed'
            ? { state: 'failed', failure: 'timeout', processes: 0, files: 0 }
            : { state: detonation, processes: 0, files: 0 };

    stored.set(sha256, { artifact, revision: 1, analysis, sandbox, sightings });
    order.push(sha256);
  }

  const archives = new Map<string, S.ArchiveJob[]>();
  const shares = new Map<string, S.ShareRecord[]>();
  const push = <T>(m: Map<string, T[]>, sha: string, v: T) =>
    m.set(sha, [v, ...(m.get(sha) ?? [])].slice(0, MAX_HISTORY));

  function buildArchive(
    a: Stored,
    by: string,
    at: number,
    reason: string,
    caseId: string | null,
    custom: boolean,
  ): S.ArchiveJob {
    const n = archives.get(a.artifact.sha256)?.length ?? 0;
    const id = typedId(ctx.rng(`arc:${a.artifact.sha256}:${n}:${reason}`), 'arc');
    const archiveSha = fakeSha256(`archive:${id}`);
    // The archive is what the safe download saves (through `downloadObject`); the mock holds no
    // sample, so its bytes are an illustrative document naming what the archive would hold.
    ctx.objects.put(archiveSha, {
      producer: 'artifacts',
      mediaType: 'application/zip',
      bytes: () =>
        illustrativeDocument('sample_archive', {
          archive: id,
          encryption: 'zip_crypto',
          entries: [{ name: `${a.artifact.sha256}.bin`, size: a.artifact.size }],
        }),
    });
    return {
      id,
      sha256: a.artifact.sha256,
      status: 'ready',
      requested_by: by,
      requested_at: iso(at),
      reason,
      case_id: caseId,
      encryption: 'zip_crypto',
      password: custom ? 'custom' : 'conventional',
      entries: [
        {
          archive_name: `${a.artifact.sha256}.bin`,
          sha256: a.artifact.sha256,
          size: a.artifact.size,
        },
      ],
      archive_sha256: archiveSha,
      archive_size: a.artifact.size + 412,
      href: `/api/v1/objects/${archiveSha}`,
    };
  }

  // A little history so the artifact pages show archives and shares.
  const first = stored.get(order[1] ?? '');
  if (first?.artifact.sample_held)
    push(
      archives,
      first.artifact.sha256,
      buildArchive(
        first,
        'dev-analyst-lead',
        ctx.now - 3 * DAY,
        'Detonation in the offline lab for case IR-2026-014',
        'IR-2026-014',
        false,
      ),
    );
  const second = stored.get(order[2] ?? '');
  if (second)
    push(shares, second.artifact.sha256, {
      id: typedId(ctx.rng(`ash:seed:${second.artifact.sha256}`), 'ash'),
      sha256: second.artifact.sha256,
      artifact_revision: second.revision,
      destination: 'national-cert',
      destination_name: 'National CERT (illustrative)',
      tlp: 'amber',
      include_sample: false,
      archive_sha256: null,
      reason: 'New webshell family seen on the store network',
      case_id: null,
      shared_by: 'dev-intel-lead',
      shared_at: iso(ctx.now - 2 * DAY - 5 * HOUR),
      remote_reference: 'ILLUSTRATIVE-REF-0001',
    });

  const load = (sha: string) => {
    const a = stored.get(sha);
    if (!a) problem('not_found', 'artifact not found');
    return a;
  };
  const etagOf = (a: Stored) => etagFor(`artifact:${a.artifact.sha256}`, a.revision);

  function page(sha: string) {
    const a = load(sha);
    const body: S.ArtifactWithAnalysis = {
      ...a.artifact,
      revision: a.revision,
      etag: etagOf(a),
      analysis: a.analysis,
      sandbox: a.sandbox,
      recent_sightings: a.sightings,
      archives: archives.get(sha) ?? [],
      shares: shares.get(sha) ?? [],
    };
    return { status: 200 as const, body, etag: body.etag };
  }

  function caseOf(caseId: string | null | undefined) {
    if (caseId === null || caseId === undefined) return null;
    if (badText(caseId, 1, 128)) invalid('case_id', '1 to 128 characters, no control characters');
    return caseId.trim();
  }

  function archive(req: MockRequest<'createArtifactArchive'>) {
    const b = req.body;
    if (badText(b.reason, 10, 1000))
      invalid('reason', '10 to 1000 characters, no control characters');
    const caseId = caseOf(b.case_id);
    const pw = b.password;
    if (pw !== null && pw !== undefined) {
      const printable = [...pw].every((ch) => {
        const c = ch.codePointAt(0) ?? 0;
        return c >= 0x20 && c < 0x7f;
      });
      if (pw.length === 0 || pw.length > 128 || !printable)
        invalid('password', '1 to 128 printable ASCII characters');
    }
    const a = load(req.path.sha256);
    if (b.encryption === 'aes256')
      invalid('encryption', "not written by this platform's archive builder");
    if (!a.artifact.sample_held)
      problem('conflict', 'the platform does not hold the bytes of this artifact');
    const job = buildArchive(
      a,
      req.principal?.id ?? 'dev-unknown',
      ctx.now,
      b.reason.trim(),
      caseId,
      pw !== null && pw !== undefined,
    );
    push(archives, a.artifact.sha256, job);
    return { status: 202 as const, body: job };
  }

  function canDownload(p: MockRequest<'shareArtifact'>['principal']) {
    if (!p) return false;
    return permissionModes(p.roles).some(
      (m) =>
        m.permission === 'evidence.download' &&
        (m.mode !== 'named_grant' || p.grants.includes('evidence.download')),
    );
  }

  function share(req: MockRequest<'shareArtifact'>) {
    const b = req.body;
    if (badText(b.destination, 1, 64))
      invalid('destination', '1 to 64 characters, no control characters');
    if (badText(b.reason, 10, 1000))
      invalid('reason', '10 to 1000 characters, no control characters');
    const caseId = caseOf(b.case_id);
    const a = load(req.path.sha256);
    checkIfMatch(req, etagOf(a));
    const dest = PARTNERS.find((p) => p.id === b.destination.trim());
    if (!dest)
      problem(
        'policy_violation',
        'not an established sharing partner; partners come from the sharing configuration',
      );
    if (TLPS.indexOf(b.tlp) > TLPS.indexOf(dest.max_tlp))
      problem('policy_violation', `${dest.name} accepts at most TLP ${dest.max_tlp}`);
    const withSample = b.include_sample ?? false;
    if (withSample) {
      if (!canDownload(req.principal))
        problem('forbidden', 'sending the sample also needs evidence.download');
      if (!dest.allows_samples) problem('policy_violation', `${dest.name} does not accept samples`);
      if (!a.artifact.sample_held)
        problem('conflict', 'the platform does not hold the bytes of this artifact');
    }
    if (!connectorConfigured)
      problem('not_configured', MOCK_CAPABILITIES.cti_sharing.detail, {
        capability: 'cti_sharing',
      });
    const n = shares.get(a.artifact.sha256)?.length ?? 0;
    const id = typedId(ctx.rng(`ash:${a.artifact.sha256}:${n}`), 'ash');
    const record: S.ShareRecord = {
      id,
      sha256: a.artifact.sha256,
      artifact_revision: a.revision,
      destination: dest.id,
      destination_name: dest.name,
      tlp: b.tlp,
      include_sample: withSample,
      archive_sha256: withSample ? fakeSha256(`share-archive:${id}`) : null,
      reason: b.reason.trim(),
      case_id: caseId,
      shared_by: req.principal?.id ?? 'dev-unknown',
      shared_at: iso(ctx.now),
      remote_reference: `ILLUSTRATIVE-REF-${String(n + 2).padStart(4, '0')}`,
    };
    push(shares, a.artifact.sha256, record);
    return { status: 202 as const, body: record };
  }

  return {
    list: () => order.map((sha) => stored.get(sha)?.artifact).filter((x): x is S.Artifact => !!x),
    page,
    archive,
    share,
    connectorConfigured,
  };
}

const ARTIFACT_SPEC: ListSpec<S.Artifact> = {
  catalog: ARTIFACT_CATALOG,
  id: (r) => r.sha256,
  freeText: (r) => [...(r.names ?? []), r.family ?? '', r.file_type, ...(r.capabilities ?? [])],
  fields: {
    sha256: (r) => r.sha256,
    sha1: (r) => r.sha1,
    md5: (r) => r.md5,
    size: (r) => r.size,
    file_type: (r) => r.file_type,
    mime: (r) => r.mime ?? null,
    name: (r) => r.names ?? [],
    family: (r) => r.family ?? null,
    family_confidence: (r) => r.family_confidence ?? null,
    capability: (r) => r.capabilities ?? [],
    detonation: (r) => r.detonation,
    verdict: (r) => r.verdict ?? null,
    first_seen: (r) => r.first_seen,
    last_seen: (r) => r.last_seen,
    sightings: (r) => r.sightings,
    decoy: (r) => r.decoys ?? [],
    'source.ip': (r) => r.source_ips ?? [],
    channel: (r) => r.channels ?? [],
    tag: (r) => r.tags ?? [],
    sample_held: (r) => r.sample_held,
  },
};

/** The artifacts mock; tests pass `{ cti: 'enabled' }` to let shares through. */
export function artifactsMock(options: ArtifactsMockOptions = {}): ModuleMockFactory {
  return defineMock((ctx) => {
    let backend: ReturnType<typeof createArtifactsBackend> | null = null;
    // Built on first use: other modules' tests load this mock without calling it.
    const b = () => (backend ??= createArtifactsBackend(ctx, options));
    return {
      catalogs: { listArtifacts: ARTIFACT_CATALOG },
      handlers: {
        listArtifacts: (req) => listPage(req, b().list(), ARTIFACT_SPEC),
        getArtifact: (req) => b().page(req.path.sha256),
        createArtifactArchive: (req) => b().archive(req),
        shareArtifact: (req) => b().share(req),
        listShareDestinations: () => ({
          status: 200,
          body: {
            connector_configured: b().connectorConfigured,
            destinations: PARTNERS.map((p, i) => ({
              ...p,
              kind: i === 0 ? 'misp' : 'taxii',
              approved_by: 'dev-soc.lead',
              approved_at: iso(ctx.now - (90 + i) * DAY),
              reference: `ILLUSTRATIVE-AGREEMENT-${i + 1}`,
            })),
          },
        }),
      },
    };
  });
}

export default artifactsMock();
