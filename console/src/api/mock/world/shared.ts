/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Records that more than one module mock shows, seeded once with the world so that an identifier
 * shown in one module resolves in every other (docs/05 §8: every view is one click from the
 * next). The module that owns a kind builds its full records from these seeds (fleet: personas,
 * profile versions and kill switches; alerting: alerts; cases: cases; artifacts: artifacts;
 * approvals: the requests named here); the others pick from them instead of minting identifiers
 * of their own. Everything is deterministic from the seed and the world's "now".
 *
 * | Seed              | Owner (answers the read)         | Also shown by                                  |
 * | ----------------- | -------------------------------- | ---------------------------------------------- |
 * | `personas`        | fleet (`getPersona`), world builder (`getPersonaFactSheet`) | profiles (decoys)   |
 * | `profileVersions` | fleet (`getProfileVersion`), profiles (`listProfiles`) | decoys, twin pools, templates |
 * | `artifacts`       | artifacts (`getArtifact`)        | session files, case items, sightings           |
 * | `alerts`          | alerting (`getAlert`)            | case items, honeytoken trips                   |
 * | `cases`           | cases (`getCase`)                | alerts (`case_id`)                             |
 * | `killSwitches`    | fleet (`getKillSwitch`)          | approvals (`object_id`)                        |
 * | `approvals`       | approvals (`getApproval`)        | kill switches (`release_approval`)             |
 *
 * Honeytoken identities are the world's token trips (`MockTokenTrip.tokenId`, with its `kind`):
 * the honeytokens mock owns them, the credentials mock names the credential ones.
 */

import type * as S from '../../schemas';
import { createRng, hashString } from '@/lib/random';
import { HOSTILE } from '../hostile';
import { PERSONA_ORGS, PRODUCTS, type ProductDef } from './catalog';

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;

const B32 = '0123456789abcdefghjkmnpqrstvwxyz';

/** A typed identifier from a label: the same label always gives the same identifier. */
export function labelledId(label: string, prefix: string): string {
  const rng = createRng(label);
  let s = B32[rng.int(0, 7)] ?? '0';
  for (let i = 0; i < 25; i++) s += B32[rng.int(0, 31)] ?? '0';
  return `${prefix}_${s}`;
}

/** A deterministic hex digest-shaped label (not a real hash of anything). */
function digestLabel(label: string): string {
  const rng = createRng(label);
  let s = '';
  for (let i = 0; i < 64; i++) s += '0123456789abcdef'[rng.int(0, 15)];
  return s;
}

// --- Personas -----------------------------------------------------------------------------

/** One identity a decoy presents (a host of a fictional organisation). */
export interface MockPersona {
  id: string;
  /** Persona name: `<world slug>-<host name>`, or `<world slug>-spare-<n>` for spare ones. */
  name: string;
  /** The world decoy presenting it; `null` for spare personas (rotation, campaign templates). */
  decoyId: string | null;
  /** Fully qualified host name. */
  host: string;
  ip: string | null;
  organisation: string;
  /** DNS domain of the organisation (`.example`). */
  domain: string;
  /** World-builder slug of the organisation (the domain without `.example`). */
  worldSlug: string;
  /** Profile and product the persona was dressed for. */
  profile: string;
  productKey: string;
}

/** Persona identifier of a world decoy (one persona per decoy). */
export function personaIdOfDecoy(decoyId: string): string {
  return labelledId(`persona:${decoyId}`, 'prs');
}

export const SPARE_PERSONAS = 15;

interface DecoyLike {
  id: string;
  host: string;
  ip: string;
  persona: string;
  profile: string;
  productKey: string;
}

function personas(seed: number, decoys: readonly DecoyLike[]): MockPersona[] {
  const orgByName = new Map<string, (typeof PERSONA_ORGS)[number]>(
    PERSONA_ORGS.map((o) => [o.name, o]),
  );
  const out: MockPersona[] = decoys.map((d) => {
    const org = orgByName.get(d.persona) ?? PERSONA_ORGS[0];
    const worldSlug = org.domain.replace(/\.example$/, '');
    const hostname = d.host.split('.')[0] ?? 'host';
    return {
      id: personaIdOfDecoy(d.id),
      name: `${worldSlug}-${hostname}`,
      decoyId: d.id,
      host: d.host,
      ip: d.ip,
      organisation: org.name,
      domain: org.domain,
      worldSlug,
      profile: d.profile,
      productKey: d.productKey,
    };
  });
  // Spare personas, in the organisations' order of appearance among the decoys.
  const orgs = [...new Set(decoys.map((d) => d.persona))];
  for (let n = 0; n < SPARE_PERSONAS; n++) {
    const org = orgByName.get(orgs[n % orgs.length] ?? '') ?? PERSONA_ORGS[n % PERSONA_ORGS.length];
    if (!org) continue;
    const worldSlug = org.domain.replace(/\.example$/, '');
    out.push({
      id: labelledId(`${seed}:persona-spare:${n}`, 'prs'),
      name: `${worldSlug}-spare-${n + 1}`,
      decoyId: null,
      host: `vpn-${n + 1}.${org.domain}`,
      ip: null,
      organisation: org.name,
      domain: org.domain,
      worldSlug,
      profile: 'fortinet-fortigate@7.2.4',
      productKey: 'fortigate',
    });
  }
  return out;
}

// --- Profile versions ---------------------------------------------------------------------

/** What the profile registry (`rsh-profile`) knows of a bundle. */
export interface MockBundle {
  bundleSha256: string;
  signature: S.SignatureState;
  gate: S.GateState;
  /** Vuln packs the bundle carries. */
  packs: string[];
}

/**
 * A profile version: its registration for deployment (fleet) beside the registry's record of
 * its bundle (profile studio). Labels after `+` (`+r0`, `+r2`, `+lab1`, `+r3`) are bundle
 * revisions invented for the mock.
 */
export interface MockProfileVersion {
  /** `name@version`. */
  key: string;
  name: string;
  version: string;
  productKey: string;
  /** Registered channel; `null`: in the registry only, not registered for deployment. */
  channel: S.ReleaseChannel | null;
  /** Digest of the registered bundle. */
  bundleSha256: string;
  signedBy: string | null;
  notes: string | null;
  ageDays: number;
  /** `null`: the registry does not know the bundle. */
  registry: MockBundle | null;
}

export const PROFILE_SIGNING_KEY = 'profile-signing-2026';

/** Vuln pack identifiers of a product (one per vulnerability label of the world catalog). */
export function productPacks(product: ProductDef): string[] {
  return product.vulns.map((v) => `pack-${v.id.toLowerCase()}`);
}

function gatePassed(at: number): S.GateState {
  return { status: 'passed', measured_at: new Date(at).toISOString(), reasons: [] };
}

function verified(keyId: string): S.SignatureState {
  return { status: 'verified', key_id: keyId, algorithm: 'ed25519' };
}

function profileVersions(now: number): MockProfileVersion[] {
  const out: MockProfileVersion[] = [];
  PRODUCTS.forEach((product, pi) => {
    const at = product.profile.indexOf('@');
    const name = product.profile.slice(0, at);
    const base = product.profile.slice(at + 1);
    const packs = productPacks(product);
    // The newest pack (the flaw seen most recently) ships in the canary and development bundles.
    const stablePacks = packs.length > 1 ? packs.slice(0, -1) : packs;
    const sha = (v: string) => digestLabel(`bundle:${name}@${v}`);
    const add = (
      version: string,
      channel: S.ReleaseChannel | null,
      registry: MockBundle | null,
      ageDays: number,
      bundle?: string,
    ) =>
      out.push({
        key: `${name}@${version}`,
        name,
        version,
        productKey: product.key,
        channel,
        bundleSha256: bundle ?? registry?.bundleSha256 ?? sha(version),
        signedBy: registry?.signature.key_id ?? null,
        notes:
          channel === 'withdrawn' ? 'Withdrawn after a timing regression (illustrative).' : null,
        ageDays,
        registry,
      });
    if (pi % 3 === 2)
      add(
        `${base}+r0`,
        'withdrawn',
        {
          bundleSha256: sha(`${base}+r0`),
          signature: verified(PROFILE_SIGNING_KEY),
          gate: {
            status: 'failed',
            measured_at: new Date(now - 90 * DAY).toISOString(),
            reasons: ['timing: 0.71 below 0.90'],
          },
          packs: stablePacks,
        },
        120,
      );
    add(
      base,
      'fleet',
      {
        bundleSha256: sha(base),
        signature: verified(PROFILE_SIGNING_KEY),
        gate: gatePassed(now - 40 * DAY),
        packs: stablePacks,
      },
      60,
    );
    const canary = `${base}+r2`;
    const canaryFails = pi % 3 === 1;
    add(
      canary,
      'canary',
      {
        bundleSha256: sha(canary),
        signature: verified(PROFILE_SIGNING_KEY),
        gate: canaryFails
          ? {
              status: 'failed',
              measured_at: new Date(now - 2 * DAY).toISOString(),
              reasons: ['bytes: byte parity 0.91 below 0.98', 'timing: 0.84 below 0.90'],
            }
          : gatePassed(now - 3 * DAY),
        packs,
      },
      9,
    );
    const dev = `${base}+lab1`;
    const devCase = pi % 5;
    if (devCase === 3) {
      // The registry's digest differs from the registered one: never overridable.
      add(
        dev,
        'development',
        {
          bundleSha256: sha(`${dev}-rebuilt`),
          signature: verified(PROFILE_SIGNING_KEY),
          gate: gatePassed(now - DAY),
          packs,
        },
        2,
        sha(dev),
      );
    } else {
      add(
        dev,
        'development',
        {
          bundleSha256: sha(dev),
          signature:
            devCase === 0
              ? { status: 'unverified', key_id: 'lab-key-unknown', algorithm: 'ed25519' }
              : devCase === 2
                ? { status: 'rejected', key_id: PROFILE_SIGNING_KEY, algorithm: 'ed25519' }
                : verified(PROFILE_SIGNING_KEY),
          gate: devCase === 1 ? { status: 'not_measured', reasons: [] } : gatePassed(now - DAY),
          packs,
        },
        2,
      );
    }
    // Registered for deployment, and unknown to the profile registry.
    if (product.key === 'iis') add(`${base}+new`, 'development', null, 1);
    if (pi % 3 === 0)
      add(
        `${base}+r3`,
        null,
        {
          bundleSha256: sha(`${base}+r3`),
          signature: { status: 'absent' },
          gate: { status: 'not_measured', reasons: [] },
          packs,
        },
        1,
      );
  });
  return out;
}

// --- Artifacts ----------------------------------------------------------------------------

/** Illustrative artifacts (files the decoys captured). */
export const ARTIFACT_COUNT = 36;
/** The artifact carrying the hostile fixtures: the file of the hostile HTTP session. */
export const HOSTILE_ARTIFACT_INDEX = 0;

/** SHA-256 label of the illustrative artifact at `index` for a world seed. */
export function artifactDigest(seed: number, index: number): string {
  return digestLabel(`${seed}:artifact:${index}`);
}

/** One captured file: its digest and the sessions that dropped it (newest first). */
export interface MockArtifact {
  index: number;
  sha256: string;
  sessionIds: string[];
}

/** Index of the artifact a session's dropped file is (the hostile file is artifact 0). */
export function artifactIndexOf(sessionId: string, fileName: string): number {
  if (fileName === HOSTILE.bidiFileName) return HOSTILE_ARTIFACT_INDEX;
  return 1 + (hashString(`${sessionId}:${fileName}`) % (ARTIFACT_COUNT - 1));
}

interface SessionLike {
  summary: S.SessionSummary;
  facets: { fileNames: string[] };
  startedMs: number;
  hostile: boolean;
  exposure: S.ExposureClass;
}

function artifacts(seed: number, sessions: readonly SessionLike[]): MockArtifact[] {
  const out: MockArtifact[] = Array.from({ length: ARTIFACT_COUNT }, (_, index) => ({
    index,
    sha256: artifactDigest(seed, index),
    sessionIds: [],
  }));
  for (const s of sessions)
    for (const name of s.facets.fileNames) {
      const a = out[artifactIndexOf(s.summary.id, name)];
      if (a && !a.sessionIds.includes(s.summary.id)) a.sessionIds.push(s.summary.id);
    }
  return out;
}

// --- Alerts and cases ---------------------------------------------------------------------

/** An alert the detection engine raised, on a session or on a honeytoken trip. */
export interface MockAlert {
  id: string;
  rule: string;
  severity: S.Severity;
  title: string;
  raisedMs: number;
  sessionId: string | null;
  /** The token trip it was raised on (`honeytoken-trip` alerts). */
  tripId: string | null;
  decoyId: string | null;
  sourceIp: string | null;
  actorId: string | null;
  /** The case that holds it, if any (the first case naming it). */
  caseId: string | null;
}

/** A case, as other modules see it: its identifier and the alerts it holds. */
export interface MockCase {
  id: string;
  alertIds: string[];
}

export const CASE_COUNT = 28;

interface TripLike {
  id: string;
  at: number;
  decoyId: string;
  sourceIp: string;
  alertId: string | null;
}

function sessionAlerts(
  seed: number,
  now: number,
  sessions: readonly SessionLike[],
  hostileSession: SessionLike | undefined,
  hostOf: (decoyId: string | null | undefined) => string,
): MockAlert[] {
  const plain = sessions.filter((x) => !x.hostile);
  const seeds: { session: SessionLike; rule: string; severity: S.Severity; title: string }[] = [];
  const host = (s: SessionLike) => hostOf(s.summary.decoy_id);
  for (const s of plain.filter((x) => x.exposure === 'internal').slice(0, 6))
    seeds.push({
      session: s,
      rule: 'internal-decoy-interaction',
      severity: 'critical',
      title: `Internal decoy ${host(s)} touched from ${s.summary.source_ip ?? 'an unknown source'}`,
    });
  for (const s of plain
    .filter((x) => x.exposure !== 'internal' && (x.summary.vulns ?? []).length > 0)
    .slice(0, 18))
    seeds.push({
      session: s,
      rule: 'exploit-on-product-we-run',
      severity:
        s.summary.severity === 'critical' || s.summary.severity === 'high' ? 'high' : 'medium',
      title: `${s.summary.vulns?.[0] ?? 'Exploit'} attempt on ${host(s)}`,
    });
  for (const s of plain.filter((x) => x.summary.credential_count > 3).slice(0, 8))
    seeds.push({
      session: s,
      rule: 'credential-attack-real-users',
      severity: 'medium',
      title: `Credential attack (${s.summary.credential_count} attempts) on ${host(s)}`,
    });
  for (const s of plain.filter((x) => x.summary.source_class === 'research_scanner').slice(0, 4))
    seeds.push({
      session: s,
      rule: 'commodity-scanning',
      severity: 'informational',
      title: `Scanning from ${s.summary.source_ip ?? 'a known scanner'}`,
    });
  if (hostileSession)
    seeds.push({
      session: hostileSession,
      rule: 'suspicious-user-agent',
      severity: 'high',
      title: `Suspicious request: ${HOSTILE.markup}`,
    });
  return seeds.map((a, i) => {
    const s = a.session.summary;
    return {
      id: labelledId(`${seed}:alert:${i}`, 'alr'),
      rule: a.rule,
      severity: a.severity,
      title: a.title,
      raisedMs: Math.min(now - MINUTE, a.session.startedMs + MINUTE),
      sessionId: s.id,
      tripId: null,
      decoyId: s.decoy_id ?? null,
      sourceIp: s.source_ip ?? null,
      actorId: s.actor_id ?? null,
      caseId: null,
    };
  });
}

/** Every fourth token trip raised an alert. */
const tripRaisesAlert = (index: number) => index % 4 === 0;

// --- Kill switches and approvals ----------------------------------------------------------

/** A kill switch of the fleet; its target is chosen by the fleet mock. */
export interface MockKillSwitch {
  id: string;
  state: 'engaged' | 'released';
  /** The executed request that released it. */
  releaseApproval: string | null;
}

/** A two-person request other modules name (the approvals mock owns the rest of the request). */
export interface MockApproval {
  id: string;
  kind: S.ApprovalKind;
  objectId: string;
  status: S.ApprovalStatus;
}

// --- All of it ----------------------------------------------------------------------------

export interface SharedRecords {
  personas: readonly MockPersona[];
  profileVersions: readonly MockProfileVersion[];
  artifacts: readonly MockArtifact[];
  alerts: readonly MockAlert[];
  cases: readonly MockCase[];
  killSwitches: readonly MockKillSwitch[];
  approvals: readonly MockApproval[];
}

export interface SharedInputs {
  seed: number;
  now: number;
  decoys: readonly DecoyLike[];
  /** Newest first. */
  sessions: readonly SessionLike[];
  hostileSessionIds: readonly string[];
  /** Newest first; `alertId` is filled in here. */
  tokenTrips: TripLike[];
  hostOf: (decoyId: string | null | undefined) => string;
}

export function buildSharedRecords(input: SharedInputs): SharedRecords {
  const { seed, now } = input;
  const hostile = input.sessions.find((s) => s.summary.id === input.hostileSessionIds[0]);

  const alerts = sessionAlerts(seed, now, input.sessions, hostile, input.hostOf);
  input.tokenTrips.forEach((t, i) => {
    if (!tripRaisesAlert(i)) return;
    const id = labelledId(`${seed}:trip-alert:${t.id}`, 'alr');
    t.alertId = id;
    alerts.push({
      id,
      rule: 'honeytoken-trip',
      severity: 'high',
      title: `Honeytoken tripped on ${input.hostOf(t.decoyId)} from ${t.sourceIp}`,
      raisedMs: Math.min(now - MINUTE, t.at + MINUTE),
      sessionId: null,
      tripId: t.id,
      decoyId: t.decoyId,
      sourceIp: t.sourceIp,
      actorId: null,
      caseId: null,
    });
  });

  // Cases: each holds one alert (spread over the session alerts), the first case naming an
  // alert is the alert's case.
  const sessionAlertCount = alerts.filter((a) => a.sessionId).length;
  const cases: MockCase[] = Array.from({ length: CASE_COUNT }, (_, i) => {
    const alert = alerts[(i * 5) % Math.max(1, sessionAlertCount)];
    return { id: labelledId(`${seed}:case:${i}`, 'cas'), alertIds: alert ? [alert.id] : [] };
  });
  for (const c of cases)
    for (const id of c.alertIds) {
      const a = alerts.find((x) => x.id === id);
      if (a && !a.caseId) a.caseId = c.id;
    }

  const engaged = labelledId(`${seed}:kill-switch:engaged`, 'ksw');
  const released = labelledId(`${seed}:kill-switch:released`, 'ksw');
  const releaseApproval = labelledId(`${seed}:approval:release:${released}`, 'apv');
  const pendingRelease = labelledId(`${seed}:approval:release:${engaged}`, 'apv');

  return {
    personas: personas(seed, input.decoys),
    profileVersions: profileVersions(now),
    artifacts: artifacts(seed, input.sessions),
    alerts,
    cases,
    killSwitches: [
      { id: engaged, state: 'engaged', releaseApproval: null },
      { id: released, state: 'released', releaseApproval },
    ],
    approvals: [
      { id: releaseApproval, kind: 'killswitch.release', objectId: released, status: 'executed' },
      { id: pendingRelease, kind: 'killswitch.release', objectId: engaged, status: 'approved' },
    ],
  };
}
