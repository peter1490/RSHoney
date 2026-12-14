/** Searchable fields of the sessions dataset in the mock: catalog served to the query bar, plus accessors. */

import {
  EXPLOIT_STAGES,
  FIDELITIES,
  RESPONSE_SOURCES,
  SEVERITIES,
  SEVERITY_RANK,
  SOURCE_CLASSES,
} from '@/domain/vocab';
import type { FieldAccessor, QuerySchema } from '@/lib/query';
import type { SearchField, SessionSummary } from '../types';
import { ALL_VULNS, PRODUCTS } from './catalog';

interface Entry {
  field: SearchField;
  get: FieldAccessor<SessionSummary>['get'];
  /** Sort key, when sortable. */
  sort?: (s: SessionSummary) => number | string;
}

const fidelities = (s: SessionSummary): string[] => {
  const out = ['exact'];
  if (s.responseSources.includes('twin') || s.responseSources.includes('dressed_twin'))
    out.push('real');
  if (s.degradedCount > 0) out.push('degraded');
  if (s.syntheticCount > 0) out.push('synthetic');
  return out;
};

const ENTRIES: Entry[] = [
  {
    field: {
      name: '@timestamp',
      type: 'date',
      description: 'Session start (UTC)',
      sortable: true,
      example: '2026-12-14T00:00:00Z',
    },
    get: (s) => s.startedAt,
    sort: (s) => s.startedAt,
  },
  {
    field: { name: 'rshoney.session.id', type: 'keyword', description: 'Session identifier' },
    get: (s) => s.id,
  },
  {
    field: {
      name: 'rshoney.severity',
      type: 'keyword',
      description: 'Severity (docs/05 §6)',
      values: SEVERITIES,
      sortable: true,
    },
    get: (s) => s.severity,
    sort: (s) => SEVERITY_RANK[s.severity],
  },
  {
    field: {
      name: 'source.ip',
      type: 'ip',
      description: 'Source address; accepts CIDR and wildcards',
      sortable: true,
      example: '203.0.113.0/24',
    },
    get: (s) => s.source.ip,
    sort: (s) => s.source.ip,
  },
  {
    field: { name: 'source.port', type: 'number', description: 'Source port' },
    get: (s) => s.source.port,
  },
  {
    field: {
      name: 'source.as.number',
      type: 'number',
      description: 'Source autonomous system number',
    },
    get: (s) => s.source.asn,
  },
  {
    field: {
      name: 'source.as.organization.name',
      type: 'keyword',
      description: 'Source AS organisation',
    },
    get: (s) => s.source.asOrg,
  },
  {
    field: {
      name: 'source.geo.country_iso_code',
      type: 'keyword',
      description: 'Source country (ISO 3166)',
    },
    get: (s) => s.source.country,
    sort: (s) => s.source.country,
  },
  {
    field: {
      name: 'source.domain',
      type: 'keyword',
      description: 'Reverse DNS or inventory host name',
    },
    get: (s) => s.source.hostname,
  },
  {
    field: { name: 'destination.ip', type: 'ip', description: 'Decoy address' },
    get: (s) => s.destination.ip,
  },
  {
    field: { name: 'destination.port', type: 'number', description: 'Decoy port', sortable: true },
    get: (s) => s.destination.port,
    sort: (s) => s.destination.port,
  },
  {
    field: {
      name: 'network.protocol',
      type: 'keyword',
      description: 'Application protocol',
      values: ['http', 'ssh', 'smb'],
      sortable: true,
    },
    get: (s) => s.protocol,
    sort: (s) => s.protocol,
  },
  {
    field: { name: 'rshoney.decoy.id', type: 'keyword', description: 'Decoy identifier' },
    get: (s) => s.decoy.id,
  },
  {
    field: {
      name: 'rshoney.decoy.persona',
      type: 'keyword',
      description: 'Decoy persona',
      sortable: true,
    },
    get: (s) => s.decoy.persona,
    sort: (s) => s.decoy.persona,
  },
  {
    field: {
      name: 'rshoney.decoy.profile',
      type: 'keyword',
      description: 'Profile (vendor-product@build)',
      values: PRODUCTS.map((p) => p.profile),
    },
    get: (s) => s.decoy.profile,
  },
  {
    field: {
      name: 'rshoney.decoy.product',
      type: 'keyword',
      description: 'Product name',
      values: PRODUCTS.map((p) => p.product),
      sortable: true,
    },
    get: (s) => s.decoy.product,
    sort: (s) => s.decoy.product,
  },
  {
    field: {
      name: 'rshoney.decoy.exposure',
      type: 'keyword',
      description: 'Internet-facing or internal decoy',
      values: ['internet', 'internal'],
    },
    get: (s) => s.decoy.exposure,
  },
  {
    field: {
      name: 'rshoney.actor.id',
      type: 'keyword',
      description: 'Attributed actor identifier',
    },
    get: (s) => s.actor?.id ?? null,
  },
  {
    field: {
      name: 'rshoney.actor.name',
      type: 'keyword',
      description: 'Attributed actor name',
      sortable: true,
    },
    get: (s) => s.actor?.name ?? null,
    sort: (s) => s.actor?.name ?? '',
  },
  {
    field: {
      name: 'rshoney.actor.confidence',
      type: 'number',
      description: 'Attribution confidence, 0–1',
    },
    get: (s) => s.actor?.confidence ?? null,
  },
  {
    field: {
      name: 'rshoney.source_class',
      type: 'keyword',
      description: 'Source class (docs/06 §4.4)',
      values: SOURCE_CLASSES,
      sortable: true,
    },
    get: (s) => s.sourceClass,
    sort: (s) => s.sourceClass,
  },
  {
    field: {
      name: 'rshoney.attribution.vuln',
      type: 'keyword',
      description: 'Vulnerability identifier',
      values: ALL_VULNS.map((v) => v.id),
    },
    get: (s) => s.vulns,
  },
  {
    field: {
      name: 'rshoney.attribution.stage',
      type: 'keyword',
      description: 'Furthest exploit stage',
      values: EXPLOIT_STAGES,
      sortable: true,
    },
    get: (s) => s.stage,
    sort: (s) => (s.stage ? EXPLOIT_STAGES.indexOf(s.stage) : -1),
  },
  {
    field: {
      name: 'rshoney.attribution.technique',
      type: 'keyword',
      description: 'ATT&CK technique',
      example: 'T1190',
    },
    get: (s) => s.techniques,
  },
  {
    field: { name: 'rshoney.attribution.tool', type: 'keyword', description: 'Identified tool' },
    get: (s) => s.tool,
  },
  {
    field: {
      name: 'rshoney.response.source',
      type: 'keyword',
      description: 'Which engine answered',
      values: RESPONSE_SOURCES,
    },
    get: (s) => s.responseSources,
  },
  {
    field: {
      name: 'rshoney.response.fidelity',
      type: 'keyword',
      description: 'Response fidelity',
      values: FIDELITIES,
    },
    get: fidelities,
  },
  {
    field: {
      name: 'rshoney.novelty',
      type: 'number',
      description: 'Highest novelty score, 0–1',
      sortable: true,
    },
    get: (s) => s.novelty,
    sort: (s) => s.novelty,
  },
  {
    field: {
      name: 'rshoney.transactions',
      type: 'number',
      description: 'Number of transactions',
      sortable: true,
    },
    get: (s) => s.transactionCount,
    sort: (s) => s.transactionCount,
  },
  {
    field: {
      name: 'rshoney.credentials',
      type: 'number',
      description: 'Credential attempts',
      sortable: true,
    },
    get: (s) => s.credentialCount,
    sort: (s) => s.credentialCount,
  },
  {
    field: {
      name: 'rshoney.artifacts',
      type: 'number',
      description: 'Files dropped or fetched',
      sortable: true,
    },
    get: (s) => s.artifactCount,
    sort: (s) => s.artifactCount,
  },
  {
    field: {
      name: 'rshoney.session.duration_ms',
      type: 'number',
      description: 'Session duration in milliseconds',
      sortable: true,
    },
    get: (s) => s.durationMs,
    sort: (s) => s.durationMs,
  },
  {
    field: {
      name: 'rshoney.interactive',
      type: 'boolean',
      description: 'Has an interactive stream',
    },
    get: (s) => s.interactive,
  },
  {
    field: { name: 'tls.client.ja3', type: 'keyword', description: 'JA3 client fingerprint' },
    get: (s) => s.fingerprints.ja3,
  },
  {
    field: { name: 'tls.client.ja4', type: 'keyword', description: 'JA4 client fingerprint' },
    get: (s) => s.fingerprints.ja4,
  },
  {
    field: { name: 'ssh.client.hassh', type: 'keyword', description: 'HASSH client fingerprint' },
    get: (s) => s.fingerprints.hassh,
  },
  {
    field: {
      name: 'user_agent.original',
      type: 'text',
      description: 'HTTP user agent or SSH client version',
    },
    get: (s) => s.fingerprints.userAgent,
  },
  {
    field: {
      name: 'url.path',
      type: 'keyword',
      description: 'Request path; wildcards allowed',
      example: '/remote/*',
    },
    get: (s) => s.paths,
  },
  {
    field: { name: 'user.name', type: 'keyword', description: 'Attempted user name' },
    get: (s) => s.usernames,
  },
  {
    field: {
      name: 'tags',
      type: 'keyword',
      description: 'Pipeline tags',
      values: [
        'research-scanner',
        'own-tooling',
        'novel-candidate',
        'internal',
        'directory-match',
        'honeytoken-used',
        'honeytoken-taken',
        'degraded',
      ],
    },
    get: (s) => s.tags,
  },
];

export const SESSION_FIELDS: SearchField[] = ENTRIES.map((e) => e.field);

export const SESSION_SCHEMA: QuerySchema<SessionSummary> = {
  fields: Object.fromEntries(
    ENTRIES.map((e) => [e.field.name, { type: e.field.type, get: e.get }]),
  ),
  freeText: (s) => [
    s.id,
    s.source.ip,
    s.decoy.persona,
    s.decoy.product,
    s.actor?.name ?? '',
    ...s.vulns,
    ...s.paths,
    ...s.usernames,
    s.fingerprints.userAgent ?? '',
  ],
};

export const SESSION_SORT: Record<string, (s: SessionSummary) => number | string> =
  Object.fromEntries(
    ENTRIES.filter((e) => e.sort).map((e) => [
      e.field.name,
      e.sort as (s: SessionSummary) => number | string,
    ]),
  );
