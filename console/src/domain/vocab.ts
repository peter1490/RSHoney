/**
 * Shared vocabulary of the console: the closed sets of values that appear across modules, with
 * their display labels. The value sets are the contract's enumerations (generated from
 * `schemas/openapi.json`); the `satisfies` clauses below fail type checking when the contract adds,
 * renames or drops a value, so the labels cannot drift from the API.
 */

import type * as S from '@/api/schemas';

/** Every value of a string union, in display order; type checking proves the list is complete. */
function values<T extends string>() {
  return <const L extends readonly T[]>(
    list: L & ([T] extends [L[number]] ? unknown : 'missing values'),
  ): L => list;
}

export type Severity = S.Severity;
/** Most severe first. */
export const SEVERITIES = values<Severity>()([
  'critical',
  'high',
  'medium',
  'low',
  'informational',
] as const);

export const SEVERITY_LABEL = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  informational: 'Informational',
} as const satisfies Record<Severity, string>;

/** Higher is more severe. */
export const SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  informational: 0,
} as const satisfies Record<Severity, number>;

/** Which engine produced a response (docs/03 §2, glossary). */
export type ResponseSource = S.ResponseSource;
export const RESPONSE_SOURCES = values<ResponseSource>()([
  'replica',
  'twin',
  'dressed_twin',
  'degraded',
  'synthetic',
] as const);

export const RESPONSE_SOURCE_LABEL = {
  replica: 'Replica',
  twin: 'Twin',
  dressed_twin: 'Dressed twin',
  degraded: 'Degraded rule',
  synthetic: 'Synthetic',
} as const satisfies Record<ResponseSource, string>;

/** How exact a response was (docs/03 §9: exact, real, degraded; §10: synthetic). */
export type Fidelity = S.Fidelity;
export const FIDELITIES = values<Fidelity>()(['exact', 'real', 'degraded', 'synthetic'] as const);

export const FIDELITY_LABEL = {
  exact: 'Exact',
  real: 'Real',
  degraded: 'Degraded',
  synthetic: 'Synthetic',
} as const satisfies Record<Fidelity, string>;

/** Attack stage reached (docs/06 §4.3), in increasing order. */
export type ExploitStage = S.AttackStage;
export const EXPLOIT_STAGES = values<ExploitStage>()([
  'check',
  'trigger',
  'payload_delivery',
  'execution',
  'interactive',
] as const);

export const EXPLOIT_STAGE_LABEL = {
  check: 'Check',
  trigger: 'Trigger',
  payload_delivery: 'Payload delivery',
  execution: 'Execution',
  interactive: 'Interactive',
} as const satisfies Record<ExploitStage, string>;

export function stageRank(stage: ExploitStage): number {
  return EXPLOIT_STAGES.indexOf(stage);
}

/** Source classes (docs/06 §4.4). */
export type SourceClass = S.SourceClass;
export const SOURCE_CLASSES = values<SourceClass>()([
  'research_scanner',
  'own_tooling',
  'commodity_bot',
  'exploit_sprayer',
  'hands_on_operator',
  'targeted',
] as const);

export const SOURCE_CLASS_LABEL = {
  research_scanner: 'Research scanner',
  own_tooling: 'Our own tooling',
  commodity_bot: 'Commodity bot',
  exploit_sprayer: 'Exploit sprayer',
  hands_on_operator: 'Hands-on operator',
  targeted: 'Targeted',
} as const satisfies Record<SourceClass, string>;

/** Where a decoy is reachable from (docs/04). */
export type ExposureClass = S.ExposureClass;
export const EXPOSURE_CLASS_LABEL = {
  lab: 'Lab',
  internal: 'Internal',
  external_unattributed: 'Internet (unattributed)',
  external_branded: 'Internet (branded)',
} as const satisfies Record<ExposureClass, string>;

/** Entity kinds that can be linked to from anywhere in the console. */
export const ENTITY_KINDS = ['decoy', 'actor', 'session', 'artifact', 'vulnerability'] as const;
export type EntityKind = (typeof ENTITY_KINDS)[number];

export const ENTITY_KIND_LABEL: Record<EntityKind, string> = {
  decoy: 'Decoy',
  actor: 'Actor',
  session: 'Session',
  artifact: 'Artifact',
  vulnerability: 'Vulnerability',
};

/** Whether a string is one of the values of a vocabulary list (narrowing API strings). */
export function isOneOf<T extends string>(list: readonly T[], value: unknown): value is T {
  return typeof value === 'string' && (list as readonly string[]).includes(value);
}
