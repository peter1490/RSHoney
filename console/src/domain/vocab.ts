/**
 * Shared vocabulary of the console: the closed sets of values that appear across modules
 * (docs/05 §6 severity, docs/03 §9 response source and fidelity, docs/06 §4 stages and classes).
 *
 * When the OpenAPI description arrives, these unions should be replaced by (or checked against)
 * the generated enum types; display metadata stays here.
 */

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Informational',
};

/** Higher is more severe. */
export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

/** Which engine produced a response (docs/03 §2, glossary). */
export const RESPONSE_SOURCES = ['replica', 'twin', 'dressed_twin'] as const;
export type ResponseSource = (typeof RESPONSE_SOURCES)[number];

export const RESPONSE_SOURCE_LABEL: Record<ResponseSource, string> = {
  replica: 'Replica',
  twin: 'Twin',
  dressed_twin: 'Dressed twin',
};

/** How exact a response was (docs/03 §9: exact, real, degraded; §10: synthetic). */
export const FIDELITIES = ['exact', 'real', 'degraded', 'synthetic'] as const;
export type Fidelity = (typeof FIDELITIES)[number];

export const FIDELITY_LABEL: Record<Fidelity, string> = {
  exact: 'Exact',
  real: 'Real',
  degraded: 'Degraded',
  synthetic: 'Synthetic',
};

/** Exploit stage reached (docs/06 §4.3), in increasing order. */
export const EXPLOIT_STAGES = ['check', 'trigger', 'payload', 'execution', 'interactive'] as const;
export type ExploitStage = (typeof EXPLOIT_STAGES)[number];

export const EXPLOIT_STAGE_LABEL: Record<ExploitStage, string> = {
  check: 'Check',
  trigger: 'Trigger',
  payload: 'Payload delivery',
  execution: 'Execution',
  interactive: 'Interactive',
};

export function stageRank(stage: ExploitStage): number {
  return EXPLOIT_STAGES.indexOf(stage);
}

/** Source classes (docs/06 §4.4). */
export const SOURCE_CLASSES = [
  'research_scanner',
  'own_tooling',
  'commodity_bot',
  'exploit_sprayer',
  'hands_on',
  'targeted',
] as const;
export type SourceClass = (typeof SOURCE_CLASSES)[number];

export const SOURCE_CLASS_LABEL: Record<SourceClass, string> = {
  research_scanner: 'Research scanner',
  own_tooling: 'Our own tooling',
  commodity_bot: 'Commodity bot',
  exploit_sprayer: 'Exploit sprayer',
  hands_on: 'Hands-on operator',
  targeted: 'Targeted',
};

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

export type DecoyExposure = 'internet' | 'internal';
export type DecoyStatus = 'healthy' | 'degraded' | 'down' | 'burned';
