/**
 * Field catalogs the credentials mock serves through `getListFields`. They mirror the API's
 * `attempt_fields` (credentials/mod.rs), `pattern_fields` (patterns.rs),
 * `directory_match_fields` (directory.rs), `honey_fields` (honey.rs) and `validity_fields`
 * (validity.rs). The pages read the real catalog from the API at run time.
 */

import type { FieldCatalog, FieldDef } from '@/api/schemas';
import { SEVERITIES } from '@/domain/vocab';

const f = (
  name: string,
  type: FieldDef['type'],
  description: string,
  opts: { sortable?: boolean; exported?: boolean; values?: readonly string[] } = {},
): FieldDef => ({
  name,
  type,
  description,
  sortable: opts.sortable ?? false,
  exported: opts.exported ?? true,
  ...(opts.values ? { values: [...opts.values] } : {}),
});

export const PATTERN_KINDS = [
  'password_spraying',
  'brute_force',
  'credential_stuffing',
  'default_credentials',
  'credential_reuse',
  'shared_wordlist',
] as const;
export const PATTERN_VARIANTS = ['burst', 'low_and_slow', 'distributed'] as const;
export const MATCH_CLASSES = [
  'no_match',
  'plausible',
  'disabled_or_former',
  'real_account',
  'real_executive',
  'real_privileged',
] as const;
export const MATCH_STRENGTHS = [
  'exact',
  'local_part_only',
  'confusable',
  'pattern',
  'format_variant',
] as const;
export const VALIDITY_STATUSES = [
  'pending',
  'rejected',
  'expired',
  'executing',
  'executed',
  'refused',
  'failed',
] as const;
export const VALIDITY_OUTCOMES = ['valid', 'not_valid'] as const;

export const ATTEMPT_CATALOG: FieldCatalog = {
  operation_id: 'listCredentialAttempts',
  default_sort: '-at',
  time_field: 'at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('at', 'date', 'Time of the attempt.', { sortable: true }),
    f('session', 'keyword', 'Session.'),
    f('decoy', 'keyword', 'Decoy.'),
    f('source.ip', 'ip', 'Source address.', { sortable: true }),
    f('service', 'keyword', 'Engine protocol.', { sortable: true }),
    f('mechanism', 'keyword', 'Mechanism.'),
    f('username', 'keyword', 'User name attempted.', { sortable: true }),
    f('domain', 'keyword', 'Domain attempted.'),
    f('secret_kind', 'keyword', 'Form of the secret.'),
    f('secret_hash', 'keyword', 'Keyed hash of the secret.'),
    f('result', 'keyword', 'Verdict.'),
    f('honey_account', 'boolean', 'Planted honey account.'),
  ],
};

export const PATTERN_CATALOG: FieldCatalog = {
  operation_id: 'listCredentialPatterns',
  default_sort: '-detected_at',
  time_field: 'detected_at',
  fields: [
    f('id', 'keyword', 'Finding identifier.'),
    f('kind', 'keyword', 'Kind.', { sortable: true, values: PATTERN_KINDS }),
    f('variant', 'keyword', 'Variant.', { values: PATTERN_VARIANTS }),
    f('severity', 'keyword', 'Severity hint.', { sortable: true, values: SEVERITIES }),
    f('detected_at', 'date', 'Detection time.', { sortable: true }),
    f('source.ip', 'ip', 'Source involved.'),
    f('username', 'keyword', 'User name attempted.'),
    f('secret_hash', 'keyword', 'Keyed hash of a secret.'),
    f('decoy', 'keyword', 'Decoy.'),
    f('product', 'keyword', 'Product.'),
    f('service', 'keyword', 'Engine protocol.'),
    f('attempts', 'number', 'Attempts counted.', { sortable: true }),
    f('distinct_users', 'number', 'Distinct user names.', { sortable: true }),
    f('distinct_secrets', 'number', 'Distinct secrets.', { sortable: true }),
    f('real_accounts_targeted', 'boolean', 'Real directory accounts were targeted.'),
    f('privileged_targeted', 'boolean', 'Privileged or executive accounts were targeted.'),
  ],
};

export const DIRECTORY_CATALOG: FieldCatalog = {
  operation_id: 'listDirectoryMatches',
  default_sort: '-last_seen',
  time_field: 'last_seen',
  fields: [
    f('id', 'keyword', 'Row identifier.'),
    f('username', 'keyword', 'User name.', { sortable: true }),
    f('domain', 'keyword', 'Domain attempted.'),
    f('class', 'keyword', 'Class.', { sortable: true, values: MATCH_CLASSES }),
    f('strength', 'keyword', 'Strength.', { values: MATCH_STRENGTHS }),
    f('account', 'keyword', 'Matched account.'),
    f('privileged', 'boolean', 'Privileged account.'),
    f('executive', 'boolean', 'Executive account.'),
    f('service_account', 'boolean', 'Service account.'),
    f('disabled', 'boolean', 'Disabled account.'),
    f('former', 'boolean', 'Former employee.'),
    f('attempts', 'number', 'Attempts.', { sortable: true }),
    f('accepted', 'number', 'Attempts accepted by the decoy.', { sortable: true }),
    f('first_seen', 'date', 'First attempt.', { sortable: true }),
    f('last_seen', 'date', 'Last attempt.', { sortable: true }),
    f('source.ip', 'ip', 'Source.'),
    f('decoy', 'keyword', 'Decoy.'),
    f('service', 'keyword', 'Engine protocol.'),
  ],
};

export const HONEY_CATALOG: FieldCatalog = {
  operation_id: 'listHoneyCredentials',
  default_sort: '-planted_on',
  time_field: 'planted_on',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('username', 'keyword', 'User name.', { sortable: true }),
    f('domain', 'keyword', 'Domain.'),
    f('planted_at', 'text', 'Where it was planted.'),
    f('planted_on', 'date', 'When it was planted.', { sortable: true }),
    f('decoy', 'keyword', 'Decoy it was planted on.'),
    f('campaign', 'keyword', 'Campaign.'),
    f('honeytoken', 'keyword', 'Honeytoken.'),
    f('uses', 'number', 'Full uses.', { sortable: true }),
    f('partial_uses', 'number', 'Partial uses.', { sortable: true }),
    f('last_used_at', 'date', 'Last use.', { sortable: true }),
    f('used_from', 'ip', 'Source of a use.'),
    f('used_on', 'keyword', 'Where it was used.'),
  ],
};

export const VALIDITY_CATALOG: FieldCatalog = {
  operation_id: 'listValidityChecks',
  default_sort: '-requested_at',
  time_field: 'requested_at',
  fields: [
    f('id', 'keyword', 'Identifier.'),
    f('attempt', 'keyword', 'Attempt.'),
    f('username', 'keyword', 'User name.'),
    f('status', 'keyword', 'Stored state.', { sortable: true, values: VALIDITY_STATUSES }),
    f('requested_by', 'keyword', 'Requester.'),
    f('decided_by', 'keyword', 'Second person.'),
    f('requested_at', 'date', 'Request time.', { sortable: true }),
    f('expires_at', 'date', 'Expiry.', { sortable: true }),
    f('outcome', 'keyword', 'Result.', { values: VALIDITY_OUTCOMES }),
  ],
};
