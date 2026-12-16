/**
 * Groups the ATT&CK technique identifiers the API returns (`ActorDetail.attack`) into the
 * matrix `AttackMatrix` draws. The contract gives technique identifiers and source counts but no
 * tactic or name, so the tactic of each identifier comes from this table of public MITRE ATT&CK
 * Enterprise identifiers (reference data, not a fingerprint). An identifier the table does not
 * know goes to an "Unmapped" column with its identifier as name: nothing is dropped or guessed.
 */

import type { ValueCount } from '@/api/schemas';
import type { AttackMatrixData } from '@/investigation';

/** Enterprise tactics in matrix order. */
const TACTICS: readonly (readonly [string, string])[] = [
  ['TA0043', 'Reconnaissance'],
  ['TA0042', 'Resource Development'],
  ['TA0001', 'Initial Access'],
  ['TA0002', 'Execution'],
  ['TA0003', 'Persistence'],
  ['TA0004', 'Privilege Escalation'],
  ['TA0005', 'Defense Evasion'],
  ['TA0006', 'Credential Access'],
  ['TA0007', 'Discovery'],
  ['TA0008', 'Lateral Movement'],
  ['TA0009', 'Collection'],
  ['TA0011', 'Command and Control'],
  ['TA0010', 'Exfiltration'],
  ['TA0040', 'Impact'],
];

/** Technique → [tactic, name], for the techniques the platform's attribution emits. */
const TECHNIQUES: Readonly<Record<string, readonly [string, string]>> = {
  T1595: ['TA0043', 'Active Scanning'],
  'T1595.002': ['TA0043', 'Vulnerability Scanning'],
  T1190: ['TA0001', 'Exploit Public-Facing Application'],
  T1133: ['TA0001', 'External Remote Services'],
  T1078: ['TA0001', 'Valid Accounts'],
  T1059: ['TA0002', 'Command and Scripting Interpreter'],
  'T1059.001': ['TA0002', 'PowerShell'],
  'T1059.004': ['TA0002', 'Unix Shell'],
  'T1505.003': ['TA0003', 'Web Shell'],
  T1136: ['TA0003', 'Create Account'],
  T1053: ['TA0003', 'Scheduled Task/Job'],
  T1068: ['TA0004', 'Exploitation for Privilege Escalation'],
  T1070: ['TA0005', 'Indicator Removal'],
  T1027: ['TA0005', 'Obfuscated Files or Information'],
  T1110: ['TA0006', 'Brute Force'],
  'T1110.001': ['TA0006', 'Password Guessing'],
  'T1110.003': ['TA0006', 'Password Spraying'],
  'T1110.004': ['TA0006', 'Credential Stuffing'],
  T1552: ['TA0006', 'Unsecured Credentials'],
  T1539: ['TA0006', 'Steal Web Session Cookie'],
  T1082: ['TA0007', 'System Information Discovery'],
  T1083: ['TA0007', 'File and Directory Discovery'],
  T1135: ['TA0007', 'Network Share Discovery'],
  T1046: ['TA0007', 'Network Service Discovery'],
  'T1021.002': ['TA0008', 'SMB/Windows Admin Shares'],
  T1005: ['TA0009', 'Data from Local System'],
  T1105: ['TA0011', 'Ingress Tool Transfer'],
  'T1071.001': ['TA0011', 'Web Protocols'],
  T1041: ['TA0010', 'Exfiltration Over C2 Channel'],
  T1496: ['TA0040', 'Resource Hijacking'],
};

export const UNMAPPED_TACTIC = 'unmapped';

/** The matrix of observed techniques; counts are what the API counted (sources, for actors). */
export function attackMatrixOf(observed: readonly ValueCount[]): AttackMatrixData {
  const byTactic = new Map<string, { id: string; name: string; count: number }[]>();
  for (const t of observed) {
    const known = TECHNIQUES[t.value];
    const tactic = known?.[0] ?? UNMAPPED_TACTIC;
    const list = byTactic.get(tactic) ?? [];
    list.push({ id: t.value, name: known?.[1] ?? t.value, count: t.sources });
    byTactic.set(tactic, list);
  }
  const tactics: AttackMatrixData['tactics'] = TACTICS.map(([id, name]) => ({
    id,
    name,
    techniques: [
      ...Object.entries(TECHNIQUES)
        .filter(([, [tactic]]) => tactic === id)
        .filter(([tech]) => !(byTactic.get(id) ?? []).some((o) => o.id === tech))
        .map(([tech, [, techName]]) => ({ id: tech, name: techName, count: 0 })),
      ...(byTactic.get(id) ?? []),
    ].sort((a, b) => a.id.localeCompare(b.id)),
  }));
  const unmapped = byTactic.get(UNMAPPED_TACTIC);
  if (unmapped?.length)
    tactics.push({ id: UNMAPPED_TACTIC, name: 'Unmapped', techniques: unmapped });
  return { tactics };
}
