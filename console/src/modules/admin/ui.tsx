/**
 * Building blocks shared by the Administration pages: the section navigation, facts lists,
 * status badges, a confirmation dialog, "Load more" footers, a settings comparison and the
 * access gate. Candidates for `src/components/` once another module needs them.
 */

import { type ReactNode } from 'react';
import { Link, useLocation } from 'react-router';
import type { OperationId } from '@/api';
import type { ApprovalStatus, BackupState, CredentialState } from '@/api/schemas';
import { useAuth } from '@/auth';
import { Badge, type BadgeTone } from '@/components';
import styles from './admin.module.css';
import { paths } from '@/app/paths';

export { styles };

/** The sections of the module, with the operation that decides whether one can open it. */
export const SECTIONS: readonly {
  id: string;
  label: string;
  path: string;
  operation: OperationId;
  description: string;
}[] = [
  {
    id: 'approvals',
    label: 'Approvals',
    path: paths.approvals(),
    operation: 'listApprovals',
    description: 'Two-person changes: exposure, egress and twin policy, kill-switch release.',
  },
  {
    id: 'changes',
    label: 'Admin changes',
    path: paths.adminChanges,
    operation: 'listAdminChanges',
    description: 'Single sign-on, retention below its floor, audit forwarding: two administrators.',
  },
  {
    id: 'api-keys',
    label: 'API keys',
    path: paths.apiKeys,
    operation: 'listApiKeys',
    description: 'Keys for automation; the token is shown once.',
  },
  {
    id: 'audit',
    label: 'Audit log',
    path: paths.auditLog,
    operation: 'listAuditRecords',
    description: 'Every action, its permission and outcome, chained by hash.',
  },
  {
    id: 'grants',
    label: 'Named grants',
    path: paths.grants,
    operation: 'listGrants',
    description: 'Time-limited, audited access such as clear-text passwords.',
  },
  {
    id: 'integrations',
    label: 'Integrations',
    path: paths.integrations,
    operation: 'listIntegrations',
    description: 'SIEM, SOAR, EDR, firewalls, CTI, chat, e-mail, ticketing; secrets write-only.',
  },
  {
    id: 'retention',
    label: 'Retention',
    path: paths.retention,
    operation: 'getRetention',
    description: 'How long events, captures and credentials are kept.',
  },
  {
    id: 'licences',
    label: 'Licences',
    path: paths.licences,
    operation: 'listLicences',
    description: 'Licence register of the product images decoys run.',
  },
  {
    id: 'backups',
    label: 'Backups',
    path: paths.backups,
    operation: 'listBackups',
    description: 'Backups of the state store, configuration and audit log.',
  },
  {
    id: 'sso',
    label: 'Single sign-on',
    path: paths.sso,
    operation: 'getSsoSettings',
    description: 'Identity provider, groups and their roles (read-only here).',
  },
  {
    id: 'roles',
    label: 'Role matrix',
    path: paths.roleMatrix,
    operation: 'getRoleMatrix',
    description: 'What each role may do, as the server applies it.',
  },
  {
    id: 'maintenance',
    label: 'Maintenance',
    path: paths.maintenance,
    operation: 'listQuarantines',
    description: 'Quarantined events, roll-up rebuild, secrets after a key rotation.',
  },
];

/** Links to the sections; one the caller cannot open is shown with the reason. */
export function AdminNav() {
  const { decideOperation } = useAuth();
  const location = useLocation();
  return (
    <nav aria-label="Administration sections" className={styles.nav}>
      {SECTIONS.map((s) => {
        const d = decideOperation(s.operation);
        const current = location.pathname.startsWith(s.path.split('?')[0] ?? s.path);
        return d.allowed ? (
          <Link
            key={s.id}
            to={s.path}
            className={styles.navLink}
            aria-current={current ? 'page' : undefined}
          >
            {s.label}
          </Link>
        ) : (
          <span key={s.id} className={styles.navDisabled} title={d.reason} aria-disabled="true">
            {s.label}
          </span>
        );
      })}
    </nav>
  );
}

export function Mono({ children }: { children: ReactNode }) {
  return <span className={styles.mono}>{children}</span>;
}

const APPROVAL_TONE: Record<ApprovalStatus, BadgeTone> = {
  pending: 'warning',
  approved: 'info',
  rejected: 'danger',
  cancelled: 'neutral',
  expired: 'neutral',
  executing: 'info',
  executed: 'success',
  failed: 'danger',
};

export const APPROVAL_STATUS_LABEL: Record<ApprovalStatus, string> = {
  pending: 'Pending',
  approved: 'Approved',
  rejected: 'Rejected',
  cancelled: 'Cancelled',
  expired: 'Expired',
  executing: 'Executing',
  executed: 'Executed',
  failed: 'Failed',
};

export function ApprovalStatusBadge({ status }: { status: ApprovalStatus }) {
  return <Badge tone={APPROVAL_TONE[status]}>{APPROVAL_STATUS_LABEL[status]}</Badge>;
}

const CREDENTIAL_TONE: Record<CredentialState, BadgeTone> = {
  active: 'success',
  expired: 'neutral',
  revoked: 'danger',
};

export function CredentialStateBadge({ state }: { state: CredentialState }) {
  return (
    <Badge tone={CREDENTIAL_TONE[state]}>
      {state === 'active' ? 'Active' : state === 'expired' ? 'Expired' : 'Revoked'}
    </Badge>
  );
}

const BACKUP_TONE: Record<BackupState, BadgeTone> = {
  queued: 'info',
  running: 'info',
  succeeded: 'success',
  failed: 'danger',
};

export function BackupStateBadge({ state }: { state: BackupState }) {
  return <Badge tone={BACKUP_TONE[state]}>{state[0]?.toUpperCase() + state.slice(1)}</Badge>;
}

function flatten(value: unknown, prefix = ''): [string, string][] {
  if (value === null || value === undefined) return [[prefix, '—']];
  if (Array.isArray(value))
    return value.length === 0
      ? [[prefix, '(none)']]
      : [
          [
            prefix,
            value.map((v) => (typeof v === 'object' ? JSON.stringify(v) : String(v))).join(', '),
          ],
        ];
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) return [[prefix, '(none)']];
    return entries.flatMap(([k, v]) => flatten(v, prefix ? `${prefix}.${k}` : k));
  }
  return [[prefix, String(value)]];
}

/**
 * Current against requested settings, field by field; changed fields first and marked. Values
 * are rendered as text.
 */
export function SettingsDiff({
  current,
  requested,
  label,
  currentLabel = 'Current value',
}: {
  current: unknown;
  requested: unknown;
  label: string;
  currentLabel?: string;
}) {
  const cur = new Map(current === undefined ? [] : flatten(current));
  const req = new Map(flatten(requested));
  const keys = [...new Set([...req.keys(), ...cur.keys()])];
  const rows = keys.map((k) => ({
    k,
    c: cur.get(k) ?? '—',
    r: req.get(k) ?? '—',
  }));
  rows.sort((a, b) => Number(b.c !== b.r) - Number(a.c !== a.r));
  return (
    <table className={styles.table} aria-label={label}>
      <thead>
        <tr>
          <th scope="col">Field</th>
          <th scope="col">{currentLabel}</th>
          <th scope="col">Requested value</th>
        </tr>
      </thead>
      <tbody>
        {rows.map(({ k, c, r }) => (
          <tr key={k} className={c !== r ? styles.changed : undefined}>
            <th scope="row" className={styles.mono}>
              {k}
              {c !== r && <span className={styles.reason}> (changes)</span>}
            </th>
            <td>{c}</td>
            <td>{r}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
