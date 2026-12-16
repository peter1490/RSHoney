/**
 * Building blocks shared by the Administration pages: the section navigation, facts lists,
 * status badges, a confirmation dialog, "Load more" footers, a settings comparison and the
 * access gate. Candidates for `src/components/` once another module needs them.
 */

import { useState, type ReactNode } from 'react';
import { Link, useLocation } from 'react-router';
import type { OperationId } from '@/api';
import type { ApprovalStatus, BackupState, CredentialState, Permission } from '@/api/schemas';
import { useAuth } from '@/auth';
import { Badge, Button, Dialog, EmptyState, Field, Textarea, type BadgeTone } from '@/components';
import { formatInt, formatRelative, formatTimestamp } from '@/lib/format';
import { adminPaths } from './paths';
import styles from './admin.module.css';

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
    path: adminPaths.approvals(),
    operation: 'listApprovals',
    description: 'Two-person changes: exposure, egress and twin policy, kill-switch release.',
  },
  {
    id: 'changes',
    label: 'Admin changes',
    path: adminPaths.changes,
    operation: 'listAdminChanges',
    description: 'Single sign-on, retention below its floor, audit forwarding: two administrators.',
  },
  {
    id: 'api-keys',
    label: 'API keys',
    path: adminPaths.apiKeys,
    operation: 'listApiKeys',
    description: 'Keys for automation; the token is shown once.',
  },
  {
    id: 'audit',
    label: 'Audit log',
    path: adminPaths.audit,
    operation: 'listAuditRecords',
    description: 'Every action, its permission and outcome, chained by hash.',
  },
  {
    id: 'grants',
    label: 'Named grants',
    path: adminPaths.grants,
    operation: 'listGrants',
    description: 'Time-limited, audited access such as clear-text passwords.',
  },
  {
    id: 'integrations',
    label: 'Integrations',
    path: adminPaths.integrations,
    operation: 'listIntegrations',
    description: 'SIEM, SOAR, EDR, firewalls, CTI, chat, e-mail, ticketing; secrets write-only.',
  },
  {
    id: 'retention',
    label: 'Retention',
    path: adminPaths.retention,
    operation: 'getRetention',
    description: 'How long events, captures and credentials are kept.',
  },
  {
    id: 'licences',
    label: 'Licences',
    path: adminPaths.licences,
    operation: 'listLicences',
    description: 'Licence register of the product images decoys run.',
  },
  {
    id: 'backups',
    label: 'Backups',
    path: adminPaths.backups,
    operation: 'listBackups',
    description: 'Backups of the state store, configuration and audit log.',
  },
  {
    id: 'sso',
    label: 'Single sign-on',
    path: adminPaths.sso,
    operation: 'getSsoSettings',
    description: 'Identity provider, groups and their roles (read-only here).',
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

/**
 * Renders `children` when the caller may call `operation`; otherwise says which permission is
 * missing (the API would refuse it: the console avoids the dead end).
 */
export function Gate({ operation, children }: { operation: OperationId; children: ReactNode }) {
  const d = useAuth().decideOperation(operation);
  if (!d.allowed)
    return <EmptyState title="Not available with your roles" description={d.reason} />;
  return <>{children}</>;
}

/** A definition list of facts. Values are rendered as text. */
export function Facts({ items }: { items: readonly (readonly [string, ReactNode])[] }) {
  return (
    <dl className={styles.facts}>
      {items.map(([k, v]) => (
        <div key={k} style={{ display: 'contents' }}>
          <dt>{k}</dt>
          <dd>{v ?? '—'}</dd>
        </div>
      ))}
    </dl>
  );
}

/** A timestamp in UTC with its distance from now. */
export function When({ at, now }: { at: string | null | undefined; now: number }) {
  if (!at) return <>—</>;
  return (
    <time dateTime={at} title={formatRelative(at, now)}>
      {formatTimestamp(at)} <span className={styles.muted}>({formatRelative(at, now)})</span>
    </time>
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

/** "Load more" under a cursor-paged list, with the count loaded and the API's total. */
export function LoadMore({
  loaded,
  total,
  hasNextPage,
  isFetchingNextPage,
  onMore,
}: {
  loaded: number;
  total: number | null;
  hasNextPage: boolean;
  isFetchingNextPage: boolean;
  onMore: () => void;
}) {
  return (
    <div className={styles.row}>
      <span className={styles.muted}>
        {formatInt(loaded)} loaded{total !== null ? ` of ${formatInt(total)}` : ''}
      </span>
      {hasNextPage && (
        <Button size="sm" onClick={onMore} loading={isFetchingNextPage}>
          Load more
        </Button>
      )}
    </div>
  );
}

/**
 * Confirmation of a destructive or outward-facing change. With `reasonLabel`, a reason of at
 * least `minReason` characters is asked for and passed to `onConfirm`.
 */
export function ConfirmDialog({
  title,
  description,
  confirmLabel,
  onConfirm,
  onClose,
  reasonLabel,
  minReason = 1,
  danger = true,
  busy,
  children,
}: {
  title: string;
  description?: ReactNode;
  confirmLabel: string;
  onConfirm: (reason: string) => void;
  onClose: () => void;
  reasonLabel?: string;
  minReason?: number;
  danger?: boolean;
  busy?: boolean;
  children?: ReactNode;
}) {
  const [reason, setReason] = useState('');
  const ok = !reasonLabel || reason.trim().length >= minReason;
  const submit = () => {
    if (ok && !busy) onConfirm(reason.trim());
  };
  return (
    <Dialog
      open
      onClose={onClose}
      title={title}
      description={description}
      size="sm"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant={danger ? 'danger' : 'primary'}
            disabled={!ok}
            loading={busy}
            onClick={submit}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      {children}
      {reasonLabel && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <Field label={reasonLabel}>
            <Textarea
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              rows={3}
              maxLength={1000}
              required
            />
          </Field>
        </form>
      )}
    </Dialog>
  );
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

/** Field errors of a refused change, as a list (they are rendered as text). */
export function FieldErrors({
  errors,
  label = 'Problems',
}: {
  errors: readonly { field: string; message: string }[];
  label?: string;
}) {
  if (errors.length === 0) return null;
  return (
    <ul className={styles.errors} role="alert" aria-label={label}>
      {errors.map((e, i) => (
        <li key={i}>
          <span className={styles.mono}>{e.field}</span>: {e.message}
        </li>
      ))}
    </ul>
  );
}

/** Permission label of a two-person approval kind (`ApprovalKind::permission`). */
export const KIND_PERMISSION: Readonly<Record<string, Permission>> = {
  'decoy.exposure': 'decoys.expose',
  'killswitch.release': 'decoys.expose',
  'decoy.egress_policy': 'policy.change',
  'decoy.twin_policy': 'policy.change',
  'credentials.validity_check': 'credentials.cleartext',
  'artifact.sharing': 'evidence.download',
  'profile.gate_override': 'deception.manage',
  'feed.external_publication': 'feeds.publish',
  'intel.disclosure': 'intel.write',
  'admin.sso_change': 'admin.manage',
  'admin.retention_below_floor': 'admin.manage',
  'admin.audit_forwarding_off': 'admin.manage',
};

export const KIND_LABEL: Readonly<Record<string, string>> = {
  'decoy.exposure': 'Expose a decoy to the internet',
  'killswitch.release': 'Release a kill switch',
  'decoy.egress_policy': 'Change a decoy’s egress policy',
  'decoy.twin_policy': 'Change a decoy’s twin qualification policy',
  'credentials.validity_check': 'Check credentials against the directory',
  'artifact.sharing': 'Share an artifact with a partner',
  'profile.gate_override': 'Override a profile’s fidelity gate',
  'feed.external_publication': 'Publish to an external feed',
  'intel.disclosure': 'Disclose to a third party',
  'admin.sso_change': 'Change single sign-on',
  'admin.retention_below_floor': 'Retention below its floor',
  'admin.audit_forwarding_off': 'Stop forwarding the audit log',
};

export function kindLabel(kind: string): string {
  return KIND_LABEL[kind] ?? kind;
}
