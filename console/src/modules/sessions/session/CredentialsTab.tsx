import { Eye } from 'lucide-react';
import type { CredentialAttempt, DirectoryMatch, SessionDetail } from '@/api/types';
import { paths } from '@/app/paths';
import { usePermission } from '@/auth';
import { Badge, Button, EmptyState, useToast, type BadgeTone } from '@/components';
import { DataTable, type ColumnDef } from '@/investigation';
import { formatTimestamp, truncateMiddle } from '@/lib/format';
import { Link } from 'react-router';
import styles from './session.module.css';

const MATCH_TONE: Record<DirectoryMatch, BadgeTone> = {
  none: 'neutral',
  user: 'warning',
  privileged: 'danger',
  executive: 'danger',
};
const MATCH_LABEL: Record<DirectoryMatch, string> = {
  none: 'no match',
  user: 'real user',
  privileged: 'privileged account',
  executive: 'executive',
};

const COLUMNS: readonly ColumnDef<CredentialAttempt>[] = [
  {
    id: 'time',
    header: 'Time (UTC)',
    value: (c) => c.timestamp,
    cell: (c) => <span className="num">{formatTimestamp(c.timestamp, true)}</span>,
    width: 190,
  },
  {
    id: 'user',
    header: 'User name',
    value: (c) => c.username,
    cell: (c) => <span className="mono">{c.username}</span>,
    width: 200,
  },
  {
    id: 'match',
    header: 'Directory',
    value: (c) => c.directoryMatch,
    cell: (c) => <Badge tone={MATCH_TONE[c.directoryMatch]}>{MATCH_LABEL[c.directoryMatch]}</Badge>,
    width: 160,
  },
  {
    id: 'secret',
    header: 'Secret (keyed hash)',
    value: (c) => c.secretHash,
    cell: (c) => (
      <span className="mono" title={c.secretHash}>
        {truncateMiddle(c.secretHash, 28)}
      </span>
    ),
    width: 260,
  },
  { id: 'method', header: 'Method', value: (c) => c.method, width: 140 },
  {
    id: 'result',
    header: 'Result',
    value: (c) => c.result,
    cell: (c) => <Badge tone={c.result === 'accepted' ? 'danger' : 'neutral'}>{c.result}</Badge>,
    width: 100,
  },
  {
    id: 'token',
    header: 'Honeytoken',
    value: (c) => c.honeytokenId,
    cell: (c) => (c.honeytokenId ? <Link to={paths.honeytokens}>{c.honeytokenId}</Link> : '—'),
    width: 140,
  },
];

/**
 * Credential attempts of the session. Secrets are keyed hashes (docs/05 §2.6); clear text needs a
 * named grant and every reveal is audited, so the reveal control is gated on that grant.
 */
export function CredentialsTab({ detail }: { detail: SessionDetail }) {
  const reveal = usePermission('view_clear_passwords');
  const toast = useToast();
  const matches = detail.credentials.filter((c) => c.directoryMatch !== 'none').length;
  if (detail.credentials.length === 0)
    return <EmptyState title="No credential attempt in this session" />;
  return (
    <div className={styles.panel}>
      {matches > 0 && (
        <div className={`${styles.banner} ${styles.bannerDanger}`} role="note">
          {matches} {matches === 1 ? 'attempt uses' : 'attempts use'} a real directory account name.
        </div>
      )}
      <DataTable
        label="Credential attempts"
        rows={detail.credentials}
        columns={COLUMNS}
        rowKey={(c) => c.id}
        stateKey="cr"
        defaultSort={{ id: 'time', desc: false }}
        height={360}
        exportName={`${detail.session.id}-credentials`}
        rowTone={(c) =>
          c.directoryMatch === 'privileged' || c.directoryMatch === 'executive'
            ? 'danger'
            : c.directoryMatch === 'user'
              ? 'warning'
              : null
        }
        toolbar={
          <Button
            size="sm"
            icon={<Eye size={14} aria-hidden="true" />}
            disabled={!reveal.allowed}
            title={reveal.allowed ? reveal.reason : reveal.reason}
            onClick={() =>
              toast.show({
                title: 'Clear-text reveal requested',
                description: 'This access is audited. Mock data holds no clear-text secrets.',
                tone: 'info',
              })
            }
          >
            Reveal clear text
          </Button>
        }
      />
    </div>
  );
}
