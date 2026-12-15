import { Link } from 'react-router';
import type { SecretField } from '@/api/schemas';
import { paths } from '@/app/paths';
import { Badge, EmptyState } from '@/components';
import { DataTable, type ColumnDef } from '@/investigation';
import { formatTimestamp, truncateMiddle } from '@/lib/format';
import type { TxView } from './model';
import styles from './session.module.css';

type CredentialRow = TxView & { credential: NonNullable<TxView['credential']> };

/** What the session view says about a secret. It never shows a value, even a clear one. */
function secretState(secret: SecretField | null | undefined): string {
  if (!secret) return '—';
  if (!('state' in secret)) return 'sealed';
  return secret.state === 'redacted' ? 'redacted' : 'held in clear (reveal in Credentials)';
}

const COLUMNS: readonly ColumnDef<CredentialRow>[] = [
  {
    id: 'time',
    header: 'Time (UTC)',
    value: (c) => c.at,
    cell: (c) => <span className="num">{formatTimestamp(c.at, true)}</span>,
    width: 190,
  },
  {
    id: 'principal',
    header: 'User name',
    value: (c) => c.credential.principal ?? '',
    cell: (c) => <span className="mono">{c.credential.principal ?? '—'}</span>,
    width: 200,
  },
  {
    id: 'service',
    header: 'Service',
    value: (c) => c.credential.service ?? '',
    width: 120,
  },
  {
    id: 'mechanism',
    header: 'Mechanism',
    value: (c) => c.credential.mechanism ?? '',
    width: 140,
  },
  {
    id: 'honey',
    header: 'Honey account',
    value: (c) => (c.credential.honey_account ? 'yes' : 'no'),
    cell: (c) =>
      c.credential.honey_account ? <Badge tone="danger">honey account</Badge> : <span>—</span>,
    width: 140,
  },
  {
    id: 'secret',
    header: 'Secret (keyed hash)',
    value: (c) => c.credential.secret_hash ?? '',
    cell: (c) =>
      c.credential.secret_hash ? (
        <span className="mono" title={c.credential.secret_hash}>
          {truncateMiddle(c.credential.secret_hash, 28)}
        </span>
      ) : (
        <span>{secretState(c.credential.secret)}</span>
      ),
    width: 260,
  },
  {
    id: 'result',
    header: 'Result',
    value: (c) => c.credential.result ?? '',
    cell: (c) => (
      <Badge tone={c.credential.result === 'accepted' ? 'danger' : 'neutral'}>
        {c.credential.result ?? 'unknown'}
      </Badge>
    ),
    width: 110,
  },
];

/**
 * Credential attempts of the session, from its credential events. Secrets show as keyed hashes:
 * a clear-text reveal is a named-grant operation of the Credentials module, audited, and never
 * shown here.
 */
export function CredentialsTab({ transactions }: { transactions: readonly TxView[] }) {
  const rows = transactions.filter((t): t is CredentialRow => t.credential !== null);
  if (rows.length === 0) return <EmptyState title="No credential attempt in this session" />;
  const honey = rows.filter((c) => c.credential.honey_account).length;
  return (
    <div className={styles.panel}>
      {honey > 0 && (
        <div className={`${styles.banner} ${styles.bannerDanger}`} role="note">
          {honey} {honey === 1 ? 'attempt uses' : 'attempts use'} one of the persona&apos;s honey
          accounts.
        </div>
      )}
      <DataTable
        label="Credential attempts"
        rows={rows}
        columns={COLUMNS}
        rowKey={(c) => c.id}
        stateKey="cr"
        defaultSort={{ id: 'time', desc: false }}
        height={360}
        exportMenu={null}
        rowTone={(c) => (c.credential.honey_account ? 'danger' : null)}
        toolbar={<Link to={paths.credentials}>Open the credentials module</Link>}
      />
    </div>
  );
}
