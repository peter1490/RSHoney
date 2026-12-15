import { EmptyState } from '@/components';
import { EntityLink } from '@/investigation';
import { formatBytes } from '@/lib/bytes';
import { formatTimestamp } from '@/lib/format';
import type { TxView } from './model';
import styles from './session.module.css';

type FileRow = TxView & { file: NonNullable<TxView['file']> };

/**
 * Files dropped or fetched during the session, from its file events. Names are attacker text and
 * show as text; the bytes are an artifact of the Artifacts module, never a download from here.
 */
export function FilesTab({ transactions }: { transactions: readonly TxView[] }) {
  const rows = transactions.filter((t): t is FileRow => t.file !== null);
  if (rows.length === 0)
    return <EmptyState title="No file was dropped or fetched in this session" />;
  return (
    <div className={styles.panel}>
      <table className={styles.table} aria-label="Files">
        <thead>
          <tr>
            <th scope="col">Time (UTC)</th>
            <th scope="col">File</th>
            <th scope="col">SHA-256</th>
            <th scope="col">Obtained from</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((t) => {
            const f = t.file;
            const artifact = t.record.event.rshoney.artifact;
            const sha = f.hash?.sha256;
            return (
              <tr key={t.id}>
                <td className="num">{formatTimestamp(t.at, true)}</td>
                <td>
                  <span className="mono">{f.name ?? f.path ?? '—'}</span>
                  <div className={styles.txMeta}>
                    {[
                      f.mime_type,
                      f.size !== null && f.size !== undefined ? formatBytes(f.size) : null,
                    ]
                      .filter(Boolean)
                      .join(' · ')}
                  </div>
                </td>
                <td>{sha ? <EntityLink kind="artifact" id={sha} /> : '—'}</td>
                <td className={styles.mono}>
                  {artifact?.source_url ?? artifact?.via ?? artifact?.origin ?? '—'}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
