import { useLocation } from 'react-router';
import type {
  ChainPosition,
  CustodyArtifact,
  RecordingCustody,
  SealCheck,
  SealStatus,
  SessionDetail,
} from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useOperationAccess } from '@/auth';
import {
  ActionLink,
  Badge,
  Banner,
  Card,
  CopyButton,
  EmptyState,
  ErrorState,
  KeyValues,
  SkeletonText,
  type BadgeTone,
} from '@/components';
import { withheldText } from '@/domain/withheld';
import { EntityLink } from '@/investigation';
import { formatBytes } from '@/lib/bytes';
import { formatInt, formatTimestamp, truncateMiddle } from '@/lib/format';
import { custodyQuery, useSessionCustody } from '../data';
import styles from './session.module.css';

const SEAL_LABEL: Record<SealStatus, string> = {
  trusted: 'Seal verified, trusted key',
  valid_unpinned: 'Seal valid, key not pinned',
  untrusted_key: 'Seal by an untrusted key',
  invalid: 'Seal invalid',
  unsealed: 'Not sealed',
};

const SEAL_TONE: Record<SealStatus, BadgeTone> = {
  trusted: 'success',
  valid_unpinned: 'info',
  untrusted_key: 'warning',
  invalid: 'danger',
  unsealed: 'warning',
};

const SEAL_NOTE: Record<SealStatus, string> = {
  trusted: 'The signature verifies and the key is one of the configured trust anchors.',
  valid_unpinned:
    'The signature verifies under the key the manifest names; the deployment configures no trust anchor to pin it to.',
  untrusted_key: 'The signature verifies, but the key is not among the configured trust anchors.',
  invalid:
    'The signature does not match the manifest: it was altered after sealing, or the seal is malformed.',
  unsealed: 'The manifest carries no seal.',
};

const OUTCOME_TONE = { success: 'success', denied: 'danger', failed: 'warning' } as const;

/** An RFC 3339 time with nanoseconds, in UTC, or as given when it does not parse. */
function timeText(value: string | null | undefined): string {
  if (!value) return '—';
  const t = formatTimestamp(value, true);
  return t === '—' ? value : t;
}

function Digest({ value, label }: { value: string; label: string }) {
  return (
    <span className={styles.chips}>
      <span className={styles.mono} title={value}>
        {value}
      </span>
      <CopyButton value={value} label={`Copy ${label}`} />
    </span>
  );
}

const yesNo = (v: boolean | null | undefined) => (v === true ? 'Yes' : v === false ? 'No' : '—');

function SealPanel({ seal }: { seal: SealCheck | null | undefined }) {
  if (!seal) return <p className={styles.txMeta}>The API reported no seal check.</p>;
  return (
    <KeyValues
      label="Seal"
      items={[
        ['Result', <Badge tone={SEAL_TONE[seal.status]}>{SEAL_LABEL[seal.status]}</Badge>],
        ['Meaning', SEAL_NOTE[seal.status]],
        ['Algorithm', seal.algorithm ?? '—'],
        ['Key', seal.key_id ? <span className={styles.mono}>{seal.key_id}</span> : '—'],
        [
          'Public key',
          seal.public_key ? (
            <Digest value={seal.public_key} label="the public key of the seal" />
          ) : (
            '—'
          ),
        ],
        ...(seal.problem ? [['Problem', seal.problem] as const] : []),
      ]}
    />
  );
}

function ChainPanel({ chain }: { chain: ChainPosition | null | undefined }) {
  if (!chain) return <p className={styles.txMeta}>No chain position is recorded.</p>;
  const broken =
    chain.sequence > 0 && (chain.previous_held === false || chain.previous_links === false);
  return (
    <div className={styles.panel}>
      {broken && (
        <Banner tone="danger" label="Chain broken">
          The previous manifest of this decoy is missing or does not link back: a manifest was
          deleted or altered.
        </Banner>
      )}
      <KeyValues
        label="Chain position"
        items={[
          ['Decoy', <EntityLink kind="decoy" id={chain.decoy_id} />],
          [
            'Position',
            chain.sequence === 0 ? 'First manifest of the decoy' : `#${formatInt(chain.sequence)}`,
          ],
          [
            'Previous manifest',
            chain.prev_manifest_sha256 ? (
              <Digest value={chain.prev_manifest_sha256} label="the previous manifest digest" />
            ) : (
              '—'
            ),
          ],
          ['Previous held', chain.sequence === 0 ? '—' : yesNo(chain.previous_held)],
          ['Links back', chain.sequence === 0 ? '—' : yesNo(chain.previous_links)],
        ]}
      />
    </div>
  );
}

function ArtifactsTable({ r }: { r: RecordingCustody }) {
  if (r.artifacts.length === 0)
    return <EmptyState compact title="The manifest lists no artifact" />;
  return (
    <>
      <table className={styles.table} aria-label="Recorded artifacts">
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Kind</th>
            <th scope="col">Media type</th>
            <th scope="col">Size</th>
            <th scope="col">SHA-256</th>
            <th scope="col">State</th>
          </tr>
        </thead>
        <tbody>
          {r.artifacts.map((a: CustodyArtifact) => (
            <tr key={`${a.name}:${a.sha256}`}>
              <td className={styles.mono}>{a.name}</td>
              <td>{a.kind}</td>
              <td className={styles.mono}>{a.media_type}</td>
              <td className="num">{formatBytes(a.size)}</td>
              <td>
                <span className={styles.chips}>
                  <span className={styles.mono} title={a.sha256}>
                    {truncateMiddle(a.sha256, 24)}
                  </span>
                  <CopyButton value={a.sha256} label={`Copy the digest of ${a.name}`} />
                </span>
              </td>
              <td>
                <span className={styles.chips}>
                  {a.held ? (
                    <Badge tone="success">Held</Badge>
                  ) : (
                    <Badge tone="danger">Not held</Badge>
                  )}
                  {a.truncated && <Badge tone="warning">Cut by a limit</Badge>}
                  {a.withheld && (
                    <span title={withheldText(a.withheld)}>
                      <Badge tone="warning">Withheld</Badge>
                    </span>
                  )}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {r.artifacts.some((a) => a.withheld) && (
        <p className={styles.txMeta} role="note">
          Artifacts marked Withheld are not served to you: they hold, or may hold, a credential.
          Reading them takes the right to read clear passwords (credentials.cleartext).
        </p>
      )}
      {r.artifacts_truncated && (
        <p className={styles.txMeta}>The manifest lists more artifacts than shown (500 at most).</p>
      )}
    </>
  );
}

function RecordingPanel({ sessionId, r }: { sessionId: string; r: RecordingCustody }) {
  const otherSession = !!r.manifest_session_id && r.manifest_session_id !== sessionId;
  return (
    <div className={styles.panel}>
      <span className={styles.chips} aria-label="Integrity checks">
        {r.held ? (
          r.digest_verified ? (
            <Badge tone="success">Manifest digest verified</Badge>
          ) : (
            <Badge tone="danger">Manifest digest does not match</Badge>
          )
        ) : (
          <Badge tone="danger">Manifest not in the object store</Badge>
        )}
        {r.seal && <Badge tone={SEAL_TONE[r.seal.status]}>{SEAL_LABEL[r.seal.status]}</Badge>}
        {r.recording_truncated && <Badge tone="warning">Recording cut by a limit</Badge>}
        {r.storage_failures > 0 && (
          <Badge tone="warning">{formatInt(r.storage_failures)} storage failures</Badge>
        )}
      </span>
      {r.problem && (
        <Banner tone="danger" label="Manifest problem">
          The manifest could not be read: {r.problem}
        </Banner>
      )}
      {otherSession && (
        <Banner tone="danger" label="Manifest of another session">
          The manifest names another session ({r.manifest_session_id}).
        </Banner>
      )}
      <KeyValues
        label="Manifest"
        items={[
          ['Manifest SHA-256', <Digest value={r.manifest_sha256} label="the manifest digest" />],
          ['Size', r.size !== null && r.size !== undefined ? formatBytes(r.size) : '—'],
          ['Format', r.format ?? '—'],
          ['Recorded by', r.software ?? '—'],
          ['Recording start (UTC)', <span className="num">{timeText(r.started_at)}</span>],
          ['Recording end (UTC)', <span className="num">{timeText(r.finished_at)}</span>],
          ['End reason', r.end_reason ?? '—'],
          ['Limits hit', formatInt(r.limits_hit)],
        ]}
      />
    </div>
  );
}

/**
 * The custody record of a session (`getSessionCustody`, docs/05 §2.13): the recorder's sealed
 * manifest as the API re-hashed it, the seal check, its place in the decoy's manifest chain,
 * the artifacts it lists and whether each is held, and the audit trail of the session and its
 * recording. Every read is audited. Source addresses and details of audit records are in the
 * audit log, which needs `audit.read`.
 */
export function CustodyCard({ detail }: { detail: SessionDetail }) {
  const location = useLocation();
  const audit = useOperationAccess('listAuditRecords');
  const q = useSessionCustody(detail.id);
  // The manifest and the recording's own files (not the bodies, which other sessions share).
  const digests = [
    ...detail.links.filter((l) => l.kind === 'capture').map((l) => l.sha256),
    ...(q.data?.recording?.artifacts.filter((a) => a.kind !== 'body').map((a) => a.sha256) ?? []),
  ];
  const auditLink = withGlobalParams(
    paths.auditQuery(custodyQuery(detail.id, digests)),
    location.search,
  );
  return (
    <Card
      title="Custody record"
      subtitle="The sealed manifest of the recording, its place in the decoy's chain, and every access to the session"
      actions={
        <ActionLink
          to={auditLink}
          disabled={!audit.allowed}
          title={
            audit.allowed
              ? 'Open these entries in the audit log (addresses and details)'
              : audit.reason
          }
        >
          Open in the audit log
        </ActionLink>
      }
    >
      {q.isPending ? (
        <SkeletonText lines={6} lineHeight={16} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <div className={styles.panel}>
          {q.data.recording ? (
            <>
              <RecordingPanel sessionId={detail.id} r={q.data.recording} />
              <div className={styles.split}>
                <section aria-label="Seal">
                  <h4 className={styles.txTitle}>Seal</h4>
                  <SealPanel seal={q.data.recording.seal} />
                </section>
                <section aria-label="Chain">
                  <h4 className={styles.txTitle}>Chain</h4>
                  <ChainPanel chain={q.data.recording.chain} />
                </section>
              </div>
              <section aria-label="Artifacts">
                <h4 className={styles.txTitle}>Artifacts</h4>
                <ArtifactsTable r={q.data.recording} />
              </section>
            </>
          ) : (
            <p className={styles.txMeta} role="note">
              The pipeline reported no manifest for this session: there is no recording to verify.
            </p>
          )}
          <section aria-label="Audit trail">
            <h4 className={styles.txTitle}>Audit trail</h4>
            {q.data.audit.length === 0 ? (
              <EmptyState compact title="No access to this session is recorded yet" />
            ) : (
              <ol className={styles.custody} aria-label="Custody record">
                {q.data.audit.map((e) => (
                  <li key={`${e.seq}:${e.record_hash}`}>
                    <span className={styles.custodyTime}>
                      #{e.seq} · {formatTimestamp(e.at)}
                    </span>
                    <span className={styles.chips}>
                      <strong>{e.actor}</strong>
                      <Badge tone="neutral">{e.actor_kind}</Badge>
                      <span className={styles.mono}>{e.action}</span>
                      <span className={styles.txMeta}>on {e.object_kind}</span>
                      <Badge tone={OUTCOME_TONE[e.outcome]}>{e.outcome}</Badge>
                      <span
                        className={styles.mono}
                        title={`Record ${e.record_hash}, after ${e.prev_hash}`}
                      >
                        {truncateMiddle(e.record_hash, 16)}
                      </span>
                    </span>
                  </li>
                ))}
              </ol>
            )}
            {q.data.audit_truncated && (
              <p className={styles.txMeta}>
                More audit records exist than listed: the audit log has them all.
              </p>
            )}
          </section>
          <p className={styles.txMeta}>Assembled {formatTimestamp(q.data.generated_at)}.</p>
        </div>
      )}
    </Card>
  );
}
