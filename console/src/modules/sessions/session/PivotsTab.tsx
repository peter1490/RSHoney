import { Share2 } from 'lucide-react';
import { useMemo } from 'react';
import { useLocation } from 'react-router';
import type { OutboundVerdict, SessionDetail } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { usePermission } from '@/auth';
import {
  ActionLink,
  Badge,
  Button,
  Card,
  CopyButton,
  EmptyState,
  type BadgeTone,
} from '@/components';
import { ApiHuntButton, EntityLink } from '@/investigation';
import { formatBytes } from '@/lib/bytes';
import { formatTimestamp } from '@/lib/format';
import { INDICATOR_KIND_LABEL } from '@/lib/indicators';
import {
  accountsOf,
  exposureOf,
  indicatorsOf,
  secondStagesOf,
  smbActionsOf,
  sourceEnrichmentOf,
  type TxView,
} from './model';
import styles from './session.module.css';

const VERDICT_LABEL: Record<OutboundVerdict, string> = {
  allowed: 'Allowed',
  denied: 'Denied',
  sinkholed: 'Sinkholed',
  fetched: 'Fetched by the proxy',
  simulated: 'Simulated',
  rate_limited: 'Rate limited',
};

const VERDICT_TONE: Record<OutboundVerdict, BadgeTone> = {
  allowed: 'warning',
  denied: 'neutral',
  sinkholed: 'info',
  fetched: 'accent',
  simulated: 'info',
  rate_limited: 'neutral',
};

/**
 * What to do next with a session (docs/05 W1, W3, W6): the second stage it fetched and the
 * artifact that came of it, its indicators pushed to a feed, the host and account behind it
 * for the EDR, the shares and files it touched, and a SIEM hunt for the same source and
 * accounts (written by the API, `buildHuntQuery`, to copy into the SIEM). Every value is
 * attacker text, shown as text; nothing is fetched or opened.
 */
export function PivotsTab({
  detail,
  transactions,
  onShowTransaction,
}: {
  detail: SessionDetail;
  transactions: readonly TxView[];
  onShowTransaction: (id: string) => void;
}) {
  const location = useLocation();
  const publish = usePermission('feeds.publish');
  const stages = useMemo(() => secondStagesOf(transactions), [transactions]);
  const indicators = useMemo(() => indicatorsOf(detail, transactions), [detail, transactions]);
  const accounts = useMemo(() => accountsOf(transactions), [transactions]);
  const smb = useMemo(() => smbActionsOf(transactions), [transactions]);
  const source = useMemo(() => sourceEnrichmentOf(detail, transactions), [detail, transactions]);
  const internal = exposureOf(detail) === 'internal';

  return (
    <div className={styles.panel}>
      <Card
        title="Second stage"
        subtitle="What the session made the decoy fetch, and the artifact it produced"
      >
        {stages.length === 0 ? (
          <EmptyState compact title="No outbound fetch in this session" />
        ) : (
          <table className={styles.table} aria-label="Second-stage fetches">
            <thead>
              <tr>
                <th scope="col">Time (UTC)</th>
                <th scope="col">URL</th>
                <th scope="col">Egress policy</th>
                <th scope="col">Artifact</th>
                <th scope="col">
                  <span className="visually-hidden">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {stages.map((s) => (
                <tr key={`${s.txId}:${s.url ?? ''}`}>
                  <td className="num">{formatTimestamp(s.at, true)}</td>
                  <td className={styles.mono}>{s.url ?? '—'}</td>
                  <td>
                    {s.verdict ? (
                      <Badge tone={VERDICT_TONE[s.verdict]} title={s.policyRule ?? undefined}>
                        {VERDICT_LABEL[s.verdict]}
                      </Badge>
                    ) : (
                      '—'
                    )}
                    {s.bytesIn !== null && (
                      <div className={styles.txMeta}>{formatBytes(s.bytesIn)} returned</div>
                    )}
                  </td>
                  <td>
                    {s.sha256 ? (
                      <EntityLink
                        kind="artifact"
                        id={s.sha256}
                        label="Static and sandbox results"
                      />
                    ) : (
                      '—'
                    )}
                  </td>
                  <td>
                    <Button size="sm" variant="ghost" onClick={() => onShowTransaction(s.txId)}>
                      Show in timeline
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <Card
        title="Indicators"
        subtitle="The source, the second-stage URLs and hosts, and the files of this session"
        actions={
          <span className={styles.chips}>
            <ActionLink
              to={withGlobalParams(
                paths.publishIndicators(indicators, [detail.id]),
                location.search,
              )}
              icon={<Share2 size={14} aria-hidden="true" />}
              disabled={!publish.allowed || indicators.length === 0}
              title={
                !publish.allowed
                  ? publish.reason
                  : indicators.length === 0
                    ? 'No indicator in this session'
                    : 'Choose the feed (firewall blocking list, EDR indicator set) on the next page'
              }
            >
              Push to a feed
            </ActionLink>
            <ApiHuntButton
              subject={{ kind: 'session', id: detail.id }}
              description="The same source, accounts, hosts and files in the organisation's own logs, from 30 days before this session until now."
            />
          </span>
        }
      >
        {indicators.length === 0 ? (
          <EmptyState compact title="No indicator in this session" />
        ) : (
          <table className={styles.table} aria-label="Indicators">
            <thead>
              <tr>
                <th scope="col">Kind</th>
                <th scope="col">Value</th>
                <th scope="col">
                  <span className="visually-hidden">Copy</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {indicators.map((i) => (
                <tr key={`${i.kind}:${i.value}`}>
                  <td>{INDICATOR_KIND_LABEL[i.kind]}</td>
                  <td className={styles.mono}>{i.value}</td>
                  <td>
                    <CopyButton value={i.value} label={`Copy ${INDICATOR_KIND_LABEL[i.kind]}`} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <div className={styles.split}>
        <Card
          title="Host and account"
          subtitle={
            internal
              ? 'Internal decoy: this is a machine of ours. Look it up in the EDR.'
              : 'Where the session came from'
          }
        >
          <dl className={styles.kv}>
            <dt>Address</dt>
            <dd>
              {source.address ? (
                <span className={styles.chips}>
                  <span className={styles.mono}>{source.address}</span>
                  <CopyButton value={source.address} label="Copy the address" />
                </span>
              ) : (
                '—'
              )}
            </dd>
            <dt>Host name</dt>
            <dd>
              {source.domain ? (
                <span className={styles.chips}>
                  <span className={styles.mono}>{source.domain}</span>
                  <CopyButton value={source.domain} label="Copy the host name" />
                </span>
              ) : (
                '—'
              )}
            </dd>
            <dt>Accounts used</dt>
            <dd>
              {accounts.length === 0 ? (
                '—'
              ) : (
                <ul className={styles.reasons} aria-label="Accounts used">
                  {accounts.map((a) => (
                    <li key={a} className={styles.chips}>
                      <span className={styles.mono}>{a}</span>
                      <CopyButton value={a} label={`Copy the account ${a}`} />
                    </li>
                  ))}
                </ul>
              )}
            </dd>
          </dl>
          {internal && (
            <p className={styles.txMeta}>
              The contract carries no EDR link: copy the address or host name into the EDR to open
              the workstation. A later use of a honey credential from this decoy joins the same case
              automatically.
            </p>
          )}
        </Card>
        <Card title="Shares and files" subtitle="SMB shares listed and files opened">
          {smb.length === 0 ? (
            <EmptyState compact title="No share or file operation in this session" />
          ) : (
            <table className={styles.table} aria-label="Shares and files">
              <thead>
                <tr>
                  <th scope="col">Time (UTC)</th>
                  <th scope="col">Operation</th>
                  <th scope="col">Share</th>
                  <th scope="col">Path</th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                {smb.map((s) => (
                  <tr key={`${s.txId}:${s.path ?? ''}:${s.share ?? ''}`}>
                    <td className="num">
                      <Button size="sm" variant="ghost" onClick={() => onShowTransaction(s.txId)}>
                        {formatTimestamp(s.at)}
                      </Button>
                    </td>
                    <td>{[s.command, s.action].filter(Boolean).join(' · ') || '—'}</td>
                    <td className={styles.mono}>{s.share ?? (s.pipe ? `pipe ${s.pipe}` : '—')}</td>
                    <td className={styles.mono}>{s.path ?? '—'}</td>
                    <td className={styles.mono}>{s.status ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
    </div>
  );
}
