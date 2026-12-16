import { Link, useLocation, useParams } from 'react-router';
import { withGlobalParams } from '@/app/navigation';
import {
  Badge,
  Card,
  CopyButton,
  ErrorState,
  Page,
  PageHeader,
  Skeleton,
  SkeletonText,
} from '@/components';
import { EntityLink } from '@/investigation';
import { formatTimestamp } from '@/lib/format';
import { quoteValue } from '@/lib/query';
import { SecretReveal } from './SecretReveal';
import { ValidityRequest } from './ValidityRequest';
import { useAttempt } from './data';
import { credentialPaths } from './paths';
import styles from './credentials.module.css';

/**
 * One credential attempt: what was tried, from where, against which decoy, and the keyed hash of
 * the secret with links to the same secret and the same name elsewhere. Clear text only through
 * the audited reveal; validity checks through the two-person request.
 */
export function AttemptPage() {
  const { id = '' } = useParams();
  const { search } = useLocation();
  const q = useAttempt(id);
  const crumbs = [{ label: 'Credentials', to: withGlobalParams(credentialPaths.attempts, search) }];

  if (q.isPending)
    return (
      <Page>
        <div aria-busy="true" aria-label="Loading attempt" className={styles.form}>
          <Skeleton width={360} height={28} />
        </div>
        <SkeletonText lines={8} lineHeight={16} />
      </Page>
    );
  if (q.isError)
    return (
      <Page>
        <PageHeader title={`Attempt ${id}`} breadcrumbs={[...crumbs, { label: id }]} />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    );

  const a = q.data;
  const to = (path: string) => withGlobalParams(path, search);
  return (
    <Page>
      <PageHeader
        breadcrumbs={[...crumbs, { label: a.id }]}
        title={
          <span>
            Attempt as <span className={styles.mono}>{a.username}</span>
          </span>
        }
        meta={
          <span className={styles.meta}>
            {a.result === 'accepted' ? (
              <Badge tone="warning">Accepted by the decoy</Badge>
            ) : (
              <Badge tone="neutral">{a.result}</Badge>
            )}
            {a.honey_account && <Badge tone="danger">Honey account</Badge>}
            <Badge tone="neutral">{a.service}</Badge>
          </span>
        }
        description={`${formatTimestamp(a.at)} · ${a.mechanism} · ${a.secret_kind}`}
      />
      <div className={styles.grid2}>
        <Card title="Attempt">
          <dl className={styles.dl}>
            <dt>User name</dt>
            <dd className={styles.mono}>{a.username}</dd>
            <dt>Domain</dt>
            <dd>{a.domain ?? '—'}</dd>
            <dt>Secret (keyed hash)</dt>
            <dd>
              {a.secret_hash ? (
                <span className={styles.meta}>
                  <span className={styles.mono}>{a.secret_hash}</span>
                  <CopyButton value={a.secret_hash} label="Copy the keyed hash" />
                </span>
              ) : (
                '—'
              )}
            </dd>
            <dt>Session</dt>
            <dd>
              <EntityLink kind="session" id={a.session_id} />
            </dd>
            <dt>Decoy</dt>
            <dd>{a.decoy_id ? <EntityLink kind="decoy" id={a.decoy_id} /> : '—'}</dd>
            <dt>Source</dt>
            <dd>{a.source_ip ? <EntityLink kind="ip" id={a.source_ip} /> : '—'}</dd>
          </dl>
        </Card>
        <Card title="Elsewhere">
          <ul className={styles.plainList} aria-label="Related searches">
            {a.secret_hash && (
              <li>
                <Link
                  to={to(credentialPaths.attemptsQuery(`secret_hash:${quoteValue(a.secret_hash)}`))}
                >
                  Attempts with the same secret
                </Link>
              </li>
            )}
            <li>
              <Link to={to(credentialPaths.attemptsQuery(`username:${quoteValue(a.username)}`))}>
                Attempts with the same user name
              </Link>
            </li>
            <li>
              <Link to={to(credentialPaths.directoryQuery(`username:${quoteValue(a.username)}`))}>
                Directory matches for this name
              </Link>
            </li>
            {a.source_ip && (
              <li>
                <Link
                  to={to(credentialPaths.attemptsQuery(`source.ip:${quoteValue(a.source_ip)}`))}
                >
                  Attempts from the same source
                </Link>
              </li>
            )}
          </ul>
        </Card>
        <SecretReveal attempt={a} />
        <ValidityRequest attempt={a} />
      </div>
    </Page>
  );
}
