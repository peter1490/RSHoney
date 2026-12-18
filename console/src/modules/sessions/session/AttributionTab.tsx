import { useLocation } from 'react-router';
import type { SessionDetail } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import {
  ActionLink,
  Button,
  Card,
  ConfidenceBadge,
  EmptyState,
  SourceClassBadge,
  StageBadge,
} from '@/components';
import { EntityLink } from '@/investigation';
import { formatTimestamp } from '@/lib/format';
import { quoteValue } from '@/lib/query';
import { attributionEvidenceOf, sourceEnrichmentOf, type TxView } from './model';
import styles from './session.module.css';

interface Aggregate {
  tools: string[];
  techniques: string[];
  vulns: string[];
  actorConfidence: number | null;
}

function aggregate(detail: SessionDetail, transactions: readonly TxView[]): Aggregate {
  const tools = new Set<string>();
  const techniques = new Set<string>();
  const vulns = new Set<string>(detail.vulns ?? []);
  let actorConfidence: number | null = null;
  for (const t of transactions) {
    const rs = t.record.event.rshoney;
    const a = rs.attribution;
    if (a?.tool) tools.add(a.tool);
    for (const x of a?.technique ?? []) techniques.add(x);
    for (const v of a?.vuln ?? []) vulns.add(v);
    const c = rs.actor?.confidence;
    if (typeof c === 'number') actorConfidence = Math.max(actorConfidence ?? 0, c);
  }
  return {
    tools: [...tools].sort(),
    techniques: [...techniques].sort(),
    vulns: [...vulns].sort(),
    actorConfidence,
  };
}

/** Most evidence rows listed; the raw events hold the rest. */
const MAX_EVIDENCE = 200;

/**
 * Who is behind the session and what it went after (docs/05 §2.3, §8 "honest about
 * uncertainty"): the actor with its confidence, the source's enrichment (autonomous system,
 * geography, name), and the evidence for each finding, transaction by transaction: what was
 * recognised, at what confidence, by which profile route. The contract's session detail carries
 * no separate list of attribution reasons: the reasons shown are the events' own attribution
 * blocks and matched routes.
 */
export function AttributionTab({
  detail,
  transactions,
  onShowTransaction,
}: {
  detail: SessionDetail;
  transactions: readonly TxView[];
  onShowTransaction: (id: string) => void;
}) {
  const location = useLocation();
  const a = aggregate(detail, transactions);
  const source = sourceEnrichmentOf(detail, transactions);
  const evidence = attributionEvidenceOf(transactions);
  const link = (to: string) => withGlobalParams(to, location.search);
  const geo = [source.city, source.region, source.country ?? source.countryCode]
    .filter(Boolean)
    .join(', ');
  return (
    <div className={styles.panel}>
      <div className={styles.split}>
        <Card title="Actor">
          <dl className={styles.kv}>
            <dt>Actor</dt>
            <dd>
              {detail.actor_id ? (
                <span className={styles.chips}>
                  <EntityLink kind="actor" id={detail.actor_id} />
                  {a.actorConfidence !== null && <ConfidenceBadge value={a.actorConfidence} />}
                </span>
              ) : (
                'Not attributed'
              )}
            </dd>
            <dt>Source class</dt>
            <dd>{detail.source_class ? <SourceClassBadge value={detail.source_class} /> : '—'}</dd>
            <dt>Furthest stage</dt>
            <dd>{detail.max_stage ? <StageBadge stage={detail.max_stage} /> : '—'}</dd>
            <dt>Tools</dt>
            <dd>{a.tools.length ? a.tools.join(', ') : '—'}</dd>
          </dl>
        </Card>
        <Card title="Targets">
          <dl className={styles.kv}>
            <dt>Vulnerabilities</dt>
            <dd className={styles.chips}>
              {a.vulns.length
                ? a.vulns.map((v) => <EntityLink key={v} kind="vulnerability" id={v} />)
                : '—'}
            </dd>
            <dt>Techniques</dt>
            <dd className={styles.mono}>{a.techniques.length ? a.techniques.join(', ') : '—'}</dd>
            <dt>Profile</dt>
            <dd className={styles.mono}>{detail.profile ?? '—'}</dd>
          </dl>
        </Card>
      </div>

      <Card
        title="Source enrichment"
        subtitle="Added by the pipeline from reputation and routing data"
        actions={
          source.address ? (
            <span className={styles.chips}>
              <ActionLink to={link(paths.sessionsQuery(`source.ip:${quoteValue(source.address)}`))}>
                Other sessions from this address
              </ActionLink>
              <ActionLink to={link(paths.actorsBySource(source.address))}>
                Actors that used it
              </ActionLink>
            </span>
          ) : undefined
        }
      >
        <dl className={styles.kv}>
          <dt>Address</dt>
          <dd className={styles.mono}>{source.address ?? '—'}</dd>
          <dt>Name</dt>
          <dd className={styles.mono}>{source.domain ?? '—'}</dd>
          <dt>Autonomous system</dt>
          <dd>
            {source.asNumber !== null ? (
              <span className={styles.chips}>
                <ActionLink
                  to={link(
                    paths.sessionsQuery(`event.source.as.number:${String(source.asNumber)}`),
                  )}
                  variant="ghost"
                  title="Sessions from this autonomous system"
                >
                  AS{source.asNumber}
                </ActionLink>
                {source.asOrganization && <span>{source.asOrganization}</span>}
              </span>
            ) : (
              (source.asOrganization ?? 'Not enriched')
            )}
          </dd>
          <dt>Location</dt>
          <dd>{geo || 'Not enriched'}</dd>
        </dl>
      </Card>

      <Card
        title="Attribution evidence"
        subtitle="Why the session is attributed as it is: each finding, the transaction it rests on and the profile route that recognised it"
      >
        {evidence.length === 0 ? (
          <EmptyState
            compact
            title="No attribution finding"
            description="No transaction of this session was recognised as a known exploit, tool or technique."
          />
        ) : (
          <table className={styles.table} aria-label="Attribution evidence">
            <thead>
              <tr>
                <th scope="col">Transaction</th>
                <th scope="col">Finding</th>
                <th scope="col">Stage</th>
                <th scope="col">Confidence</th>
                <th scope="col">Matched route</th>
              </tr>
            </thead>
            <tbody>
              {evidence.slice(0, MAX_EVIDENCE).map((e) => (
                <tr key={e.tx.id}>
                  <td>
                    <Button size="sm" variant="ghost" onClick={() => onShowTransaction(e.tx.id)}>
                      #{e.tx.seq} · {formatTimestamp(e.tx.at)}
                    </Button>
                    <div className={styles.txMeta}>{e.tx.summary}</div>
                  </td>
                  <td>
                    <span className={styles.chips}>
                      {e.vulns.map((v) => (
                        <EntityLink key={v} kind="vulnerability" id={v} />
                      ))}
                      {e.tool && <span>tool {e.tool}</span>}
                      {e.techniques.length > 0 && (
                        <span className={styles.mono}>{e.techniques.join(', ')}</span>
                      )}
                    </span>
                  </td>
                  <td>{e.stage ? <StageBadge stage={e.stage} /> : '—'}</td>
                  <td>{e.confidence !== null ? <ConfidenceBadge value={e.confidence} /> : '—'}</td>
                  <td className={styles.mono}>{e.route ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {evidence.length > MAX_EVIDENCE && (
          <p className={styles.txMeta}>
            Showing the first {MAX_EVIDENCE} findings; the raw events hold the others.
          </p>
        )}
      </Card>
    </div>
  );
}
