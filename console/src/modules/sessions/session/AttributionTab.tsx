import type { SessionDetail } from '@/api/schemas';
import { Card, ConfidenceBadge, SourceClassBadge, StageBadge } from '@/components';
import { EntityLink } from '@/investigation';
import type { TxView } from './model';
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

/**
 * Who is behind the session and what it went after, gathered from the session and its events'
 * attribution blocks. The API's session detail carries no attribution reasons or enrichment.
 */
export function AttributionTab({
  detail,
  transactions,
}: {
  detail: SessionDetail;
  transactions: readonly TxView[];
}) {
  const a = aggregate(detail, transactions);
  return (
    <div className={`${styles.panel} ${styles.split}`}>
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
  );
}
