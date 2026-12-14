import type { SessionDetail } from '@/api/types';
import { Card, ConfidenceBadge, CopyButton, SourceClassBadge } from '@/components';
import { EntityLink } from '@/investigation';
import { formatPercent } from '@/lib/format';
import styles from './session.module.css';

const REASON_LABEL = {
  honeytoken: 'Honeytoken',
  artifact: 'Artifact',
  fingerprint: 'Fingerprint',
  behaviour: 'Behaviour',
  infrastructure: 'Infrastructure',
} as const;

/** Who is behind the session, how sure we are, and why (docs/06 §6 evidence types). */
export function AttributionTab({ detail }: { detail: SessionDetail }) {
  const a = detail.attribution;
  return (
    <div className={`${styles.panel} ${styles.split}`}>
      <Card title="Actor">
        <dl className={styles.kv}>
          <dt>Actor</dt>
          <dd>
            {a.actor ? (
              <span className={styles.chips}>
                <EntityLink kind="actor" id={a.actor.id} label={a.actor.name} />
                <ConfidenceBadge value={a.actor.confidence} />
              </span>
            ) : (
              'Not attributed'
            )}
          </dd>
          <dt>Source class</dt>
          <dd>
            <SourceClassBadge value={a.sourceClass} />
          </dd>
          <dt>Tools</dt>
          <dd>{a.tools.length ? a.tools.join(', ') : '—'}</dd>
          <dt>Vulnerabilities</dt>
          <dd className={styles.chips}>
            {a.vulns.length
              ? a.vulns.map((v) => <EntityLink key={v} kind="vulnerability" id={v} />)
              : '—'}
          </dd>
          <dt>Techniques</dt>
          <dd className={styles.mono}>{a.techniques.length ? a.techniques.join(', ') : '—'}</dd>
        </dl>
        <h3 className={styles.txMeta} style={{ margin: 'var(--space-5) 0 var(--space-3)' }}>
          Why (strongest first)
        </h3>
        <ul className={styles.reasons}>
          {a.reasons.map((r, i) => (
            <li key={i} className={styles.reason}>
              <span>{REASON_LABEL[r.kind]}</span>
              <span className={styles.meter} title={`Strength ${formatPercent(r.strength)}`}>
                <span
                  className={styles.meterFill}
                  style={{ width: `${Math.round(Math.max(0, Math.min(1, r.strength)) * 100)}%` }}
                />
              </span>
              <span>{r.detail}</span>
            </li>
          ))}
        </ul>
      </Card>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-6)' }}>
        <Card title="Client fingerprints">
          <table className={styles.table}>
            <tbody>
              {a.fingerprints.map((f) => (
                <tr key={f.kind}>
                  <th scope="row">{f.kind}</th>
                  <td className={styles.mono}>{f.value}</td>
                  <td>
                    <CopyButton value={f.value} label={`Copy ${f.kind}`} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        <Card title="Source enrichment">
          <dl className={styles.kv}>
            <dt>Address</dt>
            <dd>
              <EntityLink kind="ip" id={detail.session.source.ip} /> AS{detail.session.source.asn}{' '}
              {detail.session.source.asOrg} ({detail.session.source.country})
            </dd>
            <dt>Reverse DNS</dt>
            <dd className={styles.mono}>{a.enrichment.reverseDns ?? '—'}</dd>
            <dt>Hosting</dt>
            <dd>{a.enrichment.hosting}</dd>
            <dt>Proxy / Tor</dt>
            <dd>
              {a.enrichment.proxy ? 'proxy' : 'no proxy'} ·{' '}
              {a.enrichment.tor ? 'Tor exit' : 'not Tor'}
            </dd>
            <dt>Reputation</dt>
            <dd>{a.enrichment.reputation}</dd>
          </dl>
        </Card>
      </div>
    </div>
  );
}
