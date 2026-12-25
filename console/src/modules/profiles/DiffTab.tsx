import { useMemo } from 'react';
import type * as S from '@/api/schemas';
import { Badge, Checkbox, EmptyState, ErrorState, Field, Select, SkeletonText } from '@/components';
import { ByteDiffViewer } from '@/investigation';
import { formatInt, formatPercent, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { useProfileDiff } from './data';
import { unescapeExcerpt } from './escapes';
import { LabSource } from './LabSource';
import styles from './profiles.module.css';

function versionOf(ref: string): string {
  const at = ref.indexOf('@');
  return at < 0 ? ref : ref.slice(at + 1);
}

function Finding({ finding, index }: { finding: S.DiffFinding; index: number }) {
  const reference = useMemo(() => unescapeExcerpt(finding.expected), [finding.expected]);
  const decoy = useMemo(() => unescapeExcerpt(finding.actual), [finding.actual]);
  const where = [
    finding.segment && `segment ${finding.segment}`,
    finding.step !== null && finding.step !== undefined && `step ${finding.step}`,
    finding.run !== null && finding.run !== undefined && `run ${finding.run}`,
    finding.field && `field ${finding.field}`,
  ].filter(Boolean);
  return (
    <section className={styles.finding} aria-label={`Difference ${index + 1}: ${finding.check}`}>
      <h4>
        <span className="mono">{finding.check}</span>: {finding.message}
      </h4>
      {where.length > 0 && <p className={styles.muted}>{where.join(' · ')}</p>}
      {finding.expected !== null && finding.expected !== undefined ? (
        <ByteDiffViewer
          reference={reference}
          decoy={decoy}
          referenceLabel="Reference"
          decoyLabel="Decoy"
          height={220}
        />
      ) : (
        <p className={styles.muted}>No byte excerpt for this check.</p>
      )}
      <div className={styles.grid2}>
        <div>
          <p className={styles.muted}>Reference bytes (escaped, as the lab reports them)</p>
          <pre
            className={styles.pre}
            tabIndex={0}
            role="region"
            aria-label="Reference bytes (escaped)"
          >
            {finding.expected ?? '—'}
          </pre>
        </div>
        <div>
          <p className={styles.muted}>Decoy bytes (escaped, as the lab reports them)</p>
          <pre className={styles.pre} tabIndex={0} role="region" aria-label="Decoy bytes (escaped)">
            {finding.actual ?? '—'}
          </pre>
        </div>
      </div>
    </section>
  );
}

/**
 * The lab's latest comparison of a version with its reference: byte parity over the corpus, the
 * probes that differ, and for each difference the reference's bytes beside the decoy's.
 */
/** Green only when probes were compared, all of them, and every one matched. */
function parityTone(diff: S.ProfileDiff): 'warning' | 'success' | 'neutral' {
  if (diff.byte_parity.failed > 0) return 'warning';
  return diff.byte_parity.total > 0 && (diff.not_reported ?? 0) === 0 ? 'success' : 'neutral';
}

export function DiffTab({ name, scorecard }: { name: string; scorecard: S.ProfileScorecard }) {
  const [version] = useSearchParamState('version', '');
  const [failed] = useSearchParamState('failed', '');
  const [probe, setProbe] = useSearchParamState('probe', '');
  const setParams = useSetSearchParams();
  const failedOnly = failed === '1';
  const diff = useProfileDiff(name, { version: version || undefined, failedOnly });

  const versions = scorecard.versions.map((v) => versionOf(v.profile));
  const data = diff.data;
  const selected =
    data?.probes.find((p) => p.probe === probe) ?? data?.probes.find((p) => !p.passed);

  return (
    <div className={styles.panel}>
      <div className={styles.row}>
        <Field label="Version">
          <Select
            size="sm"
            value={version}
            onChange={(v) => setParams({ version: v || null, probe: null }, false)}
            options={[
              { value: '', label: 'Most advanced channel' },
              ...versions.map((v) => ({ value: v, label: v })),
            ]}
          />
        </Field>
        <Checkbox
          label="Only probes that differ"
          checked={failedOnly}
          onChange={(e) => setParams({ failed: e.target.checked ? '1' : null, probe: null }, false)}
        />
      </div>
      {diff.isPending ? (
        <SkeletonText lines={6} />
      ) : diff.isError && diff.error.isNotFound && diff.error.detail === 'no such diff' ? (
        <EmptyState
          title="No comparison with the reference yet"
          description="The lab has not reported one for this version."
        />
      ) : diff.isError ? (
        <ErrorState error={diff.error} onRetry={() => void diff.refetch()} />
      ) : data ? (
        <>
          <p
            className={parityTone(data) === 'neutral' ? styles.notice : styles[parityTone(data)]}
            data-tone={parityTone(data)}
            role="status"
          >
            {data.byte_parity.total === 0 ? (
              <>{data.profile}: no probe was compared.</>
            ) : (
              <>
                {data.profile}: {formatInt(data.byte_parity.passed)} of{' '}
                {formatInt(data.byte_parity.total)} probes match the reference byte for byte (
                {formatPercent(data.byte_parity.ratio)}).
              </>
            )}{' '}
            Corpus {data.corpus}, measured {formatTimestamp(data.measured_at)}.
            {data.timing_passed === true && ' Timing passed.'}
            {data.timing_passed === false && ' Timing failed.'}
            {data.omitted > 0 && ` ${formatInt(data.omitted)} probes not shown.`}
          </p>
          {(data.not_reported ?? 0) > 0 && (
            <p className={styles.warning}>
              The lab left {formatInt(data.not_reported ?? 0)} probes out of its report: they are
              not listed here.
            </p>
          )}
          {data.detail && <p className={styles.notice}>Lab note: {data.detail}</p>}
          <LabSource provenance={data.provenance} worker={data.worker} job={data.job} />
          {data.probes.length === 0 ? (
            <EmptyState title="No probe in this selection" />
          ) : (
            <table className={styles.table} aria-label="Probes">
              <thead>
                <tr>
                  <th scope="col">Probe</th>
                  <th scope="col">Route class</th>
                  <th scope="col">Result</th>
                  <th scope="col">Differences</th>
                </tr>
              </thead>
              <tbody>
                {data.probes.map((p) => {
                  const current = p.probe === selected?.probe;
                  return (
                    <tr key={p.probe} aria-current={current ? 'true' : undefined}>
                      <th scope="row">
                        <button
                          type="button"
                          className={styles.probeButton}
                          aria-pressed={current}
                          onClick={() => setProbe(p.probe)}
                        >
                          {p.probe}
                        </button>
                      </th>
                      <td>{p.route_class ?? '—'}</td>
                      <td>
                        {p.passed ? (
                          <Badge tone="success">Matches</Badge>
                        ) : (
                          <Badge tone="danger">Differs</Badge>
                        )}
                      </td>
                      <td className="num">{formatInt((p.findings ?? []).length)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
          {selected && (
            <section aria-label={`Differences of ${selected.probe}`} className={styles.panel}>
              {(selected.findings ?? []).length === 0 ? (
                <p className={styles.muted}>
                  <span className="mono">{selected.probe}</span> matches the reference.
                </p>
              ) : (
                (selected.findings ?? []).map((f, i) => <Finding key={i} finding={f} index={i} />)
              )}
            </section>
          )}
        </>
      ) : null}
    </div>
  );
}
