import type * as S from '@/api/schemas';
import { Card, EmptyState, StatTile } from '@/components';
import { formatInt, formatPercent, formatTimestamp } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { ChannelBadge, GateBadge, LayerStateBadge, SignatureBadge, VerdictBadge } from './badges';
import { DriftCheck, MeasureRequest } from './LabMeasure';
import { LabSource } from './LabSource';
import styles from './profiles.module.css';

function versionOf(ref: string): string {
  const at = ref.indexOf('@');
  return at < 0 ? ref : ref.slice(at + 1);
}

function formatValue(v: number | null | undefined): string {
  if (v === null || v === undefined) return '—';
  return v <= 1 ? formatPercent(v) : formatInt(v);
}

function Layers({ name, version }: { name: string; version: S.VersionScore }) {
  const card = version.scorecard;
  return (
    <Card
      title={`Layers of ${version.profile}`}
      subtitle={
        card
          ? `Measured ${formatTimestamp(card.measured_at)}${card.score !== null && card.score !== undefined ? ` · score ${card.score} (trend only; the verdict decides)` : ''}`
          : 'Not measured by the lab'
      }
      actions={card ? <VerdictBadge verdict={card.verdict} /> : null}
    >
      <div className={styles.panel}>
        {(version.gate?.reasons ?? []).length > 0 && (
          <div className={styles.warning}>
            <p>Why the registry’s gate failed:</p>
            <ul className={styles.list}>
              {(version.gate?.reasons ?? []).map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          </div>
        )}
        {card ? (
          <>
            {card.detail && <p className={styles.notice}>Lab note: {card.detail}</p>}
            <table className={styles.table} aria-label="Fidelity layers">
              <thead>
                <tr>
                  <th scope="col">Layer</th>
                  <th scope="col">State</th>
                  <th scope="col">Measured</th>
                  <th scope="col">Threshold</th>
                  <th scope="col">Detail</th>
                </tr>
              </thead>
              <tbody>
                {card.layers.map((l) => (
                  <tr key={l.name}>
                    <th scope="row">{l.name}</th>
                    <td>
                      <LayerStateBadge state={l.state} />
                    </td>
                    <td className="num">{formatValue(l.value)}</td>
                    <td className="num">{formatValue(l.threshold)}</td>
                    <td>{l.detail || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {(card.sets ?? []).length > 0 && (
              <table className={styles.table} aria-label="Corpus sets">
                <thead>
                  <tr>
                    <th scope="col">Corpus set</th>
                    <th scope="col">Probes</th>
                    <th scope="col">Byte parity</th>
                    <th scope="col">Verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {(card.sets ?? []).map((s) => (
                    <tr key={s.set}>
                      <th scope="row" className="mono">
                        {s.set}
                        {s.held_out && <span className={styles.muted}> (held out)</span>}
                      </th>
                      <td className="num">{formatInt(s.probes)}</td>
                      <td className="num">{formatPercent(s.byte_parity)}</td>
                      <td>
                        <VerdictBadge verdict={s.verdict} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </>
        ) : (
          <EmptyState
            compact
            title="No scorecard for this version"
            description="The lab has not measured it."
          />
        )}
        {card && <LabSource provenance={card.provenance} worker={card.worker} job={card.job} />}
        <DriftCheck drift={version.drift} />
        <MeasureRequest name={name} version={versionOf(version.profile)} />
      </div>
    </Card>
  );
}

/** Fidelity scorecard of every version, per layer, with the profile's miss statistics. */
export function ScorecardTab({ scorecard }: { scorecard: S.ProfileScorecard }) {
  const [selected, setSelected] = useSearchParamState('version', '');
  const current =
    scorecard.versions.find((v) => versionOf(v.profile) === selected) ?? scorecard.versions[0];
  const m = scorecard.misses;
  return (
    <div className={styles.panel}>
      <section className={styles.tiles} aria-label="Misses of this profile">
        <StatTile label="Open misses" value={m.open} attentionWhenNonZero />
        <StatTile label="Replay pending or done" value={m.in_lab} />
        <StatTile label="Closed misses" value={m.closed} />
        <StatTile label="Requests without an exact answer" value={m.requests} />
        <StatTile
          label="Median hours to close"
          // The server's `null` is "there is none", not the tile's "still being read".
          value={m.median_hours_to_close ?? undefined}
          format={(n) => n.toFixed(1)}
          {...(m.median_hours_to_close == null && { hint: 'No miss has been closed' })}
        />
      </section>
      <table className={styles.table} aria-label="Versions">
        <thead>
          <tr>
            <th scope="col">Version</th>
            <th scope="col">Channel</th>
            <th scope="col">Gate</th>
            <th scope="col">Signature</th>
            <th scope="col">Lab verdict</th>
            <th scope="col">Score</th>
          </tr>
        </thead>
        <tbody>
          {scorecard.versions.map((v) => {
            const isCurrent = v.profile === current?.profile;
            return (
              <tr key={v.profile} aria-current={isCurrent ? 'true' : undefined}>
                <th scope="row">
                  <button
                    type="button"
                    className={styles.probeButton}
                    aria-pressed={isCurrent}
                    onClick={() => setSelected(versionOf(v.profile))}
                  >
                    {versionOf(v.profile)}
                  </button>
                </th>
                <td>
                  <ChannelBadge channel={v.channel} />
                </td>
                <td>
                  <GateBadge status={v.gate?.status} />
                </td>
                <td>
                  <SignatureBadge status={v.signature?.status} />
                  {v.signature?.key_id ? (
                    <span className={styles.muted}> {v.signature.key_id}</span>
                  ) : null}
                </td>
                <td>{v.scorecard ? <VerdictBadge verdict={v.scorecard.verdict} /> : '—'}</td>
                <td className="num">{v.scorecard?.score ?? '—'}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {current && <Layers key={current.profile} name={scorecard.profile} version={current} />}
    </div>
  );
}
