import { BellRing, Pause, Play, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router';
import { isApiError, useNotConfigured, type StreamState, outcomeUnknown } from '@/api';
import type { Severity } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import {
  Button,
  EmptyState,
  Field,
  NotConfiguredNotice,
  Page,
  PageHeader,
  Select,
  cx,
  describeError,
  useToast,
} from '@/components';
import { SEVERITIES, SEVERITY_LABEL, SEVERITY_RANK, isOneOf } from '@/domain/vocab';
import { DataTable, QueryBar } from '@/investigation';
import { formatInt } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { quoteValue } from '@/lib/query';
import { feedColumns } from './columns';
import { useCreatePin, useLiveFields, useLiveSessions, usePinnedTargets } from './data';
import {
  MAX_FEED_ROWS,
  applyEvents,
  emptyFeed,
  productOf,
  queueEvents,
  resumeFeed,
  type Feed,
  type FeedRow,
} from './feed';
import styles from './live.module.css';

/** Selection pivots and pins are capped so that queries stay readable and requests few. */
const MAX_PIVOT = 50;
const MAX_PINS_AT_ONCE = 20;

/** A query matching any of the values; values are quoted with the grammar's own helper. */
export function pivot(field: string, values: Iterable<string>): string {
  const unique = [...new Set(values)].slice(0, MAX_PIVOT);
  return unique.map((v) => `${field}:${quoteValue(v)}`).join(' OR ');
}

/** `severity:` clause for "at least" a severity (§6 order). */
export function atLeast(min: Severity): string {
  return SEVERITIES.filter((s) => SEVERITY_RANK[s] >= SEVERITY_RANK[min])
    .map((s) => `severity:${s}`)
    .join(' OR ');
}

/** The filter sent to the API: the query bar's text and the severity floor, both applied. */
export function liveQuery(q: string, min: string): string {
  const parts = [q.trim(), isOneOf(SEVERITIES, min) ? atLeast(min) : ''].filter(Boolean);
  if (parts.length < 2) return parts[0] ?? '';
  return parts.map((p) => `(${p})`).join(' AND ');
}

function retryText(ms: number | null): string {
  if (ms === null) return '';
  return ms < 1000 ? 'now' : `in ${Math.ceil(ms / 1000)} s`;
}

/** What the stream is doing, in words; with a reconnect button once it stopped. */
function StreamStatusLine({
  state,
  paused,
  onRestart,
}: {
  state: StreamState;
  paused: boolean;
  onRestart: () => void;
}) {
  let text: string;
  let tone: 'ok' | 'warning' | 'danger' = 'ok';
  const e = state.error;
  switch (state.status) {
    case 'idle':
      text = 'Not connected.';
      break;
    case 'connecting':
      text = state.connections > 0 ? 'Reconnecting…' : 'Connecting…';
      break;
    case 'open':
      text = paused ? 'Live, paused: new activity waits below.' : 'Live.';
      break;
    case 'retrying':
      tone = 'warning';
      text =
        e?.code === 'too_many_streams'
          ? `Too many live views are open for your account. Close another live tab; retrying ${retryText(state.retryInMs)}.`
          : e
            ? `Connection lost (${describeError(e)}). Retrying ${retryText(state.retryInMs)}.`
            : `The server closed the feed. Reconnecting ${retryText(state.retryInMs)}.`;
      break;
    case 'stopped':
      tone = 'danger';
      text = e ? `Stopped: ${describeError(e)}` : 'Stopped.';
      break;
  }
  return (
    <div
      role="status"
      aria-label="Live feed status"
      className={cx(
        tone === 'ok' ? styles.status : styles.notice,
        tone === 'danger' && styles.danger,
      )}
    >
      <span>{text}</span>
      {state.status === 'stopped' && e?.code !== 'invalid_filter' && !e?.isUnauthenticated && (
        <Button size="sm" onClick={onRestart}>
          Reconnect
        </Button>
      )}
    </div>
  );
}

/**
 * Live feed (docs/05 §2.2): sessions as they happen, from the API's server-sent events. The
 * filter (query bar and severity floor) is in the URL; pausing holds new activity in a bounded
 * queue; the buffer keeps the latest sessions only. Dropped events (`lagged`) are announced.
 * Opening a row follows the session in its own view; sessions and actors can be pinned.
 */
export function LivePage() {
  const navigate = useNavigate();
  const location = useLocation();
  const toast = useToast();
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const [min, setMin] = useSearchParamState('min', '', { replace: false });
  const [pausedParam, setPausedParam] = useSearchParamState('paused', '');
  const paused = pausedParam === '1';
  const effective = liveQuery(query, min);

  const fields = useLiveFields();
  const pinned = usePinnedTargets();
  const createPin = useCreatePin();
  const pinRefused = useNotConfigured('pinForNotification');
  const [feed, setFeed] = useState<Feed>(() => emptyFeed(effective));
  const current = feed.q === effective ? feed : emptyFeed(effective);

  // Events arrive in bounded batches (one render per batch, not per event): the stream helper
  // drops the oldest waiting events when this page cannot keep up, and counts them (`skipped`).
  const stream = useLiveSessions(effective, {
    onBatch: (events) =>
      setFeed((f) => {
        const base = f.q === effective ? f : emptyFeed(effective);
        const data = events.map((e) => e.data);
        return paused ? queueEvents(base, data) : applyEvents(base, data);
      }),
  });

  const filterErrors =
    isApiError(stream.error) && stream.error.code === 'invalid_filter'
      ? stream.error.fieldErrors
      : [];

  const columns = useMemo(() => feedColumns(pinned.targets), [pinned.targets]);

  const togglePause = () => {
    if (paused) {
      setFeed((f) => resumeFeed(f.q === effective ? f : emptyFeed(effective)));
      setPausedParam('');
    } else setPausedParam('1');
  };

  const pinMany = async (target: 'session' | 'actor', ids: readonly string[]) => {
    const unique = [...new Set(ids)].slice(0, MAX_PINS_AT_ONCE);
    let created = 0;
    let already = 0;
    const failures: string[] = [];
    let unsure = false;
    for (const target_id of unique) {
      try {
        await createPin.create({ target, target_id });
        created += 1;
      } catch (err) {
        if (isApiError(err) && err.code === 'already_exists') already += 1;
        else {
          failures.push(describeError(err));
          unsure ||= outcomeUnknown(err);
        }
      }
    }
    const what = target === 'session' ? 'session' : 'actor';
    toast.show({
      title: unsure
        ? 'Some pins: outcome unknown'
        : failures.length
          ? 'Some pins failed'
          : 'Pinned for notification',
      description: [
        created ? `${created} ${what}${created > 1 ? 's' : ''} pinned.` : '',
        already ? `${already} already pinned.` : '',
        failures[0] ?? '',
      ]
        .filter(Boolean)
        .join(' '),
      tone: failures.length ? 'danger' : 'success',
    });
  };

  const open = (r: FeedRow) => navigate(withGlobalParams(paths.session(r.key), location.search));
  const sessionsLink = withGlobalParams(
    effective ? paths.sessionsQuery(effective) : paths.sessions,
    location.search,
  );

  return (
    <Page>
      <PageHeader
        title="Live feed"
        description="Sessions as they happen. Open a row to follow a session in progress."
        actions={
          <>
            <Button
              icon={
                paused ? (
                  <Play size={14} aria-hidden="true" />
                ) : (
                  <Pause size={14} aria-hidden="true" />
                )
              }
              onClick={togglePause}
            >
              {paused ? 'Resume' : 'Pause'}
            </Button>
            <Button
              variant="ghost"
              icon={<Trash2 size={14} aria-hidden="true" />}
              onClick={() => setFeed(emptyFeed(effective))}
              disabled={current.rows.length === 0 && current.pending.length === 0}
            >
              Clear
            </Button>
            <Link to={withGlobalParams(paths.pins, location.search)} className={styles.linkAction}>
              <BellRing size={14} aria-hidden="true" /> My pins
            </Link>
          </>
        }
      />
      <NotConfiguredNotice
        operation="pinForNotification"
        consequence="Sessions and actors cannot be pinned for notification."
      />
      <div className={styles.controls}>
        <div className={styles.toolbar}>
          <div style={{ flex: '1 1 480px' }}>
            <QueryBar
              value={query}
              onSubmit={setQuery}
              fields={fields.fields}
              label="Live filter"
              placeholder="e.g. decoy:dcy_… OR actor:act_… vuln:CVE-2024-3400 profile:fortios@*"
            />
          </div>
          <Field label="Severity at least">
            <Select
              size="sm"
              value={isOneOf(SEVERITIES, min) ? min : ''}
              onChange={(v) => setMin(v)}
              options={[
                { value: '', label: 'Any' },
                ...[...SEVERITIES].reverse().map((s) => ({ value: s, label: SEVERITY_LABEL[s] })),
              ]}
            />
          </Field>
        </div>
        {filterErrors.length > 0 && (
          <ul className={styles.errors} role="alert" aria-label="Query errors">
            {filterErrors.map((e, i) => (
              <li key={i}>{e.message}</li>
            ))}
          </ul>
        )}
        <StreamStatusLine state={stream} paused={paused} onRestart={stream.restart} />
        {stream.lagged > 0 && (
          <div className={styles.notice} role="alert">
            <span>
              The API dropped {formatInt(stream.lagged)} event{stream.lagged > 1 ? 's' : ''} because
              this view could not keep up. Some activity is missing here.
            </span>
            <Link to={sessionsLink}>Search these sessions</Link>
          </div>
        )}
        {stream.skipped > 0 && (
          <div className={styles.notice} role="alert">
            <span>
              This page skipped {formatInt(stream.skipped)} update
              {stream.skipped > 1 ? 's' : ''} it could not render in time. Some activity is missing
              here.
            </span>
            <Link to={sessionsLink}>Search these sessions</Link>
          </div>
        )}
        {stream.malformed > 0 && (
          <div className={styles.notice} role="note">
            {formatInt(stream.malformed)} malformed event{stream.malformed > 1 ? 's were' : ' was'}{' '}
            ignored.
          </div>
        )}
        {paused && (
          <div className={cx(styles.notice, styles.info)} role="note">
            <span>
              Paused: {formatInt(current.pending.length)} update
              {current.pending.length === 1 ? '' : 's'} waiting
              {current.pendingDropped > 0
                ? `, ${formatInt(current.pendingDropped)} older ones dropped`
                : ''}
              .
            </span>
            <Button size="sm" onClick={togglePause}>
              Resume
            </Button>
          </div>
        )}
        {current.evicted > 0 && (
          <div className={cx(styles.notice, styles.info)} role="note">
            <span>
              Showing the latest {formatInt(MAX_FEED_ROWS)} sessions; {formatInt(current.evicted)}{' '}
              older left this view.
            </span>
            <Link to={sessionsLink}>Search them</Link>
          </div>
        )}
      </div>
      <DataTable
        label="Live sessions"
        stateKey="live"
        rows={current.rows}
        columns={columns}
        rowKey={(r) => r.key}
        selectable
        onRowActivate={open}
        rowTone={(r) =>
          r.event.session.severity === 'critical'
            ? 'danger'
            : pinned.targets.has(`session:${r.key}`) ||
                (r.event.session.actor_id &&
                  pinned.targets.has(`actor:${r.event.session.actor_id}`))
              ? 'warning'
              : null
        }
        height={560}
        exportName="live-sessions"
        selectionActions={(rows) => (
          <>
            <Button
              size="sm"
              onClick={() =>
                setQuery(
                  pivot(
                    'decoy',
                    rows.flatMap((r) =>
                      r.event.session.decoy_id ? [r.event.session.decoy_id] : [],
                    ),
                  ),
                )
              }
              disabled={!rows.some((r) => r.event.session.decoy_id)}
            >
              Only these decoys
            </Button>
            <Button
              size="sm"
              onClick={() =>
                setQuery(
                  rows
                    .flatMap((r) => {
                      const p = productOf(r.event.session.profile);
                      return p ? [p] : [];
                    })
                    .filter((p, i, all) => all.indexOf(p) === i)
                    .slice(0, MAX_PIVOT)
                    .map((p) => `profile:${quoteValue(`${p}@*`)}`)
                    .join(' OR '),
                )
              }
              disabled={!rows.some((r) => productOf(r.event.session.profile))}
            >
              Only these products
            </Button>
            <Button
              size="sm"
              onClick={() =>
                setQuery(
                  pivot(
                    'vuln',
                    rows.flatMap((r) => r.event.session.vulns ?? []),
                  ),
                )
              }
              disabled={!rows.some((r) => (r.event.session.vulns ?? []).length > 0)}
            >
              Only these exploits
            </Button>
            <Button
              size="sm"
              onClick={() =>
                setQuery(
                  pivot(
                    'actor',
                    rows.flatMap((r) =>
                      r.event.session.actor_id ? [r.event.session.actor_id] : [],
                    ),
                  ),
                )
              }
              disabled={!rows.some((r) => r.event.session.actor_id)}
            >
              Only these actors
            </Button>
            <Button
              size="sm"
              icon={<BellRing size={14} aria-hidden="true" />}
              loading={createPin.isPending}
              disabled={!!pinRefused}
              title={pinRefused?.detail}
              onClick={() =>
                void pinMany(
                  'session',
                  rows.map((r) => r.key),
                )
              }
            >
              Pin sessions
            </Button>
            <Button
              size="sm"
              icon={<BellRing size={14} aria-hidden="true" />}
              loading={createPin.isPending}
              onClick={() =>
                void pinMany(
                  'actor',
                  rows.flatMap((r) => (r.event.session.actor_id ? [r.event.session.actor_id] : [])),
                )
              }
              disabled={!!pinRefused || !rows.some((r) => r.event.session.actor_id)}
              title={pinRefused?.detail}
            >
              Pin actors
            </Button>
          </>
        )}
        emptyState={
          <EmptyState
            title={
              stream.status === 'connecting' || stream.status === 'idle'
                ? 'Waiting for the feed'
                : paused
                  ? 'Paused'
                  : 'No activity yet'
            }
            description={
              effective
                ? 'Sessions matching the filter appear here as they happen.'
                : 'Sessions appear here as they happen.'
            }
          />
        }
      />
    </Page>
  );
}
