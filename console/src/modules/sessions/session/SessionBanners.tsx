import { Radio, X } from 'lucide-react';
import { Link, useLocation } from 'react-router';
import type { ApiStreamState } from '@/api';
import type { LiveEvent, SessionActionResult } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useNowTicking } from '@/app/time';
import { Button, IconButton, describeError } from '@/components';
import { labPresenceText } from '@/domain/lab';
import { ACTION_LABEL } from '@/domain/sessionActions';
import { formatTimestamp } from '@/lib/format';
import styles from './session.module.css';

/**
 * What a session action created, with links to it (docs/05 W1 "opens a case", W7 "a temporary
 * detection rule is generated and tested"): the case, the rule draft to test, the watch, the
 * lab replay or the feed entry.
 */
export function ActionResultBanner({
  result,
  onClose,
}: {
  result: SessionActionResult;
  onClose: () => void;
}) {
  const location = useLocation();
  const now = useNowTicking();
  const link = (to: string) => withGlobalParams(to, location.search);
  const queued = result.status !== 'done';
  return (
    <div className={`${styles.banner} ${styles.bannerInfo}`} role="status">
      <span className={styles.chips}>
        <strong>{ACTION_LABEL[result.action]}:</strong>
        <span>
          {!queued
            ? 'done.'
            : result.action === 'replay_in_lab'
              ? 'queued: it waits for a lab worker.'
              : 'queued, it completes in the background.'}
        </span>
        {result.case_id && (
          <Link to={link(paths.case(result.case_id))}>Open case {result.case_id}</Link>
        )}
        {result.draft && (
          <Link to={link(paths.ruleDraft(result.draft))}>Test the rule draft {result.draft}</Link>
        )}
        {result.pin && <Link to={link(paths.pin(result.pin))}>Watch {result.pin}</Link>}
        {result.lab_replay && (
          <span>
            <Link to={link(paths.labJobs(result.lab_replay))}>Lab replay {result.lab_replay}</Link>:
            once a worker reports, its findings are on the Lab tab.{' '}
            {labPresenceText(result.lab, now)}
          </span>
        )}
        {(result.refused?.length ?? 0) > 0 && (
          <span>
            {result.refused?.length} of its transactions are not replayed:{' '}
            {[...new Set(result.refused?.map((x) => x.reason))].join('; ')}.
          </span>
        )}
        {result.feed_entry && (
          <span>
            Published to the blocking feeds until {formatTimestamp(result.feed_entry.expires_at)}.
          </span>
        )}
        {result.command && result.action === 'end_session' && (
          <>
            <Link to={link(paths.killSwitch(result.command))}>Kill switch {result.command}</Link>
            <span>The connection drops when the node takes the kill list: check it there.</span>
          </>
        )}
        {result.command && result.action !== 'end_session' && (
          <span>
            Command <span className={styles.mono}>{result.command}</span>
          </span>
        )}
      </span>
      <IconButton
        size="sm"
        label="Dismiss"
        icon={<X size={13} aria-hidden="true" />}
        onClick={onClose}
      />
    </div>
  );
}

function retryText(ms: number | null): string {
  if (ms === null) return '';
  return ms < 1000 ? 'now' : `in ${Math.ceil(ms / 1000)} s`;
}

/**
 * Following a session in progress (docs/05 §2.2): the live feed, filtered on this session,
 * refreshes the page as the session goes on. Says when updates stopped and why.
 */
export function FollowBanner({ stream, last }: { stream: ApiStreamState; last: LiveEvent | null }) {
  let text: string;
  let tone = styles.bannerInfo;
  switch (stream.status) {
    case 'idle':
    case 'connecting':
      text = 'Session in progress: connecting to the live feed…';
      break;
    case 'open':
      text = last
        ? `Session in progress, followed live: last update ${formatTimestamp(last.at)}.`
        : 'Session in progress, followed live: the page refreshes as it goes on.';
      break;
    case 'retrying':
      tone = styles.bannerWarning;
      text =
        stream.error?.code === 'too_many_streams'
          ? `Too many live views are open for your account; retrying ${retryText(stream.retryInMs)}.`
          : `Live updates interrupted; retrying ${retryText(stream.retryInMs)}.`;
      break;
    case 'stopped':
      tone = styles.bannerWarning;
      text = stream.error
        ? `Live updates stopped: ${describeError(stream.error)}`
        : 'Live updates stopped.';
      break;
  }
  return (
    <div className={`${styles.banner} ${tone}`} role="status" aria-label="Live follow status">
      <Radio size={16} aria-hidden="true" />
      <span>{text}</span>
      {stream.status === 'stopped' && !stream.error?.isUnauthenticated && (
        <Button size="sm" onClick={stream.restart}>
          Reconnect
        </Button>
      )}
    </div>
  );
}
