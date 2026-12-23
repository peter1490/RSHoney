/**
 * The fidelity lab's state in words. The lab is an outbound-only worker that asks the server
 * for jobs, so a job that nobody has taken is waiting, not running, whatever asked for it.
 */

import type { LabJobKind, LabJobView, LabPresence, LabWorkerPresence } from '@/api/schemas';
import { formatRelative, formatTimestamp } from '@/lib/format';

export const LAB_KIND_LABEL: Record<LabJobKind, string> = {
  miss_replay: 'Replay of a miss',
  session_replay: 'Replay of a session',
  score: 'Fidelity score',
  drift: 'Drift check',
};

/** When a worker last called, and that a queued job waits for one. `null`: not said. */
export function labPresenceText(
  presence: LabPresence | null | undefined,
  now: number,
): string | null {
  if (!presence) return null;
  const seen = presence.worker_last_seen;
  return seen
    ? `A lab worker last called ${formatRelative(seen, now)}. A queued job waits until a worker takes it.`
    : 'No worker with a valid key has called: queued jobs wait until one does.';
}

/** Whether a lab worker is there now (`getLabPresence`). */
export function labWorkerText(presence: LabWorkerPresence, now: number): string {
  const seen = presence.last_seen;
  if (presence.connected)
    return `A lab worker is connected${seen ? ` (last called ${formatRelative(seen, now)})` : ''}.`;
  return seen
    ? `No lab worker is connected: one last called ${formatRelative(seen, now)}. A queued replay waits until one calls.`
    : 'No lab worker has called: a queued replay waits until one does.';
}

export type LabTone = 'neutral' | 'info' | 'success' | 'warning' | 'danger';

export interface LabStanding {
  label: string;
  tone: LabTone;
  /** Who holds it, or why it waits; `null` when there is nothing to add. */
  detail: string | null;
}

/** Where a job stands, in words a person can act on. */
export function labJobStanding(
  job: Pick<LabJobView, 'state' | 'lease_expires_at' | 'not_before' | 'worker'>,
  now: number,
): LabStanding {
  switch (job.state) {
    case 'queued':
      return job.not_before && Date.parse(job.not_before) > now
        ? {
            label: 'Waiting to retry',
            tone: 'warning',
            detail: `not offered to a worker before ${formatTimestamp(job.not_before)}`,
          }
        : { label: 'Waiting for a worker', tone: 'neutral', detail: null };
    case 'leased': {
      const until = job.lease_expires_at;
      const holder = job.worker?.name ?? 'a worker';
      // The server's sweep puts a lapsed job back in the queue; until it does, it is waiting.
      return until && Date.parse(until) <= now
        ? {
            label: 'Lease lapsed, waiting',
            tone: 'warning',
            detail: `${holder} stopped renewing it: it is tried again, or fails after its last try`,
          }
        : {
            label: 'Held by a worker',
            tone: 'info',
            detail: `${holder}${until ? `, lease until ${formatTimestamp(until)}` : ''}`,
          };
    }
    case 'done':
      // A worker reported. A replay of which nothing could be sent ends here too: its result,
      // on the miss or the session, says it failed.
      return { label: 'Reported', tone: 'neutral', detail: null };
    case 'failed':
      return { label: 'Failed', tone: 'danger', detail: null };
  }
}
