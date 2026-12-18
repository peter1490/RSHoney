/**
 * The live feed's bounded buffer: one row per session (its latest event), newest first, at most
 * `max` rows. While paused, events wait in a bounded queue. Pure functions, tested on their own.
 */

import type { LiveEvent } from '@/api/schemas';

export interface FeedRow {
  /** Session identifier. */
  key: string;
  event: LiveEvent;
  /** Events received for this session since the feed started. */
  events: number;
}

export interface Feed {
  /** The filter the rows were received with; another filter starts an empty feed. */
  q: string;
  rows: readonly FeedRow[];
  /** Rows pushed out of the buffer by newer ones. */
  evicted: number;
  /** Events received while paused, oldest first. */
  pending: readonly LiveEvent[];
  /** Events dropped from the pause queue because it was full. */
  pendingDropped: number;
}

/** Rows kept on screen; older sessions leave the feed (the Sessions search has them all). */
export const MAX_FEED_ROWS = 5_000;

export function emptyFeed(q: string): Feed {
  return { q, rows: [], evicted: 0, pending: [], pendingDropped: 0 };
}

/** Applies events in arrival order: each moves its session to the top with its latest state. */
export function applyEvents(feed: Feed, events: readonly LiveEvent[], max = MAX_FEED_ROWS): Feed {
  if (events.length === 0) return feed;
  const previous = new Map(feed.rows.map((r) => [r.key, r]));
  const latest = new Map<string, FeedRow>();
  for (const event of events) {
    const key = event.session.id;
    const before = latest.get(key) ?? previous.get(key);
    latest.delete(key);
    latest.set(key, { key, event, events: (before?.events ?? 0) + 1 });
  }
  const fresh = [...latest.values()].reverse();
  const kept = feed.rows.filter((r) => !latest.has(r.key));
  const all = [...fresh, ...kept];
  const overflow = Math.max(0, all.length - max);
  return {
    ...feed,
    rows: overflow > 0 ? all.slice(0, max) : all,
    evicted: feed.evicted + overflow,
  };
}

/** Queues an event while paused; the oldest waiting events go when the queue is full. */
export function queueEvent(feed: Feed, event: LiveEvent, max = MAX_FEED_ROWS): Feed {
  return queueEvents(feed, [event], max);
}

/** Queues a batch of events while paused (oldest first), bounded like `queueEvent`. */
export function queueEvents(feed: Feed, events: readonly LiveEvent[], max = MAX_FEED_ROWS): Feed {
  if (events.length === 0) return feed;
  const pending = [...feed.pending, ...events];
  const overflow = Math.max(0, pending.length - max);
  return {
    ...feed,
    pending: overflow > 0 ? pending.slice(overflow) : pending,
    pendingDropped: feed.pendingDropped + overflow,
  };
}

/** Resumes: the queued events are applied in order. */
export function resumeFeed(feed: Feed, max = MAX_FEED_ROWS): Feed {
  return { ...applyEvents(feed, feed.pending, max), pending: [] };
}

/** Product name of a profile reference (`name@version` → `name`). */
export function productOf(profile: string | null | undefined): string | null {
  const name = (profile ?? '').split('@')[0] ?? '';
  return name === '' ? null : name;
}
