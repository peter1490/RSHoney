/** The actions of a session (`runSessionAction`), as the console names them. */

import type { SessionAction } from '@/api/schemas';

export const ACTION_LABEL: Record<SessionAction, string> = {
  replay_in_lab: 'Replay in lab',
  draft_rule: 'Draft detection rule',
  open_case: 'Open case',
  block_source: 'Block source',
  watch: 'Watch',
  end_session: 'End session',
  hand_over_to_twin: 'Hand over to twin',
};

/** What to look at before asking again for something that may have been done. */
export const CHECK_FIRST: Record<SessionAction, string> = {
  replay_in_lab: 'Look for its findings before replaying it again.',
  draft_rule: 'Look at the rule drafts before trying again.',
  open_case: 'Look at the cases before trying again: a second try opens a second case.',
  block_source: 'The address may already be in the feeds: look at them before trying again.',
  watch: 'Look at your pins before trying again.',
  end_session: 'Look at the kill switches before trying again.',
  hand_over_to_twin: 'The session may already be with a twin: look before trying again.',
};
