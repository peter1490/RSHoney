import {
  BookmarkPlus,
  Briefcase,
  FlaskConical,
  Octagon,
  Repeat,
  ShieldBan,
  Siren,
} from 'lucide-react';
import { useState, type ReactNode } from 'react';
import {
  errorSentence,
  isApiError,
  mayHaveBeenDone,
  useInvalidateModules,
  useNotConfigured,
} from '@/api';
import type {
  Permission,
  SessionAction,
  SessionActionBody,
  SessionActionResult,
  SessionDetail,
} from '@/api/schemas';
import { useAuth, type Decision } from '@/auth';
import {
  Button,
  Dialog,
  Field,
  Textarea,
  TextInput,
  describeError,
  useToast,
  NotConfiguredNotice,
} from '@/components';
import { useSessionAction } from '../data';

/**
 * Permissions of each action, as the description of `runSessionAction` states them (the
 * contract's access block only lists their union). Any one of the listed permissions suffices.
 */
export const ACTION_PERMISSIONS: Record<SessionAction, readonly Permission[]> = {
  replay_in_lab: ['deception.manage', 'cases.write'],
  draft_rule: ['detection.write'],
  open_case: ['cases.write'],
  block_source: ['feeds.publish'],
  watch: ['data.read'],
  end_session: ['killswitch.trigger'],
  hand_over_to_twin: ['deception.manage'],
};

/** Actions the API refuses without a reason; they also change something outside the console. */
export const CONFIRMED_ACTIONS = ['block_source', 'end_session', 'hand_over_to_twin'] as const;
type ConfirmedAction = (typeof CONFIRMED_ACTIONS)[number];

function isConfirmed(action: SessionAction): action is ConfirmedAction {
  return (CONFIRMED_ACTIONS as readonly string[]).includes(action);
}

const ORDER: readonly SessionAction[] = [
  'replay_in_lab',
  'draft_rule',
  'open_case',
  'watch',
  'hand_over_to_twin',
  'block_source',
  'end_session',
];

export const ACTION_LABEL: Record<SessionAction, string> = {
  replay_in_lab: 'Replay in lab',
  draft_rule: 'Draft detection rule',
  open_case: 'Open case',
  block_source: 'Block source',
  watch: 'Watch',
  end_session: 'End session',
  hand_over_to_twin: 'Hand over to twin',
};

const ACTION_ICON: Record<SessionAction, ReactNode> = {
  replay_in_lab: <FlaskConical size={14} aria-hidden="true" />,
  draft_rule: <Siren size={14} aria-hidden="true" />,
  open_case: <Briefcase size={14} aria-hidden="true" />,
  block_source: <ShieldBan size={14} aria-hidden="true" />,
  watch: <BookmarkPlus size={14} aria-hidden="true" />,
  end_session: <Octagon size={14} aria-hidden="true" />,
  hand_over_to_twin: <Repeat size={14} aria-hidden="true" />,
};

const CONFIRM_TEXT: Record<ConfirmedAction, { title: string; description: string; go: string }> = {
  block_source: {
    title: 'Block the source address?',
    description:
      'The address is published to the blocking feeds the firewalls consume, until it expires.',
    go: 'Publish block',
  },
  end_session: {
    title: 'End this session?',
    description:
      'This queues a kill switch for the session. The decoy drops the attacker’s connection when its node takes the new kill list, not at once. The attacker will notice.',
    go: 'End session',
  },
  hand_over_to_twin: {
    title: 'Hand the session over to a twin?',
    description: 'A dressed twin takes over the conversation; its answers are synthetic.',
    go: 'Hand over',
  },
};

const DAY_S = 86_400;

/** What to look at before asking again for something that may have been done. */
const CHECK_FIRST: Record<SessionAction, string> = {
  replay_in_lab: 'Look for its findings before replaying it again.',
  draft_rule: 'Look at the rule drafts before trying again.',
  open_case: 'Look at the cases before trying again: a second try opens a second case.',
  block_source: 'The address may already be in the feeds: look at them before trying again.',
  watch: 'Look at your pins before trying again.',
  end_session: 'Look at the kill switches before trying again.',
  hand_over_to_twin: 'The session may already be with a twin: look before trying again.',
};

/** Decision for an action: allowed when any of its permissions is. */
export function decideAction(decide: (p: Permission) => Decision, action: SessionAction): Decision {
  const decisions = ACTION_PERMISSIONS[action].map(decide);
  return (
    decisions.find((d) => d.allowed) ??
    decisions[0] ?? {
      allowed: false,
      mode: null,
      reason: 'Unknown action',
      permission: null,
      needsGrant: false,
    }
  );
}

/**
 * One action's button: disabled when the caller's permissions refuse it, or once the server
 * said it has nothing configured to do it (then with the server's words). While it waits for its
 * own answer it does nothing and says so; "End session" is never held back.
 */
function ActionButton({
  action,
  decision,
  waiting,
  onClick,
}: {
  action: SessionAction;
  decision: Decision;
  /** It was sent and has no answer yet. */
  waiting: boolean;
  onClick: () => void;
}) {
  const missing = useNotConfigured('runSessionAction', action);
  return (
    <Button
      size="sm"
      variant={isConfirmed(action) ? 'danger' : 'secondary'}
      icon={ACTION_ICON[action]}
      disabled={!decision.allowed || !!missing}
      loading={waiting && action !== 'end_session'}
      keepFocus
      title={decision.reason || missing?.detail || (waiting ? 'Sent: no answer yet' : undefined)}
      onClick={onClick}
    >
      {ACTION_LABEL[action]}
    </Button>
  );
}

function resultText(r: SessionActionResult): string {
  const made = [
    r.case_id && `case ${r.case_id}`,
    r.draft && `rule draft ${r.draft}`,
    r.lab_replay && `lab replay ${r.lab_replay}`,
    r.pin && `watch ${r.pin}`,
    r.feed_entry && `feed entry until ${r.feed_entry.expires_at}`,
    // What ends a session is a session kill switch: the command is its identifier.
    r.command && `${r.action === 'end_session' ? 'kill switch' : 'command'} ${r.command}`,
  ].filter(Boolean);
  const status =
    r.status === 'done'
      ? 'Done'
      : r.action === 'replay_in_lab'
        ? 'Queued: it waits for a lab worker'
        : 'Queued: it completes in the background';
  return made.length ? `${status} (${made.join(', ')}).` : `${status}.`;
}

/** The actions this server refuses for want of an adapter. */
const REFUSABLE: readonly SessionAction[] = ['watch', 'hand_over_to_twin', 'replay_in_lab'];

/** Why those of them it has not configured are off, in its words, on the session's page. */
export function SessionActionNotices() {
  return (
    <>
      {REFUSABLE.map((a) => (
        <NotConfiguredNotice
          key={a}
          operation="runSessionAction"
          variant={a}
          consequence={`“${ACTION_LABEL[a]}” is not available.`}
        />
      ))}
    </>
  );
}

/**
 * Session actions (docs/05 §2.3). Buttons the caller's permissions refuse are disabled with the
 * reason; the three outward-facing actions ask for a reason in a dialog. The API accepts an
 * action for processing (202) and the result says whether it is done or queued. Nothing is
 * retried automatically.
 */
export function SessionActions({
  session,
  onResult,
}: {
  session: SessionDetail;
  /** The API's record of an action that was accepted (links to what it created). */
  onResult?: (result: SessionActionResult) => void;
}) {
  const { decide } = useAuth();
  const action = useSessionAction(session.id);
  const invalidate = useInvalidateModules();
  const toast = useToast();
  const [confirm, setConfirm] = useState<ConfirmedAction | null>(null);
  const [sent, setSent] = useState<readonly SessionAction[]>([]);
  const [reason, setReason] = useState('');
  const [ttlDays, setTtlDays] = useState('7');

  const run = async (a: SessionAction, body: SessionActionBody) => {
    setSent((s) => [...s, a]);
    try {
      const { body: res } = await action.run(a, body);
      if (a === 'end_session') void invalidate(['fleet']);
      onResult?.(res);
      toast.show({
        title: ACTION_LABEL[a],
        description: resultText(res),
        tone: res.status === 'done' ? 'success' : 'info',
      });
    } catch (err) {
      // A lost or unreadable answer, or a failure after the server took the request, is not a
      // failure of the action. Ending a session engages a kill switch, and the server can also
      // answer 409 once one is recorded.
      const unsure =
        mayHaveBeenDone(err) || (a === 'end_session' && isApiError(err) && err.status === 409);
      if (unsure && a === 'end_session') void invalidate(['fleet']);
      toast.show({
        title: unsure ? `${ACTION_LABEL[a]}: outcome unknown` : `${ACTION_LABEL[a]} failed`,
        description: unsure ? `${errorSentence(err)} ${CHECK_FIRST[a]}` : describeError(err),
        tone: 'danger',
      });
    } finally {
      setSent((s) => s.filter((x) => x !== a));
    }
  };

  const open = (a: SessionAction) => {
    if (isConfirmed(a)) {
      setReason('');
      setTtlDays('7');
      setConfirm(a);
    } else void run(a, {});
  };

  const ttl = Number.parseInt(ttlDays, 10);
  const ttlValid = Number.isInteger(ttl) && ttl >= 1 && ttl <= 90;
  const canSubmit = reason.trim().length > 0 && (confirm !== 'block_source' || ttlValid);
  const submit = () => {
    if (!confirm || !canSubmit) return;
    const body: SessionActionBody = { reason: reason.trim() };
    if (confirm === 'block_source') body.ttl_seconds = ttl * DAY_S;
    const a = confirm;
    setConfirm(null);
    void run(a, body);
  };

  return (
    <>
      {ORDER.map((a) => (
        <ActionButton
          key={a}
          action={a}
          decision={decideAction(decide, a)}
          waiting={sent.includes(a)}
          onClick={() => open(a)}
        />
      ))}
      {confirm && (
        <Dialog
          open
          onClose={() => setConfirm(null)}
          title={CONFIRM_TEXT[confirm].title}
          description={CONFIRM_TEXT[confirm].description}
          size="sm"
          footer={
            <>
              <Button variant="ghost" onClick={() => setConfirm(null)}>
                Cancel
              </Button>
              <Button variant="danger" disabled={!canSubmit} onClick={submit}>
                {CONFIRM_TEXT[confirm].go}
              </Button>
            </>
          }
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              submit();
            }}
          >
            <Field label="Reason (recorded in the audit log)">
              <Textarea
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                rows={3}
                maxLength={500}
                required
              />
            </Field>
            {confirm === 'block_source' && (
              <Field
                label="Lifetime (days)"
                hint="1 to 90 days"
                error={ttlValid ? undefined : 'Between 1 and 90 days'}
              >
                <TextInput
                  type="number"
                  min={1}
                  max={90}
                  value={ttlDays}
                  onChange={(e) => setTtlDays(e.target.value)}
                />
              </Field>
            )}
          </form>
        </Dialog>
      )}
    </>
  );
}
