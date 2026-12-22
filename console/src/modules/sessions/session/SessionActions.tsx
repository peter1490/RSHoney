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
import { isApiError, mayHaveBeenDone, useInvalidateModules, useNotConfigured } from '@/api';
import type {
  Permission,
  SessionAction,
  SessionActionBody,
  SessionActionResult,
  SessionDetail,
} from '@/api/schemas';
import { useAuth, type Decision } from '@/auth';
import { Button, Dialog, Field, Textarea, TextInput, describeError, useToast } from '@/components';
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
 * said it has nothing configured to do it (then with the server's words).
 */
function ActionButton({
  action,
  decision,
  busy,
  onClick,
}: {
  action: SessionAction;
  decision: Decision;
  busy: boolean;
  onClick: () => void;
}) {
  const missing = useNotConfigured('runSessionAction', action);
  return (
    <Button
      size="sm"
      variant={isConfirmed(action) ? 'danger' : 'secondary'}
      icon={ACTION_ICON[action]}
      disabled={!decision.allowed || !!missing || busy}
      title={decision.reason || missing?.detail || undefined}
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
  const status = r.status === 'done' ? 'Done' : 'Queued: it completes in the background';
  return made.length ? `${status} (${made.join(', ')}).` : `${status}.`;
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
  const [reason, setReason] = useState('');
  const [ttlDays, setTtlDays] = useState('7');

  const run = async (a: SessionAction, body: SessionActionBody) => {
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
      // Ending a session engages a kill switch, and the server can answer with an error after it
      // recorded one (a kill list it could not publish, a conflict): that is not a failure.
      const unsure =
        a === 'end_session' && (mayHaveBeenDone(err) || (isApiError(err) && err.status === 409));
      if (unsure) void invalidate(['fleet']);
      toast.show({
        title: unsure ? `${ACTION_LABEL[a]}: outcome unknown` : `${ACTION_LABEL[a]} failed`,
        description: describeError(err),
        tone: 'danger',
      });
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
          busy={action.isPending}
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
