import { BookmarkPlus, Briefcase, FlaskConical, ShieldBan, Siren } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { useSessionAction } from '@/api/queries';
import type { SessionAction, SessionSummary } from '@/api/types';
import { usePermission, type Capability } from '@/auth';
import { Button, Dialog, useToast } from '@/components';

/**
 * Capability gating each session action (docs/05 §4). ASSUMED where the table is silent:
 * lab replay needs evidence access, and a watchlist entry only needs read access.
 */
export const ACTION_CAPABILITY: Record<SessionAction, Capability> = {
  replay_lab: 'download_evidence',
  create_rule: 'manage_detection',
  open_case: 'edit_cases',
  block_source: 'publish_blocking',
  watchlist: 'read',
};

const ACTION_LABEL: Record<SessionAction, string> = {
  replay_lab: 'Replay in lab',
  create_rule: 'Create detection rule',
  open_case: 'Open case',
  block_source: 'Block source',
  watchlist: 'Watch',
};

const ACTION_ICON: Record<SessionAction, ReactNode> = {
  replay_lab: <FlaskConical size={14} aria-hidden="true" />,
  create_rule: <Siren size={14} aria-hidden="true" />,
  open_case: <Briefcase size={14} aria-hidden="true" />,
  block_source: <ShieldBan size={14} aria-hidden="true" />,
  watchlist: <BookmarkPlus size={14} aria-hidden="true" />,
};

function ActionButton({
  action,
  busy,
  onRun,
}: {
  action: SessionAction;
  busy: boolean;
  onRun: (a: SessionAction) => void;
}) {
  const decision = usePermission(ACTION_CAPABILITY[action]);
  return (
    <Button
      size="sm"
      variant={action === 'block_source' ? 'danger' : 'secondary'}
      icon={ACTION_ICON[action]}
      disabled={!decision.allowed || busy}
      title={decision.allowed ? decision.reason || undefined : decision.reason}
      onClick={() => onRun(action)}
    >
      {ACTION_LABEL[action]}
    </Button>
  );
}

/** Session actions of docs/05 §2.3, hidden behind the role matrix; blocking asks for confirmation. */
export function SessionActions({ session }: { session: SessionSummary }) {
  const mutation = useSessionAction(session.id);
  const toast = useToast();
  const [confirmBlock, setConfirmBlock] = useState(false);

  const run = async (action: SessionAction) => {
    try {
      const res = await mutation.mutateAsync(action);
      toast.show({
        title: ACTION_LABEL[action],
        description: res.message,
        tone: res.ok ? 'success' : 'warning',
      });
    } catch (err) {
      toast.show({
        title: `${ACTION_LABEL[action]} failed`,
        description: err instanceof Error ? err.message : String(err),
        tone: 'danger',
      });
    }
  };

  const onRun = (action: SessionAction) => {
    if (action === 'block_source') setConfirmBlock(true);
    else void run(action);
  };

  return (
    <>
      {(['replay_lab', 'create_rule', 'open_case', 'watchlist', 'block_source'] as const).map(
        (a) => (
          <ActionButton key={a} action={a} busy={mutation.isPending} onRun={onRun} />
        ),
      )}
      <Dialog
        open={confirmBlock}
        onClose={() => setConfirmBlock(false)}
        title={`Block ${session.source.ip}?`}
        description="The address is published to the blocking feeds consumed by the firewalls. It expires after the feed's default lifetime."
        size="sm"
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirmBlock(false)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              onClick={() => {
                setConfirmBlock(false);
                void run('block_source');
              }}
            >
              Publish block
            </Button>
          </>
        }
      />
    </>
  );
}
