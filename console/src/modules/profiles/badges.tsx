import type * as S from '@/api/schemas';
import { Badge, type BadgeTone } from '@/components';

export const CHANNEL_LABEL: Record<S.ReleaseChannel, string> = {
  development: 'Development',
  canary: 'Canary',
  fleet: 'Fleet',
  withdrawn: 'Withdrawn',
};

const CHANNEL_TONE: Record<S.ReleaseChannel, BadgeTone> = {
  development: 'neutral',
  canary: 'info',
  fleet: 'success',
  withdrawn: 'neutral',
};

export function ChannelBadge({ channel }: { channel: S.ReleaseChannel | null | undefined }) {
  if (!channel)
    return (
      <Badge tone="neutral" title="In the registry, not registered for deployment">
        Registry only
      </Badge>
    );
  return <Badge tone={CHANNEL_TONE[channel]}>{CHANNEL_LABEL[channel]}</Badge>;
}

export const GATE_LABEL: Record<S.GateStatus, string> = {
  not_measured: 'Gate not measured',
  passed: 'Gate passed',
  failed: 'Gate failed',
};

export function GateBadge({ status }: { status: S.GateStatus | null | undefined }) {
  if (!status)
    return (
      <Badge tone="warning" title="The profile registry does not know this bundle">
        Gate unknown
      </Badge>
    );
  const tone: BadgeTone =
    status === 'passed' ? 'success' : status === 'failed' ? 'danger' : 'warning';
  return <Badge tone={tone}>{GATE_LABEL[status]}</Badge>;
}

export const SIGNATURE_LABEL: Record<S.SignatureStatus, string> = {
  absent: 'Unsigned',
  unverified: 'Signature unverified',
  verified: 'Signature verified',
  rejected: 'Signature rejected',
};

export function SignatureBadge({ status }: { status: S.SignatureStatus | null | undefined }) {
  if (!status)
    return (
      <Badge tone="warning" title="The profile registry does not know this bundle">
        Signature unknown
      </Badge>
    );
  const tone: BadgeTone =
    status === 'verified' ? 'success' : status === 'rejected' ? 'danger' : 'warning';
  return <Badge tone={tone}>{SIGNATURE_LABEL[status]}</Badge>;
}

export const MISS_STATUS_LABEL: Record<S.MissStatus, string> = {
  open: 'Open',
  replaying: 'Replay pending',
  replayed: 'Replayed',
  closed: 'Closed',
};

export function MissStatusBadge({ status }: { status: S.MissStatus }) {
  const tone: BadgeTone =
    status === 'open'
      ? 'warning'
      : status === 'closed'
        ? 'neutral'
        : status === 'replayed'
          ? 'info'
          : 'accent';
  return <Badge tone={tone}>{MISS_STATUS_LABEL[status]}</Badge>;
}

export const BASIS_LABEL: Record<S.MissBasis, string> = {
  degraded: 'Degraded answer',
  twin: 'Twin answered',
  none: 'No answer',
};

export function BasisBadge({ basis }: { basis: S.MissBasis }) {
  const tone: BadgeTone = basis === 'twin' ? 'info' : 'warning';
  return (
    <Badge
      tone={tone}
      title={
        basis === 'degraded'
          ? 'The nearest class rule answered: the attacker may have noticed'
          : basis === 'none'
            ? 'Nothing answered: the connection was closed'
            : 'A twin gave the real answer'
      }
    >
      {BASIS_LABEL[basis]}
    </Badge>
  );
}

export const RESOLUTION_LABEL: Record<S.MissResolution, string> = {
  fixed: 'Fixed in a version',
  duplicate: 'Duplicate',
  accepted: 'Degraded answer accepted',
  not_reproducible: 'Not reproducible',
  wont_fix: 'Will not be answered',
};

export const LAYER_STATE_LABEL: Record<S.LayerState, string> = {
  passed: 'Passed',
  failed: 'Failed',
  'not-measured': 'Not measured',
  waived: 'Waived',
};

export function LayerStateBadge({ state }: { state: S.LayerState }) {
  const tone: BadgeTone =
    state === 'passed' ? 'success' : state === 'failed' ? 'danger' : 'neutral';
  return <Badge tone={tone}>{LAYER_STATE_LABEL[state]}</Badge>;
}

export function VerdictBadge({ verdict }: { verdict: S.LabVerdict }) {
  const tone: BadgeTone =
    verdict === 'pass' ? 'success' : verdict === 'fail' ? 'danger' : 'warning';
  const label = verdict === 'pass' ? 'Pass' : verdict === 'fail' ? 'Fail' : 'Incomplete';
  return <Badge tone={tone}>{label}</Badge>;
}
