import type * as S from '@/api/schemas';
import { Badge } from '@/components';

/** A value of an API enumeration in words (`session_cookie` → "session cookie"). */
export function words(value: string): string {
  return value.replace(/_/g, ' ');
}

export function KindBadge({ kind }: { kind: S.HoneytokenKind }) {
  return <Badge tone="accent">{words(kind)}</Badge>;
}

export function StateBadge({ state }: { state: S.TokenState }) {
  return state === 'active' ? (
    <Badge tone="success">Active</Badge>
  ) : (
    <Badge title="No longer planted; trips are still recorded and flagged as late">Retired</Badge>
  );
}

export function ObservedOnBadge({ on }: { on: S.ObservedOn }) {
  return on === 'production' ? (
    <Badge tone="danger" title="Found in production logs by a SIEM rule">
      Production
    </Badge>
  ) : (
    <Badge tone="info">Decoy</Badge>
  );
}

const STANDING: Record<
  S.KeyStanding,
  { label: string; tone: 'success' | 'warning' | 'danger'; title: string }
> = {
  current: { label: 'Key current', tone: 'success', title: 'Verified by a key inside its window' },
  expired: {
    label: 'Key expired',
    tone: 'warning',
    title: 'Past its minting window: the token is old but genuine',
  },
  revoked: {
    label: 'Key revoked',
    tone: 'danger',
    title: 'Whoever holds the revoked key could have forged this token',
  },
};

export function KeyStandingBadge({ standing }: { standing: S.KeyStanding | null | undefined }) {
  if (!standing) return <span aria-label="No key standing">—</span>;
  const s = STANDING[standing];
  return (
    <Badge tone={s.tone} title={s.title}>
      {s.label}
    </Badge>
  );
}
