import { useNotConfigured } from '@/api/notConfigured';
import type { OperationId } from '@/api/contract';
import { Banner } from './Banner';

export interface NotConfiguredProps {
  /** What the server lacks, in its own words. */
  detail: string;
  /** The capability's stable name (`retention`, `webhooks`…). */
  capability?: string | null;
  /** What that stops, in the page's words ("Retention cannot be changed here."). */
  consequence?: string;
}

/**
 * What this server has nothing configured to do. The one presentation of it outside a refusal:
 * the server's words, and what they stop. Never shown in place of a success or an empty list
 * without saying so.
 */
export function NotConfigured({ detail, capability, consequence }: NotConfiguredProps) {
  return (
    <Banner tone="warning" label="Not configured on this server">
      <span>
        <strong>Not configured on this server.</strong> {detail}.
      </span>
      {consequence && <span>{consequence}</span>}
      {capability && (
        <span>
          Capability <span className="mono">{capability}</span>.
        </span>
      )}
    </Banner>
  );
}

/** {@link NotConfigured} for an operation the server has already refused in this page's life. */
export function NotConfiguredNotice({
  operation,
  variant,
  consequence,
}: {
  operation: OperationId;
  variant?: string;
  consequence?: string;
}) {
  const missing = useNotConfigured(operation, variant);
  if (!missing) return null;
  return (
    <NotConfigured
      detail={missing.detail}
      capability={missing.capability}
      {...(consequence ? { consequence } : {})}
    />
  );
}
