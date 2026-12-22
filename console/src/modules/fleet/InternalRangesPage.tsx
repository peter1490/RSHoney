/**
 * The organisation's own public ranges that count as internal (`getInternalRanges`). Exposure
 * follows the address, so this list decides which decoys face the Internet: it is changed only
 * by a two-person `decoy.exposure` request on the object `internal_ranges`.
 */

import { useState } from 'react';
import { Link, useLocation } from 'react-router';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import {
  Banner,
  Card,
  ErrorState,
  Field,
  KeyValues,
  Page,
  PageHeader,
  Skeleton,
  Textarea,
} from '@/components';
import { ApprovalRequest, ApprovalStatus } from '@/components/approval';
import { formatInt, formatTimestamp } from '@/lib/format';
import { parseNet, publicAddress } from './addresses';
import { LOOKUP_LIMIT, useApprovalsFor, useDecoyLookup, useInternalRanges } from './data';
import { FleetNav, parseList, styles } from './ui';
import { isInternetFacing } from './vocab';

/** The object a change of the list is filed on. */
export const INTERNAL_RANGES_OBJECT = 'internal_ranges';
const MAX_RANGES = 256;

/** Why a line is refused, as the API's rules say it; null when it may be listed. */
export function rangeProblem(text: string): string | null {
  const net = parseNet(text);
  if (!net) return `${text} is not address/prefix`;
  const shortest = net.v4 ? 8 : 16;
  return net.prefix < shortest ? `${text} is wider than /${shortest}` : null;
}

export function InternalRangesPage() {
  const q = useInternalRanges();
  return (
    <Page>
      <PageHeader
        title="Internal ranges"
        description="Public ranges of yours that count as internal. Exposure follows the address: a decoy on any other public address faces the Internet, whatever its class says."
      />
      <FleetNav />
      {q.isPending ? (
        <Skeleton height={200} />
      ) : !q.data ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <>
          <div className={styles.grid2}>
            <Card title="In force">
              {q.data.ranges.length === 0 ? (
                <p className={styles.muted}>
                  No range is listed: only private, unique-local, loopback, link-local and
                  documentation addresses are internal.
                </p>
              ) : (
                <ul className={styles.list} aria-label="Internal ranges">
                  {q.data.ranges.map((r) => (
                    <li key={r} className="mono">
                      {r}
                    </li>
                  ))}
                </ul>
              )}
              <KeyValues
                label="Last change"
                items={[
                  ['Changed', q.data.changed_at ? formatTimestamp(q.data.changed_at) : 'Never'],
                  ['Requested by', q.data.requested_by ?? '—'],
                  ['Approved by', q.data.approved_by ?? '—'],
                ]}
              />
            </Card>
            <PublicByAddress internal={q.data.ranges} />
          </div>
          <Change current={q.data.ranges} />
        </>
      )}
    </Page>
  );
}

/** Decoys whose class says internal or lab and whose address says otherwise. */
function PublicByAddress({ internal }: { internal: readonly string[] }) {
  const location = useLocation();
  const decoys = useDecoyLookup();
  const found = (decoys.data?.items ?? []).flatMap((d) => {
    if (d.spec.lifecycle === 'retired' || isInternetFacing(d.spec.exposure)) return [];
    const address = publicAddress(d.spec.addresses, internal);
    return address ? [{ d, address }] : [];
  });
  return (
    <Card
      title="Internet-facing by address only"
      subtitle="Their class says internal or lab; an address says otherwise"
    >
      {decoys.isPending ? (
        <Skeleton height={60} />
      ) : !decoys.data ? (
        <ErrorState error={decoys.error} onRetry={() => void decoys.refetch()} compact />
      ) : (
        <>
          {found.length === 0 ? (
            <p className={styles.muted}>No decoy among those read.</p>
          ) : (
            <ul className={styles.list} aria-label="Internet-facing by address">
              {found.map(({ d, address }) => (
                <li key={d.id}>
                  <Link to={withGlobalParams(paths.decoy(d.id), location.search)}>
                    {d.spec.name ?? d.id}
                  </Link>{' '}
                  on <span className="mono">{address}</span>
                </li>
              ))}
            </ul>
          )}
          {decoys.data.items.length >= LOOKUP_LIMIT && (
            <p className={styles.small}>
              Only the first {formatInt(LOOKUP_LIMIT)} decoys are read.
            </p>
          )}
        </>
      )}
    </Card>
  );
}

function Change({ current }: { current: readonly string[] }) {
  const approvals = useApprovalsFor(INTERNAL_RANGES_OBJECT, true);
  const [text, setText] = useState<string | null>(null);
  const value = text ?? current.join('\n');
  const ranges = parseList(value);
  const problems = ranges.map(rangeProblem).filter((p): p is string => p !== null);
  if (ranges.length > MAX_RANGES) problems.push(`At most ${MAX_RANGES} ranges`);
  const changed = JSON.stringify(ranges) !== JSON.stringify(current);
  const open = (approvals.data?.items ?? []).filter(
    (a) => a.effective_status === 'pending' || a.effective_status === 'approved',
  );
  return (
    <Card title="Change the list" subtitle="Takes two people">
      <div className={styles.stack}>
        {open.map((a) =>
          a.effective_status === 'approved' ? (
            <Banner key={a.id} tone="warning" label="Approved change">
              <span>
                <strong>Approved, not executed: the list is unchanged.</strong> Execute it from the
                request’s page.
              </span>
              <ApprovalStatus approval={a} />
            </Banner>
          ) : (
            <ApprovalStatus key={a.id} approval={a} />
          ),
        )}
        <Field
          label="Ranges"
          hint="One address/prefix per line: at least /8 for IPv4, /16 for IPv6."
          error={problems.length > 0 ? problems.slice(0, 3).join('; ') : undefined}
        >
          <Textarea
            value={value}
            onChange={(e) => setText(e.target.value)}
            rows={5}
            className="mono"
            spellCheck={false}
          />
        </Field>
        {changed && problems.length === 0 ? (
          <ApprovalRequest
            invalidates={['approvals', 'fleet']}
            kind="decoy.exposure"
            objectId={INTERNAL_RANGES_OBJECT}
            change={{ ranges }}
            what="Changing what counts as internal"
          />
        ) : (
          <p className={styles.muted}>Edit the list to request a change.</p>
        )}
      </div>
    </Card>
  );
}
