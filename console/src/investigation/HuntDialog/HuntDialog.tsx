import { Search } from 'lucide-react';
import { Fragment, useMemo, useState, type ReactNode } from 'react';
import { useApiQuery } from '@/api';
import type { HuntQuery, HuntSubjectKind } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Button,
  ButtonGroup,
  CopyButton,
  Dialog,
  ErrorState,
  SkeletonText,
  type ButtonSize,
} from '@/components';
import { formatInt, formatTimestamp } from '@/lib/format';
import { buildHunt, MAX_HUNT_VALUES, type HuntSpec } from '@/lib/hunt';
import styles from './HuntDialog.module.css';

type HuntFormat = 'kql' | 'lucene' | 'values';

const FORMAT_LABEL: Record<HuntFormat, string> = {
  kql: 'KQL',
  lucene: 'Lucene',
  values: 'Value list',
};

const FORMAT_NOTE: Record<HuntFormat, string> = {
  kql: 'Kibana Query Language over Elastic Common Schema fields (the platform’s event schema).',
  lucene: 'Lucene query syntax over the same fields, for query-string searches.',
  values: 'One value per line with its kind, for a lookup or watch list in any SIEM.',
};

/** What a hunt dialog shows, wherever the queries were written (the API or the console). */
interface HuntText {
  title: string;
  /** Window, inclusive start and exclusive end (epoch ms or RFC 3339). */
  from: number | string;
  to: number | string;
  counts: readonly (readonly [string, number])[];
  kql: string;
  lucene: string;
  values: string;
  omitted: number;
  count: number;
}

const ms = (t: number | string) => (typeof t === 'number' ? t : Date.parse(t));

/** The queries of a hunt: syntax picker, the text as text, a copy button, the bounds. */
function HuntQueryView({ hunt }: { hunt: HuntText }) {
  const [format, setFormat] = useState<HuntFormat>('kql');
  const text = hunt[format];
  const from = ms(hunt.from);
  const to = ms(hunt.to);
  return (
    <div className={styles.body}>
      <dl className={styles.facts}>
        <dt>Hunt</dt>
        <dd>{hunt.title}</dd>
        <dt>Window (UTC)</dt>
        <dd className="num">
          {formatTimestamp(Math.min(from, to))} to {formatTimestamp(Math.max(from, to))}
        </dd>
        {hunt.counts
          .filter(([, n]) => n > 0)
          .map(([label, n]) => (
            <Fragment key={label}>
              <dt>{label}</dt>
              <dd className="num">{formatInt(n)}</dd>
            </Fragment>
          ))}
      </dl>
      {hunt.count === 0 ? (
        <p className={styles.note} role="note">
          Nothing to hunt for: no source, account, destination or file was found.
        </p>
      ) : (
        <section aria-label="Hunt query">
          <div className={styles.head}>
            <ButtonGroup label="Query syntax">
              {(Object.keys(FORMAT_LABEL) as HuntFormat[]).map((f) => (
                <Button key={f} size="sm" pressed={format === f} onClick={() => setFormat(f)}>
                  {FORMAT_LABEL[f]}
                </Button>
              ))}
            </ButtonGroup>
            <span className={styles.spacer} />
            <CopyButton value={text} label={`Copy the ${FORMAT_LABEL[format]}`} iconOnly={false} />
          </div>
          <pre
            className={styles.query}
            tabIndex={0}
            role="region"
            aria-label={`${FORMAT_LABEL[format]} query`}
          >
            {text}
          </pre>
          <p className={styles.note}>{FORMAT_NOTE[format]}</p>
        </section>
      )}
      {hunt.omitted > 0 && (
        <p className={styles.note} role="note">
          {formatInt(hunt.omitted)} value{hunt.omitted > 1 ? 's were' : ' was'} left out (more than{' '}
          {formatInt(MAX_HUNT_VALUES)} of a kind, or too long).
        </p>
      )}
      <p className={styles.note}>
        The values come from captured traffic: they are quoted so that none can change the query,
        and nothing here is sent anywhere.
      </p>
    </div>
  );
}

function HuntFrame({
  open,
  onClose,
  description,
  children,
}: {
  open: boolean;
  onClose: () => void;
  description?: string;
  children: ReactNode;
}) {
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="SIEM hunt"
      description={description}
      size="lg"
      footer={
        <Button variant="ghost" onClick={onClose}>
          Close
        </Button>
      }
    >
      {children}
    </Dialog>
  );
}

export interface HuntDialogProps {
  open: boolean;
  onClose: () => void;
  spec: HuntSpec;
  /** What the hunt is for, under the title (e.g. W2's "the same sources and accounts…"). */
  description?: string;
}

/**
 * A SIEM hunt the console writes itself (docs/05 W2, W3, W6), for what a page shows that the
 * API's `buildHuntQuery` does not take as one subject (the matches loaded on a list page). The
 * analyst runs it in the SIEM. Values are attacker text, quoted for each syntax (`buildHunt`).
 * For one session, artifact or directory match use `ApiHuntDialog`.
 */
export function HuntDialog({ open, onClose, spec, description }: HuntDialogProps) {
  const hunt = useMemo<HuntText>(() => {
    const q = buildHunt(spec);
    return {
      title: spec.title,
      from: spec.from,
      to: spec.to,
      counts: [
        ['Sources', spec.sources?.length ?? 0],
        ['Accounts', spec.accounts?.length ?? 0],
        ['Destination addresses', spec.destinationAddresses?.length ?? 0],
        ['Destination domains', spec.destinationDomains?.length ?? 0],
        ['URLs', spec.urls?.length ?? 0],
        ['File hashes', spec.hashes?.length ?? 0],
      ],
      ...q,
    };
  }, [spec]);
  return (
    <HuntFrame open={open} onClose={onClose} description={description ?? spec.title}>
      <HuntQueryView hunt={hunt} />
    </HuntFrame>
  );
}

/** The subject of an API hunt: one session, artifact (SHA-256) or directory match. */
export interface HuntSubjectRef {
  kind: HuntSubjectKind;
  id: string;
}

/** What `buildHuntQuery` answers, as the dialog shows it. */
function huntTextOf(h: HuntQuery): HuntText {
  const i = h.indicators;
  return {
    title: h.title,
    from: h.from,
    to: h.to,
    counts: [
      ['Sources', i.sources.length],
      ['Accounts', i.accounts.length],
      ['Destination addresses', i.destination_addresses.length],
      ['Destination domains', i.destination_domains.length],
      ['URLs', i.urls.length],
      ['File hashes', i.hashes.length],
    ],
    kql: h.kql,
    lucene: h.lucene,
    values: h.values,
    omitted: h.omitted,
    count: h.count,
  };
}

/** The hunt the API writes for one subject (`buildHuntQuery`), over its default window. */
export function useHuntQuery(subject: HuntSubjectRef | null) {
  return useApiQuery(
    'buildHuntQuery',
    subject
      ? {
          query: {
            session: subject.kind === 'session' ? subject.id : undefined,
            artifact: subject.kind === 'artifact' ? subject.id : undefined,
            directory_match: subject.kind === 'directory_match' ? subject.id : undefined,
          },
        }
      : null,
    { staleTime: 5 * 60_000 },
  );
}

export interface ApiHuntDialogProps {
  open: boolean;
  onClose: () => void;
  subject: HuntSubjectRef;
  description?: string;
}

/**
 * A SIEM hunt for one session, artifact or directory match, written by the API
 * (`buildHuntQuery`: KQL and Lucene over ECS fields, and the bare values, within the API's
 * default window). The console shows the text to copy; it never queries a SIEM.
 */
export function ApiHuntDialog({ open, onClose, subject, description }: ApiHuntDialogProps) {
  const q = useHuntQuery(open ? subject : null);
  return (
    <HuntFrame open={open} onClose={onClose} description={description}>
      {q.isPending ? (
        <div aria-busy="true" aria-label="Writing the hunt">
          <SkeletonText lines={6} lineHeight={16} />
        </div>
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} compact />
      ) : (
        <HuntQueryView hunt={huntTextOf(q.data)} />
      )}
    </HuntFrame>
  );
}

export interface HuntButtonProps {
  /** Built when the dialog opens (spec of the rows on screen). */
  spec: () => HuntSpec;
  description?: string;
  label?: string;
  size?: ButtonSize;
  disabled?: boolean;
  title?: string;
}

/** A button opening the SIEM hunt dialog for what the page shows (queries written here). */
export function HuntButton({
  spec,
  description,
  label = 'SIEM hunt',
  size = 'sm',
  disabled,
  title,
}: HuntButtonProps) {
  const [current, setCurrent] = useState<HuntSpec | null>(null);
  return (
    <>
      <Button
        size={size}
        icon={<Search size={14} aria-hidden="true" />}
        disabled={disabled}
        title={title}
        onClick={() => setCurrent(spec())}
      >
        {label}
      </Button>
      {current && (
        <HuntDialog
          open
          onClose={() => setCurrent(null)}
          spec={current}
          description={description}
        />
      )}
    </>
  );
}

export interface ApiHuntButtonProps {
  subject: HuntSubjectRef;
  description?: string;
  label?: string;
  size?: ButtonSize;
  variant?: 'secondary' | 'ghost';
  /** Accessible name, when the visible label is not enough (one button per row). */
  ariaLabel?: string;
}

/**
 * "Hunt in SIEM" for one subject: opens `ApiHuntDialog`. Disabled, with the reason as its
 * title, when the caller's roles do not allow `buildHuntQuery`.
 */
export function ApiHuntButton({
  subject,
  description,
  label = 'Hunt in SIEM',
  size = 'sm',
  variant,
  ariaLabel,
}: ApiHuntButtonProps) {
  const access = useOperationAccess('buildHuntQuery');
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button
        size={size}
        variant={variant}
        icon={<Search size={14} aria-hidden="true" />}
        disabled={!access.allowed}
        title={access.allowed ? 'KQL and Lucene for the SIEM, to copy' : access.reason}
        aria-label={ariaLabel}
        onClick={() => setOpen(true)}
      >
        {label}
      </Button>
      {open && (
        <ApiHuntDialog
          open
          onClose={() => setOpen(false)}
          subject={subject}
          description={description}
        />
      )}
    </>
  );
}
