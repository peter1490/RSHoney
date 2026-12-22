import { useState } from 'react';
import type { NewDisclosure, RecipientKind } from '@/api/schemas';
import { useOperationAccess, usePermission } from '@/auth';
import {
  Banner,
  Button,
  Checkbox,
  describeError,
  Dialog,
  Field,
  Select,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import { ApprovalNeeded } from '@/components/approval';
import { useApprovalFallback } from './approval';
import { useCreateDisclosure } from './data';
import { RECIPIENT_KIND_LABEL } from './ui';
import styles from './sharing.module.css';
import { fieldErrorsOf } from '@/api';
import { useClock } from '@/app/time';

const lines = (s: string) =>
  s
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);

export interface DisclosurePrefill {
  novelty: string | null;
  sessions: string[];
}

/**
 * Builds a disclosure package for a vendor or a CERT (`createDisclosure`, W7). The API scrubs it
 * with the operational-security filter (unless internals are kept by a role allowed to) and files
 * a two-person request: nothing is sent until a different person approves it.
 */
export function NewDisclosureDialog({
  prefill,
  onClose,
  onCreated,
}: {
  prefill: DisclosurePrefill;
  onClose: () => void;
  onCreated: (id: string) => void;
}) {
  const clock = useClock();
  const create = useCreateDisclosure();
  const fallback = useApprovalFallback('intel.disclosure');
  const toast = useToast();
  const internalsAllowed = usePermission('deception.manage');
  const access = useOperationAccess('createDisclosure');
  const [recipient, setRecipient] = useState('');
  const [recipientKind, setRecipientKind] = useState<RecipientKind>('vendor');
  const [title, setTitle] = useState('');
  const [product, setProduct] = useState('');
  const [protocol, setProtocol] = useState('http');
  const [summary, setSummary] = useState('');
  const [labResult, setLabResult] = useState('');
  const [firstSeen, setFirstSeen] = useState(() => new Date(clock()).toISOString());
  const [contact, setContact] = useState('');
  const [reason, setReason] = useState('');
  const [affected, setAffected] = useState('');
  const [unaffected, setUnaffected] = useState('');
  const [related, setRelated] = useState('');
  const [sessions, setSessions] = useState(prefill.sessions.join('\n'));
  const [sources, setSources] = useState('0');
  const [requestB64, setRequestB64] = useState('');
  const [internals, setInternals] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const errors = fieldErrorsOf(error);
  const firstSeenValid = Number.isFinite(Date.parse(firstSeen));
  const required = [recipient, title, product, protocol, summary, labResult, contact, reason];
  const ready = required.every((v) => v.trim() !== '') && firstSeenValid;

  const submit = async () => {
    setError(null);
    const body: NewDisclosure = {
      recipient: recipient.trim(),
      recipient_kind: recipientKind,
      title: title.trim(),
      product: product.trim(),
      protocol: protocol.trim(),
      summary,
      lab_result: labResult,
      first_seen: new Date(Date.parse(firstSeen)).toISOString(),
      contact: contact.trim(),
      reason: reason.trim(),
      affected_builds: lines(affected),
      unaffected_builds: lines(unaffected),
      related: lines(related),
      sessions: lines(sessions),
      sources: Math.max(0, Number.parseInt(sources, 10) || 0),
      request_base64: requestB64.trim() || null,
      include_internals: internals,
      novelty_candidate: prefill.novelty,
    };
    try {
      const { body: d } = await create.create(body);
      toast.show({
        title: 'Disclosure package built',
        description: 'Pending: nothing is sent until a second person approves it.',
        tone: 'info',
      });
      onCreated(d.id);
    } catch (err) {
      try {
        const object = body.novelty_candidate ?? `disclosure:${body.recipient}`;
        if (await fallback.handle(err, object, { ...body }, body.reason)) return;
      } catch (filing) {
        setError(filing);
        return;
      }
      setError(err);
    }
  };

  if (fallback.approval)
    return (
      <Dialog
        open
        onClose={onClose}
        title="Build a disclosure package"
        size="lg"
        footer={
          <Button variant="primary" onClick={onClose}>
            Close
          </Button>
        }
      >
        <ApprovalNeeded
          approvalId={fallback.approval.id}
          filed={fallback.approval.filed}
          what="this disclosure"
        />
      </Dialog>
    );

  return (
    <Dialog
      open
      onClose={onClose}
      title="Build a disclosure package"
      description="For a suspected new flaw (W7). The package is scrubbed of decoy addresses, sensor identities and internal host names, and waits for a second person."
      size="xl"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={create.isPending || fallback.isPending}
            disabled={!ready || !access.allowed}
            title={access.allowed ? undefined : access.reason}
            onClick={() => void submit()}
          >
            Build and request approval
          </Button>
        </>
      }
    >
      <form
        className={styles.form}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        {error !== null && Object.keys(errors).length === 0 && (
          <Banner tone="danger">{describeError(error)}</Banner>
        )}
        {prefill.novelty && (
          <Banner>
            <span>
              From novelty candidate <span className="mono">{prefill.novelty}</span>
            </span>
          </Banner>
        )}
        <div className={styles.row}>
          <Field label="Recipient" hint="Vendor or CERT name" error={errors.recipient}>
            <TextInput
              value={recipient}
              onChange={(e) => setRecipient(e.target.value)}
              maxLength={200}
            />
          </Field>
          <Field label="Recipient kind" error={errors.recipient_kind}>
            <Select<RecipientKind>
              value={recipientKind}
              onChange={setRecipientKind}
              options={(['vendor', 'cert', 'other'] as const).map((k) => ({
                value: k,
                label: RECIPIENT_KIND_LABEL[k],
              }))}
            />
          </Field>
          <Field label="Reporter contact" error={errors.contact}>
            <TextInput
              value={contact}
              onChange={(e) => setContact(e.target.value)}
              maxLength={300}
            />
          </Field>
        </div>
        <Field label="Title" error={errors.title}>
          <TextInput value={title} onChange={(e) => setTitle(e.target.value)} maxLength={300} />
        </Field>
        <div className={styles.row}>
          <Field label="Product" error={errors.product}>
            <TextInput
              value={product}
              onChange={(e) => setProduct(e.target.value)}
              maxLength={200}
            />
          </Field>
          <Field label="Protocol" hint="http, ssh… ([a-z0-9-])" error={errors.protocol}>
            <TextInput value={protocol} onChange={(e) => setProtocol(e.target.value)} mono />
          </Field>
          <Field
            label="First sighting (UTC)"
            error={errors.first_seen ?? (firstSeenValid ? undefined : 'Not a date and time')}
          >
            <TextInput value={firstSeen} onChange={(e) => setFirstSeen(e.target.value)} mono />
          </Field>
          <Field label="Distinct sources" error={errors.sources}>
            <TextInput
              type="number"
              min={0}
              value={sources}
              onChange={(e) => setSources(e.target.value)}
            />
          </Field>
        </div>
        <Field label="Summary" error={errors.summary}>
          <Textarea
            value={summary}
            onChange={(e) => setSummary(e.target.value)}
            rows={4}
            maxLength={20_000}
          />
        </Field>
        <Field label="Lab replay result" error={errors.lab_result}>
          <Textarea
            value={labResult}
            onChange={(e) => setLabResult(e.target.value)}
            rows={4}
            maxLength={20_000}
          />
        </Field>
        <div className={styles.row}>
          <Field label="Affected builds (one per line)" error={errors.affected_builds}>
            <Textarea value={affected} onChange={(e) => setAffected(e.target.value)} rows={3} />
          </Field>
          <Field label="Unaffected builds (one per line)" error={errors.unaffected_builds}>
            <Textarea value={unaffected} onChange={(e) => setUnaffected(e.target.value)} rows={3} />
          </Field>
          <Field label="Related public identifiers (one per line)" error={errors.related}>
            <Textarea value={related} onChange={(e) => setRelated(e.target.value)} rows={3} />
          </Field>
        </div>
        <Field
          label="Sessions behind it (one per line; kept internal, never packaged)"
          error={errors.sessions}
        >
          <Textarea value={sessions} onChange={(e) => setSessions(e.target.value)} rows={3} mono />
        </Field>
        <Field
          label="Request as received (base64, optional; packaged as scrubbed text)"
          error={errors.request_base64}
        >
          <Textarea
            value={requestB64}
            onChange={(e) => setRequestB64(e.target.value)}
            rows={2}
            mono
          />
        </Field>
        <Field label="Why it should be disclosed (for the second person)" error={errors.reason}>
          <Textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={2}
            maxLength={1000}
          />
        </Field>
        <Checkbox
          label="Keep decoy addresses, sensor identities and internal host names in the package"
          checked={internals}
          disabled={!internalsAllowed.allowed}
          title={internalsAllowed.allowed ? undefined : internalsAllowed.reason}
          onChange={(e) => setInternals(e.target.checked)}
        />
      </form>
    </Dialog>
  );
}
