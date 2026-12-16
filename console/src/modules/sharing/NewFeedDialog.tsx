import { useState } from 'react';
import type { Audience, FeedFormat, FeedPurpose, IndicatorKind, NewFeed } from '@/api/schemas';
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
} from '@/components';
import { ApprovalNeeded } from '@/components/approval';
import { useApprovalFallback } from './approval';
import { useCreateFeed } from './data';
import { AUDIENCE_LABEL, FORMAT_LABEL, KIND_LABEL, PURPOSE_LABEL } from './ui';
import styles from './sharing.module.css';
import { INDICATOR_KINDS } from '@/app/paths';
import { fieldErrorsOf } from '@/api';

const FORMATS: readonly FeedFormat[] = ['plain', 'csv', 'jsonl', 'stix', 'misp'];
const DAY_S = 86_400;

/**
 * Creates a feed (`createFeed`). An internal feed is active at once; an external one is created
 * pending: it names its recipient and the reason, and nothing is delivered outside until a
 * different person approves it.
 */
export function NewFeedDialog({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: (feedId: string, pending: boolean) => void;
}) {
  const create = useCreateFeed();
  const fallback = useApprovalFallback('feed.external_publication');
  const [name, setName] = useState('');
  const [purpose, setPurpose] = useState<FeedPurpose>('blocking');
  const [kinds, setKinds] = useState<IndicatorKind[]>(['address']);
  const [format, setFormat] = useState<FeedFormat>('plain');
  const [audience, setAudience] = useState<Audience>('internal');
  const [recipient, setRecipient] = useState('');
  const [reason, setReason] = useState('');
  const [minConfidence, setMinConfidence] = useState('50');
  const [ttlDays, setTtlDays] = useState('7');
  const [description, setDescription] = useState('');
  const [error, setError] = useState<unknown>(null);
  const errors = fieldErrorsOf(error);
  const external = audience === 'external';

  const toggle = (k: IndicatorKind, on: boolean) =>
    setKinds((cur) => (on ? [...new Set([...cur, k])] : cur.filter((x) => x !== k)));

  const submit = async () => {
    setError(null);
    const body: NewFeed = {
      name: name.trim(),
      purpose,
      kinds,
      format,
      audience,
      min_confidence: Number.parseInt(minConfidence, 10) || 0,
      max_ttl_secs: Math.round((Number.parseFloat(ttlDays) || 0) * DAY_S),
      description: description.trim() || null,
      recipient: external ? recipient.trim() || null : null,
      reason: external ? reason.trim() || null : null,
    };
    try {
      const { body: feed } = await create.create(body);
      onCreated(feed.id, feed.effective_publication === 'pending_approval');
    } catch (err) {
      try {
        if (await fallback.handle(err, `feed:${body.name}`, { ...body }, body.reason ?? '')) return;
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
        title="Create a feed"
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
          what="this feed"
        />
      </Dialog>
    );

  return (
    <Dialog
      open
      onClose={onClose}
      title="Create a feed"
      description="Every entry passes the guard rails: protected ranges, the allow-list, evidence, expiry and caps."
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={create.isPending || fallback.isPending}
            disabled={name.trim() === '' || kinds.length === 0}
            onClick={() => void submit()}
          >
            {external ? 'Request external publication' : 'Create feed'}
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
        <Field label="Name" error={errors.name}>
          <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />
        </Field>
        <div className={styles.row}>
          <Field label="Purpose" error={errors.purpose}>
            <Select<FeedPurpose>
              value={purpose}
              onChange={setPurpose}
              options={(['blocking', 'indicator_set'] as const).map((p) => ({
                value: p,
                label: PURPOSE_LABEL[p],
              }))}
            />
          </Field>
          <Field label="Format" error={errors.format}>
            <Select<FeedFormat>
              value={format}
              onChange={setFormat}
              options={FORMATS.map((f) => ({ value: f, label: FORMAT_LABEL[f] }))}
            />
          </Field>
          <Field label="Audience" error={errors.audience}>
            <Select<Audience>
              value={audience}
              onChange={setAudience}
              options={(['internal', 'external'] as const).map((a) => ({
                value: a,
                label: AUDIENCE_LABEL[a],
              }))}
            />
          </Field>
        </div>
        <fieldset className={styles.form} aria-label="Kinds carried">
          <legend className={styles.muted}>Kinds carried</legend>
          <div className={styles.row}>
            {INDICATOR_KINDS.map((k) => (
              <Checkbox
                key={k}
                label={KIND_LABEL[k]}
                checked={kinds.includes(k)}
                onChange={(e) => toggle(k, e.target.checked)}
              />
            ))}
          </div>
          {errors.kinds && <span className={styles.errors}>{errors.kinds}</span>}
        </fieldset>
        <div className={styles.row}>
          <Field label="Lowest confidence (0–100)" error={errors.min_confidence}>
            <TextInput
              type="number"
              min={0}
              max={100}
              value={minConfidence}
              onChange={(e) => setMinConfidence(e.target.value)}
            />
          </Field>
          <Field
            label="Longest lifetime (days)"
            hint="1 hour to 90 days"
            error={errors.max_ttl_secs}
          >
            <TextInput
              type="number"
              min={0.05}
              max={90}
              step="any"
              value={ttlDays}
              onChange={(e) => setTtlDays(e.target.value)}
            />
          </Field>
        </div>
        {external && (
          <>
            <Banner tone="warning" label="External publication">
              An external feed is created pending: nothing is delivered to the recipient until a
              different person holding the publishing permission approves it.
            </Banner>
            <Field label="Recipient (organisation)" error={errors.recipient}>
              <TextInput
                value={recipient}
                onChange={(e) => setRecipient(e.target.value)}
                maxLength={200}
              />
            </Field>
            <Field
              label="Why it is published outside (for the second person)"
              error={errors.reason}
            >
              <Textarea
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                rows={3}
                maxLength={1000}
              />
            </Field>
          </>
        )}
        <Field label="Description" error={errors.description}>
          <Textarea
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            rows={2}
            maxLength={2000}
          />
        </Field>
      </form>
    </Dialog>
  );
}
