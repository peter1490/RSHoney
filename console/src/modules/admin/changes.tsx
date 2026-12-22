/**
 * Two-person administrative changes (`requestAdminChange` and its flow): single sign-on
 * settings, retention below its floor, and turning off, disabling or deleting an
 * audit-forwarding integration. Shared by the changes pages, the retention page and the
 * integration page.
 */

import { useState } from 'react';
import { isApiError, useNotConfigured } from '@/api';
import type { AdminChange, AdminChangeView, ForwardingOperation } from '@/api/schemas';
import { useTimeRange } from '@/app/time';
import {
  Button,
  Dialog,
  Field,
  FieldErrors,
  NotConfiguredNotice,
  Select,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import { useRequestAdminChange } from './data';
import { styles } from './ui';

export const CHANGE_KIND_LABEL: Record<AdminChange['kind'], string> = {
  sso_settings: 'Single sign-on settings',
  retention: 'Retention settings',
  audit_forwarding: 'Audit forwarding',
};

export const FORWARDING_LABEL: Record<ForwardingOperation, string> = {
  disable_forwarding: 'Stop forwarding the audit log',
  disable_integration: 'Disable the integration',
  delete: 'Delete the integration',
};

export function changeTitle(c: AdminChange): string {
  return c.kind === 'audit_forwarding'
    ? `${CHANGE_KIND_LABEL[c.kind]}: ${FORWARDING_LABEL[c.operation]}`
    : CHANGE_KIND_LABEL[c.kind];
}

const MAX_HOURS = 168;

/**
 * Files an administrative change for a second administrator: the change is prepared by the
 * calling page; this dialog asks for the reason and the lifetime.
 */
export function RequestChangeDialog({
  change,
  title,
  description,
  onClose,
  onFiled,
}: {
  change: AdminChange;
  title: string;
  description?: string;
  onClose: () => void;
  onFiled: (c: AdminChangeView) => void;
}) {
  const request = useRequestAdminChange();
  const missing = useNotConfigured('requestAdminChange', change.kind);
  const toast = useToast();
  const { now } = useTimeRange();
  const [reason, setReason] = useState('');
  const [hours, setHours] = useState('24');
  const h = Number.parseInt(hours, 10);
  const hoursOk = Number.isInteger(h) && h >= 1 && h <= MAX_HOURS;
  const ok = [...reason.trim()].length >= 3 && hoursOk;
  const errors =
    isApiError(request.error) && request.error.fieldErrors.length > 0
      ? request.error.fieldErrors
      : [];

  const submit = async () => {
    if (!ok) return;
    try {
      const expires = new Date(now + h * 3_600_000).toISOString();
      const r = await request.run(change, reason.trim(), h === 24 ? null : expires);
      toast.show({
        title: 'Change requested',
        description: 'A second administrator must approve it before it can be executed.',
        tone: 'success',
      });
      onFiled(r.body);
    } catch {
      // Shown in the dialog.
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title={title}
      description={
        description ??
        'A second administrator approves it; then an administrator executes it once, before it expires.'
      }
      size="md"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!ok || !!missing}
            title={missing?.detail}
            loading={request.isPending}
            onClick={() => void submit()}
          >
            Request change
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
        <Field label="Reason" hint="3 to 1000 characters, recorded in the audit log.">
          <Textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={3}
            maxLength={1000}
            required
          />
        </Field>
        <Field
          label="Lifetime (hours)"
          hint={`1 to ${MAX_HOURS} hours (default 24).`}
          error={hoursOk ? undefined : `Between 1 and ${MAX_HOURS}`}
        >
          <TextInput
            type="number"
            min={1}
            max={MAX_HOURS}
            value={hours}
            onChange={(e) => setHours(e.target.value)}
          />
        </Field>
        {request.error && errors.length === 0 && (
          <p className={styles.errors} role="alert">
            {request.error.detail ?? request.error.message}
          </p>
        )}
        <FieldErrors errors={errors} />
        <NotConfiguredNotice operation="requestAdminChange" variant={change.kind} />
      </form>
    </Dialog>
  );
}

/** Picks an audit-forwarding operation (the integration page). */
export function ForwardingOperationSelect({
  value,
  onChange,
}: {
  value: ForwardingOperation;
  onChange: (v: ForwardingOperation) => void;
}) {
  return (
    <Field label="Operation">
      <Select
        value={value}
        onChange={onChange}
        options={(Object.keys(FORWARDING_LABEL) as ForwardingOperation[]).map((o) => ({
          value: o,
          label: FORWARDING_LABEL[o],
        }))}
      />
    </Field>
  );
}
