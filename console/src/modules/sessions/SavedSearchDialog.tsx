/**
 * Changes one saved search: its name, its query and whether others see it (`getSavedSearch`,
 * then `replaceSavedSearch` with If-Match). Only its owner may; the API says so otherwise.
 */

import { useState } from 'react';
import { fieldErrorsOf } from '@/api';
import type { SavedSearchView } from '@/api/schemas';
import {
  Banner,
  Button,
  Checkbox,
  describeError,
  Dialog,
  ErrorState,
  Field,
  Skeleton,
  Textarea,
  TextInput,
  useToast,
  failureTitle,
} from '@/components';
import { useReplaceSavedSearch, useSavedSearch } from './data';

export function SavedSearchDialog({
  id,
  currentQuery,
  onClose,
}: {
  id: string;
  /** The query applied on the page, offered as the new one. */
  currentQuery: string;
  onClose: () => void;
}) {
  const read = useSavedSearch(id);
  if (read.data)
    return (
      <Edit
        view={read.data.body}
        etag={read.data.etag ?? read.data.body.meta.etag}
        currentQuery={currentQuery}
        onClose={onClose}
      />
    );
  return (
    <Dialog open onClose={onClose} title="Saved search">
      {read.isError ? <ErrorState error={read.error} compact /> : <Skeleton height={120} />}
    </Dialog>
  );
}

function Edit({
  view,
  etag,
  currentQuery,
  onClose,
}: {
  view: SavedSearchView;
  etag: string;
  currentQuery: string;
  onClose: () => void;
}) {
  const replace = useReplaceSavedSearch();
  const toast = useToast();
  const [name, setName] = useState(view.spec.name);
  const [q, setQ] = useState(view.spec.q);
  const [shared, setShared] = useState(view.spec.shared ?? false);
  const errors = fieldErrorsOf(replace.error);
  const ok = name.trim() !== '' && q.trim() !== '';

  const submit = async () => {
    if (!ok) return;
    try {
      await replace.mutateAsync({
        path: { id: view.id },
        body: { ...view.spec, name: name.trim(), q: q.trim(), shared },
        ifMatch: etag,
      });
      toast.show({ title: 'Saved search changed', tone: 'success' });
      onClose();
    } catch {
      // Shown in the dialog.
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title={`Saved search ${view.spec.name}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!ok}
            loading={replace.isPending}
            onClick={() => void submit()}
          >
            Save
          </Button>
        </>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        {replace.error && Object.keys(errors).length === 0 && (
          <Banner tone="danger" label={failureTitle(replace.error, 'Not saved')}>
            {describeError(replace.error)}
          </Banner>
        )}
        <Field label="Name" error={errors.name}>
          <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={120} />
        </Field>
        <Field label="Query" error={errors.q}>
          <Textarea className="mono" value={q} onChange={(e) => setQ(e.target.value)} rows={3} />
        </Field>
        <div>
          <Button
            size="sm"
            variant="ghost"
            disabled={currentQuery.trim() === '' || currentQuery === q}
            onClick={() => setQ(currentQuery)}
          >
            Use the current search
          </Button>
        </div>
        <Checkbox
          label="Shared with everyone who can read sessions"
          checked={shared}
          onChange={(e) => setShared(e.target.checked)}
        />
      </form>
    </Dialog>
  );
}
