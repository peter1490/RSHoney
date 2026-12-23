/**
 * Findings that a decoy is publicly called a honeypot (`listHoneypotTags`). While one stands, the
 * fleet health marks the decoy burned and advises to rotate it. A finding is recorded by hand or
 * imported by address, and cleared when it was wrong or is over. Nothing is looked up anywhere,
 * and a reference is shown as text: the console never follows it.
 */

import { useId, useState } from 'react';
import { isApiError } from '@/api';
import type { HoneypotTagImport, HoneypotTagView, ImportedHoneypotTag } from '@/api/schemas';
import {
  Badge,
  Banner,
  ChangeError,
  ConfirmDialog,
  Dialog,
  Button,
  Field,
  Page,
  PageHeader,
  Select,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import { GatedButton } from '@/components/access';
import { EntityLink, type ColumnDef, type SortState } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { FleetListView, useFleetListState } from './FleetList';
import {
  LOOKUP_LIMIT,
  useClearHoneypotTag,
  useDecoyLookup,
  useHoneypotTags,
  useImportHoneypotTags,
  useRecordHoneypotTag,
} from './data';
import { MAX_IMPORT_CHARS, parseFindings } from './honeypotImport';
import { FleetNav, styles } from './ui';

const DEFAULT_SORT: SortState = { id: 'observed_at', desc: true };

const ORIGIN_LABEL = { analyst: 'Recorded by hand', import: 'Imported' } as const;

/** Why a finding does or does not count against its decoy. */
function StandingBadge({ finding }: { finding: HoneypotTagView }) {
  if (finding.standing) return <Badge tone="danger">Counts</Badge>;
  return finding.cleared_at ? (
    <Badge tone="neutral" title={`Cleared by ${finding.cleared_by ?? 'unknown'}`}>
      Cleared
    </Badge>
  ) : (
    <Badge tone="neutral" title="The decoy no longer has a tagged address">
      Address gone
    </Badge>
  );
}

export function HoneypotTagsPage() {
  const [recording, setRecording] = useState(false);
  const [importing, setImporting] = useState(false);
  const [clearing, setClearing] = useState<HoneypotTagView | null>(null);
  const [imported, setImported] = useState<HoneypotTagImport | null>(null);

  const columns: ColumnDef<HoneypotTagView>[] = [
    {
      id: 'decoy',
      header: 'Decoy',
      value: (t) => t.decoy,
      cell: (t) => <EntityLink kind="decoy" id={t.decoy} />,
      width: 200,
      sortable: false,
      required: true,
    },
    { id: 'source', header: 'Source', value: (t) => t.source, width: 170 },
    { id: 'tag', header: 'Tag', value: (t) => t.tag, width: 190, sortable: false },
    {
      id: 'standing',
      header: 'State',
      value: (t) => (t.standing ? 'counts' : t.cleared_at ? 'cleared' : 'address gone'),
      cell: (t) => <StandingBadge finding={t} />,
      width: 100,
      sortable: false,
    },
    {
      id: 'clear',
      header: 'Actions',
      value: () => '',
      cell: (t) =>
        t.cleared_at ? null : (
          <GatedButton
            operation="clearHoneypotTag"
            size="sm"
            variant="ghost"
            aria-label={`Clear the finding of ${t.source} on ${t.decoy}`}
            onClick={() => setClearing(t)}
          >
            Clear
          </GatedButton>
        ),
      width: 90,
      sortable: false,
      required: true,
    },
    {
      id: 'addresses',
      header: 'Addresses',
      value: (t) => t.addresses,
      cell: (t) => <span className="mono">{t.addresses.join(', ')}</span>,
      width: 140,
      sortable: false,
    },
    {
      id: 'observed_at',
      header: 'Seen (UTC)',
      value: (t) => t.observed_at,
      cell: (t) => <span className="num">{formatTimestamp(t.observed_at)}</span>,
      width: 180,
      sortDescFirst: true,
    },
    {
      id: 'origin',
      header: 'How',
      value: (t) => ORIGIN_LABEL[t.origin],
      width: 130,
      sortable: false,
    },
    {
      id: 'recorded_by',
      header: 'Recorded by',
      value: (t) => t.recorded_by,
      width: 170,
      sortable: false,
      defaultHidden: true,
    },
    {
      id: 'reference',
      header: 'Reference',
      value: (t) => t.reference ?? '',
      cell: (t) => (t.reference ? <span className="mono">{t.reference}</span> : '—'),
      width: 220,
      sortable: false,
    },
    {
      id: 'note',
      header: 'Note',
      value: (t) => t.note ?? '',
      width: 220,
      sortable: false,
      defaultHidden: true,
    },
  ];
  const state = useFleetListState('listHoneypotTags', columns, DEFAULT_SORT);
  const list = useHoneypotTags(state.search);

  return (
    <Page>
      <PageHeader
        title="Honeypot tags"
        description="Public findings that call a decoy a honeypot. While one counts, the fleet health marks the decoy burned and advises to rotate it."
        actions={
          <>
            <GatedButton
              operation="recordHoneypotTag"
              variant="primary"
              onClick={() => setRecording(true)}
            >
              Record finding
            </GatedButton>
            <GatedButton operation="importHoneypotTags" onClick={() => setImporting(true)}>
              Import findings
            </GatedButton>
          </>
        }
      />
      <FleetNav />
      {imported && (
        <Banner tone={imported.unmatched.length > 0 ? 'warning' : 'info'} label="Import result">
          <span>
            {formatInt(imported.recorded)} recorded, {formatInt(imported.refreshed)} seen again.
            {imported.unmatched.length > 0 && (
              <>
                {' '}
                No decoy has <span className="mono">{imported.unmatched.join(', ')}</span>: nothing
                was recorded for {imported.unmatched.length === 1 ? 'it' : 'them'}.
              </>
            )}
          </span>
        </Banner>
      )}
      <FleetListView
        label="Honeypot tags"
        state={state}
        result={list}
        columns={columns}
        rowKey={(t) => t.id}
        defaultSort={DEFAULT_SORT}
        placeholder="source:… standing:true"
        emptyTitle="No finding"
        emptyDescription="No decoy has been reported as a honeypot."
        exportName="honeypot-tags"
        noun="findings"
      />
      {recording && <RecordDialog onClose={() => setRecording(false)} />}
      {importing && (
        <ImportDialog onClose={() => setImporting(false)} onDone={(r) => setImported(r)} />
      )}
      {clearing && <ClearDialog finding={clearing} onClose={() => setClearing(null)} />}
    </Page>
  );
}

/** `datetime-local` text (the analyst's own time) as an instant; `undefined` when empty. */
function instant(local: string): string | undefined {
  const t = Date.parse(local);
  return Number.isNaN(t) ? undefined : new Date(t).toISOString();
}

function RecordDialog({ onClose }: { onClose: () => void }) {
  const decoys = useDecoyLookup();
  const record = useRecordHoneypotTag();
  const toast = useToast();
  const [decoy, setDecoy] = useState('');
  const [address, setAddress] = useState('');
  const [source, setSource] = useState('');
  const [tag, setTag] = useState('');
  const [seen, setSeen] = useState('');
  const [reference, setReference] = useState('');
  const [note, setNote] = useState('');
  const form = useId();
  const items = (decoys.data?.items ?? []).filter((d) => d.spec.lifecycle !== 'retired');
  const chosen = items.find((d) => d.id === decoy);
  const ready = !!chosen && !!source.trim() && !!tag.trim();

  const submit = async () => {
    if (!ready || record.isPending) return;
    try {
      const observed = instant(seen);
      await record.mutateAsync({
        body: {
          decoy,
          source: source.trim(),
          tag: tag.trim(),
          ...(address ? { address } : {}),
          ...(observed ? { observed_at: observed } : {}),
          ...(reference.trim() ? { reference: reference.trim() } : {}),
          ...(note.trim() ? { note: note.trim() } : {}),
        },
      });
      toast.show({ title: 'Finding recorded', tone: 'success' });
      onClose();
    } catch {
      // Shown in the dialog.
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title="Record finding"
      description="What you saw: who calls the decoy a honeypot and when. The platform looks nothing up."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            type="submit"
            form={form}
            disabled={!ready}
            loading={record.isPending}
          >
            Record
          </Button>
        </>
      }
    >
      <form
        id={form}
        className={styles.stack}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field
          label="Decoy"
          hint={
            (decoys.data?.items.length ?? 0) >= LOOKUP_LIMIT
              ? `Only the first ${formatInt(LOOKUP_LIMIT)} decoys are listed.`
              : undefined
          }
        >
          <Select
            value={decoy}
            onChange={(v) => {
              setDecoy(v);
              setAddress('');
            }}
            options={[
              { value: '', label: decoys.isPending ? 'Loading…' : 'Choose a decoy' },
              ...items.map((d) => ({ value: d.id, label: `${d.spec.name ?? d.id} (${d.id})` })),
            ]}
          />
        </Field>
        <Field label="Address">
          <Select
            value={address}
            onChange={setAddress}
            disabled={!chosen}
            options={[
              { value: '', label: 'Every address it has now' },
              ...(chosen?.spec.addresses ?? []).map((a) => ({ value: a, label: a })),
            ]}
          />
        </Field>
        <Field label="Source" hint="Who says so: a search engine, a report, a person.">
          <TextInput value={source} onChange={(e) => setSource(e.target.value)} maxLength={100} />
        </Field>
        <Field label="Tag" hint="What they call it.">
          <TextInput value={tag} onChange={(e) => setTag(e.target.value)} maxLength={100} />
        </Field>
        <Field label="Seen at (your local time; empty: now)">
          <TextInput type="datetime-local" value={seen} onChange={(e) => setSeen(e.target.value)} />
        </Field>
        <Field label="Reference (optional)" hint="Where it can be read. Kept as given.">
          <TextInput
            value={reference}
            onChange={(e) => setReference(e.target.value)}
            maxLength={500}
            mono
          />
        </Field>
        <Field label="Note (optional)">
          <Textarea value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} />
        </Field>
        <ChangeError error={record.error} />
      </form>
    </Dialog>
  );
}

function ImportDialog({
  onClose,
  onDone,
}: {
  onClose: () => void;
  onDone: (result: HoneypotTagImport) => void;
}) {
  const send = useImportHoneypotTags();
  const toast = useToast();
  const [text, setText] = useState('');
  const [problem, setProblem] = useState<string | null>(null);
  const form = useId();
  const parsed = text.trim() ? parseFindings(text) : null;
  const items: ImportedHoneypotTag[] | null = parsed && 'items' in parsed ? parsed.items : null;
  const shown = problem ?? (parsed && 'problem' in parsed ? parsed.problem : null);

  const choose = async (file: File | undefined) => {
    setProblem(null);
    if (!file) return;
    if (file.size > MAX_IMPORT_CHARS) {
      setProblem(`The file is larger than ${formatInt(MAX_IMPORT_CHARS)} bytes.`);
      return;
    }
    setText(await file.text());
  };

  const submit = async () => {
    if (!items || send.isPending) return;
    try {
      const res = await send.mutateAsync({ body: { items } });
      onDone(res.body);
      toast.show({ title: 'Findings imported', tone: 'success' });
      onClose();
    } catch {
      // Shown in the dialog.
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title="Import findings"
      description="Findings a tool saw elsewhere, by address. Each is recorded for the decoys that have the address now."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            type="submit"
            form={form}
            disabled={!items}
            loading={send.isPending}
          >
            {items ? `Import ${formatInt(items.length)}` : 'Import'}
          </Button>
        </>
      }
    >
      <form
        id={form}
        className={styles.stack}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="JSON file (optional)">
          <input
            type="file"
            accept="application/json,.json"
            onChange={(e) => void choose(e.target.files?.[0])}
          />
        </Field>
        <Field
          label="Findings (JSON)"
          hint='A list, or {"items": […]}. Each: "address", "source", "tag"; optional "observed_at", "reference", "note".'
          error={shown ?? undefined}
        >
          <Textarea
            value={text}
            onChange={(e) => {
              setProblem(null);
              setText(e.target.value);
            }}
            rows={10}
            className="mono"
            spellCheck={false}
          />
        </Field>
        <ChangeError error={send.error} />
      </form>
    </Dialog>
  );
}

function ClearDialog({ finding, onClose }: { finding: HoneypotTagView; onClose: () => void }) {
  const clear = useClearHoneypotTag();
  const toast = useToast();
  const [note, setNote] = useState('');
  return (
    <ConfirmDialog
      title="Clear this finding?"
      description="Use it when the finding was wrong or is over: the decoy stops counting as tagged by it."
      confirmLabel="Clear finding"
      busy={clear.isPending}
      error={clear.error}
      onClose={onClose}
      onConfirm={async () => {
        await clear.mutateAsync({
          path: { id: finding.id },
          body: note.trim() ? { note: note.trim() } : {},
        });
        toast.show({ title: 'Finding cleared', tone: 'success' });
        onClose();
      }}
    >
      <p className={styles.muted}>
        {finding.source}: {finding.tag}
      </p>
      {isApiError(clear.error) && clear.error.code === 'conflict' && (
        <p className={styles.muted}>Reload the list to see who cleared it.</p>
      )}
      <Field label="Why (optional)">
        <Textarea value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} />
      </Field>
    </ConfirmDialog>
  );
}
