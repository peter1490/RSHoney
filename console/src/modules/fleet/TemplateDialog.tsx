/**
 * Creates (`createCampaignTemplate`) or replaces (`replaceCampaignTemplate`, If-Match) a
 * campaign template. Nothing is deployed until the template is applied.
 */

import { useState } from 'react';
import type { CampaignTemplate, ExposureClass } from '@/api/schemas';
import {
  Button,
  ChangeError,
  Dialog,
  Field,
  Select,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import {
  useCreateCampaignTemplate,
  useProfileVersionLookup,
  useReplaceCampaignTemplate,
  useSensorLookup,
} from './data';
import { parseSurfaces, surfaceLines } from './DecoyCreatePage';
import { parseLabels } from './DecoyEditDialog';
import { sensorGroups } from './placement';
import { isStale, parseList, styles } from './ui';
import { EXPOSURE_CLASSES, EXPOSURE_CLASS_LABEL } from './vocab';

const NAME = /^[A-Za-z0-9._-]{1,64}$/;

/** `group count` or `group: count` lines into placements; the lines that are not come apart. */
export function parsePlacements(text: string): {
  placements: CampaignTemplate['placements'];
  bad: string[];
} {
  const placements: CampaignTemplate['placements'] = [];
  const bad: string[] = [];
  for (const line of text.split('\n')) {
    const t = line.trim();
    if (!t) continue;
    const m = /^([^:\s]+)\s*(?::|\s)\s*(\d{1,4})$/.exec(t);
    const count = m ? Number(m[2]) : 0;
    if (!m || count < 1) bad.push(t);
    else placements.push({ sensor_group: m[1] ?? '', count });
  }
  return { placements, bad };
}

const whole = (text: string, min: number, max: number): number | null => {
  const n = /^\d+$/.test(text.trim()) ? Number(text) : Number.NaN;
  return n >= min && n <= max ? n : null;
};

export function TemplateDialog({
  current,
  etag,
  onClose,
  onSaved,
}: {
  current?: CampaignTemplate;
  etag?: string;
  onClose: () => void;
  onSaved: (t: CampaignTemplate) => void;
}) {
  const create = useCreateCampaignTemplate();
  const replace = useReplaceCampaignTemplate();
  const versions = useProfileVersionLookup();
  const sensors = useSensorLookup();
  const toast = useToast();
  const [name, setName] = useState(current?.name ?? '');
  const [description, setDescription] = useState(current?.description ?? '');
  const [profile, setProfile] = useState<string>(current?.profile ?? '');
  const [surfaces, setSurfaces] = useState(surfaceLines(current?.surfaces ?? []));
  const [packs, setPacks] = useState((current?.vuln_packs ?? []).join(', '));
  const [exposure, setExposure] = useState<ExposureClass>(current?.exposure ?? 'internal');
  const [placements, setPlacements] = useState(
    (current?.placements ?? []).map((p) => `${p.sensor_group}: ${p.count}`).join('\n'),
  );
  const [addresses, setAddresses] = useState(String(current?.addresses_per_decoy ?? 1));
  const [days, setDays] = useState(current?.duration_days ? String(current.duration_days) : '');
  const [labels, setLabels] = useState(
    Object.entries(current?.labels ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join('\n'),
  );

  const m = current ? replace : create;
  const parsedSurfaces = parseSurfaces(surfaces);
  const parsedPlacements = parsePlacements(placements);
  const parsedLabels = parseLabels(labels);
  const per = whole(addresses, 1, 16);
  const length = days.trim() === '' ? null : whole(days, 1, 3650);
  const problem = !NAME.test(name)
    ? 'Name the template: 1 to 64 letters, digits, dots, underscores or dashes'
    : !profile
      ? 'Choose a profile version'
      : parsedSurfaces.bad.length > 0 || parsedSurfaces.surfaces.length === 0
        ? 'Give at least one surface, one per line'
        : parsedPlacements.bad.length > 0 || parsedPlacements.placements.length === 0
          ? 'Place at least one decoy: one “group: count” per line'
          : parsedLabels.bad.length > 0
            ? 'Labels are key=value lines'
            : per === null
              ? 'Addresses per decoy: 1 to 16'
              : days.trim() !== '' && length === null
                ? 'Length: a number of days'
                : null;

  const submit = async () => {
    if (problem || per === null) return;
    const body: CampaignTemplate = {
      name,
      description: description.trim(),
      profile,
      surfaces: parsedSurfaces.surfaces,
      vuln_packs: parseList(packs),
      exposure,
      placements: parsedPlacements.placements,
      addresses_per_decoy: per,
      duration_days: length,
      labels: parsedLabels.labels,
    };
    try {
      const res =
        current && etag
          ? await replace.mutateAsync({ path: { id: current.name }, body, ifMatch: etag })
          : await create.mutateAsync({ body });
      toast.show({ title: `${body.name} saved`, tone: 'success' });
      onSaved(res.body);
    } catch {
      // Shown from the mutation's error.
    }
  };

  const known = versions.data?.items.map((v) => v.id) ?? [];
  const groups = sensorGroups(sensors.data?.items ?? []);

  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? `Edit ${current.name}` : 'New campaign template'}
      description="Nothing is deployed until the template is applied. Internet exposure here is an intention: each decoy still needs its two-person request."
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!!problem}
            title={problem ?? undefined}
            loading={m.isPending}
            onClick={() => void submit()}
          >
            Save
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
        <div className={styles.formGrid}>
          <Field label="Name" hint={current ? 'The name stays.' : 'The key of the template.'}>
            <TextInput
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={64}
              disabled={!!current}
              mono
            />
          </Field>
          <Field label="Profile version">
            <Select
              value={profile}
              onChange={setProfile}
              options={[
                { value: '', label: 'Choose a version' },
                ...(profile && !known.includes(profile) ? [profile, ...known] : known).map((v) => ({
                  value: v,
                  label: v,
                })),
              ]}
            />
          </Field>
          <Field label="Exposure">
            <Select<ExposureClass>
              value={exposure}
              onChange={setExposure}
              options={EXPOSURE_CLASSES.map((e) => ({ value: e, label: EXPOSURE_CLASS_LABEL[e] }))}
            />
          </Field>
          <Field label="Addresses per decoy">
            <TextInput
              value={addresses}
              onChange={(e) => setAddresses(e.target.value)}
              inputMode="numeric"
            />
          </Field>
          <Field label="Length in days (optional)">
            <TextInput value={days} onChange={(e) => setDays(e.target.value)} inputMode="numeric" />
          </Field>
          <Field label="Vulnerability packs" hint="Comma-separated.">
            <TextInput value={packs} onChange={(e) => setPacks(e.target.value)} mono />
          </Field>
        </div>
        <Field label="Description">
          <TextInput
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            maxLength={1000}
          />
        </Field>
        <Field
          label="Surfaces"
          hint="One per line: tcp/443 https tls=certificate/tls-persona"
          error={
            parsedSurfaces.bad.length > 0
              ? `Not a surface: ${parsedSurfaces.bad.slice(0, 3).join(', ')}`
              : undefined
          }
        >
          <Textarea
            value={surfaces}
            onChange={(e) => setSurfaces(e.target.value)}
            rows={3}
            className="mono"
          />
        </Field>
        <Field
          label="Placements"
          hint={`One “group: count” per line${groups.length > 0 ? `. Sensor groups: ${groups.join(', ')}` : ''}.`}
          error={
            parsedPlacements.bad.length > 0
              ? `Not “group: count”: ${parsedPlacements.bad.slice(0, 3).join(', ')}`
              : undefined
          }
        >
          <Textarea
            value={placements}
            onChange={(e) => setPlacements(e.target.value)}
            rows={3}
            className="mono"
          />
        </Field>
        <Field label="Labels" hint="One key=value per line, copied to every decoy.">
          <Textarea value={labels} onChange={(e) => setLabels(e.target.value)} rows={2} />
        </Field>
        <ChangeError error={m.error} label="Template refused" />
        {isStale(m.error) && (
          <p className={styles.small} style={{ margin: 0 }}>
            Close the dialog: the page reloads the template.
          </p>
        )}
      </form>
    </Dialog>
  );
}
