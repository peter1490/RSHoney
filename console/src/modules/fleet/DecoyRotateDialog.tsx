import { useState } from 'react';
import { isApiError } from '@/api';
import type { DecoyRotation, ExposureClass, DecoyView } from '@/api/schemas';
import { Button, ChangeError, Dialog, Field, KeyValues, Select, Textarea } from '@/components';
import { ApprovalRequest } from '@/components/approval';
import { formatInt } from '@/lib/format';
import { facesInternet } from './addresses';
import {
  useDecoyLookup,
  useInternalRanges,
  usePersonaLookup,
  useRotateDecoy,
  useSensorLookup,
} from './data';
import { LeftOutList, StaleCatalogues } from './PublicationResult';
import { freeAddresses, personaLabel, sensorGroups, unusedPersonas } from './placement';
import { isStale, parseList, styles } from './ui';
import { EXPOSURE_CLASS_LABEL } from './vocab';

export interface DecoyRotateDialogProps {
  decoy: DecoyView;
  etag: string;
  onClose: () => void;
  onReload: () => void;
}

/**
 * W5, rotation: the decoy moves to new addresses under a new persona (a burned identity follows
 * the decoy), optionally to another sensor group or a narrower exposure. The API checks address
 * ownership, conflicts and the persona; the dialog only proposes free values.
 */
export function DecoyRotateDialog({ decoy, etag, onClose, onReload }: DecoyRotateDialogProps) {
  const rotate = useRotateDecoy();
  const ranges = useInternalRanges();
  const personas = usePersonaLookup();
  const sensors = useSensorLookup();
  const decoys = useDecoyLookup();
  const spec = decoy.spec;
  const [persona, setPersona] = useState('');
  const [group, setGroup] = useState(spec.sensor_group);
  const [addresses, setAddresses] = useState('');
  const [exposure, setExposure] = useState<ExposureClass | ''>('');
  const [reason, setReason] = useState('');
  const [result, setResult] = useState<DecoyRotation | null>(null);

  const allDecoys = decoys.data?.items ?? [];
  const personaOptions = unusedPersonas(personas.data?.items ?? [], allDecoys).filter(
    (p) => p.id !== spec.persona,
  );
  const groups = sensorGroups(sensors.data?.items ?? []);
  const free = freeAddresses(sensors.data?.items ?? [], allDecoys, group, decoy.id).filter(
    (a) => !spec.addresses.includes(a),
  );
  // By its class, or by an address that is not internal.
  const internet = facesInternet(spec, ranges.data?.ranges ?? []);
  const wanted = Math.max(1, spec.addresses.length);
  const list = parseList(addresses);
  const reused = list.filter((a) => spec.addresses.includes(a));
  const tooMany = internet && list.length > spec.addresses.length;
  const ready =
    !!persona && list.length > 0 && reused.length === 0 && !tooMany && reason.trim().length > 0;
  const narrower: ExposureClass[] = (['lab', 'internal'] as const).filter(
    (e) => e !== spec.exposure,
  );

  const submit = async () => {
    if (!ready) return;
    try {
      const res = await rotate.mutateAsync({
        path: { id: decoy.id },
        body: {
          persona,
          addresses: list,
          reason: reason.trim(),
          ...(group !== spec.sensor_group ? { sensor_group: group } : {}),
          ...(exposure ? { exposure } : {}),
        },
        ifMatch: etag,
      });
      setResult(res.body);
    } catch {
      // Shown from the mutation's error.
    }
  };

  if (result) {
    const now = result.decoy.spec;
    return (
      <Dialog
        open
        onClose={onClose}
        title={`${spec.name ?? decoy.id} rotated`}
        size="md"
        footer={
          <Button variant="primary" onClick={onClose}>
            Close
          </Button>
        }
      >
        <div className={styles.stack} role="status" aria-label="Rotation result">
          <KeyValues
            label="Before and after"
            items={[
              [
                'Addresses',
                <span key="a" className="mono">
                  {result.previous.addresses.join(', ')} → {now.addresses.join(', ')}
                </span>,
              ],
              [
                'Persona',
                <span key="p" className="mono">
                  {result.previous.persona} → {now.persona}
                </span>,
              ],
              ['Sensor group', `${result.previous.sensor_group} → ${now.sensor_group}`],
              [
                'Exposure',
                `${EXPOSURE_CLASS_LABEL[result.previous.exposure]} → ${EXPOSURE_CLASS_LABEL[now.exposure]}`,
              ],
              ['Lifecycle', `${result.previous.lifecycle} → ${now.lifecycle}`],
              [
                'Desired state',
                result.publication
                  ? `Published as generation ${formatInt(result.publication.generation)}`
                  : 'Not published',
              ],
            ]}
          />
          <LeftOutList leftOut={result.publication?.left_out ?? []} />
          <StaleCatalogues nodes={result.publication?.stale_catalogues ?? []} />
          {result.publication_error &&
            (result.publication ? (
              <p className={styles.errors} role="alert">
                Rotation recorded and generation {formatInt(result.publication.generation)}{' '}
                published, but the server reports: <span>{result.publication_error}</span>.
              </p>
            ) : (
              <p className={styles.errors} role="alert">
                Rotation recorded, but publishing failed: <span>{result.publication_error}</span>.
                Publish the desired state again from the Desired state page.
              </p>
            ))}
        </div>
      </Dialog>
    );
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={`Rotate ${spec.name ?? decoy.id}`}
      description="New addresses and a new persona; the old placement is released. Sessions keep pointing at the decoy."
      size="md"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!ready}
            loading={rotate.isPending}
            onClick={() => void submit()}
          >
            Rotate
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
        <Field
          label="New persona"
          hint={
            personas.isPending
              ? 'Loading personas…'
              : `${formatInt(personaOptions.length)} personas are not used by any decoy`
          }
        >
          <Select
            value={persona}
            onChange={setPersona}
            options={[
              { value: '', label: 'Choose a persona' },
              ...personaOptions.map((p) => ({ value: p.id, label: personaLabel(p) })),
            ]}
          />
        </Field>
        <Field label="Sensor group">
          <Select
            value={group}
            onChange={setGroup}
            options={(groups.includes(group) ? groups : [group, ...groups]).map((g) => ({
              value: g,
              label: g,
            }))}
          />
        </Field>
        <Field
          label="New addresses"
          hint={
            internet
              ? `One per line. An internet-facing decoy rotates to at most ${formatInt(spec.addresses.length)} addresses.`
              : 'One per line or separated by commas.'
          }
          error={
            reused.length > 0
              ? `Already the decoy's: ${reused.join(', ')}`
              : tooMany
                ? 'More addresses would widen the exposure'
                : undefined
          }
        >
          <Textarea
            value={addresses}
            onChange={(e) => setAddresses(e.target.value)}
            rows={3}
            className="mono"
          />
        </Field>
        <p className={styles.small} style={{ margin: 0 }}>
          {free.length > 0 ? (
            <>
              Free in {group}: <span className="mono">{free.slice(0, 8).join(', ')}</span>
              {free.length > 8 ? ` and ${formatInt(free.length - 8)} more` : ''}.{' '}
              <Button
                size="sm"
                variant="ghost"
                onClick={() => setAddresses(free.slice(0, wanted).join('\n'))}
              >
                Use {formatInt(Math.min(wanted, free.length))} free addresses
              </Button>
            </>
          ) : sensors.isPending || decoys.isPending ? (
            'Looking for free addresses…'
          ) : (
            `No free address in ${group}.`
          )}
        </p>
        <Field
          label="Exposure"
          hint="Exposing to the internet (or changing the internet-facing class) is a separate two-person request."
        >
          <Select<ExposureClass | ''>
            value={exposure}
            onChange={setExposure}
            options={[
              { value: '', label: `Unchanged (${EXPOSURE_CLASS_LABEL[spec.exposure]})` },
              ...narrower.map((e) => ({ value: e, label: EXPOSURE_CLASS_LABEL[e] })),
            ]}
          />
        </Field>
        <Field label="Reason (recorded in the audit log)" hint="1 to 1000 characters">
          <Textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={2}
            maxLength={1000}
          />
        </Field>
        <ChangeError error={rotate.error} label="Rotation refused" />
        {isApiError(rotate.error) && rotate.error.isApprovalRequired && (
          <div className={styles.stack}>
            <p className={styles.notice} style={{ margin: 0 }}>
              Nothing was rotated. The request below moves the decoy to the chosen addresses and
              group; the persona is not part of it, so rotate again once it is executed.
            </p>
            <ApprovalRequest
              invalidates={['approvals', 'fleet']}
              kind="decoy.exposure"
              objectId={decoy.id}
              change={{
                addresses: list,
                ...(group !== spec.sensor_group ? { sensor_group: group } : {}),
              }}
              what="Moving what faces the Internet"
            />
          </div>
        )}
        {isStale(rotate.error) && (
          <div>
            <Button
              onClick={() => {
                onReload();
                rotate.reset();
              }}
            >
              Reload the decoy
            </Button>
          </div>
        )}
      </form>
    </Dialog>
  );
}
