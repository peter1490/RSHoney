/**
 * The release of a registered version: its bundle's upload, and which farm nodes say they run
 * it. The channel decides which nodes may get a version; where a deployed decoy already uses
 * it, an upload is published at once. Only a node's report says what it runs.
 */

import { useState } from 'react';
import { Link, useLocation } from 'react-router';
import type {
  BundleUploaded,
  NodeHealth,
  ProfileVersion,
  ReleaseChannel,
  ReleaseInUse,
} from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useOperationAccess } from '@/auth';
import { Banner, Button, Card, ChangeError, ErrorState, Field, KeyValues } from '@/components';
import { formatBytes } from '@/lib/bytes';
import { formatInt } from '@/lib/format';
import { bundleBody, bundleFiles, overLimit, sha256Hex, totalSize } from './bundleFiles';
import type { BundleFile } from './bundleFiles';
import { useFleetHealth, useUploadProfileBundle } from './data';
import { ageWords, sourceWords } from './nodeReport';
import { PublicationResult } from './PublicationResult';
import { styles } from './ui';

const CHANNEL_RULE =
  'Farm nodes get canary and fleet versions. A development version goes only to a node whose label rsh.development-releases gives the reason; a withdrawn one goes to none. A node keeps a withdrawn release until it restarts or its decoy changes.';

interface Picked {
  files: BundleFile[];
  /** SHA-256 of `manifest.yaml`, `null` when there is none. */
  manifest: string | null;
}

/**
 * What an upload does as things stand, as the server's handler decides it. `deployed` counts the
 * deployed decoys that use the version; `null`: not known.
 */
function uploadEffect(channel: ReleaseChannel, deployed: number | null): string {
  if (channel === 'withdrawn') return 'This version is withdrawn: the server refuses an upload.';
  const development = channel === 'development';
  if (deployed === null)
    return `Whether a deployed decoy uses this version is not known here. If one does, this upload is published at once${development ? ', and of the farm nodes only those labelled rsh.development-releases get it' : ' and reaches its farm nodes without a promotion'}.`;
  if (deployed === 0)
    return 'No deployed decoy uses this version: this upload is stored and nothing is published.';
  const who =
    deployed === 1
      ? 'A deployed decoy uses this version'
      : `${formatInt(deployed)} deployed decoys use this version`;
  return development
    ? `${who}: this upload is published at once. Of the farm nodes, only those labelled rsh.development-releases get it.`
    : `${who}: this upload is published at once and reaches its farm nodes without a promotion.`;
}

function Uploaded({ result }: { result: BundleUploaded }) {
  return (
    <div className={styles.stack} role="status" aria-label="Upload result">
      <KeyValues
        label="Stored"
        items={[
          ['Files', formatInt(result.files)],
          ['Size', formatBytes(result.bytes)],
          [
            'Manifest SHA-256',
            <span key="s" className="mono">
              {result.bundle_sha256}
            </span>,
          ],
          [
            'Signature',
            result.signature_key_id
              ? `signature.yaml names key ${result.signature_key_id}. The upload does not check it: the nodes do.`
              : 'No signature.yaml in the upload: farm nodes refuse an unsigned release unless they are configured otherwise (require_bundle_signature).',
          ],
        ]}
      />
      {result.publication || result.publication_error ? (
        <PublicationResult result={result} recorded="Bundle stored" retry="It is tried again." />
      ) : (
        <p className={styles.small} style={{ margin: 0 }}>
          Bundle stored. No deployed decoy uses this version: nothing was published.
        </p>
      )}
    </div>
  );
}

export function BundleUploadCard({
  version,
  deployed,
}: {
  version: ProfileVersion;
  /** Deployed decoys that use the version; `null` while that is not known. */
  deployed: number | null;
}) {
  const access = useOperationAccess('uploadProfileBundle');
  const upload = useUploadProfileBundle();
  const [picked, setPicked] = useState<Picked | null>(null);
  const [result, setResult] = useState<BundleUploaded | null>(null);
  const [reading, setReading] = useState(false);
  const withdrawn = version.channel === 'withdrawn';
  const limit = picked ? overLimit(picked.files) : null;
  const matches = picked?.manifest === version.bundle_sha256;
  const why = !access.allowed
    ? access.reason
    : withdrawn
      ? 'This version is withdrawn'
      : !picked
        ? 'Choose the bundle files first'
        : limit;

  const choose = async (chosen: FileList | null) => {
    upload.reset();
    setResult(null);
    setPicked(null);
    const files = bundleFiles([...(chosen ?? [])]);
    if (files.length === 0) return;
    const manifest = files.find((f) => f.path === 'manifest.yaml');
    setPicked({ files, manifest: manifest ? await sha256Hex(manifest.file) : null });
  };

  const submit = async () => {
    if (!picked || why) return;
    setReading(true);
    try {
      const files = await bundleBody(picked.files);
      const res = await upload.mutateAsync({ path: { id: version.profile }, body: { files } });
      setResult(res.body);
      setPicked(null);
    } catch {
      // Shown from the mutation's error.
    } finally {
      setReading(false);
    }
  };

  return (
    <Card title="Release bundle" subtitle="The files nodes run for this version">
      <div className={styles.stack}>
        <p className={styles.small} style={{ margin: 0 }}>
          Upload the signed bundle of this version: its manifest must be the registered one.{' '}
          {CHANNEL_RULE}
        </p>
        <Banner tone={deployed === 0 || withdrawn ? 'info' : 'warning'} label="What an upload does">
          {uploadEffect(version.channel, deployed)}
        </Banner>
        <Field label="Bundle folder" hint="At most 2,000 files, 24 MiB in all, 16 MiB a file.">
          <input
            type="file"
            multiple
            disabled={!access.allowed || withdrawn}
            ref={(el) => el?.setAttribute('webkitdirectory', '')}
            onChange={(e) => void choose(e.target.files)}
          />
        </Field>
        {picked && (
          <>
            <KeyValues
              label="Chosen files"
              items={[
                ['Files', formatInt(picked.files.length)],
                ['Size', formatBytes(totalSize(picked.files))],
                [
                  'Manifest SHA-256',
                  picked.manifest ? (
                    <span key="s" className="mono">
                      {picked.manifest}
                    </span>
                  ) : (
                    'No manifest.yaml'
                  ),
                ],
              ]}
            />
            {!matches && (
              <Banner tone="warning" label="Not the registered manifest">
                {picked.manifest
                  ? 'This manifest.yaml is not the registered one: the server refuses the upload.'
                  : 'There is no manifest.yaml: the server refuses the upload.'}
              </Banner>
            )}
            {limit && (
              <Banner tone="warning" label="Too large">
                {limit}: the server refuses the upload.
              </Banner>
            )}
          </>
        )}
        <div>
          <Button
            variant="primary"
            disabled={!!why}
            title={why ?? undefined}
            loading={reading || upload.isPending}
            onClick={() => void submit()}
          >
            Upload bundle
          </Button>
        </div>
        <ChangeError error={upload.error} label="Upload refused" />
        {result && <Uploaded result={result} />}
      </div>
    </Card>
  );
}

/** A node's use of a version, as it reports it. */
interface Running {
  node: NodeHealth;
  release: ReleaseInUse;
}

/** Which farm nodes say they run this version, and whether it is the registered bundle. */
export function RunningNodesCard({ version }: { version: ProfileVersion }) {
  const location = useLocation();
  const health = useFleetHealth();
  const running: Running[] = (health.data?.nodes ?? []).flatMap((node) =>
    (node.content?.report.releases ?? [])
      .filter((r) => r.profile === version.profile)
      .map((release) => ({ node, release })),
  );
  return (
    <Card title="Farm nodes running it" subtitle="As each node last reported">
      {health.isError && !health.data ? (
        <ErrorState error={health.error} onRetry={() => void health.refetch()} compact />
      ) : !health.data ? (
        <p className={styles.muted}>Loading the fleet health.</p>
      ) : running.length === 0 ? (
        <p className={styles.muted}>No farm node reports running this version.</p>
      ) : (
        <table className={styles.table} aria-label="Farm nodes running the version">
          <thead>
            <tr>
              <th scope="col">Farm node</th>
              <th scope="col">Bundle</th>
              <th scope="col">Source</th>
              <th scope="col" className="num">
                Decoys
              </th>
              <th scope="col">Report</th>
            </tr>
          </thead>
          <tbody>
            {running.map(({ node, release }, i) => (
              <tr key={`${node.id}-${i}`}>
                <th scope="row">
                  <Link to={withGlobalParams(paths.farmNode(node.id), location.search)}>
                    {node.name}
                  </Link>
                  {node.leaving ? ' (leaving)' : ''}
                </th>
                <td>
                  {release.bundle_sha256 === version.bundle_sha256 ? (
                    'The registered one'
                  ) : (
                    <strong>Another bundle than the registered one</strong>
                  )}
                </td>
                <td>{sourceWords(release.source)}</td>
                <td className="num">{formatInt(release.decoys.length)}</td>
                <td>
                  {node.content_age_seconds == null ? '—' : ageWords(node.content_age_seconds)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}
