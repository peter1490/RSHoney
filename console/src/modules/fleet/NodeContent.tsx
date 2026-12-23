/**
 * What a farm node says it runs, and what a deleted or retired node is still awaited for. The
 * console repeats the server: it never says a node is fine, nor that it stopped.
 */

import { Link, useLocation } from 'react-router';
import type { NodeHealth } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useNowTicking } from '@/app/time';
import { Banner, CopyButton, KeyValues } from '@/components';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useNodeKillStanding, useProfileVersionLookup } from './data';
import {
  reportAge,
  contentFailureWords,
  decoyFailureWords,
  documentFailureWords,
  itemKindWords,
  sourceWords,
} from './nodeReport';
import { ChannelBadge, styles } from './ui';

/** A content report's desired-state refusals, content problems and unbuilt decoys. */
function Troubles({ node }: { node: NodeHealth }) {
  const location = useLocation();
  const report = node.content?.report;
  if (!report) return null;
  const refusals = report.desired_state_problems ?? [];
  const problems = report.problems ?? [];
  const failed = report.failed ?? [];
  return (
    <>
      {refusals.length > 0 && (
        <Banner tone="danger" label="Desired state refused or not kept">
          <ul className={styles.list} aria-label="Desired state problems">
            {refusals.map((code) => (
              <li key={code}>
                {documentFailureWords(code)} <span className="mono">({code})</span>
              </li>
            ))}
          </ul>
        </Banner>
      )}
      {problems.length > 0 && (
        <Banner tone="warning" label="Content the node does not hold">
          <ul className={styles.list} aria-label="Content problems">
            {problems.map((p, i) => (
              <li key={`${p.kind}-${p.name}-${i}`}>
                {itemKindWords(p.kind)} {p.name && <span className="mono">{p.name}</span>}:{' '}
                {contentFailureWords(p.code)} <span className="mono">({p.code})</span>
              </li>
            ))}
          </ul>
        </Banner>
      )}
      {failed.length > 0 && (
        <Banner tone="warning" label="Decoys not built as published">
          <ul className={styles.list} aria-label="Decoys not built">
            {failed.map((f, i) => (
              <li key={`${f.decoy}-${i}`}>
                Decoy{' '}
                <Link to={withGlobalParams(paths.decoy(f.decoy), location.search)}>{f.decoy}</Link>:{' '}
                {decoyFailureWords(f.code)} <span className="mono">({f.code})</span>
              </li>
            ))}
          </ul>
        </Banner>
      )}
    </>
  );
}

/** A node's words for its kill list under which a switch may not be in force on it. */
const KILL_LIST_TROUBLE: Readonly<Record<string, string>> = {
  refused:
    'It refuses the kill list it is given: check desired_state.trusted_keys, the clocks and the node’s log.',
  missing: 'It holds no kill list: none was ever accepted.',
  stale: 'Its kill list is older than it allows.',
  unsaved:
    'It could not store its kill list: a restart would not know it. Check the disk and the permissions of node.state_dir.',
};

const troubleOf = (word: string): string | null =>
  Object.hasOwn(KILL_LIST_TROUBLE, word) ? (KILL_LIST_TROUBLE[word] ?? null) : null;

/**
 * A kill list that is refused, missing, stale or unsaved, from the node's own word: the one in
 * its health (`kill_list_status`), else what a kill switch last heard of it. Silence here is no
 * confirmation: a kill switch page says what each node applies.
 */
export function KillListBanner({ name, status }: { name: string; status?: string | null }) {
  const { standing } = useNodeKillStanding(name);
  const heard = standing?.list_status ?? '';
  const word = status || heard;
  const said = status
    ? status === 'applied'
      ? null
      : (troubleOf(status) ?? `It says of its kill list: ${status}.`)
    : troubleOf(heard);
  if (!said) return null;
  return (
    <Banner tone="danger" label="Kill list">
      <span>
        <strong>A kill switch may not be in force on this node.</strong>
      </span>
      <span>
        {said}
        {word === heard &&
          standing?.reported_at &&
          ` Reported ${formatTimestamp(standing.reported_at)} UTC.`}
      </span>
    </Banner>
  );
}

/** A farm node's content report: age, generations, releases in use and what went wrong. */
export function NodeContentDetail({ node }: { node: NodeHealth }) {
  const location = useLocation();
  const versions = useProfileVersionLookup();
  const now = useNowTicking();
  const content = node.content;
  if (!content) return <p className={styles.muted}>No content report from this node.</p>;
  const channelOf = (profile: string) => {
    const v = versions.data?.items.find((x) => x.spec.profile === profile);
    if (v) return <ChannelBadge channel={v.spec.channel} />;
    // Only a whole list says a version is not registered.
    return versions.data && !versions.data.next_cursor ? 'Not registered' : '—';
  };
  const report = content.report;
  const releases = report.releases ?? [];
  const age = reportAge(node, now);
  const unrecorded = content.unrecorded ?? 0;
  return (
    <div className={styles.stack}>
      <Troubles node={node} />
      <KeyValues
        label="Content report"
        items={[
          ['Reported', `${formatTimestamp(content.reported_at)}${age ? `, ${age}` : ''}`],
          [
            'Desired state applied and kept',
            report.desired_generation == null
              ? 'None reported'
              : `Generation ${formatInt(report.desired_generation)}`,
          ],
          [
            'Content catalogue held',
            report.local_content
              ? 'None: it takes no personas or releases from the control plane'
              : report.catalogue_generation == null
                ? 'None reported'
                : `Generation ${formatInt(report.catalogue_generation)}`,
          ],
          ...(report.labelled_only
            ? ([['Decoys it serves', 'Only those labelled for it']] as [string, string][])
            : []),
          ...(content.recorded_at
            ? ([['Last change written to the audit log', formatTimestamp(content.recorded_at)]] as [
                string,
                string,
              ][])
            : []),
          ...(unrecorded > 0
            ? ([['Changes with no record of their own', `${formatInt(unrecorded)} since then`]] as [
                string,
                string,
              ][])
            : []),
        ]}
      />
      {releases.length === 0 ? (
        <p className={styles.muted}>It reports no release in use.</p>
      ) : (
        <table className={styles.table}>
          <caption className={styles.muted}>Releases it says it runs</caption>
          <thead>
            <tr>
              <th scope="col">Profile</th>
              <th scope="col">Channel now</th>
              <th scope="col">Source</th>
              <th scope="col">Decoys</th>
              <th scope="col">Manifest SHA-256</th>
            </tr>
          </thead>
          <tbody>
            {releases.map((r, i) => (
              <tr key={`${r.profile}-${i}`}>
                <th scope="row" className="mono">
                  {r.profile}
                </th>
                <td>{channelOf(r.profile)}</td>
                <td>{sourceWords(r.source)}</td>
                <td>
                  {r.decoys.map((d, j) => (
                    <span key={d}>
                      {j > 0 && ', '}
                      <Link to={withGlobalParams(paths.decoy(d), location.search)}>{d}</Link>
                    </span>
                  ))}
                  {r.decoys.length === 0 && '—'}
                </td>
                <td>
                  <span className="mono">{r.bundle_sha256.slice(0, 12)}…</span>{' '}
                  <CopyButton value={r.bundle_sha256} label={`Copy SHA-256 of ${r.profile}`} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

/**
 * What a deleted or retired node that may still run is awaited for, in the server's words, and
 * what a person can do about it.
 */
export function LeavingStanding({ node }: { node: NodeHealth }) {
  const unrecorded = node.removal_unrecorded === true;
  return (
    <div className={styles.stack}>
      <p style={{ margin: 0 }}>
        <strong>{node.name} has not stopped as far as the server knows.</strong> Its machine may
        still run.
      </p>
      <ul className={styles.list} aria-label={`What is awaited from ${node.name}`}>
        {node.reasons.map((r, i) => (
          <li key={i}>{r}</li>
        ))}
      </ul>
      <p style={{ margin: 0 }}>
        Revoking its credential does not stop the machine: it can then no longer be told anything. A
        machine that still runs keeps what it holds and stops everything a day after its last kill
        list.{' '}
        {unrecorded
          ? 'Revoke it, as the server says, and stop the machine itself if you need it stopped now.'
          : 'Revoke it for a dead or captured machine, and stop the machine itself if you need it stopped now.'}
      </p>
    </div>
  );
}
