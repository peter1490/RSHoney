import { Link, useParams } from 'react-router';
import { paths } from '@/app/paths';
import { Badge, ErrorState, Page, PageHeader, SkeletonText, TabPanel, Tabs } from '@/components';
import { formatInt } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { anyOf, useProfileSummary, useScorecard } from './data';
import { DiffTab } from './DiffTab';
import { profilePaths, type ProfileTab } from './paths';
import { ReleaseTab } from './ReleaseTab';
import { ScorecardTab } from './ScorecardTab';
import { VulnPacksTab } from './VulnPacksTab';
import styles from './profiles.module.css';

const TABS: { id: ProfileTab; label: string }[] = [
  { id: 'scorecard', label: 'Scorecard' },
  { id: 'diff', label: 'Differences' },
  { id: 'release', label: 'Release pipeline' },
  { id: 'packs', label: 'Vuln packs' },
];

function isTab(v: string): v is ProfileTab {
  return TABS.some((t) => t.id === v);
}

/**
 * One profile (docs/05 §2.11): fidelity scorecard per version and layer, reference bytes beside
 * decoy bytes, the release pipeline with its fidelity gate (W4), and the vuln packs of the
 * decoys that run it. The tab and the version live in the URL.
 */
export function ProfilePage() {
  const { name = '' } = useParams();
  const [raw] = useSearchParamState('tab', 'scorecard');
  const setParams = useSetSearchParams();
  const tab: ProfileTab = isTab(raw) ? raw : 'scorecard';
  const scorecard = useScorecard(name);
  const summary = useProfileSummary(name);
  const profile = summary.profile;
  const breadcrumbs = [{ label: 'Profile studio', to: paths.profiles }, { label: name }];

  if (scorecard.isError)
    return (
      <Page>
        <PageHeader title={name} breadcrumbs={breadcrumbs} />
        <ErrorState error={scorecard.error} onRetry={() => void scorecard.refetch()} />
      </Page>
    );

  const misses = profile
    ? anyOf(
        'profile',
        profile.versions.map((v) => v.profile),
      )
    : '';
  return (
    <Page>
      <PageHeader
        title={name}
        breadcrumbs={breadcrumbs}
        description="Fidelity of each version, what differs from the reference, how versions reach the fleet, and which vuln packs each decoy answers."
        meta={
          profile ? (
            <span className={styles.row}>
              {profile.fleet && <Badge tone="success">Fleet {profile.fleet}</Badge>}
              {profile.canary && <Badge tone="info">Canary {profile.canary}</Badge>}
              <Badge>{formatInt(profile.decoys)} decoys</Badge>
            </span>
          ) : null
        }
        actions={
          profile ? (
            <Link to={profilePaths.misses(misses)}>
              {formatInt(profile.open_misses)} open misses
            </Link>
          ) : null
        }
      />
      <Tabs
        label="Profile views"
        idPrefix="profile"
        tabs={TABS}
        value={tab}
        onChange={(t) => setParams({ tab: t === 'scorecard' ? null : t }, false)}
      />
      <TabPanel idPrefix="profile" tabId={tab}>
        {scorecard.isPending ? (
          <div className={styles.panel}>
            <SkeletonText lines={8} />
          </div>
        ) : (
          <>
            {tab === 'scorecard' && <ScorecardTab scorecard={scorecard.data} />}
            {tab === 'diff' && <DiffTab name={name} scorecard={scorecard.data} />}
            {tab === 'release' && (
              <ReleaseTab name={name} scorecard={scorecard.data} profile={profile} />
            )}
            {tab === 'packs' && <VulnPacksTab profile={profile} loading={summary.isPending} />}
          </>
        )}
      </TabPanel>
    </Page>
  );
}
