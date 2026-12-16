import { Page, PageHeader, TabPanel, Tabs, type TabItem } from '@/components';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { AllowListTab } from './AllowListTab';
import { DisclosuresTab } from './DisclosuresTab';
import { FeedsTab } from './FeedsTab';
import { type SharingTab } from '@/app/paths';

const TABS: readonly TabItem<SharingTab>[] = [
  { id: 'feeds', label: 'Feeds' },
  { id: 'allow', label: 'Allow-list' },
  { id: 'disclosures', label: 'Disclosures' },
];

/**
 * Sharing (docs/05 §2.12): feeds of indicators, the allow-list that protects them, and disclosure
 * packages. The tab is in the URL (`tab`); each tab keeps its own query and sort there.
 */
export function SharingPage() {
  const [tabParam, setTabParam] = useSearchParamState('tab', 'feeds', { replace: false });
  const tab: SharingTab = TABS.find((t) => t.id === tabParam)?.id ?? 'feeds';

  return (
    <Page>
      <PageHeader
        title="Sharing"
        description="Indicators published to our blocking tools and to partners, the allow-list the API checks them against, and disclosure packages for vendors and CERTs."
      />
      <Tabs
        label="Sharing views"
        idPrefix="sharing"
        tabs={TABS}
        value={tab}
        onChange={setTabParam}
      />
      <TabPanel idPrefix="sharing" tabId={tab}>
        {tab === 'feeds' && <FeedsTab />}
        {tab === 'allow' && <AllowListTab />}
        {tab === 'disclosures' && <DisclosuresTab />}
      </TabPanel>
    </Page>
  );
}
