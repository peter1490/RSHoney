import { describe, expect, it } from 'vitest';
import { OPERATIONS, buildPath, type OperationId } from '@/api/contract';
import { checkRead, crawl, describeDead } from '@/test/crawl';
import { readsOf } from '@/test/linkTargets';
import { summarise, unresolvedReferences } from '@/test/references';
import { testRuntime } from '@/test/utils';
import { PAGE_OF_READ, consolePathOf } from './apiLinks';
import { PAGE_KINDS, entityPath, type PageKind } from './paths';

/**
 * No dead ends across modules (docs/05 §8). Module mocks build their records from one seeded
 * world (`src/api/mock/world`, `shared.ts`), so an identifier one module shows is known to the
 * module that owns it. Two checks keep it so:
 *
 * - every identifier an API answer names (typed prefixes such as `dcy_`, `prs_`, `apv_`, profile
 *   references, artifact digests) resolves with the read of the module that owns that kind;
 * - every link a rendered page shows leads to a record the target page's read finds.
 */
describe('one mock world', () => {
  it('resolves every identifier an answer names in the module that owns it', async () => {
    const runtime = testRuntime({
      roles: ['admin', 'analyst', 'intel', 'detection', 'deception', 'auditor'],
      grants: ['evidence.download', 'credentials.cleartext'],
    });
    const { unresolved, resolved } = await unresolvedReferences(runtime.transport, {
      // The development sign-in's grants are made up by the core mock for the signed-in test
      // user; they have no record in Administration.
      skip: new Set(['whoAmI']),
    });
    expect(summarise(unresolved)).toBe('');
    expect(resolved).toBeGreaterThan(5000);
  });
});

describe('cross-module links', () => {
  it('operate and investigate pages link only to known records', { timeout: 120_000 }, async () => {
    const result = await crawl({
      seeds: [
        '/overview',
        '/live',
        '/live/pins',
        '/alerting',
        '/alerting/rules',
        '/alerting/drafts',
        '/sessions',
        '/actors',
        '/actors/campaigns',
        '/artifacts',
        '/cases',
      ],
    });
    expect(describeDead(result.dead)).toBe('');
    expect(result.pages.length).toBeGreaterThan(20);
  });

  it(
    'intelligence, deception and administration pages link only to known records',
    { timeout: 120_000 },
    async () => {
      const result = await crawl({
        seeds: [
          '/exploits',
          '/exploits/novelty',
          '/exploits/assets',
          '/credentials',
          '/credentials/patterns',
          '/credentials/directory',
          '/credentials/honey',
          '/credentials/validity',
          '/sharing',
          '/sharing?tab=disclosures',
          '/reports',
          '/honeytokens',
          '/honeytokens?view=trips',
          '/fleet',
          '/fleet/kill-switches',
          '/fleet/honeypot-tags',
          '/fleet/sensors',
          '/fleet/farm-nodes',
          '/fleet/twin-pools',
          '/fleet/personas',
          '/fleet/profile-versions',
          '/fleet/templates',
          '/world',
          '/profiles',
          '/admin/approvals?view=all',
          '/admin/changes',
          '/admin/audit',
          '/admin/api-keys',
          '/admin/grants',
        ],
      });
      expect(describeDead(result.dead)).toBe('');
      expect(result.pages.length).toBeGreaterThan(40);
    },
  );
});

/** Where records of each page kind are listed, and the field of a row naming one (default `id`). */
const LISTED: Record<PageKind, { op: OperationId; field?: string }> = {
  session: { op: 'searchSessions' },
  actor: { op: 'listActors' },
  campaign: { op: 'listCampaigns' },
  artifact: { op: 'listArtifacts', field: 'sha256' },
  vulnerability: { op: 'listExploits', field: 'vuln' },
  novelty_candidate: { op: 'listNoveltyCandidates' },
  case: { op: 'listCases' },
  alert: { op: 'listAlerts' },
  alert_rule: { op: 'listAlertRules' },
  rule_draft: { op: 'listRuleDrafts' },
  pin: { op: 'listPins' },
  credential_attempt: { op: 'listCredentialAttempts' },
  validity_check: { op: 'listValidityChecks' },
  feed: { op: 'listFeeds' },
  disclosure: { op: 'listDisclosures' },
  report: { op: 'listReports' },
  honeytoken: { op: 'listHoneytokens' },
  decoy: { op: 'listDecoys' },
  kill_switch: { op: 'listKillSwitches' },
  sensor: { op: 'listSensors' },
  farm_node: { op: 'listFarmNodes' },
  twin_pool: { op: 'listTwinPools' },
  persona: { op: 'listPersonas' },
  profile_version: { op: 'listProfileVersions' },
  campaign_template: { op: 'listCampaignTemplates', field: 'name' },
  world: { op: 'listWorlds' },
  persona_fact_sheet: { op: 'listPersonas' },
  profile: { op: 'listProfiles', field: 'name' },
  approval: { op: 'listApprovals' },
  admin_change: { op: 'listAdminChanges' },
  api_key: { op: 'listApiKeys' },
  audit_record: { op: 'listAuditRecords' },
  grant: { op: 'listGrants' },
  integration: { op: 'listIntegrations' },
  licence: { op: 'listLicences' },
  backup: { op: 'listBackups' },
};

type LooseCall = (id: OperationId, args: object) => Promise<{ body: unknown }>;

describe('entity pages', () => {
  it('give every kind with a page a link that its page resolves, also from API hrefs', async () => {
    const runtime = testRuntime({
      roles: ['admin', 'analyst', 'intel', 'detection', 'deception'],
      grants: ['evidence.download', 'credentials.cleartext'],
    });
    const call = runtime.transport.call as unknown as LooseCall;
    const known = new Map<PageKind, string>();
    const failures: string[] = [];
    for (const kind of PAGE_KINDS) {
      const { op, field = 'id' } = LISTED[kind];
      const { body } = await call(op, { query: { limit: 1 } });
      const row = (body as { items?: Record<string, unknown>[] }).items?.[0];
      const id = row?.[field];
      if (typeof id !== 'string') {
        failures.push(`${kind}: ${op} lists no record`);
        continue;
      }
      known.set(kind, id);
      const reads = readsOf(entityPath(kind, id));
      if (reads.length === 0) failures.push(`${kind}: ${entityPath(kind, id)} names no read`);
      for (const r of reads) {
        const verdict = await checkRead(runtime, r);
        if (verdict !== 200) failures.push(`${kind}: ${r.op} ${id} → ${verdict}`);
      }
    }
    for (const [op, [kind, param]] of Object.entries(PAGE_OF_READ)) {
      const id = known.get(kind);
      if (!id) continue;
      const href = buildPath(OPERATIONS[op as OperationId].path, { [param]: id });
      const to = consolePathOf(href);
      if (to !== entityPath(kind, id)) failures.push(`${op}: ${href} → ${to ?? 'nothing'}`);
    }
    expect(failures).toEqual([]);
    expect(known.size).toBe(PAGE_KINDS.length);
  });
});
