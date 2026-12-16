import {
  BellRing,
  BookOpenText,
  Briefcase,
  Bug,
  FileCode2,
  FileText,
  FlaskConical,
  Globe2,
  KeyRound,
  LayoutDashboard,
  Network,
  Radio,
  Server,
  Settings,
  Share2,
  Users,
} from 'lucide-react';
import type { Permission } from '@/api/schemas';
import { paths } from '@/app/paths';
import { MODULE_GROUPS, type ModuleDef, type ModuleGroup, type ModuleId } from './types';

/**
 * The sixteen modules of docs/05 §2, in navigation order: static metadata only. A module's pages,
 * data and mock live in `src/modules/<id>/` and are discovered from there (`discovery.ts`);
 * building or finishing a module never edits this file (CONTRIBUTING.md).
 */
export const MODULES: readonly ModuleDef[] = [
  {
    id: 'overview',
    apiModules: ['overview'],
    title: 'Overview',
    group: 'operate',
    path: paths.overview,
    icon: LayoutDashboard,
    summary: 'What is happening now and what changed since the previous period.',
    features: [
      'Sessions by product and by exploit',
      'New and novel activity, top actors',
      'Internal hits and honeytoken trips',
      'Exposure call-outs',
      'Decoy health and fidelity status',
    ],
    docRef: 'docs/05 §2.1',
  },
  {
    id: 'live',
    apiModules: ['live'],
    title: 'Live feed',
    group: 'operate',
    path: paths.live,
    icon: Radio,
    summary: 'Sessions as they happen, filterable by decoy, product, exploit, severity and actor.',
    features: [
      'Streaming session list with filters',
      'Follow a session in progress, including a shell on a twin',
      'Pin a session or an actor for notification',
    ],
    docRef: 'docs/05 §2.2',
  },
  {
    id: 'alerting',
    apiModules: ['detection'],
    title: 'Detection & alerting',
    group: 'operate',
    path: paths.alerting,
    icon: BellRing,
    summary: 'Alert rules, routing, suppression, and the detection-content factory.',
    features: [
      'Alert rules on events, actors, tokens and exposure (severity model §6)',
      'Routing to SIEM, chat, e-mail, paging, webhooks',
      'Suppression, known-scanner lists, maintenance windows',
      'Draft, test and export Sigma, Suricata and YARA rules',
    ],
    docRef: 'docs/05 §2.12',
  },
  {
    id: 'sessions',
    apiModules: ['sessions'],
    title: 'Sessions',
    group: 'investigate',
    path: paths.sessions,
    icon: Network,
    summary:
      'Search every session; open one to see its transactions, bytes, attribution and evidence.',
    features: [
      'Query language over the event schema, saved searches, export',
      'Session view: timeline, raw bytes, decoded view, response source',
      'HTTP and terminal replay',
      'Evidence download with keys and hashes',
      'Actions: lab replay, detection rule, case, block, watchlist',
    ],
    docRef: 'docs/05 §2.3',
  },
  {
    id: 'actors',
    apiModules: ['actors'],
    title: 'Actors & campaigns',
    group: 'investigate',
    path: paths.actors,
    icon: Users,
    summary: 'Clusters of sources that share fingerprints, behaviour, payloads or honeytokens.',
    features: [
      'Infrastructure, fingerprints, tools, decoys touched',
      'Timeline and ATT&CK view',
      'Honeytokens taken and reused',
      'Merge, split, name and annotate clusters',
      'Campaigns around an exploit or payload family',
    ],
    docRef: 'docs/05 §2.4',
  },
  {
    id: 'artifacts',
    apiModules: ['artifacts'],
    title: 'Artifacts & malware',
    group: 'investigate',
    path: paths.artifacts,
    icon: FileCode2,
    summary: 'Everything dropped or fetched, with static and sandbox analysis.',
    features: [
      'Files, scripts, webshells, payload URLs',
      'Hashes, signatures, capabilities, family and configuration',
      'Links to sessions and actors',
      'Safe download in an encrypted archive; push to CTI',
    ],
    docRef: 'docs/05 §2.7',
  },
  {
    id: 'cases',
    apiModules: ['cases'],
    title: 'Cases',
    group: 'investigate',
    path: paths.cases,
    icon: Briefcase,
    summary: 'Light case objects, or two-way sync with the existing case tool.',
    features: [
      'Alerts, sessions, artifacts, notes and timeline',
      'Two-way synchronisation with the case tool',
      'Evidence export with hashes and custody record',
    ],
    docRef: 'docs/05 §2.13',
  },
  {
    id: 'exploits',
    apiModules: ['exploits'],
    title: 'Exploit intel',
    group: 'intelligence',
    path: paths.exploits,
    icon: Bug,
    summary: 'One page per vulnerability, with exposure correlation and the novel-candidate queue.',
    features: [
      'First seen, volume, sources, payload variants',
      'Furthest exploit stage, sample requests, linked rules',
      'Exposure correlation with our own assets',
      'Novel candidates awaiting triage',
    ],
    docRef: 'docs/05 §2.5',
  },
  {
    id: 'credentials',
    apiModules: ['credentials'],
    title: 'Credential intel',
    group: 'intelligence',
    path: paths.credentials,
    icon: KeyRound,
    summary: 'User names and passwords attempted, directory matches and honey credentials.',
    features: [
      'Attempts by decoy and product; spraying and stuffing patterns',
      'Directory match on real, privileged and executive accounts',
      'Honey credentials: where planted, where used',
      'Keyed hashes by default; clear text by named grant, audited',
    ],
    docRef: 'docs/05 §2.6',
  },
  {
    id: 'sharing',
    apiModules: ['sharing'],
    title: 'Intelligence sharing',
    group: 'intelligence',
    path: paths.sharing,
    icon: Share2,
    summary: 'Feeds of indicators with context and expiry; allow-lists; disclosure packages.',
    features: [
      'Address, URL, hash and fingerprint feeds',
      'Allow-lists for scanners, CDNs and shared egress',
      'Plain lists, STIX/TAXII, MISP',
      'Disclosure package builder',
    ],
    docRef: 'docs/05 §2.14',
  },
  {
    id: 'reports',
    apiModules: ['reports'],
    title: 'Reports',
    group: 'intelligence',
    path: paths.reports,
    icon: FileText,
    summary: 'SOC digests, management reports, per-vulnerability and per-actor reports.',
    features: [
      'Weekly SOC digest, monthly management report',
      'Per-vulnerability and per-actor reports',
      'Scheduled or on demand, as a page or a file',
    ],
    docRef: 'docs/05 §2.15',
  },
  {
    id: 'honeytokens',
    apiModules: ['honeytokens'],
    title: 'Honeytokens',
    group: 'deception',
    path: paths.honeytokens,
    icon: BookOpenText,
    summary: 'Create and manage tokens; see where each is planted and every trip.',
    features: [
      'Credentials, API keys, URLs, DNS names, documents, secrets, cookies',
      'Placement and trips, on decoys or in production',
      'Path graph from taking to use',
    ],
    docRef: 'docs/05 §2.8',
  },
  {
    id: 'fleet',
    apiModules: ['fleet'],
    title: 'Fleet',
    group: 'deception',
    path: paths.fleet,
    icon: Server,
    summary: 'Decoys, sensors, farm nodes and the twin pool.',
    features: [
      'Deploy, rotate and retire wizards',
      'Campaign templates',
      'Health, burn status, map and network views',
      'Second approver for internet exposure',
    ],
    docRef: 'docs/05 §2.9',
  },
  {
    id: 'world',
    apiModules: ['world'],
    title: 'World builder',
    group: 'deception',
    path: paths.world,
    icon: Globe2,
    summary: 'The fictional organisations and their hosts, users, content and certificates.',
    features: [
      'Names, domains, naming conventions, users',
      'Content generation and consistency checker',
      'Exportable fact sheet per persona',
    ],
    docRef: 'docs/05 §2.10',
  },
  {
    id: 'profiles',
    apiModules: ['profiles'],
    title: 'Profile studio',
    group: 'deception',
    path: paths.profiles,
    icon: FlaskConical,
    summary: 'Profile registry, fidelity scorecards, difference viewer and the miss queue.',
    features: [
      'Versioned, signed profile registry',
      'Fidelity scorecard per profile and layer',
      'Reference vs decoy byte diff',
      'Corpus manager and miss queue with lab replay',
      'Vuln-pack toggles; release pipeline and drift alerts',
    ],
    docRef: 'docs/05 §2.11',
  },
  {
    id: 'admin',
    apiModules: ['admin', 'approvals'],
    title: 'Administration',
    group: 'administer',
    path: paths.admin,
    icon: Settings,
    summary: 'Sign-on, roles, API keys, audit log, retention, integrations and safety controls.',
    features: [
      'Single sign-on and MFA, roles, API keys',
      'Audit log',
      'Retention and privacy settings, integrations',
      'Kill switches, egress policy, twin qualification policy',
      'Licence register, backups',
    ],
    docRef: 'docs/05 §2.16',
    // The approvals inbox lives here, so every permission that can file or decide a two-person
    // request opens the module; each page inside applies its own permission.
    permissions: [
      'admin.manage',
      'audit.read',
      'decoys.expose',
      'policy.change',
      'credentials.cleartext',
      'evidence.download',
      'deception.manage',
      'feeds.publish',
      'intel.write',
    ],
  },
];

export const MODULE_BY_ID: Record<ModuleId, ModuleDef> = Object.fromEntries(
  MODULES.map((m) => [m.id, m]),
) as Record<ModuleId, ModuleDef>;

/** Whether a module appears for a caller; `holds` tells whether they hold a permission. */
export function moduleVisible(module: ModuleDef, holds: (p: Permission) => boolean): boolean {
  return !module.permissions || module.permissions.some(holds);
}

/** Navigation groups with the modules visible to the caller (empty groups omitted). */
export function navigationFor(
  holds: (p: Permission) => boolean,
): { group: ModuleGroup; modules: ModuleDef[] }[] {
  return MODULE_GROUPS.map((group) => ({
    group,
    modules: MODULES.filter((m) => m.group === group && moduleVisible(m, holds)),
  })).filter((g) => g.modules.length > 0);
}
