/**
 * Roles and capabilities of docs/05 §4. The console only hides or disables what a role cannot do;
 * the backend enforces every permission. Keep this table identical to the documentation.
 */

export const ROLES = [
  'viewer',
  'analyst',
  'intel',
  'detection',
  'deception',
  'admin',
  'auditor',
] as const;
export type Role = (typeof ROLES)[number];

export const ROLE_LABEL: Record<Role, string> = {
  viewer: 'Viewer',
  analyst: 'Analyst',
  intel: 'Intel',
  detection: 'Detection',
  deception: 'Deception',
  admin: 'Admin',
  auditor: 'Auditor',
};

export const ROLE_DESCRIPTION: Record<Role, string> = {
  viewer: 'Reads dashboards, sessions and actors.',
  analyst: 'SOC analyst: investigates, opens cases, blocks sources, stops decoys.',
  intel: 'Threat intelligence: actors, reports, feeds; clear-text passwords with a named grant.',
  detection: 'Detection engineering: rules, tests and exports.',
  deception: 'Deception engineering: personas, profiles, decoys.',
  admin: 'Platform administration.',
  auditor: 'Reads everything and the audit log; changes nothing.',
};

export const CAPABILITIES = [
  'read',
  'download_evidence',
  'view_clear_passwords',
  'edit_cases',
  'publish_blocking',
  'edit_actors_reports',
  'manage_detection',
  'manage_profiles',
  'deploy_internal',
  'expose_internet',
  'change_egress_policy',
  'kill_switch',
  'manage_platform',
  'read_audit',
] as const;
export type Capability = (typeof CAPABILITIES)[number];

export const CAPABILITY_LABEL: Record<Capability, string> = {
  read: 'Read dashboards, sessions, actors',
  download_evidence: 'Download captures and artifacts',
  view_clear_passwords: 'See attempted passwords in clear',
  edit_cases: 'Open and edit cases',
  publish_blocking: 'Publish to blocking feeds',
  edit_actors_reports: 'Edit actor clusters and reports',
  manage_detection: 'Create and export detection rules',
  manage_profiles: 'Manage personas and profiles; close misses',
  deploy_internal: 'Deploy internal decoys',
  expose_internet: 'Expose a decoy to the internet',
  change_egress_policy: 'Change egress or twin policy',
  kill_switch: 'Trigger a kill switch',
  manage_platform: 'Manage users, integrations, retention',
  read_audit: 'Read the audit log',
};

/** `allow`: ●; `grant`: ○ allowed with a named grant, audited; `approval`: ◐ needs a second approver. */
export type PermissionMode = 'allow' | 'grant' | 'approval';

const ALL: Role[] = [...ROLES];

/** docs/05 §4, row by row. */
export const PERMISSIONS: Record<Capability, Partial<Record<Role, PermissionMode>>> = {
  read: Object.fromEntries(ALL.map((r) => [r, 'allow'])),
  download_evidence: {
    analyst: 'allow',
    intel: 'allow',
    detection: 'allow',
    deception: 'allow',
    admin: 'allow',
  },
  view_clear_passwords: { intel: 'grant', admin: 'grant' },
  edit_cases: { analyst: 'allow', intel: 'allow', detection: 'allow', admin: 'allow' },
  publish_blocking: { analyst: 'allow', intel: 'allow', admin: 'allow' },
  edit_actors_reports: { intel: 'allow', admin: 'allow' },
  manage_detection: { detection: 'allow', admin: 'allow' },
  manage_profiles: { deception: 'allow', admin: 'allow' },
  deploy_internal: { deception: 'allow', admin: 'allow' },
  expose_internet: { deception: 'approval', admin: 'approval' },
  change_egress_policy: { admin: 'approval' },
  kill_switch: { analyst: 'allow', deception: 'allow', admin: 'allow' },
  manage_platform: { admin: 'allow' },
  read_audit: { admin: 'allow', auditor: 'allow' },
};

export interface Principal {
  roles: readonly Role[];
  /** Named grants held (for `grant` capabilities). */
  grants: readonly Capability[];
}

export interface Decision {
  allowed: boolean;
  /** How the strongest role allows it; `null` when not allowed. */
  mode: PermissionMode | null;
  /** Short reason to show next to a disabled control. */
  reason: string;
}

const MODE_RANK: Record<PermissionMode, number> = { allow: 3, approval: 2, grant: 1 };

/** Decides a capability for a principal. Named grants only count when a role offers the grant. */
export function decide(principal: Principal | null, capability: Capability): Decision {
  if (!principal) return { allowed: false, mode: null, reason: 'Sign in first' };
  let best: PermissionMode | null = null;
  for (const role of principal.roles) {
    const mode = PERMISSIONS[capability][role];
    if (!mode) continue;
    if (mode === 'grant' && !principal.grants.includes(capability)) continue;
    if (best === null || MODE_RANK[mode] > MODE_RANK[best]) best = mode;
  }
  if (best === null) {
    const needsGrant = principal.roles.some((r) => PERMISSIONS[capability][r] === 'grant');
    return {
      allowed: false,
      mode: null,
      reason: needsGrant
        ? `Needs a named grant: ${CAPABILITY_LABEL[capability]}`
        : `Your roles do not include: ${CAPABILITY_LABEL[capability]}`,
    };
  }
  return {
    allowed: true,
    mode: best,
    reason:
      best === 'approval'
        ? 'A second approver must confirm'
        : best === 'grant'
          ? 'Named grant; this access is audited'
          : '',
  };
}

/** Roles that can hold a capability at all (any mode). */
export function rolesFor(capability: Capability): Role[] {
  return ROLES.filter((r) => PERMISSIONS[capability][r] !== undefined);
}
