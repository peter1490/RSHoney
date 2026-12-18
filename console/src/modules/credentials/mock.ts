/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `credentials` API module over the shared world. Attempts come from the credential
 * transactions of the world's sessions (the newest ones, every targeted one and the hostile
 * ones). The world redacts secrets, so this mock assigns each attempt an illustrative password
 * from a short generic list (sources that try many names spray one or two passwords, the others
 * cycle through the list) and keys a hash on it: equal secrets give equal hashes. Patterns,
 * directory matches and honey-credential uses are derived from those attempts and the world's
 * honeytoken trips. Validity checks follow crates/rsh-api credentials/validity.rs: off by default
 * (decision D7, 422 "nothing was requested"), a reason of 10–1000 characters, a second person,
 * `If-Match`, and a checker that refuses unless a test turns a checking variant on.
 */

import {
  checkIfMatch,
  defineMock,
  fakeSha256,
  iso,
  listPage,
  problem,
  typedId,
  type ListSpec,
  type MockContext,
  type MockRequest,
  type ModuleMockFactory,
} from '@/api/mock/kit';
import { HOSTILE } from '@/api/mock/hostile';
import { toHex, utf8 } from '@/lib/bytes';
import { PRODUCT_BY_KEY, type MockSession } from '@/api/mock/world';
import { DIRECTORY, PRODUCTION_SYSTEMS } from '@/api/mock/world/catalog';
import type * as S from '@/api/schemas';
import { hashString } from '@/lib/random';
import {
  ATTEMPT_CATALOG,
  DIRECTORY_CATALOG,
  HONEY_CATALOG,
  PATTERN_CATALOG,
  VALIDITY_CATALOG,
} from './catalog';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const RECENT_SESSIONS = 200;
const TARGETED_SESSIONS = 80;
const ORG_DOMAIN = 'corp.example';
const SNAPSHOT_VERSION = 42;
const MAX_BOUNDED = 16;

/** Illustrative passwords (generic, product-neutral). */
const PASSWORDS = [
  'Summer2026!',
  'Welcome1',
  'P@ssw0rd',
  '123456',
  'changeme',
  'Winter2025',
  'qwerty',
  'letmein',
  'Company123',
  'admin',
] as const;

/** Pairs an illustrative default-credential descriptor would list. */
const DEFAULT_PAIRS: readonly (readonly [string, string])[] = [
  ['admin', 'admin'],
  ['root', 'changeme'],
  ['guest', '123456'],
];

const HONEY_PLANTS = [
  {
    username: 'svc-vpn-sync',
    domain: ORG_DOMAIN,
    where: (host: string) => `VPN client profile on ${host}`,
    kind: 'edge',
    campaign: 'Edge seeding 2026-Q4',
    production: true,
  },
  {
    username: 'editor-demo',
    domain: null,
    where: (host: string) => `wp-config.php.bak on ${host}`,
    kind: 'web',
    campaign: 'Web seeding 2026-Q4',
    production: false,
  },
  {
    username: 'adm-backup-demo',
    domain: ORG_DOMAIN,
    where: (host: string) => `Groups.xml on the share of ${host}`,
    kind: 'fileserver',
    campaign: 'File share seeding',
    production: false,
  },
  {
    username: 'sql-report-demo',
    domain: ORG_DOMAIN,
    where: (host: string) => `config.php.bak on ${host}`,
    kind: 'server',
    campaign: 'File share seeding',
    production: false,
  },
] as const;
const HONEY_USERNAMES = new Set<string>(HONEY_PLANTS.map((h) => h.username));

type DirectoryEntry = (typeof DIRECTORY)[number];
const DIRECTORY_BY_NAME = new Map<string, DirectoryEntry>(
  DIRECTORY.map((e) => [e.username.toLowerCase(), e]),
);

export type ValidityMode = 'off' | 'refusing' | 'checking';

export interface CredentialsMockOptions {
  /**
   * Validity checks: `off` (decision D7, the default), `refusing` (on with a recorded approval;
   * the default checker refuses every check) or `checking` (a checker answers, for tests).
   */
  validity?: ValidityMode;
}

interface ValidityRec {
  check: Omit<S.ValidityCheckView, 'effective_status' | 'etag' | 'revision'>;
  revision: number;
}

function invalid(field: string, message: string): never {
  problem('validation_failed', `\`${field}\`: ${message}`, {
    errors: [{ location: 'body', field, message }],
  });
}

const hasControl = (s: string, allowNewline: boolean) =>
  [...s].some((ch) => {
    const c = ch.codePointAt(0) ?? 0;
    const control = c < 0x20 || (c >= 0x7f && c <= 0x9f);
    return control && !(allowNewline && ch === '\n');
  });

export function createCredentialsBackend(ctx: MockContext, options: CredentialsMockOptions = {}) {
  const w = ctx.world;
  const mode: ValidityMode = options.validity ?? 'off';
  const hostile = new Set(w.hostileSessionIds);

  // --- Attempts ----------------------------------------------------------------------------
  const withCredentials = w.sessions.filter((s) => s.summary.credential_count > 0);
  const picked = new Map<string, MockSession>();
  for (const s of withCredentials.slice(0, RECENT_SESSIONS)) picked.set(s.summary.id, s);
  for (const s of withCredentials
    .filter((x) => x.summary.source_class === 'targeted')
    .slice(0, TARGETED_SESSIONS))
    picked.set(s.summary.id, s);
  for (const id of hostile) {
    const s = w.session(id);
    if (s && s.summary.credential_count > 0) picked.set(id, s);
  }

  interface Raw {
    session: MockSession;
    tx: S.TransactionRecord;
    cred: S.CredentialDetail;
  }
  const raw: Raw[] = [];
  for (const s of picked.values()) {
    const m = w.material(s.summary.id);
    for (const tx of m?.detail.transactions ?? []) {
      const cred = tx.event.rshoney.credential;
      if (cred?.principal) raw.push({ session: s, tx, cred });
    }
  }
  const usersBySource = new Map<string, Set<string>>();
  for (const r of raw) {
    const ip = r.session.summary.source_ip ?? '';
    const set = usersBySource.get(ip) ?? new Set<string>();
    set.add(r.cred.principal ?? '');
    usersBySource.set(ip, set);
  }
  const seqBySource = new Map<string, number>();
  /** Revealed secrets in rsh-credintel's form (`Revealed.secret`). */
  const secrets = new Map<string, { type: 'password'; text: string; hex: string }>();
  const passwordOf = new Map<string, string>();
  const keyedHash = (password: string) => fakeSha256(`${ctx.seed}:secret-key:${password}`);

  const attempts: S.CredentialAttempt[] = raw
    .map(({ session, tx, cred }) => {
      const ip = session.summary.source_ip ?? '';
      const seq = seqBySource.get(ip) ?? 0;
      seqBySource.set(ip, seq + 1);
      const spray = (usersBySource.get(ip)?.size ?? 0) >= 3;
      const offset = hashString(ip);
      // Distinct from the hostile user name, so a test can tell the secret from the row.
      const password = hostile.has(session.summary.id)
        ? HOSTILE.attribute
        : spray
          ? (PASSWORDS[(offset + (seq % 2)) % PASSWORDS.length] ?? 'Welcome1')
          : (PASSWORDS[(offset + seq) % PASSWORDS.length] ?? 'Welcome1');
      const username = cred.principal ?? '';
      const service = cred.service ?? session.summary.protocol ?? 'unknown';
      const id = typedId(ctx.rng(`cra:${tx.id}`), 'cra');
      secrets.set(id, { type: 'password', text: password, hex: toHex(utf8(password)) });
      passwordOf.set(id, password);
      return {
        id,
        at: tx.at,
        session_id: session.summary.id,
        decoy_id: session.summary.decoy_id ?? null,
        source_ip: ip || null,
        service,
        mechanism: cred.mechanism ?? 'password',
        username,
        domain:
          service === 'smb'
            ? 'WORKGROUP'
            : DIRECTORY_BY_NAME.has(username.toLowerCase())
              ? ORG_DOMAIN
              : null,
        secret_kind: cred.secret_kind ?? 'plaintext',
        secret_hash: keyedHash(password),
        result: cred.result ?? 'rejected',
        honey_account: HONEY_USERNAMES.has(username),
      };
    })
    .sort((a, b) => b.at.localeCompare(a.at) || a.id.localeCompare(b.id));
  const attemptById = new Map(attempts.map((a) => [a.id, a]));

  // --- Patterns ----------------------------------------------------------------------------
  const isReal = (u: string) => DIRECTORY_BY_NAME.has(u.toLowerCase());
  const isSensitive = (u: string) => {
    const e = DIRECTORY_BY_NAME.get(u.toLowerCase());
    return e?.match === 'privileged' || e?.match === 'executive';
  };
  const profileOf = (decoy: string | null | undefined) => (decoy ? w.decoy(decoy)?.profile : null);

  function pattern(
    key: string,
    kind: S.PatternKind,
    variant: S.PatternVariant | null,
    rows: S.CredentialAttempt[],
  ): S.CredentialPattern {
    const sorted = [...rows].sort((a, b) => a.at.localeCompare(b.at));
    const users = [...new Set(rows.map((r) => r.username))];
    const hashes = [...new Set(rows.flatMap((r) => (r.secret_hash ? [r.secret_hash] : [])))];
    const real = users.some(isReal);
    const sensitive = users.some(isSensitive);
    const last = sorted[sorted.length - 1]?.at ?? iso(ctx.now - HOUR);
    return {
      id: typedId(ctx.rng(`fnd:${key}`), 'fnd'),
      kind,
      variant,
      severity: sensitive
        ? 'high'
        : real
          ? 'medium'
          : kind === 'default_credentials'
            ? 'medium'
            : 'low',
      detected_at: last,
      window_start: sorted[0]?.at ?? null,
      window_end: last,
      attempts: rows.length,
      distinct_users: users.length,
      distinct_secrets: hashes.length,
      usernames: users.slice(0, 32),
      secret_hashes: hashes.slice(0, MAX_BOUNDED),
      source_ips: [...new Set(rows.flatMap((r) => (r.source_ip ? [r.source_ip] : [])))].slice(
        0,
        MAX_BOUNDED,
      ),
      decoys: [...new Set(rows.flatMap((r) => (r.decoy_id ? [r.decoy_id] : [])))].slice(
        0,
        MAX_BOUNDED,
      ),
      products: [
        ...new Set(
          rows.flatMap((r) => {
            const p = profileOf(r.decoy_id);
            return p ? [p] : [];
          }),
        ),
      ].slice(0, MAX_BOUNDED),
      services: [...new Set(rows.map((r) => r.service))],
      real_accounts_targeted: real,
      privileged_targeted: sensitive,
      counts: { distinct_pairs: new Set(rows.map((r) => `${r.username}\0${r.secret_hash}`)).size },
      evidence: sorted.slice(-10).map((r) => ({
        attempt_id: r.id,
        observed_at: r.at,
        session_id: r.session_id,
      })),
    };
  }

  const patterns: S.CredentialPattern[] = [];
  const bySource = new Map<string, S.CredentialAttempt[]>();
  for (const a of attempts) {
    const ip = a.source_ip ?? '';
    bySource.set(ip, [...(bySource.get(ip) ?? []), a]);
  }
  for (const [ip, rows] of [...bySource.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    if (rows.length < 3) continue;
    const users = new Set(rows.map((r) => r.username)).size;
    const secretsCount = new Set(rows.map((r) => r.secret_hash)).size;
    const kind: S.PatternKind | null =
      users >= 3 && secretsCount <= 2
        ? 'password_spraying'
        : users <= 2 && secretsCount >= 3
          ? 'brute_force'
          : users >= 3 && secretsCount >= 3
            ? 'credential_stuffing'
            : null;
    if (!kind) continue;
    const times = rows.map((r) => Date.parse(r.at));
    const span = Math.max(...times) - Math.min(...times);
    patterns.push(pattern(`src:${ip}`, kind, span <= HOUR ? 'burst' : 'low_and_slow', rows));
  }
  for (const [user, password] of DEFAULT_PAIRS) {
    const rows = attempts.filter((a) => a.username === user && passwordOf.get(a.id) === password);
    if (rows.length > 0)
      patterns.push(pattern(`default:${user}`, 'default_credentials', null, rows));
  }
  const byPair = new Map<string, S.CredentialAttempt[]>();
  for (const a of attempts) {
    const k = `${a.username}\0${a.secret_hash}`;
    byPair.set(k, [...(byPair.get(k) ?? []), a]);
  }
  for (const [k, rows] of [...byPair.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    if (
      new Set(rows.map((r) => r.decoy_id)).size >= 3 &&
      new Set(rows.map((r) => r.source_ip)).size >= 2
    )
      patterns.push(pattern(`reuse:${k}`, 'credential_reuse', 'distributed', rows));
    if (patterns.filter((x) => x.kind === 'credential_reuse').length >= 25) break;
  }

  // --- Directory matches -------------------------------------------------------------------
  function classify(user: string): {
    cls: S.MatchClass;
    flags: S.AccountFlags;
    strength: 'exact' | 'pattern';
  } | null {
    const e = DIRECTORY_BY_NAME.get(user);
    const flags: S.AccountFlags = {
      disabled: false,
      executive: false,
      former: false,
      privileged: false,
      service: false,
    };
    if (e) {
      if (e.match === 'privileged') {
        flags.privileged = true;
        flags.service = e.username.startsWith('svc-');
        return { cls: 'real_privileged', flags, strength: 'exact' };
      }
      if (e.match === 'executive') {
        flags.executive = true;
        return { cls: 'real_executive', flags, strength: 'exact' };
      }
      return { cls: 'real_account', flags, strength: 'exact' };
    }
    // Built like the organisation's names (first.last), but no such account.
    if (/^[a-z]+\.[a-z-]+$/.test(user)) return { cls: 'plausible', flags, strength: 'pattern' };
    return null;
  }

  const directoryRows: S.DirectoryMatchRow[] = (() => {
    const groups = new Map<string, S.CredentialAttempt[]>();
    for (const a of attempts) {
      const k = `${a.username.trim().toLowerCase()}\0${(a.domain ?? '').toLowerCase()}`;
      groups.set(k, [...(groups.get(k) ?? []), a]);
    }
    const out: S.DirectoryMatchRow[] = [];
    for (const [k, rows] of groups) {
      const [user = '', domain = ''] = k.split('\0');
      const c = classify(user);
      if (!c) continue;
      const times = rows.map((r) => r.at).sort();
      out.push({
        id: fakeSha256(`${user}\0${domain}`).slice(0, 32),
        username: user,
        domain: domain || null,
        class: c.cls,
        strength:
          c.strength === 'pattern'
            ? 'pattern'
            : domain && domain !== ORG_DOMAIN
              ? 'local_part_only'
              : 'exact',
        account_ids:
          c.cls === 'plausible' ? [] : [`acct-${fakeSha256(`account:${user}`).slice(0, 10)}`],
        flags: c.flags,
        attempts: rows.length,
        accepted: rows.filter((r) => r.result === 'accepted').length,
        first_seen: times[0] ?? iso(ctx.now),
        last_seen: times[times.length - 1] ?? iso(ctx.now),
        source_ips: [...new Set(rows.flatMap((r) => (r.source_ip ? [r.source_ip] : [])))].slice(
          0,
          MAX_BOUNDED,
        ),
        decoys: [...new Set(rows.flatMap((r) => (r.decoy_id ? [r.decoy_id] : [])))].slice(
          0,
          MAX_BOUNDED,
        ),
        services: [...new Set(rows.map((r) => r.service))].slice(0, MAX_BOUNDED),
        snapshot_version: SNAPSHOT_VERSION,
      });
    }
    return out;
  })();

  // --- Honey credentials -------------------------------------------------------------------
  // Honey credentials are the world's credential honeytokens (`MockTokenTrip.kind`): they share
  // their identifier with the honeytoken they came from, which the honeytokens mock serves.
  const credentialTokens = w.tokenTrips.filter((t) => t.kind === 'credential');
  const honey: S.HoneyCredential[] = HONEY_PLANTS.map((h, i) => {
    const token = credentialTokens[i]?.tokenId ?? null;
    const decoy =
      w.decoys.find((d) => PRODUCT_BY_KEY.get(d.productKey)?.kind === h.kind) ?? w.decoys[i];
    const trips = i === HONEY_PLANTS.length - 1 ? [] : w.tokenTrips.filter((_, k) => k % 7 === i);
    const usedOn = [
      ...new Set([
        ...trips.map((t) => w.decoy(t.decoyId)?.host ?? t.decoyId),
        ...(h.production && trips.length > 0 ? [PRODUCTION_SYSTEMS[0]] : []),
      ]),
    ].slice(0, 32);
    return {
      id: token ?? `honey-${i + 1}`,
      username: h.username,
      domain: h.domain,
      planted_at: h.where(decoy?.host ?? 'decoy.example'),
      planted_on: iso(ctx.now - (40 + i * 9) * DAY),
      decoy_id: decoy?.id ?? null,
      campaign: h.campaign,
      honeytoken_id: token,
      uses: trips.length,
      partial_uses: trips.length > 0 ? ctx.rng(`honey-partial:${h.username}`).int(0, 3) : 0,
      last_used_at: trips[0] ? iso(trips[0].at) : null,
      used_from: [...new Set(trips.map((t) => t.sourceIp))].slice(0, 32),
      used_on: usedOn,
    };
  });

  // --- Validity checks ---------------------------------------------------------------------
  const plaintext = attempts.filter((a) => a.secret_kind === 'plaintext');
  const validity = new Map<string, ValidityRec>();
  const seed = (
    label: string,
    attempt: S.CredentialAttempt | undefined,
    fields: Partial<ValidityRec['check']> & { requested_at: string; expires_at: string },
  ) => {
    if (!attempt) return;
    const id = typedId(ctx.rng(`vck:${label}`), 'vck');
    validity.set(id, {
      revision: fields.status && fields.status !== 'pending' ? 3 : 1,
      check: {
        id,
        attempt_id: attempt.id,
        session_id: attempt.session_id,
        username: attempt.username,
        domain: attempt.domain ?? null,
        service: attempt.service,
        requested_by: 'dev-intel-lead',
        reason: 'INC-2026-118: the identity team asks whether this sprayed password is live',
        status: 'pending',
        decided_by: null,
        decided_at: null,
        decision_comment: null,
        executed_at: null,
        outcome: null,
        refusal: null,
        ...fields,
      },
    });
  };
  seed('refused', plaintext[10], {
    requested_at: iso(ctx.now - 6 * DAY),
    expires_at: iso(ctx.now - 6 * DAY + 4 * HOUR),
    status: 'refused',
    refusal: 'no_checker',
    decided_by: 'dev-analyst-lead',
    decided_at: iso(ctx.now - 6 * DAY + 20 * MINUTE),
    executed_at: iso(ctx.now - 6 * DAY + 20 * MINUTE),
  });
  seed('rejected', plaintext[20], {
    requested_at: iso(ctx.now - 4 * DAY),
    expires_at: iso(ctx.now - 4 * DAY + 4 * HOUR),
    status: 'rejected',
    requested_by: 'dev-analyst-lead',
    decided_by: 'dev-intel-lead',
    decided_at: iso(ctx.now - 4 * DAY + HOUR),
    decision_comment: 'Not proportionate: the source is a known commodity bot.',
  });
  seed('expired', plaintext[30], {
    requested_at: iso(ctx.now - 2 * DAY),
    expires_at: iso(ctx.now - 2 * DAY + 4 * HOUR),
  });
  if (mode !== 'off')
    seed('pending', plaintext[5], {
      requested_at: iso(ctx.now - HOUR),
      expires_at: iso(ctx.now + 3 * HOUR),
    });

  function view(r: ValidityRec): S.ValidityCheckView {
    const expired = r.check.status === 'pending' && Date.parse(r.check.expires_at) <= ctx.now;
    return {
      ...r.check,
      effective_status: expired ? 'expired' : r.check.status,
      revision: r.revision,
      etag: `"vck-${r.check.id}-${r.revision}"`,
    };
  }

  function requireEnabled() {
    if (mode === 'off')
      problem('policy_violation', 'validity checking is off (decision D7); nothing was requested');
  }

  function request(req: MockRequest<'checkCredentialValidity'>) {
    requireEnabled();
    const reason = req.body.reason ?? '';
    if ([...reason.trim()].length < 10 || [...reason].length > 1000 || hasControl(reason, false))
      invalid('reason', '10 to 1000 characters, no control characters');
    const ttl = req.body.ttl_seconds ?? 4 * 3600;
    if (ttl <= 0 || ttl > 24 * 3600) invalid('ttl_seconds', 'must be between 1 and 86400');
    const attempt = attemptById.get(req.path.id);
    if (!attempt) problem('not_found', 'credential attempt not found');
    if (attempt.secret_kind !== 'plaintext')
      problem(
        'policy_violation',
        'only an attempt with a stored clear-text password can be checked',
      );
    const id = typedId(ctx.rng(`vck:new:${validity.size}`), 'vck');
    const rec: ValidityRec = {
      revision: 1,
      check: {
        id,
        attempt_id: attempt.id,
        session_id: attempt.session_id,
        username: attempt.username,
        domain: attempt.domain ?? null,
        service: attempt.service,
        requested_by: req.principal?.id ?? 'dev-unknown',
        requested_at: iso(ctx.now),
        reason: reason.trim(),
        expires_at: iso(ctx.now + ttl * 1000),
        status: 'pending',
        decided_by: null,
        decided_at: null,
        decision_comment: null,
        executed_at: null,
        outcome: null,
        refusal: null,
      },
    };
    validity.set(id, rec);
    const body = view(rec);
    return { status: 202 as const, body, etag: body.etag };
  }

  function decidable(req: MockRequest<'approveValidityCheck' | 'rejectValidityCheck'>) {
    const rec = validity.get(req.path.id);
    if (!rec) problem('not_found', 'validity check not found');
    checkIfMatch(req, view(rec).etag);
    if ((req.principal?.id ?? '') === rec.check.requested_by)
      problem('self_approval_forbidden', 'the requester cannot decide their own request');
    const status = view(rec).effective_status;
    if (status === 'expired') problem('approval_expired', 'the request expired before a decision');
    if (status !== 'pending') problem('approval_not_pending', `the request is ${status}`);
    const comment = req.body.comment ?? null;
    if (comment !== null && ([...comment].length > 1000 || hasControl(comment, true)))
      invalid('comment', 'at most 1000 characters');
    return { rec, comment: comment?.trim() ? comment.trim() : null };
  }

  function decide(
    req: MockRequest<'approveValidityCheck' | 'rejectValidityCheck'>,
    approve: boolean,
  ) {
    const { rec, comment } = decidable(req);
    const me = req.principal?.id ?? 'dev-unknown';
    if (approve) requireEnabled();
    rec.check = {
      ...rec.check,
      decided_by: me,
      decided_at: iso(ctx.now),
      decision_comment: comment,
    };
    if (!approve) {
      rec.check.status = 'rejected';
      rec.revision += 1;
      const body = view(rec);
      return { status: 200 as const, body, etag: body.etag };
    }
    rec.check.executed_at = iso(ctx.now);
    rec.revision += 2;
    if (mode === 'checking') {
      rec.check.status = 'executed';
      rec.check.outcome = DIRECTORY_BY_NAME.has(rec.check.username.toLowerCase())
        ? 'valid'
        : 'not_valid';
      const body = view(rec);
      return { status: 200 as const, body, etag: body.etag };
    }
    rec.check.status = 'refused';
    rec.check.refusal = 'no_checker';
    problem('policy_violation', 'the validity checker refused (no_checker); nothing was checked');
  }

  return {
    attempts,
    attemptById,
    secrets,
    patterns,
    directoryRows,
    honey,
    validity,
    view,
    request,
    decide,
  };
}

const ATTEMPT_SPEC: ListSpec<S.CredentialAttempt> = {
  catalog: ATTEMPT_CATALOG,
  id: (r) => r.id,
  freeText: (r) => [r.username],
  fields: {
    id: (r) => r.id,
    at: (r) => r.at,
    session: (r) => r.session_id,
    decoy: (r) => r.decoy_id ?? null,
    'source.ip': (r) => r.source_ip ?? null,
    service: (r) => r.service,
    mechanism: (r) => r.mechanism,
    username: (r) => r.username,
    domain: (r) => r.domain ?? null,
    secret_kind: (r) => r.secret_kind,
    secret_hash: (r) => r.secret_hash ?? null,
    result: (r) => r.result,
    honey_account: (r) => r.honey_account ?? false,
  },
};

const PATTERN_SPEC: ListSpec<S.CredentialPattern> = {
  catalog: PATTERN_CATALOG,
  id: (r) => r.id,
  freeText: (r) => r.usernames ?? [],
  fields: {
    id: (r) => r.id,
    kind: (r) => r.kind,
    variant: (r) => r.variant ?? null,
    severity: (r) => r.severity,
    detected_at: (r) => r.detected_at,
    'source.ip': (r) => r.source_ips ?? [],
    username: (r) => r.usernames ?? [],
    secret_hash: (r) => r.secret_hashes ?? [],
    decoy: (r) => r.decoys ?? [],
    product: (r) => r.products ?? [],
    service: (r) => r.services ?? [],
    attempts: (r) => r.attempts,
    distinct_users: (r) => r.distinct_users,
    distinct_secrets: (r) => r.distinct_secrets,
    real_accounts_targeted: (r) => r.real_accounts_targeted ?? false,
    privileged_targeted: (r) => r.privileged_targeted ?? false,
  },
};

const DIRECTORY_SPEC: ListSpec<S.DirectoryMatchRow> = {
  catalog: DIRECTORY_CATALOG,
  id: (r) => r.id,
  freeText: (r) => [r.username],
  fields: {
    id: (r) => r.id,
    username: (r) => r.username,
    domain: (r) => r.domain ?? null,
    class: (r) => r.class,
    strength: (r) => r.strength ?? null,
    account: (r) => r.account_ids,
    privileged: (r) => r.flags.privileged,
    executive: (r) => r.flags.executive,
    service_account: (r) => r.flags.service,
    disabled: (r) => r.flags.disabled,
    former: (r) => r.flags.former,
    attempts: (r) => r.attempts,
    accepted: (r) => r.accepted,
    first_seen: (r) => r.first_seen,
    last_seen: (r) => r.last_seen,
    'source.ip': (r) => r.source_ips,
    decoy: (r) => r.decoys,
    service: (r) => r.services,
  },
};

const HONEY_SPEC: ListSpec<S.HoneyCredential> = {
  catalog: HONEY_CATALOG,
  id: (r) => r.id,
  freeText: (r) => [r.username, r.planted_at],
  fields: {
    id: (r) => r.id,
    username: (r) => r.username,
    domain: (r) => r.domain ?? null,
    planted_at: (r) => r.planted_at,
    planted_on: (r) => r.planted_on,
    decoy: (r) => r.decoy_id ?? null,
    campaign: (r) => r.campaign ?? null,
    honeytoken: (r) => r.honeytoken_id ?? null,
    uses: (r) => r.uses ?? 0,
    partial_uses: (r) => r.partial_uses ?? 0,
    last_used_at: (r) => r.last_used_at ?? null,
    used_from: (r) => r.used_from ?? [],
    used_on: (r) => r.used_on ?? [],
  },
};

const VALIDITY_SPEC: ListSpec<S.ValidityCheckView> = {
  catalog: VALIDITY_CATALOG,
  id: (r) => r.id,
  freeText: (r) => [r.reason],
  fields: {
    id: (r) => r.id,
    attempt: (r) => r.attempt_id,
    username: (r) => r.username,
    status: (r) => r.status,
    requested_by: (r) => r.requested_by,
    decided_by: (r) => r.decided_by ?? null,
    requested_at: (r) => r.requested_at,
    expires_at: (r) => r.expires_at,
    outcome: (r) => r.outcome ?? null,
  },
};

/** The credentials mock; tests pass `{ validity: 'refusing' | 'checking' }` to turn checks on. */
export function credentialsMock(options: CredentialsMockOptions = {}): ModuleMockFactory {
  return defineMock((ctx) => {
    let backend: ReturnType<typeof createCredentialsBackend> | null = null;
    // Built on first use: other modules' tests load this mock without calling it.
    const b = () => (backend ??= createCredentialsBackend(ctx, options));
    return {
      catalogs: {
        listCredentialAttempts: ATTEMPT_CATALOG,
        listCredentialPatterns: PATTERN_CATALOG,
        listDirectoryMatches: DIRECTORY_CATALOG,
        listHoneyCredentials: HONEY_CATALOG,
        listValidityChecks: VALIDITY_CATALOG,
      },
      handlers: {
        listCredentialAttempts: (req) => listPage(req, b().attempts, ATTEMPT_SPEC),
        getCredentialAttempt: (req) => {
          const a = b().attemptById.get(req.path.id);
          if (!a) problem('not_found', 'credential attempt not found');
          return { status: 200, body: a };
        },
        revealCredentialSecret: (req) => {
          const a = b().attemptById.get(req.path.id);
          const secret = b().secrets.get(req.path.id);
          if (!a) problem('not_found', 'credential attempt not found');
          if (!secret) problem('not_found', 'no secret is stored for this attempt');
          const principal = req.principal?.id ?? 'dev-unknown';
          return {
            status: 200,
            body: {
              id: a.id,
              secret,
              grant: typedId(ctx.rng(`grant:${principal}:credentials.cleartext`), 'grt'),
              grant_expires_at: iso(ctx.now + 8 * HOUR),
            },
          };
        },
        checkCredentialValidity: (req) => b().request(req),
        listCredentialPatterns: (req) => listPage(req, b().patterns, PATTERN_SPEC),
        listDirectoryMatches: (req) => listPage(req, b().directoryRows, DIRECTORY_SPEC),
        listHoneyCredentials: (req) => listPage(req, b().honey, HONEY_SPEC),
        listValidityChecks: (req) =>
          listPage(req, [...b().validity.values()].map(b().view), VALIDITY_SPEC),
        getValidityCheck: (req) => {
          const r = b().validity.get(req.path.id);
          if (!r) problem('not_found', 'validity check not found');
          const body = b().view(r);
          return { status: 200, body, etag: body.etag };
        },
        approveValidityCheck: (req) => b().decide(req, true),
        rejectValidityCheck: (req) => b().decide(req, false),
      },
    };
  });
}

export default credentialsMock();
