import { Bug, FileCode2, Globe, Network, Server, UserRound, type LucideIcon } from 'lucide-react';
import { Link } from 'react-router';
import { entityPath, paths } from '@/app/paths';
import { cx } from '@/components';
import { ENTITY_KIND_LABEL, type EntityKind } from '@/domain/vocab';
import { truncateMiddle } from '@/lib/format';
import { quoteValue } from '@/lib/query';
import styles from './EntityLink.module.css';

export type LinkableKind = EntityKind | 'ip';

export interface EntityLinkProps {
  kind: LinkableKind;
  id: string;
  /** Display text; defaults to the id (hashes and long ids are shortened in the middle). */
  label?: string;
  /** Inline text link instead of a chip. */
  plain?: boolean;
  /** No link (e.g. the entity the page is about). */
  static?: boolean;
}

const ICON: Record<LinkableKind, LucideIcon> = {
  decoy: Server,
  actor: UserRound,
  session: Network,
  artifact: FileCode2,
  vulnerability: Bug,
  ip: Globe,
};

const MONO = new Set<LinkableKind>(['session', 'artifact', 'ip']);

/** Where an entity chip leads. Addresses open a sessions search. */
export function linkFor(kind: LinkableKind, id: string): string {
  return kind === 'ip' ? paths.sessionsQuery(`source.ip:${quoteValue(id)}`) : entityPath(kind, id);
}

/**
 * Chip linking to an entity's page: decoy, actor, session, artifact, vulnerability, or a source
 * address. Use it wherever an entity is mentioned so that every view is one click from the next.
 */
export function EntityLink({ kind, id, label, plain, static: isStatic }: EntityLinkProps) {
  const Icon = ICON[kind];
  const text = label ?? (kind === 'artifact' ? truncateMiddle(id, 16) : id);
  const kindLabel = kind === 'ip' ? 'Address' : ENTITY_KIND_LABEL[kind];
  const body = (
    <>
      {!plain && <Icon size={12} className={styles.icon} aria-hidden="true" />}
      <span className={cx(styles.label, MONO.has(kind) && styles.mono)}>{text}</span>
    </>
  );
  const title = `${kindLabel} ${id}`;
  if (isStatic) {
    return (
      <span className={cx(styles.chip, plain && styles.plain)} title={title}>
        {body}
      </span>
    );
  }
  return (
    <Link
      to={linkFor(kind, id)}
      className={cx(styles.chip, plain && styles.plain)}
      title={title}
      aria-label={text === id ? title : `${kindLabel} ${text}`}
    >
      {body}
    </Link>
  );
}
