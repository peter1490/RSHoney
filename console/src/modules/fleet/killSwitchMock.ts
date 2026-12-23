/**
 * The kill switches as the mock serves them: what a switch covers, and what each node reports of
 * the published kill list. It follows `crates/rsh-api/src/modules/fleet` (scopes, holds, node
 * standing). Nodes are illustrative: a healthy one reports the new list at the first read after a
 * publication, one farm node stays silent, one sensor keeps refusing what it receives.
 */

import type * as S from '@/api/schemas';
import type { FleetStore } from './mockStore';

/** A node is silent after this long without a report (`SILENT_AFTER`). */
export const SILENT_AFTER_MS = 90_000;

export interface NodeReport {
  generation: number;
  /** The node's own word for its list. */
  status: string;
  reportedAt: number;
  /** Polls, but never takes the next list. */
  stuck?: boolean;
}

/** `farm_node:<name>` and `sensor:<id>` of every node that is not retired. */
export function nodeNames(store: FleetStore): string[] {
  return [
    ...store.farmNodes
      .values()
      .filter((n) => n.spec.state !== 'retired')
      .map((n) => `farm_node:${n.id}`),
    ...store.sensors
      .values()
      .filter((s) => s.spec.state !== 'retired')
      .map((s) => `sensor:${s.id}`),
  ].sort();
}

export function applications(store: FleetStore, k: S.KillSwitch, now: number): S.NodeApplication[] {
  const nodes = [
    ...nodeNames(store).map((node) => ({ node, leaving: false })),
    ...store.leaving.map((l) => ({ node: `farm_node:${l.node}`, leaving: true })),
  ];
  return nodes.map(({ node, leaving }) => {
    const report = store.nodeReports.get(node);
    const heard = !!report && now - report.reportedAt < SILENT_AFTER_MS;
    const status: S.NodeApplicationStatus =
      !report || !heard
        ? 'silent'
        : report.generation > store.killGeneration
          ? 'ahead'
          : k.kill_list_generation != null && report.generation >= k.kill_list_generation
            ? 'applied'
            : 'pending';
    return {
      node,
      status,
      generation: report?.generation ?? null,
      list_status: report?.status ?? null,
      reported_at: report ? new Date(report.reportedAt).toISOString() : null,
      ...(leaving ? { leaving: true } : {}),
    };
  });
}

/** Every node that polls takes the published list. */
export function poll(store: FleetStore, now: number): void {
  for (const report of store.nodeReports.values()) {
    if (report.stuck || now - report.reportedAt >= SILENT_AFTER_MS) continue;
    report.generation = store.killGeneration;
    report.status = 'applied';
    report.reportedAt = now;
  }
}

/** The switch as `get` and `list` serve it: with each node's standing. */
export function served(store: FleetStore, k: S.KillSwitch, now: number): S.KillSwitch {
  return { ...k, nodes: applications(store, k, now) };
}

export function coversSensor(k: S.KillSwitch, sensor: S.Sensor): boolean {
  switch (k.scope) {
    case 'global':
      return true;
    case 'sensor':
      return k.target === sensor.id;
    case 'sensor_group':
      return k.target === sensor.group;
    default:
      return false;
  }
}

/** Whether `k` stops `decoy`: itself, its group, or a sensor carrying one of its addresses. */
export function coversDecoy(
  k: S.KillSwitch,
  decoy: S.Decoy,
  sensors: readonly S.Sensor[],
): boolean {
  const bySensor = () =>
    sensors.some((s) => coversSensor(k, s) && s.addresses.some((a) => decoy.addresses.includes(a)));
  switch (k.scope) {
    case 'global':
      return true;
    case 'decoy':
      return k.target === decoy.id;
    case 'sensor_group':
      return k.target === decoy.sensor_group || bySensor();
    case 'sensor':
      return bySensor();
    default:
      return false;
  }
}

// --- Holds (`holds.rs`) --------------------------------------------------------------------

/**
 * What the engaged switches hold, so that no ordinary edit gets round one. Each check answers
 * why the change is refused (a `conflict`), or null.
 */
export function switchHolds(store: FleetStore) {
  const engaged = [...store.killSwitches.values()].filter((k) => k.state === 'engaged');
  const sensors = store.sensors.specs();
  const decoys = store.decoys.specs();
  const held = (k: S.KillSwitch, what: string) =>
    `kill switch ${k.id} holds ${what}; releasing it takes a two-person \`killswitch.release\` request`;
  const holdsKey = (k: S.KillSwitch, key: string, except: S.Sensor) =>
    sensors.some((o) => o.id !== except.id && o.tunnel_public_key === key && coversSensor(k, o));
  const sensorHolds = (k: S.KillSwitch, address: string, except?: string) =>
    sensors.some((o) => o.id !== except && o.addresses.includes(address) && coversSensor(k, o));
  const decoyHolds = (k: S.KillSwitch, address: string, except?: string) =>
    decoys.some(
      (o) => o.id !== except && o.addresses.includes(address) && coversDecoy(k, o, sensors),
    );
  const added = (now: readonly string[], before: readonly string[] | undefined) =>
    now.filter((a) => !before?.includes(a));

  return {
    /** The switch that keeps decoy `d` stopped, itself or through an address it uses. */
    stopsDecoy: (d: S.Decoy): S.KillSwitch | undefined =>
      engaged.find(
        (k) => coversDecoy(k, d, sensors) || d.addresses.some((a) => decoyHolds(k, a, d.id)),
      ),

    checkSensor(old: S.Sensor | null, next: S.Sensor): string | null {
      if (old) {
        const same =
          old.tunnel_public_key === next.tunnel_public_key &&
          old.group === next.group &&
          old.addresses.join() === next.addresses.join();
        const stopped =
          next.state === 'down' || next.state === 'retired' || next.state === old.state;
        const covering = engaged.find(
          (k) => coversSensor(k, old) && (!stopped || (!same && k.scope !== 'global')),
        );
        if (covering)
          return held(
            covering,
            'this sensor: its tunnel key, addresses and group stay, and it stays down',
          );
      }
      const newKey = !old || old.tunnel_public_key !== next.tunnel_public_key;
      for (const k of engaged) {
        if (coversSensor(k, next)) continue;
        if (newKey && holdsKey(k, next.tunnel_public_key, next)) return held(k, 'this tunnel key');
        for (const a of added(next.addresses, old?.addresses))
          if (sensorHolds(k, a, next.id) || decoyHolds(k, a)) return held(k, `the address ${a}`);
      }
      return null;
    },

    checkDecoy(old: S.Decoy | null, next: S.Decoy): string | null {
      if (
        old &&
        (old.addresses.join() !== next.addresses.join() || old.sensor_group !== next.sensor_group)
      ) {
        const k = engaged.find((s) => s.scope !== 'global' && coversDecoy(s, old, sensors));
        if (k) return held(k, 'this decoy: its addresses and sensor group stay');
      }
      for (const k of engaged) {
        if (coversDecoy(k, next, sensors)) continue;
        for (const a of added(next.addresses, old?.addresses))
          if (decoyHolds(k, a, next.id)) return held(k, `the address ${a}`);
      }
      return null;
    },

    checkDeleteSensor(s: S.Sensor): string | null {
      const k = engaged.find((x) => x.scope !== 'global' && coversSensor(x, s));
      return k ? held(k, 'this sensor') : null;
    },

    checkDeleteDecoy(d: S.Decoy): string | null {
      const k = engaged.find((x) => x.scope !== 'global' && coversDecoy(x, d, sensors));
      return k ? held(k, 'this decoy') : null;
    },
  };
}

/** Said when a switch covers nothing that is deployed now. */
export function nothingCovered(store: FleetStore, k: S.KillSwitch): string | null {
  if (k.scope === 'session' || k.scope === 'twin_farm') return null;
  const sensors = store.sensors.specs();
  const sensor = sensors.some((s) => s.state !== 'retired' && coversSensor(k, s));
  const decoy = store.decoys
    .specs()
    .some(
      (d) => d.lifecycle !== 'draft' && d.lifecycle !== 'retired' && coversDecoy(k, d, sensors),
    );
  return sensor || decoy
    ? null
    : 'nothing deployed is covered by this switch now: it stops nothing until something under it is deployed';
}

/** The reports the seeded fleet starts with, all carrying list `generation`. */
export function seedReports(
  nodes: readonly string[],
  generation: number,
  now: number,
): Map<string, NodeReport> {
  const out = new Map<string, NodeReport>();
  const firstFarm = nodes.find((n) => n.startsWith('farm_node:'));
  const firstSensor = nodes.find((n) => n.startsWith('sensor:'));
  for (const node of nodes) {
    if (node === firstFarm)
      // Not heard for ten minutes.
      out.set(node, { generation: generation - 1, status: 'applied', reportedAt: now - 600_000 });
    else if (node === firstSensor)
      out.set(node, {
        generation: generation - 1,
        status: 'refused',
        reportedAt: now - 20_000,
        stuck: true,
      });
    else out.set(node, { generation, status: 'applied', reportedAt: now - 20_000 });
  }
  return out;
}
