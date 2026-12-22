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
  return nodeNames(store).map((node) => {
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
