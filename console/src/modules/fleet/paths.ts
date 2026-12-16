/**
 * Routes of the Fleet module, built on `paths.fleet` and `paths.decoy(id)` from
 * `src/app/paths.ts`. Every link inside the module goes through these helpers; identifiers are
 * always encoded with `encodeURIComponent`.
 */

import { paths } from '@/app/paths';

const enc = encodeURIComponent;
const base = paths.fleet;

export const fleetPaths = {
  /** Decoys (the module's landing page). */
  decoys: base,
  decoy: (id: string) => paths.decoy(id),
  newDecoy: `${base}/decoys/new`,
  health: `${base}/health`,
  desiredState: `${base}/desired-state`,
  killSwitches: `${base}/kill-switches`,
  killSwitch: (id: string) => `${base}/kill-switches/${enc(id)}`,
  sensors: `${base}/sensors`,
  sensor: (id: string) => `${base}/sensors/${enc(id)}`,
  farmNodes: `${base}/farm-nodes`,
  farmNode: (name: string) => `${base}/farm-nodes/${enc(name)}`,
  twinPools: `${base}/twin-pools`,
  twinPool: (name: string) => `${base}/twin-pools/${enc(name)}`,
  credentials: `${base}/credentials`,
  personas: `${base}/personas`,
  persona: (id: string) => `${base}/personas/${enc(id)}`,
  profileVersions: `${base}/profile-versions`,
  profileVersion: (ref: string) => `${base}/profile-versions/${enc(ref)}`,
  templates: `${base}/templates`,
  template: (name: string) => `${base}/templates/${enc(name)}`,
} as const;
