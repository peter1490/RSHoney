/**
 * Placement look-ups shared by the create wizard and the rotation dialog: sensor groups, the
 * addresses a group owns that no decoy uses, and the personas no decoy uses. The console only
 * proposes; the API checks ownership and conflicts when the change is filed.
 */

import type { DecoyView, SensorView, PersonaView } from '@/api/schemas';

/** Sensor groups, sorted, from the sensors that are not retired. */
export function sensorGroups(sensors: readonly SensorView[]): string[] {
  const groups = new Set<string>();
  for (const s of sensors) if (s.spec.state !== 'retired') groups.add(s.spec.group);
  return [...groups].sort();
}

/** Addresses owned by the group's sensors that no decoy (other than `except`) uses. */
export function freeAddresses(
  sensors: readonly SensorView[],
  decoys: readonly DecoyView[],
  group: string,
  except?: string,
): string[] {
  const used = new Set<string>();
  for (const d of decoys) {
    if (d.id === except || d.spec.lifecycle === 'retired') continue;
    for (const a of d.spec.addresses) used.add(a);
  }
  const free: string[] = [];
  for (const s of sensors) {
    if (s.spec.group !== group || s.spec.state === 'retired') continue;
    for (const a of s.spec.addresses) if (!used.has(a) && !free.includes(a)) free.push(a);
  }
  return free;
}

/** Personas no live decoy uses (a retired decoy releases its persona). */
export function unusedPersonas(
  personas: readonly PersonaView[],
  decoys: readonly DecoyView[],
): PersonaView[] {
  const used = new Set(
    decoys.filter((d) => d.spec.lifecycle !== 'retired').map((d) => d.spec.persona),
  );
  return personas.filter((p) => !used.has(p.id));
}

/** A persona's label: its name and host name. */
export function personaLabel(p: PersonaView): string {
  const host = p.spec.host.hostname;
  return host ? `${p.spec.persona} (${host})` : p.spec.persona;
}
