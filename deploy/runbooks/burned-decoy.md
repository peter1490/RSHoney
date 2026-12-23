# Decoy burned (docs/07 §7.5)

The decoy is known for what it is: listed by an internet scanner as a honeypot,
discussed publicly, or attackers stop after a fingerprinting step.

Who: deception engineer. Widening exposure needs two people.

1. Confirm: `GET /api/v1/fleet/health` (burn status) and the source of the
   claim. Keep what was said, and when, in a case.
2. Keep the data: do not delete the decoy; its sessions stay searchable.
3. Stop it: `rsh decoys pause <decoy id>`.
4. Find out why, before making a new one: compare what it answered with the
   reference (`rsh misses ls`, `rsh profiles scorecard <name>`). A shared
   certificate, host key or persona burns every decoy that has it: check the
   others.
5. Rotate to new addresses **and** a new persona (never reuse either):
   `rsh decoys rotate <decoy id> --address <new ip> --persona <persona id> --reason "burned: <why>"`,
   then `rsh decoys deploy <decoy id>`.
6. The sensor's own address may be listed too:
   [replace-compromised-sensor.md](replace-compromised-sensor.md).
7. Record the signature that gave it away as a fidelity miss and give it to the
   profile's owner.

## Done when

The new addresses answer, the old ones are released, and the reason is fixed or
written down as accepted.
