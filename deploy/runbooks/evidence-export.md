# Evidence export for a case (docs/07 §7.10)

Who: a role with `evidence.download`; Legal before anything leaves the
organisation (docs/07 §6).

## Export

1. The case holds the sessions, alerts, artifacts and token trips
   (`rsh cases get <case id>`; `rsh cases add-item …` for what is missing).
2. Check each session's seal **before** exporting: `rsh sessions custody <session id>`.
   A seal that does not verify is itself a finding
   ([compromised-platform-component.md](compromised-platform-component.md));
   export anyway and record it.
3. `POST /api/v1/cases/{id}/evidence-exports` with `{"reason": "<why it leaves>"}`;
   add `"redact_internals": true` for anyone outside the team.
4. `GET /api/v1/cases/{id}/evidence-exports/{export_id}` until it is stored;
   record `status.archive_sha256` in the case.
5. Hand over the archive with that digest through the agreed channel; the
   recipient verifies the digest. The export holds a SHA-256 manifest and a
   custody record.

Never edit an export, never recompress it, never open captured files on a
workstation.

## When recording is failing (`RshRecorderFailing`, `RshEvidenceUploadFailing`, `RshEvidenceLost`)

The farm closes its twin gate when the recorder fails (containment); Replica
continues. Evidence not yet uploaded sits in the node's recording spool
(`/var/lib/rsh-farm/recordings`): **do not clear it**. Restore the object store or the
credential, watch the upload counters fall, and note in any open case the
window with missing or late recordings. A full spool loses data: stop the
decoys that fill it (`rsh decoys pause <decoy id>`) rather than let it evict.

## Done when

The archive's digest is recorded in the case and the recipient confirmed it.
