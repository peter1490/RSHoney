# reports

Reports (docs/05 §2.15): weekly SOC digest, monthly management report, vulnerability and actor
reports, rendered as queued jobs; report schedules. Status: `complete`.

## Operations

| Operation | Route | Permission | Answer |
|---|---|---|---|
| `listReports` | `GET /api/v1/reports` | `read` | page of `ReportView` (report plus the renderer's job status) |
| `createReport` | `POST /api/v1/reports` | `intel.write` | 202 `ReportView`: the report and its queued job |
| `getReport` | `GET /api/v1/reports/{id}` | `read` | `ReportView`, ETag |
| `listReportSchedules` | `GET /api/v1/report-schedules` | `read` | page of `ScheduleView`, by `next_run_at` |
| `createReportSchedule` | `POST /api/v1/report-schedules` | `intel.write` | 201 `ScheduleView` with `next_run_at` |

Validation: the period defaults to 7, 30 or 90 days before now by kind and spans at most 400
days; `subject` is required for `vulnerability` (`[A-Za-z0-9._-]{1,64}`) and `actor` (`act_…`)
reports and refused for the others; schedules need `weekday` for weekly and `day_of_month`
(1–28) for monthly cadences, `hour_utc` 0–23, at most 50 recipients, principals only
(`user:…`, `group:…`).

**Operational security (docs/07 §5).** Unless `include_internals` is set by a caller holding
`deception.manage`, the title and subject are scrubbed of decoy addresses, sensor identities and
internal host names (`redactions` counts them) and the renderer receives the opsec snapshot to
scrub everything it writes. The refusal is audited.

## Ports

| Port | In-memory implementation | Should be implemented by |
|---|---|---|
| `Repository<Report>`, `Repository<ReportSchedule>` | `MemoryRepository` | the state store |
| `render::ReportRenderer` (`enqueue` → job reference, `status`) | `MemoryReportRenderer`: renders at once (`default`) or on `run_pending` (`queued`); Markdown, HTML and JSON skeletons with the sections of each kind; PDF fails with a reason | the report worker (a `rsh-workers` stage reading the events store) |
| `sharing::opsec::OpsecInventory` | shared with the sharing module | the fleet state |

## Assumptions

- Sections of each kind follow docs/05 §2.15; the in-memory renderer writes their headings and
  the period, not computed figures.
- Schedules only compute `next_run_at` (UTC); delivery to recipients is not specified beyond
  principals of the organisation.

## Gaps

- Nothing runs schedules yet (no scheduler port); no update or delete for reports or schedules.
- No download route for rendered output; the renderer exposes its digest and size only.
- PDF needs a real renderer.
