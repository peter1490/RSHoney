#!/usr/bin/env python3
"""Writes the Grafana dashboards of the platform's metrics.

    dashboards.py            # write deploy/k8s/base/monitoring/dashboards/*.json
    dashboards.py --check    # fail when a file differs from what this writes
    dashboards.py --rules    # every panel query as a recording rule, so that
                             # `promtool check rules` parses them all

Every family that rsh-farm, rsh-workers and rsh-api can export is on a panel:
`deploy/tests/monitoring/check-names.py` compares the panels with the source
code. The files are the dashboards of the development stack (deploy/dev,
profile `monitoring`) and the ConfigMap `rsh-grafana-dashboards` of the cluster.

Standard library only.
"""

import json
import pathlib
import sys

DEPLOY = pathlib.Path(__file__).resolve().parent.parent
OUT = DEPLOY / "k8s/base/monitoring/dashboards"
# The uid of the Prometheus datasource (deploy/dev/grafana/provisioning); the
# variable lets another Grafana pick its own.
DATASOURCE = {"type": "prometheus", "uid": "${datasource}"}


def names(prefix: str, *items: str) -> list[str]:
    return [prefix + i for i in items]


def farm(*items: str) -> list[str]:
    return names("rsh_farm_", *items)


def tunnel(*items: str) -> list[str]:
    return names("rsh_farm_tunnel_", *items)


def workers(*items: str) -> list[str]:
    return names("rsh_workers_", *items)


def bus(metric: str) -> str:
    """The same rsh-bus metric of the workers and the API: two targets, so one selector."""
    return '{__name__=~"rsh_(workers|api)_bus_%s"}' % metric


# A panel: (title, kind, series, unit). Kinds: "gauge" plots the value, "rate"
# the per-second rate over 5 minutes, "p95" the 95th percentile of a histogram.
# A series is a metric name, or (selector, legend).
FARM = [
    ("Sessions in use and capacity", "gauge", farm("sessions_active", "sessions_capacity"), "short"),
    ("Sessions started and ended", "rate", farm("sessions_started", "sessions_ended"), "ops"),
    ("Sessions cut short", "rate", farm("sessions_panicked", "sessions_aborted", "sessions_timed_out"), "ops"),
    ("Connections refused", "rate", farm("refused_per_source", "refused_per_decoy", "refused_per_surface",
                                         "refused_unrouted", "refused_killed"), "ops"),
    ("Sessions per decoy", "rate", farm("decoy_sessions"), "ops"),
    ("Requests per decoy", "rate", farm("decoy_requests"), "ops"),
    ("Misses per decoy", "rate", farm("decoy_misses"), "ops"),
    ("Refused per decoy", "rate", farm("decoy_refused"), "ops"),
    ("Requests and misses", "rate", farm("requests", "misses", "misses_degraded", "misses_twin"), "ops"),
    ("TLS handshakes", "rate", farm("tls_handshakes", "tls_failures"), "ops"),
    ("Twin gate and pools", "gauge", farm("twin_gate_open", "twins_total", "twin_pools_refused", "twin_pool_frozen", "twin_agent_answers"), "short"),
    ("Twin hand-overs", "rate", farm("decoy_twin_sessions", "twin_refused", "twin_failures"), "ops"),
    ("Evidence of the twins' traffic", "rate", farm("twin_events", "twin_events_summarised", "twin_events_lost",
                                                    "twin_objects_stored", "twin_objects_lost"), "ops"),
    ("Desired state", "gauge", farm("desired_generation", "decoys_running", "endpoints"), "short"),
    ("Time of the last desired state", "gauge",
     [("rsh_farm_desired_state_last_pull_timestamp_seconds * 1000", "{{instance}}")], "dateTimeAsIso"),
    ("Pulls and reconciliations", "rate", farm("desired_state_refused", "desired_state_unreachable",
                                               "kill_list_refused", "kill_list_unreachable",
                                               "reconcile_runs", "reconcile_failures"), "ops"),
    ("Kill switches", "gauge", farm("node_killed", "kill_switches_engaged", "kill_switches_unacknowledged",
                                    "kill_switch_unknown_targets", "kill_list_stops_everything"), "short"),
    ("Kill list", "gauge", farm("kill_list_ok", "kill_list_generation", "kill_list_errors",
                                "kill_scan_failing", "kill_scan_errors"), "short"),
    ("Age of the kill list", "gauge", farm("kill_list_age_seconds"), "s"),
    ("Last kill list received", "gauge",
     [("rsh_farm_kill_list_last_pull_timestamp_seconds * 1000", "{{instance}}")], "dateTimeAsIso"),
    ("Events", "rate", farm("events_submitted", "events_rejected", "events_invalid", "events_redacted",
                            "events_redaction_failed", "service_events_dropped", "budget_refusal_events",
                            "event_sequence_reservations"), "ops"),
    ("Bus connection", "gauge", farm("bus_connected", "bus_published"), "short"),
    ("Event queue and spool", "gauge", farm("spool_queue_depth", "spool_records"), "short"),
    ("Event spool bytes", "gauge", farm("spool_bytes"), "bytes"),
    ("Recorder", "gauge", farm("recorder_bytes_in_use"), "bytes"),
    ("Recordings and objects", "rate", farm("recorder_failures", "objects_spooled", "objects_uploaded",
                                            "objects_upload_failures", "objects_spool_refused",
                                            "objects_spool_evicted"), "ops"),
    ("Datagrams", "rate", farm("datagrams_handled", "datagram_replies_sent", "datagram_sessions_full",
                               "datagram_sessions_aggregated", "datagram_sessions_overflow"), "ops"),
    ("Datagrams refused", "rate", farm("refused_datagram_budget", "refused_datagram_surface",
                                       "refused_datagram_source", "datagram_amplification_refused"), "ops"),
    ("Service timers", "rate", farm("ticks", "tick_timeouts", "tick_panics", "unsolicited_sent",
                                    "unsolicited_refused", "unsolicited_over_tick_cap"), "ops"),
    ("Data listeners", "rate", farm("data_listeners_opened", "data_listeners_refused", "data_listener_timeouts",
                                    "data_connections_accepted", "data_connections_foreign_refused"), "ops"),
]

TUNNEL = [
    ("Sensors", "gauge", tunnel("hosts", "data_listeners_open"), "short"),
    ("Sensor tunnels", "rate", tunnel("sensors_authorised", "sensors_revoked", "sensors_refused", "sensor_up",
                                      "sensor_down", "sensor_roamed", "heartbeats", "address_conflicts"), "ops"),
    ("Packets", "rate", tunnel("packets_in", "packets_to_stack", "packets_out"), "pps"),
    ("Inbound drops", "rate", tunnel("dropped_oversize", "dropped_sensor_rate", "dropped_unparsable",
                                     "dropped_not_owned", "dropped_conflict", "dropped_martian", "dropped_no_host",
                                     "dropped_flow_table_full", "dropped_stack_queue"), "pps"),
    ("Outbound refused (reflection guard)", "rate", tunnel("egress_no_flow", "egress_amplification",
                                                          "egress_bad_source", "egress_unparsable",
                                                          "egress_hub_refused", "egress_predictable_isn"), "pps"),
    ("Reflection guard", "gauge", tunnel("flow_sources", "flow_pairs"), "short"),
    ("Decoy address stacks", "rate", tunnel("hosts_started", "hosts_stopped", "host_failures",
                                            "stack_anomalies", "stack_events_dropped", "stack_client_syns",
                                            "client_syns_kept", "client_syns_evicted", "streams_accepted",
                                            "data_listeners_opened"), "ops"),
    ("Stack limits reached", "rate", tunnel("limit_connections", "limit_half_open", "limit_time_wait",
                                            "limit_backlog", "limit_buffers", "limit_reassembly",
                                            "limit_other"), "ops"),
    ("Tunnel datagrams", "rate", tunnel("datagrams_received", "datagrams_dropped", "datagram_replies_dropped",
                                        "events_published", "events_unpublished"), "ops"),
    ("Hub", "rate", tunnel("hub_datagrams", "hub_delivered", "hub_sent", "hub_heartbeats", "hub_send_not_up"), "pps"),
    ("Hub drops", "rate", tunnel("hub_unknown_keys", "hub_revoked", "hub_unroutable", "hub_handshakes_refused",
                                 "hub_garbage", "hub_inbound_dropped", "hub_restarts"), "pps"),
]

PIPELINE = [
    ("Ready", "gauge", workers("ready"), "short"),
    ("Items per stage", "rate", [("rsh_workers_stage_items_total", "{{stage}}")], "ops"),
    ("Stage latency p95", "p95", [("rsh_workers_stage_latency_seconds", "{{stage}}")], "s"),
    ("Stage failures", "rate", workers("stage_failures_total", "stage_retries_total", "stage_timeouts_total",
                                       "stage_panics_total", "stage_skipped_total", "stage_quarantined_total"), "ops"),
    ("Stage ticks", "rate", [("rsh_workers_stage_ticks_total", "{{stage}}")], "ops"),
    ("Stage counters", "rate", [("rsh_workers_stage_counter_total", "{{stage}} {{name}}")], "ops"),
    ("Stage gauges", "gauge", [("rsh_workers_stage_gauge", "{{stage}} {{name}}")], "short"),
    ("Queue and in flight", "gauge", workers("queue_depth", "in_flight"), "short"),
    ("In flight bytes", "gauge", workers("in_flight_bytes"), "bytes"),
    ("Received", "rate", workers("received_total", "committed_total", "duplicates_total", "late_events_total",
                                 "redeliveries_total", "redelivered_in_flight_total", "dead_lettered_total",
                                 "settle_failures_total"), "ops"),
    ("Received bytes", "rate", workers("received_bytes_total"), "Bps"),
    ("Deferred by producer fairness", "rate", [("rsh_workers_deferred_total", "{{producer}}")], "ops"),
    ("Quarantined", "rate", [("rsh_workers_quarantined_total", "{{stage}} {{code}}")], "ops"),
    ("Flags", "rate", [("rsh_workers_flags_total", "{{code}}")], "ops"),
    ("Pipeline lag", "gauge", workers("bus_lag_seconds"), "s"),
    ("End to end p95", "p95", workers("end_to_end_seconds"), "s"),
    ("Event age p95", "p95", workers("event_age_seconds"), "s"),
    ("Checkpoints", "rate", workers("checkpoints_total", "checkpoint_failures_total"), "ops"),
    ("Checkpoint duration p95", "p95", workers("checkpoint_seconds"), "s"),
    ("Events written and collapsed", "rate", workers("events_written_total", "events_collapsed_total"), "ops"),
    ("Sessions", "rate", workers("sessions_closed_total", "sessions_attributed_total", "enrich_updates_total",
                                 "token_trips_total"), "ops"),
    ("Open sessions", "gauge", workers("sessions_open"), "short"),
    ("Shares", "gauge", workers("share_sessions_attributed", "share_events_collapsed"), "percentunit"),
    ("Events per producer", "rate", [("rsh_workers_producer_events_total", "{{producer}}")], "ops"),
    ("Bytes per producer", "rate", [("rsh_workers_producer_bytes_total", "{{producer}}")], "Bps"),
    ("Producer rate", "gauge", [("rsh_workers_producer_rate", "{{producer}}")], "ops"),
    ("Sequence gaps", "rate", [("rsh_workers_producer_gaps_total", "{{producer}}"),
                               ("rsh_workers_producer_gaps_filled_total", "{{producer}} filled")], "ops"),
    ("Responses by profile and source", "rate", [("rsh_workers_responses_total", "{{profile}} {{source}}")], "ops"),
    ("Enrichment lookups", "rate", [("rsh_workers_enrich_full_total", "{{outcome}}")], "ops"),
    ("Enrichment providers up", "gauge", [("rsh_workers_enrich_provider_up", "{{provider}}")], "short"),
    ("Credential findings", "rate", [("rsh_workers_credential_findings_total", "{{kind}}")], "ops"),
]

STORE = [
    ("Sink records", "rate", [("rsh_workers_sink_records_total", "{{sink}}"),
                              ("rsh_workers_sink_batches_total", "{{sink}} batches")], "ops"),
    ("Sink failures", "rate", [("rsh_workers_sink_failures_total", "{{sink}}")], "ops"),
    ("Sink pending", "gauge", [("rsh_workers_sink_pending", "{{sink}}")], "short"),
    ("Sink failing", "gauge", [("rsh_workers_sink_failing", "{{sink}}")], "short"),
    ("Sink latency p95", "p95", [("rsh_workers_sink_latency_seconds", "{{sink}}")], "s"),
    ("Events store", "rate", workers("store_events_written_total", "store_events_resubmitted_total",
                                     "store_events_rejected_total", "store_events_replays_skipped_total",
                                     "store_events_replay_lookups_failed_total", "store_ingest_inserts_total",
                                     "store_ingest_retries_total"), "ops"),
    ("State store rows", "rate", workers("store_docs_written_total", "store_docs_unchanged_total",
                                         "store_rows_written_total", "store_rows_unchanged_total",
                                         "store_rows_skipped_total", "store_rows_refused_total"), "ops"),
    ("Misses", "rate", workers("store_misses_counted_total", "store_misses_created_total",
                               "store_misses_duplicate_total", "store_misses_failed_total",
                               "store_misses_purged_total", "store_misses_left_out_profile_total",
                               "store_misses_left_out_source_total", "store_misses_left_out_records_total"), "ops"),
    ("Misses left out by product", "rate",
     [("rsh_workers_store_misses_left_out_total", "{{product}} {{limit}}")], "ops"),
    ("Delivery ledger", "rate", workers("delivery_ledger_written_total", "delivery_ledger_dropped_total",
                                        "delivery_ledger_failed_total"), "ops"),
    ("Orphan checkpoint sweep", "rate", workers("checkpoint_orphan_sweeps_total", "checkpoint_orphan_deleted_total",
                                                "checkpoint_orphan_failed_total",
                                                "checkpoint_orphan_truncated_total"), "ops"),
    ("Novelty baseline", "rate", workers("novelty_baseline_flushes_total", "novelty_baseline_merged_total",
                                         "novelty_baseline_duplicates_total", "novelty_baseline_rejected_total",
                                         "novelty_baseline_failures_total", "novelty_baseline_queue_full_total"), "ops"),
]

API = [
    ("Responses by class", "rate", [("rsh_api_responses_total", "{{class}} {{instance}}")], "reqps"),
    ("Refused before a handler", "rate", names("rsh_api_", "unauthenticated_total", "forbidden_total",
                                               "rate_limited_total", "unavailable_total"), "reqps"),
    ("Operations in the contract", "gauge", ["rsh_api_operations"], "short"),
]

BUS = [
    ("Connected", "gauge", [(bus("connected"), "{{job}} {{instance}}")], "short"),
    ("Queue", "gauge", [(bus("queue_depth"), "{{job}}")], "short"),
    ("Queue bytes", "gauge", [(bus("queue_bytes"), "{{job}}")], "bytes"),
    ("Spool records and segments", "gauge", [(bus("spool_records"), "{{job}} records"),
                                             (bus("spool_segments"), "{{job}} segments")], "short"),
    ("Spool bytes", "gauge", [(bus("spool_bytes"), "{{job}}")], "bytes"),
    ("Published", "rate", [(bus(m), "{{job}} " + m) for m in
                           ("submitted_total", "published_total", "publish_failures_total", "duplicates_total",
                            "spooled_total", "replayed_total")], "ops"),
    ("Lost", "rate", [(bus(m), "{{job}} " + m) for m in
                      ("rejected_full_total", "dropped_oldest_total", "dropped_expired_total",
                       "dropped_corrupt_total", "dropped_rejected_total")], "ops"),
    ("Consumed", "rate", [(bus(m), "{{job}} " + m) for m in
                          ("delivered_total", "redeliveries_total", "acked_total", "nakked_total",
                           "dead_lettered_total")], "ops"),
    ("Publish latency p95", "p95", [(bus("publish_latency_seconds"), "{{job}}")], "s"),
    ("Largest publish latency", "gauge", [(bus("publish_latency_max_seconds"), "{{job}}")], "s"),
]

DASHBOARDS = {
    "rsh-farm": ("RSHoney farm nodes", FARM),
    "rsh-tunnel": ("RSHoney sensor tunnels", TUNNEL),
    "rsh-pipeline": ("RSHoney pipeline", PIPELINE),
    "rsh-sinks": ("RSHoney sinks and stores", STORE),
    "rsh-api": ("RSHoney API", API),
    "rsh-bus": ("RSHoney event bus (workers, API)", BUS),
}

# The farm's and its tunnel's counters carry no `_total` suffix.


def legend(name: str) -> str:
    if name.startswith("rsh_farm_decoy_"):
        return "{{decoy}}"
    short = name
    for prefix in ("rsh_farm_tunnel_", "rsh_farm_", "rsh_workers_", "rsh_api_"):
        if short.startswith(prefix):
            short = short.removeprefix(prefix)
            break
    return "{{instance}} " + short


def expr(kind: str, selector: str, group: str) -> str:
    if kind == "gauge":
        return selector
    if kind == "rate":
        return f"rate({selector}[5m])"
    if kind == "p95":
        if selector.startswith("{"):
            selector = selector.replace('_seconds"}', '_seconds_bucket"}')
        else:
            selector += "_bucket"
        return f"histogram_quantile(0.95, sum by ({group}) (rate({selector}[5m])))"
    raise SystemExit(f"unknown panel kind {kind}")


def panel(number: int, spec) -> dict:
    title, kind, series, unit = spec
    targets = []
    for i, item in enumerate(series):
        selector, text = item if isinstance(item, tuple) else (item, legend(item))
        group = "le, job"
        for label in ("stage", "sink"):
            if "{{%s}}" % label in text:
                group = f"le, {label}"
        targets.append({
            "refId": chr(ord("A") + i // 26) + chr(ord("A") + i % 26),
            "datasource": DATASOURCE,
            "expr": expr(kind, selector, group),
            "legendFormat": text,
        })
    return {
        "id": number,
        "type": "timeseries",
        "title": title,
        "datasource": DATASOURCE,
        "gridPos": {"h": 8, "w": 12, "x": 12 * ((number - 1) % 2), "y": 8 * ((number - 1) // 2)},
        "fieldConfig": {"defaults": {"unit": unit}, "overrides": []},
        "options": {"legend": {"displayMode": "list", "placement": "bottom"}, "tooltip": {"mode": "multi"}},
        "targets": targets,
    }


def dashboard(uid: str, title: str, panels) -> dict:
    return {
        "uid": uid,
        "title": title,
        "description": "Written by deploy/tools/dashboards.py: do not edit.",
        "tags": ["rsh"],
        "timezone": "utc",
        "schemaVersion": 41,
        "version": 1,
        "refresh": "30s",
        "time": {"from": "now-6h", "to": "now"},
        "templating": {"list": [{
            "name": "datasource", "label": "Data source", "type": "datasource", "query": "prometheus",
            "current": {}, "hide": 0, "refresh": 1, "regex": "",
        }]},
        "panels": [panel(i, spec) for i, spec in enumerate(panels, 1)],
    }


def render() -> dict[str, str]:
    return {
        f"{uid}.json": json.dumps(dashboard(uid, title, panels), indent=2) + "\n"
        for uid, (title, panels) in DASHBOARDS.items()
    }


def rules() -> str:
    """The queries of all panels as recording rules (never loaded anywhere)."""
    out = ["groups:", "  - name: rsh-dashboard-queries", "    rules:"]
    for uid, (title, panels) in DASHBOARDS.items():
        for p in dashboard(uid, title, panels)["panels"]:
            for t in p["targets"]:
                out.append(f"      - record: dashboard:{uid.replace('-', '_')}:p{p['id']}_{t['refId']}")
                out.append(f"        expr: {json.dumps(t['expr'])}")
    return "\n".join(out) + "\n"


def main(argv: list[str]) -> int:
    files = render()
    if argv == ["--rules"]:
        print(rules(), end="")
        return 0
    if argv == ["--check"]:
        have = {p.name: p.read_text() for p in OUT.glob("*.json")}
        wrong = sorted(n for n in set(files) | set(have) if files.get(n) != have.get(n))
        for n in wrong:
            print(f"FAIL {n} differs from what dashboards.py writes")
        return 1 if wrong else 0
    if argv:
        print(__doc__, file=sys.stderr)
        return 2
    OUT.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (OUT / name).write_text(text)
    for old in set(OUT.glob("*.json")) - {OUT / n for n in files}:
        old.unlink()
    print(f"wrote {len(files)} dashboards to {OUT.relative_to(DEPLOY.parent)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
