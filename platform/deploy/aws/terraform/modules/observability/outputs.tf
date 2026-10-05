output "dashboard_name" {
  description = "Name of the platform CloudWatch dashboard."
  value       = aws_cloudwatch_dashboard.platform.dashboard_name
}

output "alarm_topic_arn" {
  description = "SNS topic every alarm publishes to. Subscribe PagerDuty, Chatbot or a second address to this at the root."
  value       = aws_sns_topic.alarms.arn
}

# --- Additive, for the root's convenience ------------------------------------

output "dashboard_url" {
  description = "Console link to the dashboard, for a runbook or a deploy summary."
  value       = "https://${var.region}.console.aws.amazon.com/cloudwatch/home?region=${var.region}#dashboards:name=${aws_cloudwatch_dashboard.platform.dashboard_name}"
}

output "app_metric_namespace" {
  description = "CloudWatch namespace holding the metrics derived from the gateway's own log lines."
  value       = local.app_namespace
}

output "alarm_names" {
  description = "Every alarm created here, for a smoke test that asserts the expected set exists."
  value = concat(
    [
      aws_cloudwatch_metric_alarm.auth_failure_spike.alarm_name,
      aws_cloudwatch_metric_alarm.panic.alarm_name,
      aws_cloudwatch_metric_alarm.store_events_dropped.alarm_name,
      aws_cloudwatch_metric_alarm.bus_events_dropped.alarm_name,
      aws_cloudwatch_metric_alarm.archive_upload_failed.alarm_name,
      aws_cloudwatch_metric_alarm.archive_frames_dropped.alarm_name,
      aws_cloudwatch_metric_alarm.nats_disconnected.alarm_name,
      aws_cloudwatch_metric_alarm.protocol_finding_spike.alarm_name,
      aws_cloudwatch_metric_alarm.checksum_errors.alarm_name,
      aws_cloudwatch_metric_alarm.connections_collapsed.alarm_name,
      aws_cloudwatch_metric_alarm.reconnect_storm.alarm_name,
      aws_cloudwatch_metric_alarm.tcp_target_resets.alarm_name,
      aws_cloudwatch_metric_alarm.gateway_tasks_low.alarm_name,
      aws_cloudwatch_metric_alarm.media_tasks_low.alarm_name,
      aws_cloudwatch_metric_alarm.db_connections_high.alarm_name,
      aws_cloudwatch_metric_alarm.db_cpu_high.alarm_name,
      aws_cloudwatch_metric_alarm.db_free_storage_low.alarm_name,
      aws_cloudwatch_metric_alarm.db_replica_lag.alarm_name,
    ],
    aws_cloudwatch_metric_alarm.gateway_unhealthy_hosts[*].alarm_name,
    aws_cloudwatch_metric_alarm.media_unhealthy_hosts[*].alarm_name,
  )
}

output "alarm_delivery" {
  description = <<-EOT
    Whether anything is actually subscribed to the alarm topic.

    Printed on every apply so that "20 alarms created" is never mistaken for "20
    alarms will reach somebody". The topic being created is not a notification
    path; an email subscription must additionally be CONFIRMED from the inbox
    before it delivers, which no apply can do for you.
  EOT
  value = (
    var.alarm_email != ""
    ? "email subscription requested for ${var.alarm_email} — CONFIRM IT from that inbox; an unconfirmed subscription delivers nothing"
    : var.alarm_delivery_acknowledged
    ? "no email subscription; delivery declared as wired externally (alarm_delivery_acknowledged = true) — verify with: aws sns list-subscriptions-by-topic --topic-arn ${aws_sns_topic.alarms.arn}"
    : "NOBODY IS PAGED — ${aws_sns_topic.alarms.name} has no subscription. Every alarm in this module publishes into a topic with no destination."
  )
}

output "pending_gateway_changes" {
  description = <<-EOT
    Signals this module is wired for but the gateway binary does not yet emit.

    These are not aspirations: each names a metric filter or an alarm runbook
    that exists in this stack and will read nothing until the corresponding Go
    change lands. Surfaced as an output so the gap is visible on every apply
    rather than discovered during an incident.
  EOT
  value = [
    join(" ", [
      "BusEventsDropped (metric filter exists, publishes nothing):",
      "jt-runtime/bus/publisher.go:377 logDrop emits only dropped_total, a running",
      "counter that resets on task replacement and cannot feed a Sum. Add",
      "slog.Int64(\"dropped_since_last\", total-p.reportedDrops) computed under the",
      "dropLogMu it already holds, exactly as EventSink.reportDrops",
      "(store/eventsink.go:331) and Archiver.reportDrops (archive/archive.go:545)",
      "already do. Until then the bus-drop alarm counts 30-second BURSTS, so a",
      "value of 2 can mean two events or two million.",
    ]),
    join(" ", [
      "Readiness (the target group probes liveness only):",
      "jt-gateway/internal/api/api.go:215 registers GET /healthz, and",
      "requireToken exempts it at api.go:248. handleHealth returns 200",
      "unconditionally. Add GET /readyz reporting 503 when the store, the bus or",
      "the archiver is unhealthy, then set gateway_health_check_path to /readyz.",
      "Until then a gateway that has lost its database still passes every health",
      "signal in the system, because the container check is null (distroless, no",
      "shell) and the target group check is this endpoint.",
    ]),
    join(" ", [
      "transport.Stats.Rejected (named by a runbook, exported nowhere):",
      "jt-gateway/internal/transport/server.go:127 declares it and server.go:253",
      "increments it when the accept path hits MaxConnections. It is absent from",
      "the \"gateway stats\" line (cmd/gateway/main.go:448), absent from",
      "GET /api/v1/stats, and the reject path closes the socket without logging.",
      "Add it to the stats line; the tcp_target_resets runbook asks the operator",
      "to read a number that does not exist.",
    ]),
    join(" ", [
      "CredentialStats (counted, read by nothing):",
      "jt-gateway/internal/store/credential.go:386 defines Issued, Verified,",
      "Misses and Mismatches, and PostgresCredentialStore.Stats() at",
      "credential.go:394 returns them. Nothing calls it. Misses (no such device)",
      "versus Mismatches (wrong code for a known device) is precisely the",
      "store-problem-versus-one-bad-device split the auth_failure_spike runbook",
      "asks an operator to make by querying terminal_ids by hand. Fold it into",
      "the Server.gatewayStats callback (api/api.go:142) and the stats line.",
    ]),
    join(" ", [
      "Silent drops, with neither log nor metric:",
      "SSE subscriber drops (api/api.go Publish, the non-blocking send to",
      "Server.subscribers), capture-ring drops (internal/capture/), and the",
      "FindingSink distinct-key cap (store/findingsink.go:173, len(f.pending) >=",
      "f.maxKeys). FindingSink.Stats.Dropped exists and is never read. A finding",
      "discarded at the cap is a protocol observation the platform will never",
      "make again, and nothing anywhere records that it happened.",
    ]),
    join(" ", [
      "No metrics export at all: no Prometheus, OpenTelemetry, statsd, expvar or",
      "net/http/pprof anywhere in the workspace. Every signal in this module is",
      "scraped out of log TEXT, which means no histogram, no percentile, and no",
      "way to obtain a goroutine or heap count from outside the process — on a",
      "workload whose stated failure mode is unbounded growth. Recommended:",
      "expose promhttp on the operator API port behind the existing bearer token,",
      "plus net/http/pprof, and scrape with a CloudWatch agent sidecar.",
    ]),
  ]
}
