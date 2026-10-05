terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  tags = merge(var.tags, {
    Module = "observability"
  })

  # One namespace for everything the platform reports about itself, so a log
  # metric is never confused with an AWS one in a search box.
  app_namespace = "${var.name_prefix}/gateway"

  have_gateway_tg = var.gateway_target_group_arn_suffix != ""
  have_media_tg   = var.media_ingest_target_group_arn_suffix != ""

  # --- Alarm thresholds ------------------------------------------------------
  #
  # Deliberately locals rather than variables: they are tuned once against a
  # real fleet and then left alone, and exposing them invites tuning from the
  # root by someone who has not seen the baseline. Change them here, with the
  # reasoning, when the fleet size changes.

  # Authentication is a replayed flash-stored code, so a device that
  # authenticated yesterday authenticates today. A handful of rejections is a
  # device swapped between tenants; fifty in five minutes is a credential store
  # problem, not fifty broken devices.
  auth_failure_threshold = 50

  # Any panic at all. A decoder panic costs one connection by design, but the
  # devices share an APN and send the same firmware's output, so a panic that
  # happened once will happen on every device that reaches that code path.
  panic_threshold = 1

  # Both sinks drop rather than blocking a device socket. Any drop means
  # telemetry was lost, so the threshold is one.
  event_drop_threshold = 1

  # Every archived segment is what a canonical event's RawRef points into. A
  # failed upload leaves events referencing bytes that do not exist, which is
  # discovered by the person trying to justify a finding, months later.
  archive_upload_failure_threshold = 1

  # A checksum mismatch is a frame the decoder could not trust. A trickle is a
  # mobile link; a hundred in five minutes across the fleet is a framing bug or
  # a firmware change, not radio conditions.
  checksum_error_threshold = 100

  # RDS is the credential store and the event sink.
  #
  # The connection threshold is derived rather than picked. It used to be a flat
  # 400, which the fleet could exceed at full scale-out purely by being healthy:
  # gateway_max_count tasks x the pgx pool's MaxConns is the largest number of
  # connections the control plane can legitimately hold, and a threshold below
  # that pages for a successful scale-out. Above the ceiling, a breach means a
  # consumer nobody accounted for or a pool that is not returning connections.
  #
  # gateway_db_pool_max_conns MUST track store.Config.MaxConns in
  # jt-gateway/internal/store. There is no way to read it from here, so it is a
  # variable with the coupling stated in its description.
  gateway_db_pool_ceiling = var.gateway_max_count * var.gateway_db_pool_max_conns

  # Migrations, the console's replica reads, an operator's psql, and RDS's own
  # monitoring sessions. Deliberately generous: this is headroom on an alarm
  # threshold, not a capacity plan.
  db_other_consumers = 40

  db_connection_threshold    = local.gateway_db_pool_ceiling + local.db_other_consumers
  db_cpu_threshold           = 80
  db_free_storage_threshold  = 20 * 1024 * 1024 * 1024 # 20 GiB
  db_replica_lag_threshold   = 60
  tcp_target_reset_threshold = 500
}

# The derivation above is only safe if the ceiling it computes is actually
# reachable on the instance. A check block rather than a validation, because the
# right response to "the fleet can open more connections than Postgres accepts"
# is to see it on every plan, not to be blocked from applying an unrelated
# change.
check "db_connection_ceiling" {
  assert {
    condition = local.gateway_db_pool_ceiling + local.db_other_consumers < var.db_max_connections
    error_message = join(" ", [
      "The gateway fleet at maximum scale-out can open",
      "${local.gateway_db_pool_ceiling} Postgres connections",
      "(${var.gateway_max_count} tasks x ${var.gateway_db_pool_max_conns} pool connections)",
      "plus ~${local.db_other_consumers} for migrations, the console and operators,",
      "against a db_max_connections of ${var.db_max_connections}.",
      "A reconnect storm would exhaust the server before the alarm at",
      "${local.db_connection_threshold} ever fires, and every device that fails to",
      "authenticate reconnects, which makes it worse. Lower gateway_max_count,",
      "lower store.Config.MaxConns in jt-gateway/internal/store, or move to a",
      "larger instance class.",
    ])
  }
}

# --- Notification ------------------------------------------------------------

# No kms_master_key_id: CloudWatch alarms cannot publish to a topic encrypted
# with the AWS-managed SNS key, and the resulting failure is silent — the alarm
# fires, the publish is denied, nobody is paged. A customer-managed key with a
# policy granting cloudwatch.amazonaws.com is the only working way to encrypt
# this, and alarm names carry no secrets.
resource "aws_sns_topic" "alarms" {
  name = "${var.name_prefix}-alarms"

  tags = merge(local.tags, { Name = "${var.name_prefix}-alarms" })
}

data "aws_iam_policy_document" "alarms" {
  statement {
    sid    = "AllowCloudWatchAlarmsToPublish"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }

    actions   = ["SNS:Publish"]
    resources = [aws_sns_topic.alarms.arn]

    condition {
      test     = "StringEquals"
      variable = "AWS:SourceOwner"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }

  statement {
    sid    = "AllowOwnerFullControl"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = [data.aws_caller_identity.current.account_id]
    }

    actions = [
      "SNS:Subscribe",
      "SNS:SetTopicAttributes",
      "SNS:GetTopicAttributes",
      "SNS:ListSubscriptionsByTopic",
      "SNS:Publish",
      "SNS:DeleteTopic",
      "SNS:AddPermission",
      "SNS:RemovePermission",
    ]

    resources = [aws_sns_topic.alarms.arn]
  }
}

resource "aws_sns_topic_policy" "alarms" {
  arn    = aws_sns_topic.alarms.arn
  policy = data.aws_iam_policy_document.alarms.json
}

# An email subscription must be confirmed by clicking a link, so this resource
# reaching "created" does not mean anyone is receiving anything. Check the
# subscription's status after the first apply.
resource "aws_sns_topic_subscription" "email" {
  count = var.alarm_email == "" ? 0 : 1

  topic_arn = aws_sns_topic.alarms.arn
  protocol  = "email"
  endpoint  = var.alarm_email
}

# Every alarm in this module publishes to a topic that, with alarm_email empty,
# has no subscription at all. A successful apply then reports twenty alarms
# created and nobody paged, and the gap is invisible until the first incident
# passes unnoticed.
#
# A check block rather than a variable validation, deliberately. Making
# alarm_email required would block bring-up, and the address is genuinely
# optional — a real deployment may subscribe PagerDuty or Chatbot to the topic
# ARN at the root instead, which this module cannot see. So this warns on every
# plan and apply until something is wired, and stays quiet once it is. Set
# alarm_delivery_acknowledged = true to silence it after subscribing out of band.
check "alarm_delivery" {
  assert {
    condition = var.alarm_email != "" || var.alarm_delivery_acknowledged
    error_message = join(" ", [
      "NOBODY IS PAGED. alarm_email is empty, so ${aws_sns_topic.alarms.name}",
      "was created with no subscription and every alarm in this module publishes",
      "into a topic with no destination. The apply succeeded and the platform has",
      "no notification path. Fix it by setting alarm_email, or by subscribing",
      "PagerDuty/Chatbot/an on-call rotation to the topic ARN and then setting",
      "alarm_delivery_acknowledged = true to record that it was done on purpose.",
    ])
  }
}

# --- Metric filters on the gateway log group ---------------------------------
#
# These are the platform's own signals. AWS can tell you a socket opened; only
# the gateway can tell you the frame on it failed its checksum.
#
# Counting filters carry default_value = "0" so that a period in which nothing
# matched still publishes a datapoint. That is what lets their alarms use
# notBreaching honestly: while the gateway is logging at all, the metric has
# data, and "no data" genuinely means the gateway stopped logging.

resource "aws_cloudwatch_log_metric_filter" "auth_rejected" {
  name           = "${var.name_prefix}-auth-rejected"
  log_group_name = var.gateway_log_group_name
  pattern        = "{ $.msg = \"authentication rejected\" }"

  metric_transformation {
    name          = "AuthenticationRejected"
    namespace     = local.app_namespace
    value         = "1"
    default_value = "0"
    unit          = "Count"
  }
}

resource "aws_cloudwatch_log_metric_filter" "panic" {
  name           = "${var.name_prefix}-panic"
  log_group_name = var.gateway_log_group_name
  pattern        = "{ $.msg = \"panic in connection handler\" }"

  metric_transformation {
    name          = "Panics"
    namespace     = local.app_namespace
    value         = "1"
    default_value = "0"
    unit          = "Count"
  }
}

# Every finding is something a device did that no profile explains. The rate is
# the platform's view of how much of the protocol the vendor never documented,
# and a step change means new firmware.
resource "aws_cloudwatch_log_metric_filter" "protocol_finding" {
  name           = "${var.name_prefix}-protocol-finding"
  log_group_name = var.gateway_log_group_name
  pattern        = "{ $.msg = \"protocol finding\" }"

  metric_transformation {
    name          = "ProtocolFindings"
    namespace     = local.app_namespace
    value         = "1"
    default_value = "0"
    unit          = "Count"
  }
}

# A checksum mismatch is recorded as a finding whose detail is the frame
# decoder's error string. Matching on the detail rather than a dedicated field
# is the one brittle filter here; if the gateway ever logs the finding kind as
# its own field, narrow this to that field.
resource "aws_cloudwatch_log_metric_filter" "checksum_error" {
  name           = "${var.name_prefix}-checksum-error"
  log_group_name = var.gateway_log_group_name
  pattern        = "{ $.msg = \"protocol finding\" && $.detail = \"*checksum*\" }"

  metric_transformation {
    name          = "ChecksumErrors"
    namespace     = local.app_namespace
    value         = "1"
    default_value = "0"
    unit          = "Count"
  }
}

# --- The two independent "events were lost" paths ----------------------------
#
# There are two queues between a device frame and durable storage, they fail for
# unrelated reasons, and they log different messages. Conflating them sends the
# on-call engineer to the wrong system:
#
#   "events dropped, queue full"  jt-gateway/internal/store/eventsink.go
#                                 the POSTGRES sink's write queue. A slow or
#                                 saturated database.
#   "bus queue full, dropping"    jt-runtime/bus/publisher.go
#                                 the NATS publish queue. A broker outage,
#                                 partition, or a stream at its limits.
#
# This module previously had one filter, on the Postgres message, under an alarm
# whose runbook opened with "check the NATS cluster first". It was correct about
# neither: the bus path matched no filter at all.

# The Postgres event sink. Named for what it is; the delta field is what makes
# the metric "events lost" rather than "log lines written".
resource "aws_cloudwatch_log_metric_filter" "store_events_dropped" {
  name           = "${var.name_prefix}-store-events-dropped"
  log_group_name = var.gateway_log_group_name
  pattern        = "{ $.msg = \"events dropped, queue full\" }"

  metric_transformation {
    name      = "StoreEventsDropped"
    namespace = local.app_namespace
    value     = "$.dropped_since_last"
    unit      = "Count"
  }
}

# The bus publisher, counted as OCCURRENCES rather than as events.
#
# publisher.logDrop is rate-limited to one line per DropLogInterval (30s), so
# this counts drop bursts, not dropped events — but it is the only bus-drop
# signal that works against the code as it stands today, and one burst is
# already an incident. The alarm hangs off this metric for exactly that reason:
# it fires whether or not the Go change below has shipped.
resource "aws_cloudwatch_log_metric_filter" "bus_drop_bursts" {
  name           = "${var.name_prefix}-bus-drop-bursts"
  log_group_name = var.gateway_log_group_name
  pattern        = "{ $.msg = \"bus queue full, dropping\" }"

  metric_transformation {
    name          = "BusDropBursts"
    namespace     = local.app_namespace
    value         = "1"
    default_value = "0"
    unit          = "Count"
  }
}

# The magnitude of those bursts, once the gateway can report it.
#
# publisher.logDrop currently emits only `dropped_total`, a monotonically
# increasing counter, which cannot feed a Sum metric: summing a running total
# over a period is meaningless, and it resets to zero on every task replacement.
# The event sink and the archiver both already emit `dropped_since_last`
# alongside it (store/eventsink.go reportDrops, archive/archive.go reportDrops);
# the publisher is the outlier. Until that field exists this filter publishes no
# datapoints — which is why it carries the dashboard and not the alarm. See the
# `pending_gateway_changes` output.
resource "aws_cloudwatch_log_metric_filter" "bus_events_dropped" {
  name           = "${var.name_prefix}-bus-events-dropped"
  log_group_name = var.gateway_log_group_name
  pattern        = "{ $.msg = \"bus queue full, dropping\" }"

  metric_transformation {
    name      = "BusEventsDropped"
    namespace = local.app_namespace
    value     = "$.dropped_since_last"
    unit      = "Count"
  }
}

# The third drop path, and the one nothing was watching either. The archiver's
# ingest queue sheds frames before they ever reach a segment, for the same
# reason the other two do: it must not block the goroutine reading a device
# socket. Unlike the bus publisher this one already reports a delta, so the
# metric is frames lost rather than log lines written.
#
# A drop here and an upload failure below have the same consequence — a RawRef
# pointing at bytes that do not exist — but completely different causes, so they
# are separate metrics under separate alarms.
resource "aws_cloudwatch_log_metric_filter" "archive_frames_dropped" {
  name           = "${var.name_prefix}-archive-frames-dropped"
  log_group_name = var.gateway_log_group_name
  pattern        = "{ $.msg = \"frames dropped, archive queue full\" }"

  metric_transformation {
    name      = "ArchiveFramesDropped"
    namespace = local.app_namespace
    value     = "$.dropped_since_last"
    unit      = "Count"
  }
}

# The raw-frame archive is the audit artefact every canonical event's RawRef
# points into. A failed segment upload is not a lost log line: it is a set of
# events that reference bytes which do not exist, and the discovery happens
# months later when somebody tries to justify a finding from the corpus.
#
# archive.putLogged logs one ERROR per failed segment with no rate limiting, so
# a count of log lines is an exact count of failed segments.
resource "aws_cloudwatch_log_metric_filter" "archive_upload_failed" {
  name           = "${var.name_prefix}-archive-upload-failed"
  log_group_name = var.gateway_log_group_name
  pattern        = "{ $.msg = \"archive segment upload failed\" }"

  metric_transformation {
    name          = "ArchiveUploadFailures"
    namespace     = local.app_namespace
    value         = "1"
    default_value = "0"
    unit          = "Count"
  }
}

resource "aws_cloudwatch_log_metric_filter" "nats_disconnected" {
  name           = "${var.name_prefix}-nats-disconnected"
  log_group_name = var.gateway_log_group_name
  pattern        = "{ $.msg = \"nats disconnected\" }"

  metric_transformation {
    name          = "NatsDisconnected"
    namespace     = local.app_namespace
    value         = "1"
    default_value = "0"
    unit          = "Count"
  }
}

# The gateway's own periodic stats line. These are gauges, so no default_value:
# publishing a zero for every non-matching log event would drag the average to
# nothing. Read them as a per-task average, not a fleet total — every task emits
# its own line.
resource "aws_cloudwatch_log_metric_filter" "active_connections" {
  name           = "${var.name_prefix}-active-connections"
  log_group_name = var.gateway_log_group_name
  pattern        = "{ $.msg = \"gateway stats\" }"

  metric_transformation {
    name      = "ActiveConnections"
    namespace = local.app_namespace
    value     = "$.active_connections"
    unit      = "Count"
  }
}

# Sockets that got as far as authenticating. The gap between this and
# ActiveConnections is devices that connect and never authenticate — the
# signature of a credential store problem seen from the other side.
resource "aws_cloudwatch_log_metric_filter" "bound_devices" {
  name           = "${var.name_prefix}-bound-devices"
  log_group_name = var.gateway_log_group_name
  pattern        = "{ $.msg = \"gateway stats\" }"

  metric_transformation {
    name      = "BoundDevices"
    namespace = local.app_namespace
    value     = "$.bound_devices"
    unit      = "Count"
  }
}

# --- Alarms: the platform's own signals --------------------------------------

resource "aws_cloudwatch_metric_alarm" "auth_failure_spike" {
  alarm_name        = "${var.name_prefix}-gateway-auth-failure-spike"
  alarm_description = <<-EOT
    More than ${local.auth_failure_threshold} authentication rejections in five minutes.

    A device registers once in its life, stores the code in flash and replays it
    forever, so devices do not spontaneously start failing. A spike is one fault
    shared by the fleet, not many device faults.

    DO:
      1. Check the gateway is running with `-dsn`. Without it the credential
         store is in memory and a restart strands every device; the log group
         carries "running without persistence".
      2. Check the RDS alarms on ${var.db_instance_identifier}. A saturated or
         failed-over store rejects lookups, which the gateway correctly reports
         as a rejected credential.
      3. Query the rejected terminal_ids. All different means a store problem;
         all the same means one device in a reconnect loop.
      4. Do NOT re-register devices to clear it. The code is written to flash
         once and never reissued; re-registration is a per-vehicle visit.
  EOT

  namespace           = local.app_namespace
  metric_name         = "AuthenticationRejected"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = local.auth_failure_threshold
  comparison_operator = "GreaterThanThreshold"

  # The filter publishes 0 for non-matching events, so a quiet period is a real
  # zero, not an absence. Missing data therefore means the gateway stopped
  # logging entirely — which the task-count alarm catches, so this one should
  # not also fire.
  treat_missing_data = "notBreaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

resource "aws_cloudwatch_metric_alarm" "panic" {
  alarm_name        = "${var.name_prefix}-gateway-panic"
  alarm_description = <<-EOT
    A panic in the gateway's connection handler.

    By design a panic costs one connection rather than the node, so the platform
    will look healthy. It is still an outage in waiting: every device on the APN
    runs the same firmware, so a decoder path that panicked once will panic for
    every device that reaches it.

    DO:
      1. Pull the log event from `${var.gateway_log_group_name}`; it carries the
         panic value, session_id and remote address.
      2. Find the frame. The packet-capture ring holds the bytes that caused it;
         `jtdump decode -hex <frame>` reproduces the decode locally.
      3. Add the frame to the fuzz corpus for the parser that panicked. Every
         protocol parser has a fuzz target — a panic reaching production means
         the corpus was missing this shape, so the fix is a test case first.
      4. Do not resolve this alarm by restarting. The devices will reconnect and
         send the same frame.
  EOT

  namespace           = local.app_namespace
  metric_name         = "Panics"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = local.panic_threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

resource "aws_cloudwatch_metric_alarm" "store_events_dropped" {
  alarm_name        = "${var.name_prefix}-gateway-store-events-dropped"
  alarm_description = <<-EOT
    The gateway dropped canonical events because its POSTGRES write queue was
    full. This is the database path, not the bus path — see
    ${var.name_prefix}-gateway-bus-events-dropped for that one.

    Designed degradation, not a bug: the sink must never block the goroutine
    reading a device socket, because a device whose writes stall reconnects,
    turning a storage incident into a fleet incident. The cost is that those
    position reports and alarms are gone from the database permanently.

    DO:
      1. Check RDS first, not NATS. db-cpu-high, db-connections-high and
         db-free-storage-low on ${var.db_instance_identifier} are the usual
         companions; a saturated writer is what backs this queue up.
      2. Performance Insights, top statement. Sustained load here is normally
         the event insert path or a missing index.
      3. Note the window. Events in it are unrecoverable, so any track query
         covering it is incomplete rather than empty — which is worse, because
         nothing marks the gap.
  EOT

  namespace           = local.app_namespace
  metric_name         = "StoreEventsDropped"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = local.event_drop_threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"

  # No default_value on this filter, so quiet periods genuinely have no data.
  # That is the healthy state and must not page anyone.
  treat_missing_data = "notBreaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

# The alarm the old runbook was written for, finally attached to the metric it
# describes. It reads BusDropBursts (occurrences) rather than BusEventsDropped
# (magnitude), because the latter needs a gateway change that has not shipped —
# an alarm on a metric with no datapoints is silence dressed as coverage.
resource "aws_cloudwatch_metric_alarm" "bus_events_dropped" {
  alarm_name        = "${var.name_prefix}-gateway-bus-events-dropped"
  alarm_description = <<-EOT
    The gateway's NATS publish queue overflowed and dropped canonical events.
    Every event in that window is gone: nothing downstream of the bus — the
    persister, the alarm processor, the console's live feed — saw it, and there
    is no replay.

    DO:
      1. Check the NATS cluster first. This is what a broker outage, a slow
         broker or a partition looks like from the gateway; NatsDisconnected on
         the same dashboard confirms it.
      2. `nats server report jetstream` via ECS Exec on a bus node. A stream at
         MaxBytes or without quorum refuses publishes while still answering
         pings, so the node looks healthy from every angle but this one.
      3. Note the window and tell whoever consumes the event stream.

    READING IT: this counts drop BURSTS, not events. publisher.logDrop is rate
    limited to one line per 30s, so 2 can mean two events or two million.
    BusEventsDropped carries magnitude once the gateway emits a delta — see the
    stack's `pending_gateway_changes` output.
  EOT

  namespace           = local.app_namespace
  metric_name         = "BusDropBursts"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = local.event_drop_threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"

  # This filter DOES carry default_value = "0", so while the gateway logs at all
  # the metric has data and a quiet period is a real zero.
  treat_missing_data = "notBreaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

resource "aws_cloudwatch_metric_alarm" "archive_upload_failed" {
  alarm_name        = "${var.name_prefix}-gateway-archive-upload-failed"
  alarm_description = <<-EOT
    A raw-frame archive segment failed to upload to the capture bucket.

    The quietest serious failure here. The gateway keeps serving devices, every
    event is still written, nothing degrades — but canonical.RawRef on each of
    those events names a segment key that does not exist. The archive is what
    turns "the decoder recorded a finding" into "here are the bytes". Discovery
    otherwise happens months later, in the packet inspector, during an argument.

    DO:
      1. Read the event in `${var.gateway_log_group_name}`: it carries
         segment_key, records, segment_bytes and the underlying error.
      2. AccessDenied means the task role lost s3:PutObject or
         kms:GenerateDataKey on the capture key. A timeout means the S3 gateway
         endpoint or the NAT route; the task has no other path to S3.
      3. The segment is NOT retried and NOT held. Those frames are gone: record
         the window so the events referencing it are known to be unresolvable.
  EOT

  namespace           = local.app_namespace
  metric_name         = "ArchiveUploadFailures"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = local.archive_upload_failure_threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"

  treat_missing_data = "notBreaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

resource "aws_cloudwatch_metric_alarm" "archive_frames_dropped" {
  alarm_name        = "${var.name_prefix}-gateway-archive-frames-dropped"
  alarm_description = <<-EOT
    The gateway dropped raw frames because the ARCHIVE queue was full — before
    they reached a segment, so no upload was even attempted.

    Same consequence as a failed segment upload, different cause: canonical
    events in this window carry a RawRef into bytes that were never written. The
    platform keeps working and the gap is invisible until someone opens the
    packet inspector for an incident.

    DO:
      1. Check the archive-upload-failed alarm. Both firing means S3 is slow or
         refusing, and the queue backed up behind it — fix that first.
      2. Neither firing means the frame rate outran the archiver: a capture left
         switched on across a large slice of the fleet is the usual cause. Check
         POST /api/v1/devices/{imei}/capture toggles on the operator API.
      3. Note the window. Those frames are gone; the events referencing them
         cannot be resolved against the corpus.
  EOT

  namespace           = local.app_namespace
  metric_name         = "ArchiveFramesDropped"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = local.event_drop_threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"

  # No default_value on this filter, so quiet periods genuinely have no data.
  treat_missing_data = "notBreaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

# NatsDisconnected had a metric filter and no alarm, which is a dashboard widget
# for a condition nobody is watching at 3am. A disconnect is not by itself an
# outage — the client reconnects — but a sustained one means every command the
# console issues is being dropped and every event is queueing towards the drop
# path above.
resource "aws_cloudwatch_metric_alarm" "nats_disconnected" {
  alarm_name        = "${var.name_prefix}-gateway-nats-disconnected"
  alarm_description = <<-EOT
    Gateway tasks are losing their connection to the NATS cluster.

    While disconnected the gateway still accepts sockets and still
    authenticates, so every external health signal stays green. What stops is
    everything crossing the bus: events reach no consumer, and node-addressed
    commands (cmd.node.<id>) reach no gateway, so an operator's live-view or
    reboot request simply does nothing.

    One reconnect is normal — a broker node was replaced. A repeating count is a
    broker that will not hold a client.

    DO:
      1. Read the NATS log group for elections, route drops and JetStream errors
         at the same timestamps.
      2. `nats server report jetstream` via ECS Exec. A cluster without quorum
         answers pings and refuses publishes.
      3. If BusDropBursts is also firing, events are already being lost.
      4. Do NOT restart the gateway to reconnect it. The client reconnects on its
         own; a restart severs every device socket the task holds.
  EOT

  namespace           = local.app_namespace
  metric_name         = "NatsDisconnected"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 2
  datapoints_to_alarm = 2

  # Two periods of at least one disconnect each, rather than one. A rolling ECS
  # deployment of the bus replaces three nodes and each replacement costs the
  # fleet one reconnect; that is expected and must not page.
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"

  treat_missing_data = "notBreaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

# --- Alarms: the protocol itself ---------------------------------------------
#
# ProtocolFindings and ChecksumErrors both had filters, both were on the
# dashboard, and neither had an alarm — so the scenario they exist for (a
# firmware rollout that starts producing thousands of findings a second) reached
# nobody until someone happened to look at a graph.

# Anomaly detection rather than a fixed number, because the healthy value is not
# zero and is not knowable here. Findings are the platform's product as much as
# its telemetry: a steady background rate is the part of the protocol the vendor
# never documented, and what matters is the STEP CHANGE that means new firmware
# shipped to part of the fleet.
#
# Consequence, stated plainly: like the connection-band alarms, this needs
# roughly two weeks of history before the band means anything. It is not a
# launch-day safety net.
resource "aws_cloudwatch_metric_alarm" "protocol_finding_spike" {
  alarm_name        = "${var.name_prefix}-gateway-protocol-finding-spike"
  alarm_description = <<-EOT
    Protocol findings well above their normal rate.

    A finding is something a device did that no profile explains, recorded with
    the bytes preserved. A background rate is expected and healthy; the step
    change is the signal, and it means one of:
      - new firmware on part of the fleet emitting a shape no profile binds;
      - a profile change now rejecting traffic it used to accept;
      - one device looping on the same finding.

    DO:
      1. Open "Top protocol findings" below. It groups by key and detail and
         counts distinct devices per key. Many devices on one key is a firmware
         or profile event; one device is one broken unit.
      2. If it followed a deploy of this platform, read the profile diff before
         looking at any device.
      3. Pull the frames from the capture bucket into the parser's fuzz corpus
         before changing a profile.
      4. Do not raise the threshold to silence it. The rate IS the measurement.
  EOT

  comparison_operator = "GreaterThanUpperThreshold"
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold_metric_id = "band"

  # The filter publishes 0 for non-matching events, so absence means the gateway
  # stopped logging, which the task-count alarm owns.
  treat_missing_data = "notBreaching"

  metric_query {
    id          = "band"
    expression  = "ANOMALY_DETECTION_BAND(findings, 4)"
    label       = "ProtocolFindings (expected)"
    return_data = true
  }

  metric_query {
    id          = "findings"
    return_data = true

    metric {
      namespace   = local.app_namespace
      metric_name = "ProtocolFindings"
      stat        = "Sum"
      period      = 300
    }
  }

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

# A fixed threshold here, not a band: unlike findings in general, the healthy
# value for a checksum mismatch really is near zero, and a band would learn to
# accept a corrupt link as normal.
resource "aws_cloudwatch_metric_alarm" "checksum_errors" {
  alarm_name        = "${var.name_prefix}-gateway-checksum-errors"
  alarm_description = <<-EOT
    More than ${local.checksum_error_threshold} frames failed their checksum in five minutes.

    A mismatch means the bytes on the wire were not the bytes the device
    computed over, so the frame is untrusted: recorded as a finding and
    discarded. The device is never acknowledged and retransmits, so this also
    costs airtime on a metered APN.

    A trickle is a mobile link. A sustained rate across many devices is a
    framing bug (an escape sequence mishandled at a buffer boundary, which
    appears only under fragmentation), firmware checksumming the wrong range, or
    a middlebox rewriting bytes.

    DO:
      1. "Top protocol findings" counts distinct devices per key. Many devices
         or few is the whole diagnosis.
      2. Many: correlate with a firmware rollout, pull frames from the capture
         bucket, `jtdump decode -hex <frame>` to reproduce locally.
      3. Add any reproducing frame to the frame decoder's fuzz corpus.
  EOT

  namespace           = local.app_namespace
  metric_name         = "ChecksumErrors"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold           = local.checksum_error_threshold
  comparison_operator = "GreaterThanThreshold"

  treat_missing_data = "notBreaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

# --- Alarms: connection health ----------------------------------------------

# Anomaly detection rather than a fixed number, because the right value is the
# fleet size and this module is not told it. It also survives the fleet growing.
# Consequence, stated plainly: the band needs roughly two weeks of history
# before it is meaningful, so this alarm is not a launch-day safety net.
resource "aws_cloudwatch_metric_alarm" "connections_collapsed" {
  alarm_name        = "${var.name_prefix}-gateway-connections-collapsed"
  alarm_description = <<-EOT
    Active device connections fell below the expected band for fifteen minutes.

    This is the headline number for the control plane. CPU on this workload sits
    near zero whatever happens — tens of thousands of idle sockets carrying
    ~200 bytes per device per 10-30 s — so connection count is the only thing
    that says whether the platform is doing its job.

    DO:
      1. Compare with NewFlowCount on the dashboard. Flat new flows plus falling
         active flows is devices leaving and not returning: look at the APN and
         the carrier, not at the platform.
      2. High new flows plus falling active flows is a reconnect loop; the
         gateway is dropping sessions. Check the session reaper, gateway memory
         and file descriptors.
      3. If both are near zero, the devices cannot reach the NLB at all. The
         gateway address is effectively burned into device firmware — treat any
         change to it as a fleet-recovery event, not a config change.
  EOT

  comparison_operator = "LessThanLowerThreshold"
  evaluation_periods  = 3
  datapoints_to_alarm = 3
  threshold_metric_id = "band"

  # An NLB publishes flow metrics only while there are flows, so an absent
  # metric is not "unknown", it is zero connections. That is the outage.
  treat_missing_data = "breaching"

  metric_query {
    id          = "band"
    expression  = "ANOMALY_DETECTION_BAND(flows, 3)"
    label       = "ActiveFlowCount (expected)"
    return_data = true
  }

  metric_query {
    id          = "flows"
    return_data = true

    metric {
      namespace   = "AWS/NetworkELB"
      metric_name = "ActiveFlowCount"
      stat        = "Average"
      period      = 300
      dimensions  = { LoadBalancer = var.gateway_nlb_arn_suffix }
    }
  }

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

# The failure signature that matters most on this platform. A reconnect storm is
# self-amplifying: every device that reconnects re-authenticates, which hits the
# credential store, which slows the gateway, which drops more sessions.
resource "aws_cloudwatch_metric_alarm" "reconnect_storm" {
  alarm_name        = "${var.name_prefix}-gateway-reconnect-storm"
  alarm_description = <<-EOT
    New connections per minute far above the normal rate.

    JT/T 808 is a long-lived connection protocol: a healthy device dials in once
    and holds the socket for days, so new flows should be a trickle. A spike
    means the fleet is reconnecting in unison, and it feeds itself — every
    reconnect replays an authentication against the credential store.

    DO:
      1. Do not restart the gateway. A restart is what a storm is made of; it
         drops every remaining session into the same stampede.
      2. Find the trigger: an ECS deployment, an NLB target deregistration, an
         APN event, or the session reaper timing out sessions it should not.
      3. Watch RDS connections and CPU. The credential store is what actually
         falls over in a storm; if it is saturated, scale it before touching the
         gateway.
      4. Scale gateway tasks out on connection count, never on CPU — CPU will be
         near zero throughout.
  EOT

  comparison_operator = "GreaterThanUpperThreshold"
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold_metric_id = "band"

  # No flows at all is not a storm.
  treat_missing_data = "notBreaching"

  metric_query {
    id          = "band"
    expression  = "ANOMALY_DETECTION_BAND(newflows, 4)"
    label       = "NewFlowCount (expected)"
    return_data = true
  }

  metric_query {
    id          = "newflows"
    return_data = true

    metric {
      namespace   = "AWS/NetworkELB"
      metric_name = "NewFlowCount"
      stat        = "Sum"
      period      = 60
      dimensions  = { LoadBalancer = var.gateway_nlb_arn_suffix }
    }
  }

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

resource "aws_cloudwatch_metric_alarm" "tcp_target_resets" {
  alarm_name        = "${var.name_prefix}-gateway-tcp-target-resets"
  alarm_description = <<-EOT
    The gateway tasks are sending TCP resets to devices.

    A reset from the target is the gateway refusing or abandoning a connection —
    the accept path hitting MaxConnections, a task shutting down, or a handler
    closing a socket it could not serve. Devices respond by reconnecting, so
    this is usually the leading edge of a reconnect storm.

    DO:
      1. Check gateway task memory and running task count. A task at its
         connection ceiling resets rather than queues.
      2. During a deployment this is expected and should clear when it finishes.
         If it does not, the new tasks are not accepting.
      3. Otherwise it is almost certainly MaxConnections. transport.Stats.Rejected
         counts exactly that and is exported NOWHERE — not in the "gateway stats"
         line, not in /api/v1/stats, and the reject path closes the socket
         silently. Infer it instead: ActiveConnections flat at a round number
         while NewFlowCount stays high is a task at its ceiling. See the stack's
         `pending_gateway_changes` output.
  EOT

  namespace           = "AWS/NetworkELB"
  metric_name         = "TCP_Target_Reset_Count"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold           = local.tcp_target_reset_threshold
  comparison_operator = "GreaterThanThreshold"
  dimensions          = { LoadBalancer = var.gateway_nlb_arn_suffix }

  # No resets reported means no resets happened.
  treat_missing_data = "notBreaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

resource "aws_cloudwatch_metric_alarm" "gateway_unhealthy_hosts" {
  count = local.have_gateway_tg ? 1 : 0

  alarm_name        = "${var.name_prefix}-gateway-unhealthy-hosts"
  alarm_description = <<-EOT
    At least one gateway target is failing its health check.

    Every unhealthy target is a share of the fleet whose sockets were dropped
    and which is now reconnecting onto the remaining targets.

    DO:
      1. Identify the task and read its log stream. A task that is up but
         failing health checks is usually blocked on the database or the bus.
      2. Confirm the remaining targets can carry the load; connections per task
         is the ceiling, not CPU.
      3. Let ECS replace it rather than forcing a deployment — replacing all
         targets at once moves the whole fleet at once.
  EOT

  namespace           = "AWS/NetworkELB"
  metric_name         = "UnHealthyHostCount"
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 3
  datapoints_to_alarm = 2
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"

  dimensions = {
    LoadBalancer = var.gateway_nlb_arn_suffix
    TargetGroup  = var.gateway_target_group_arn_suffix
  }

  # A target group that reports no health data at all has no registered targets,
  # which is a total control-plane outage rather than a quiet period.
  treat_missing_data = "breaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

resource "aws_cloudwatch_metric_alarm" "media_unhealthy_hosts" {
  count = local.have_media_tg ? 1 : 0

  alarm_name        = "${var.name_prefix}-media-unhealthy-hosts"
  alarm_description = <<-EOT
    At least one media ingest target is failing its health check.

    The gateway names the media address in the 0x9101 it sends the device, so a
    device dialling a dead ingest target has no fallback: the live view request
    simply never produces a stream.

    DO:
      1. Read the failing task's log stream; media tasks fail on egress
         saturation far more often than on errors.
      2. Check concurrent viewers against media task count. This plane scales on
         viewers and bandwidth, not on connections.
      3. Until it clears, expect operator live-view requests to time out rather
         than fail visibly.
  EOT

  namespace           = "AWS/NetworkELB"
  metric_name         = "UnHealthyHostCount"
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 3
  datapoints_to_alarm = 2
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"

  dimensions = {
    LoadBalancer = var.media_nlb_arn_suffix
    TargetGroup  = var.media_ingest_target_group_arn_suffix
  }

  treat_missing_data = "breaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

# --- Alarms: capacity --------------------------------------------------------

resource "aws_cloudwatch_metric_alarm" "gateway_tasks_low" {
  alarm_name        = "${var.name_prefix}-gateway-running-tasks-low"
  alarm_description = <<-EOT
    Fewer than two gateway tasks are running.

    One task is a single point of failure for every device socket on the
    platform, and zero is a total outage that no other alarm here reports
    directly — with no tasks there are no logs, so the log-based alarms go quiet
    rather than firing.

    DO:
      1. Check the ECS service events for the gateway service: capacity errors,
         image pull failures, or a deployment circuit breaker rollback.
      2. If tasks are cycling, read the last stopped task's reason. A gateway
         that cannot reach the database exits rather than serving devices it
         cannot authenticate.

    NOTE: this alarm reads ECS/ContainerInsights, so it needs Container Insights
    enabled on the cluster. If it sits in INSUFFICIENT_DATA, that is what is
    missing — it is set to ignore missing data precisely so the gap is visible
    rather than paging.
  EOT

  namespace           = "ECS/ContainerInsights"
  metric_name         = "RunningTaskCount"
  statistic           = "Minimum"
  period              = 300
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold           = 2
  comparison_operator = "LessThanThreshold"

  dimensions = {
    ClusterName = var.cluster_name
    ServiceName = var.gateway_service_name
  }

  # Deliberately "missing", not "breaching": this metric only exists when
  # Container Insights is enabled on the cluster, which another module owns.
  # Treating its absence as a breach would page on a configuration gap forever;
  # leaving the alarm in INSUFFICIENT_DATA makes that gap visible on the
  # dashboard instead.
  treat_missing_data = "missing"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

resource "aws_cloudwatch_metric_alarm" "media_tasks_low" {
  alarm_name        = "${var.name_prefix}-media-running-tasks-low"
  alarm_description = <<-EOT
    Fewer than one media task is running, so no live stream can be served.

    DO: check the media service's ECS events and last stopped task reason. Until
    it recovers, operator live-view requests will time out — the 0x9101 names an
    address nothing is listening on.

    Needs Container Insights on the cluster; INSUFFICIENT_DATA means it is off.
  EOT

  namespace           = "ECS/ContainerInsights"
  metric_name         = "RunningTaskCount"
  statistic           = "Minimum"
  period              = 300
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold           = 1
  comparison_operator = "LessThanThreshold"

  dimensions = {
    ClusterName = var.cluster_name
    ServiceName = var.media_service_name
  }

  treat_missing_data = "missing"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

# --- Alarms: the credential store -------------------------------------------

resource "aws_cloudwatch_metric_alarm" "db_connections_high" {
  alarm_name        = "${var.name_prefix}-db-connections-high"
  alarm_description = <<-EOT
    RDS connection count above ${local.db_connection_threshold}.

    THE THRESHOLD IS DERIVED, NOT PICKED: ${var.gateway_max_count} tasks at max
    scale-out x ${var.gateway_db_pool_max_conns} pool connections =
    ${local.gateway_db_pool_ceiling}, plus ${local.db_other_consumers} for
    migrations, the console and operators. So a breach is not "the fleet is
    busy" — the fleet at its ceiling cannot reach this number. It means a
    consumer nobody accounted for, or a pool not returning connections.

    DO:
      1. If the reconnect-storm alarm is firing, fix that first; this is a
         symptom of it.
      2. `SELECT usename, application_name, state, count(*) FROM
         pg_stat_activity GROUP BY 1,2,3 ORDER BY 4 DESC`. Anything that is not
         the gateway pool is the answer; idle with an old state_change is a leak.
      3. Scale the instance class, not gateway tasks out — more tasks is more
         pool, the wrong direction under this alarm.
      4. gateway_db_pool_max_conns here must be updated BY HAND when
         store.Config.MaxConns changes in the binary.
  EOT

  namespace           = "AWS/RDS"
  metric_name         = "DatabaseConnections"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold           = local.db_connection_threshold
  comparison_operator = "GreaterThanThreshold"
  dimensions          = { DBInstanceIdentifier = var.db_instance_identifier }

  # RDS publishes this continuously while the instance exists; absence means the
  # instance is gone, which the free-storage alarm reports as breaching. One
  # page for that is enough.
  treat_missing_data = "notBreaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

resource "aws_cloudwatch_metric_alarm" "db_cpu_high" {
  alarm_name        = "${var.name_prefix}-db-cpu-high"
  alarm_description = <<-EOT
    RDS CPU above ${local.db_cpu_threshold}% for ten minutes.

    Unlike the gateway, the database is a workload where CPU means something:
    it does the position-report inserts and every credential lookup.

    DO:
      1. Check Performance Insights for the top statement. Sustained CPU here is
         usually the event insert path or a missing index on a track query.
      2. Confirm the event queue is not backing up — StoreEventsDropped on the
         dashboard tells you whether the gateway has started shedding writes.
      3. Scale up rather than out; this instance is the single writer.
  EOT

  namespace           = "AWS/RDS"
  metric_name         = "CPUUtilization"
  statistic           = "Average"
  period              = 300
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold           = local.db_cpu_threshold
  comparison_operator = "GreaterThanThreshold"
  dimensions          = { DBInstanceIdentifier = var.db_instance_identifier }

  treat_missing_data = "notBreaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

resource "aws_cloudwatch_metric_alarm" "db_free_storage_low" {
  alarm_name        = "${var.name_prefix}-db-free-storage-low"
  alarm_description = <<-EOT
    Less than 20 GiB free on the platform database.

    This instance holds the device credential store. A JT/T 808 device registers
    exactly once in its life and replays the stored code forever, so a full disk
    that corrupts or blocks writes to that table is the one failure with no
    remote recovery — re-registering means visiting vehicles.

    DO:
      1. Extend storage now. Do not wait to find out what is consuming it.
      2. Then find it: position reports and the audit log grow without bound
         unless retention is enforced.
      3. Verify a recent snapshot exists before any maintenance.
  EOT

  namespace           = "AWS/RDS"
  metric_name         = "FreeStorageSpace"
  statistic           = "Minimum"
  period              = 300
  evaluation_periods  = 1
  threshold           = local.db_free_storage_threshold
  comparison_operator = "LessThanThreshold"
  dimensions          = { DBInstanceIdentifier = var.db_instance_identifier }

  # RDS reports free storage every minute while the instance is alive. If it
  # stops, the instance is not answering, and that is the alarm you want to be
  # the loudest.
  treat_missing_data = "breaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

resource "aws_cloudwatch_metric_alarm" "db_replica_lag" {
  alarm_name        = "${var.name_prefix}-db-replica-lag"
  alarm_description = <<-EOT
    Read replica more than ${local.db_replica_lag_threshold}s behind the writer.

    The console and any reporting query read the replica. Lag means an operator
    is looking at a vehicle's position as it was a minute ago and has no
    indication of it — which for a fleet-safety product is worse than an error.

    DO:
      1. Check writer CPU and IO. Lag is normally the writer outrunning the
         replica's apply, not a replica fault.
      2. Check for a long-running query on the replica blocking apply.
      3. While it lasts, treat replica-sourced positions as stale and use the
         gateway's live session state for anything operational.
  EOT

  namespace           = "AWS/RDS"
  metric_name         = "ReplicaLag"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold           = local.db_replica_lag_threshold
  comparison_operator = "GreaterThanThreshold"
  dimensions          = { DBInstanceIdentifier = var.db_instance_identifier }

  # A primary publishes no ReplicaLag at all. If the data module has not created
  # a replica yet, this alarm must stay quiet rather than page about a metric
  # that will never exist.
  treat_missing_data = "notBreaching"

  alarm_actions = [aws_sns_topic.alarms.arn]
  ok_actions    = [aws_sns_topic.alarms.arn]

  tags = local.tags
}

# --- Dashboard ---------------------------------------------------------------

locals {
  # Widgets are assembled as a list so the target-group ones can be dropped when
  # their suffixes are not supplied, without renumbering everything below them.
  header_widget = [{
    type   = "text"
    x      = 0
    y      = 0
    width  = 24
    height = 3
    properties = {
      markdown = <<-EOT
        # ${var.name_prefix} — platform health

        **Read the top row first.** Active flows is how many dashcams are
        connected; new flows per minute is the reconnect-storm signature. CPU is
        deliberately not on this dashboard's first screen: this workload is tens
        of thousands of idle sockets carrying ~200 bytes per device per 10-30 s,
        so CPU near zero is normal and tells you nothing. Memory and connection
        count are the real ceilings.
      EOT
    }
  }]

  connection_widgets = [
    {
      type   = "metric"
      x      = 0
      y      = 3
      width  = 12
      height = 7
      properties = {
        title  = "Connected devices — gateway NLB active flows"
        region = var.region
        view   = "timeSeries"
        period = 60
        stat   = "Average"
        metrics = [
          ["AWS/NetworkELB", "ActiveFlowCount", "LoadBalancer", var.gateway_nlb_arn_suffix, { label = "active flows (avg)" }],
          ["...", { stat = "Maximum", label = "active flows (max)" }],
        ]
        yAxis = { left = { min = 0, label = "connections", showUnits = false } }
      }
    },
    {
      type   = "metric"
      x      = 12
      y      = 3
      width  = 12
      height = 7
      properties = {
        title  = "New flows per minute — reconnect storm signature"
        region = var.region
        view   = "timeSeries"
        period = 60
        stat   = "Sum"
        metrics = [
          ["AWS/NetworkELB", "NewFlowCount", "LoadBalancer", var.gateway_nlb_arn_suffix, { label = "gateway" }],
          ["AWS/NetworkELB", "NewFlowCount", "LoadBalancer", var.media_nlb_arn_suffix, { label = "media ingest" }],
        ]
        yAxis = { left = { min = 0, label = "new flows/min", showUnits = false } }
      }
    },
  ]

  reset_and_task_widgets = [
    {
      type   = "metric"
      x      = 0
      y      = 10
      width  = 8
      height = 6
      properties = {
        title  = "TCP resets"
        region = var.region
        view   = "timeSeries"
        period = 60
        stat   = "Sum"
        metrics = [
          ["AWS/NetworkELB", "TCP_Target_Reset_Count", "LoadBalancer", var.gateway_nlb_arn_suffix, { label = "from gateway tasks" }],
          ["AWS/NetworkELB", "TCP_ELB_Reset_Count", "LoadBalancer", var.gateway_nlb_arn_suffix, { label = "from the load balancer" }],
          ["AWS/NetworkELB", "TCP_Client_Reset_Count", "LoadBalancer", var.gateway_nlb_arn_suffix, { label = "from devices" }],
        ]
        yAxis = { left = { min = 0, showUnits = false } }
      }
    },
    {
      type   = "metric"
      x      = 8
      y      = 10
      width  = 8
      height = 6
      properties = {
        title  = "Running tasks (needs Container Insights)"
        region = var.region
        view   = "timeSeries"
        period = 60
        stat   = "Minimum"
        metrics = [
          ["ECS/ContainerInsights", "RunningTaskCount", "ClusterName", var.cluster_name, "ServiceName", var.gateway_service_name, { label = "gateway" }],
          ["ECS/ContainerInsights", "RunningTaskCount", "ClusterName", var.cluster_name, "ServiceName", var.media_service_name, { label = "media" }],
        ]
        yAxis = { left = { min = 0, showUnits = false } }
      }
    },
    {
      type   = "metric"
      x      = 16
      y      = 10
      width  = 8
      height = 6
      properties = {
        title  = "Task memory — the real ceiling (CPU shown for contrast)"
        region = var.region
        view   = "timeSeries"
        period = 300
        stat   = "Average"
        metrics = [
          ["AWS/ECS", "MemoryUtilization", "ClusterName", var.cluster_name, "ServiceName", var.gateway_service_name, { label = "gateway memory %" }],
          ["AWS/ECS", "MemoryUtilization", "ClusterName", var.cluster_name, "ServiceName", var.media_service_name, { label = "media memory %" }],
          ["AWS/ECS", "CPUUtilization", "ClusterName", var.cluster_name, "ServiceName", var.gateway_service_name, { label = "gateway CPU %", yAxis = "right" }],
        ]
        yAxis = {
          left  = { min = 0, max = 100, label = "memory %", showUnits = false }
          right = { min = 0, max = 100, label = "CPU %", showUnits = false }
        }
      }
    },
  ]

  # Built with concat over two guards rather than a ternary: the two branches
  # are different widget shapes, and a conditional would have to unify them.
  health_widgets = concat(
    (local.have_gateway_tg || local.have_media_tg) ? [{
      type   = "metric"
      x      = 0
      y      = 16
      width  = 12
      height = 6
      properties = {
        title  = "Target health"
        region = var.region
        view   = "timeSeries"
        period = 60
        stat   = "Maximum"
        metrics = concat(
          local.have_gateway_tg ? [
            ["AWS/NetworkELB", "UnHealthyHostCount", "LoadBalancer", var.gateway_nlb_arn_suffix, "TargetGroup", var.gateway_target_group_arn_suffix, { label = "gateway unhealthy", color = "#d62728" }],
            ["AWS/NetworkELB", "HealthyHostCount", "LoadBalancer", var.gateway_nlb_arn_suffix, "TargetGroup", var.gateway_target_group_arn_suffix, { label = "gateway healthy" }],
          ] : [],
          local.have_media_tg ? [
            ["AWS/NetworkELB", "UnHealthyHostCount", "LoadBalancer", var.media_nlb_arn_suffix, "TargetGroup", var.media_ingest_target_group_arn_suffix, { label = "media unhealthy", color = "#ff7f0e" }],
            ["AWS/NetworkELB", "HealthyHostCount", "LoadBalancer", var.media_nlb_arn_suffix, "TargetGroup", var.media_ingest_target_group_arn_suffix, { label = "media healthy" }],
          ] : [],
        )
        yAxis = { left = { min = 0, showUnits = false } }
      }
    }] : [],

    (!local.have_gateway_tg && !local.have_media_tg) ? [{
      type   = "text"
      x      = 0
      y      = 16
      width  = 12
      height = 6
      properties = {
        markdown = <<-EOT
          ### Target health unavailable

          `gateway_target_group_arn_suffix` and `media_ingest_target_group_arn_suffix`
          were not supplied, so `UnHealthyHostCount` — which is dimensioned on the
          target group, not only the load balancer — cannot be plotted and its
          alarms were not created. Wire those two outputs from the ingress module
          at the root to get them.
        EOT
      }
    }] : [],
  )

  app_signal_widgets = [
    {
      type   = "metric"
      x      = 12
      y      = 16
      width  = 12
      height = 6
      properties = {
        title  = "Gateway signals from its own logs (5 min sums)"
        region = var.region
        view   = "timeSeries"
        period = 300
        stat   = "Sum"
        metrics = [
          [local.app_namespace, "AuthenticationRejected", { label = "auth rejected" }],
          [local.app_namespace, "Panics", { label = "panics", color = "#d62728" }],
          [local.app_namespace, "ChecksumErrors", { label = "checksum errors" }],
          [local.app_namespace, "ProtocolFindings", { label = "protocol findings" }],
          [local.app_namespace, "NatsDisconnected", { label = "nats disconnects" }],
        ]
        yAxis = { left = { min = 0, showUnits = false } }
      }
    },
    # Data loss on its own widget rather than mixed in with the line above.
    # These four series are the only ones here that mean "telemetry is gone and
    # is not coming back"; everything else is a rate to interpret.
    {
      type   = "metric"
      x      = 0
      y      = 41
      width  = 12
      height = 6
      properties = {
        title  = "Data loss — events and frames that no longer exist"
        region = var.region
        view   = "timeSeries"
        period = 300
        stat   = "Sum"
        metrics = [
          [local.app_namespace, "StoreEventsDropped", { label = "events dropped (Postgres queue)", color = "#d62728" }],
          [local.app_namespace, "BusEventsDropped", { label = "events dropped (NATS queue)", color = "#ff7f0e" }],
          # Bursts, not events: publisher.logDrop is rate-limited to one line per
          # 30s, so this is "how many times it happened", plotted on its own axis
          # so it is never read as a magnitude next to the series above.
          [local.app_namespace, "BusDropBursts", { label = "bus drop bursts (occurrences)", yAxis = "right" }],
          [local.app_namespace, "ArchiveFramesDropped", { label = "frames dropped (archive queue)", color = "#8c564b" }],
          [local.app_namespace, "ArchiveUploadFailures", { label = "archive segments lost", yAxis = "right", color = "#9467bd" }],
        ]
        yAxis = {
          left  = { min = 0, label = "events lost", showUnits = false }
          right = { min = 0, label = "occurrences", showUnits = false }
        }
      }
    },
    {
      type   = "metric"
      x      = 0
      y      = 22
      width  = 12
      height = 6
      properties = {
        title  = "Gateway self-reported, per task (avg across tasks)"
        region = var.region
        view   = "timeSeries"
        period = 300
        stat   = "Average"
        metrics = [
          [local.app_namespace, "ActiveConnections", { label = "sockets held" }],
          [local.app_namespace, "BoundDevices", { label = "authenticated devices" }],
        ]
        yAxis = { left = { min = 0, showUnits = false } }
      }
    },
    {
      type   = "metric"
      x      = 12
      y      = 22
      width  = 12
      height = 6
      properties = {
        title  = "Media plane throughput"
        region = var.region
        view   = "timeSeries"
        period = 60
        stat   = "Sum"
        metrics = [
          ["AWS/NetworkELB", "ProcessedBytes", "LoadBalancer", var.media_nlb_arn_suffix, { label = "media bytes/min" }],
          ["AWS/NetworkELB", "ActiveFlowCount", "LoadBalancer", var.media_nlb_arn_suffix, { label = "media active flows", stat = "Average", yAxis = "right" }],
        ]
        yAxis = {
          left  = { min = 0, label = "bytes/min" }
          right = { min = 0, label = "flows", showUnits = false }
        }
      }
    },
  ]

  db_widgets = [
    {
      type   = "metric"
      x      = 0
      y      = 28
      width  = 6
      height = 6
      properties = {
        title   = "RDS connections"
        region  = var.region
        view    = "timeSeries"
        period  = 60
        stat    = "Maximum"
        metrics = [["AWS/RDS", "DatabaseConnections", "DBInstanceIdentifier", var.db_instance_identifier]]
        yAxis   = { left = { min = 0, showUnits = false } }
        annotations = {
          horizontal = [{ label = "alarm", value = local.db_connection_threshold }]
        }
      }
    },
    {
      type   = "metric"
      x      = 6
      y      = 28
      width  = 6
      height = 6
      properties = {
        title   = "RDS CPU"
        region  = var.region
        view    = "timeSeries"
        period  = 300
        stat    = "Average"
        metrics = [["AWS/RDS", "CPUUtilization", "DBInstanceIdentifier", var.db_instance_identifier]]
        yAxis   = { left = { min = 0, max = 100, showUnits = false } }
        annotations = {
          horizontal = [{ label = "alarm", value = local.db_cpu_threshold }]
        }
      }
    },
    {
      type   = "metric"
      x      = 12
      y      = 28
      width  = 6
      height = 6
      properties = {
        title   = "RDS free storage — the credential store lives here"
        region  = var.region
        view    = "timeSeries"
        period  = 300
        stat    = "Minimum"
        metrics = [["AWS/RDS", "FreeStorageSpace", "DBInstanceIdentifier", var.db_instance_identifier]]
        yAxis   = { left = { min = 0 } }
        annotations = {
          horizontal = [{ label = "alarm", value = local.db_free_storage_threshold }]
        }
      }
    },
    {
      type   = "metric"
      x      = 18
      y      = 28
      width  = 6
      height = 6
      properties = {
        title   = "RDS replica lag (empty if there is no replica)"
        region  = var.region
        view    = "timeSeries"
        period  = 300
        stat    = "Maximum"
        metrics = [["AWS/RDS", "ReplicaLag", "DBInstanceIdentifier", var.db_instance_identifier]]
        yAxis   = { left = { min = 0, label = "seconds", showUnits = false } }
        annotations = {
          horizontal = [{ label = "alarm", value = local.db_replica_lag_threshold }]
        }
      }
    },
  ]

  # Findings are the platform's product as much as its telemetry: the aggregate
  # is the list of protocol bindings the vendor never supplied. A step change in
  # the top keys means new firmware shipped.
  insight_widgets = [
    {
      type   = "log"
      x      = 0
      y      = 34
      width  = 12
      height = 7
      properties = {
        title  = "Top protocol findings — what the vendor never documented"
        region = var.region
        view   = "table"
        query  = "SOURCE '${var.gateway_log_group_name}' | filter msg = 'protocol finding'\n| stats count(*) as findings, count_distinct(device_id) as devices by key, detail\n| sort findings desc\n| limit 25"
      }
    },
    {
      type   = "log"
      x      = 12
      y      = 34
      width  = 12
      height = 7
      properties = {
        title  = "Recent panics and authentication rejections"
        region = var.region
        view   = "table"
        query  = "SOURCE '${var.gateway_log_group_name}' | filter msg in ['panic in connection handler', 'authentication rejected']\n| fields @timestamp, msg, session_id, terminal_id, panic\n| sort @timestamp desc\n| limit 50"
      }
    },
  ]
}

resource "aws_cloudwatch_dashboard" "platform" {
  dashboard_name = "${var.name_prefix}-platform"

  dashboard_body = jsonencode({
    widgets = concat(
      local.header_widget,
      local.connection_widgets,
      local.reset_and_task_widgets,
      local.health_widgets,
      local.app_signal_widgets,
      local.db_widgets,
      local.insight_widgets,
    )
  })
}
