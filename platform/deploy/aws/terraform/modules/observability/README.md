# modules/observability — dashboard, log metrics and alarms

What an operator looks at, and what wakes one up.

## The premise

**CPU is not on the first screen of this dashboard, on purpose.**

The control plane holds tens of thousands of persistent TCP sockets carrying
about 200 bytes per device every 10–30 seconds. A gateway serving 100k devices
moves roughly 2 MB/s in total. CPU sits near zero whether the platform is
perfectly healthy or has just dropped every session, so a CPU graph is not a
weak signal here — it is an actively misleading one, and an autoscaling policy
built on it would never trigger until the process fell over on file descriptors.

So the headline is **`ActiveFlowCount` on the gateway NLB**: how many dashcams
are connected. The second number is **`NewFlowCount`**: a long-lived-connection
protocol should show a trickle of new flows, and a spike is a reconnect storm,
which is the failure mode that matters most on this platform because it feeds
itself — every reconnect replays an authentication against the credential store,
which slows the gateway, which drops more sessions.

Memory *is* meaningful (per-connection buffers are a real ceiling), so it is
plotted with CPU on the opposite axis for contrast.

## Inputs

| name | type | default | notes |
|---|---|---|---|
| `name_prefix` | string | — | |
| `region` | string | — | the region the widgets query |
| `cluster_name` | string | — | ECS `ClusterName` dimension |
| `gateway_service_name` | string | — | |
| `media_service_name` | string | — | |
| `gateway_log_group_name` | string | — | every metric filter reads it |
| `db_instance_identifier` | string | — | |
| `gateway_nlb_arn_suffix` | string | — | `aws_lb.arn_suffix`, not the ARN |
| `media_nlb_arn_suffix` | string | — | |
| `gateway_target_group_arn_suffix` | string | `""` | optional; enables health widgets and alarm |
| `media_ingest_target_group_arn_suffix` | string | `""` | optional |
| `alarm_email` | string | `""` | subscribed only when non-empty |
| `tags` | map(string) | `{}` | |

`arn_suffix` and not the ARN because `AWS/NetworkELB` metrics are dimensioned on
the suffix (`net/name/id`). A full ARN there produces a dashboard whose widgets
are silently empty, so both are validated to start with `net/`.

`UnHealthyHostCount` is dimensioned on `LoadBalancer` **and** `TargetGroup`,
which is why the two target-group suffixes exist. They default to `""` so the
module stays callable before the ingress module exposes them; when empty, those
widgets and alarms are skipped and the dashboard says so in place of the widget
rather than showing an empty graph.

## Outputs

| name | notes |
|---|---|
| `dashboard_name` | |
| `alarm_topic_arn` | subscribe PagerDuty / Chatbot to this at the root |
| `dashboard_url`, `app_metric_namespace`, `alarm_names` | additive |

## Metric filters — the platform's own signals

AWS can tell you a socket opened. Only the gateway can tell you the frame on it
failed its checksum. These read the gateway's structured JSON log and publish
into `<name_prefix>/gateway`.

| metric | matches | why it matters |
|---|---|---|
| `AuthenticationRejected` | `msg = "authentication rejected"` | a device registers once in its life and replays the stored code forever, so devices do not spontaneously start failing |
| `Panics` | `msg = "panic in connection handler"` | a decoder panic costs one connection by design, so nothing else reports it |
| `ProtocolFindings` | `msg = "protocol finding"` | the aggregate is the list of protocol bindings the vendor never supplied |
| `ChecksumErrors` | finding whose `detail` contains `checksum` | link-layer corruption, or a header dialect the profile does not describe |
| `StoreEventsDropped` | `msg = "events dropped, queue full"`, value `$.dropped_since_last` | events lost at the **Postgres** sink — a saturated writer |
| `BusDropBursts` | `msg = "bus queue full, dropping"` | events lost at the **NATS** publisher. Counts 30-second bursts, not events; see below |
| `BusEventsDropped` | same message, value `$.dropped_since_last` | the magnitude of those bursts — **publishes nothing yet**, see below |
| `ArchiveFramesDropped` | `msg = "frames dropped, archive queue full"`, value `$.dropped_since_last` | frames shed before a segment was built |
| `ArchiveUploadFailures` | `msg = "archive segment upload failed"` | segments that never reached S3 — every `RawRef` into them dangles |
| `NatsDisconnected` | `msg = "nats disconnected"` | the cause of `BusDropBursts`, usually |
| `ActiveConnections`, `BoundDevices` | `msg = "gateway stats"` | gauges the gateway reports about itself |

### The three drop paths, and why they used to look like one

There are three independent queues between a device frame and durable storage.
They fail for unrelated reasons, they log different messages, and they send an
operator to different systems:

| queue | message | source | means |
|---|---|---|---|
| Postgres event sink | `events dropped, queue full` | `store/eventsink.go:331` | the database is not keeping up |
| NATS publisher | `bus queue full, dropping` | `bus/publisher.go:377` | the broker is not keeping up |
| Archive ingest | `frames dropped, archive queue full` | `archive/archive.go:545` | S3 is not keeping up, or capture is on across too much of the fleet |

This module previously had **one** filter, on the Postgres message, under an
alarm named `events-dropped` whose runbook opened with *"Check the NATS cluster
first — this is what a broker outage looks like from the gateway."* It was
correct about neither: the bus path matched no filter at all, and the archive
path matched none either. A broker outage produced silence, and a slow database
produced a page pointing at the broker.

**`BusDropBursts` counts occurrences, not events.** `Publisher.logDrop`
rate-limits to one line per `DropLogInterval` (30 s), and the line carries only
`dropped_total` — a running counter that resets on task replacement and cannot
feed a `Sum`. So a value of 2 over five minutes may mean two events or two
million. The alarm hangs off this metric anyway, because it is the only bus-drop
signal that works against the code as it stands, and one burst is already an
incident. `BusEventsDropped` is wired for the corrected form and publishes
nothing until the gateway emits a delta — see the `pending_gateway_changes`
output, which lists this and the other signals this module is ready for and the
binary does not yet produce.

**All of these assume `-log-format=json`.** With text logs they match nothing and
their alarms sit silent forever, which is the worst failure an alarm can have.
If you change the log format, these break quietly.

Two non-obvious choices:

- **Counting filters set `default_value = "0"`.** A period where nothing matched
  still publishes a datapoint. That is what makes `notBreaching` an honest
  setting on their alarms: while the gateway logs at all, the metric has data,
  so "no data" really does mean the gateway stopped.
- **Gauge filters do not.** Publishing a zero for every non-matching log event
  would drag the average to nothing. Read `ActiveConnections` as a **per-task
  average**, not a fleet total — every gateway task emits its own stats line, so
  summing across them double counts. The NLB flow count is the fleet number.
- **`ChecksumErrors` matches on `detail`**, which is the frame decoder's error
  string, because the finding kind is not logged as its own field. This is the
  one brittle filter in the module. If the gateway ever logs the finding kind,
  narrow it to that field.

## Alarms

Every alarm has an `alarm_description` written as instructions, not as a
restatement of its own threshold. An alarm nobody knows how to action is noise,
and the descriptions are the only thing an operator sees at 3am.

| alarm | `treat_missing_data` | why that setting |
|---|---|---|
| auth failure spike | `notBreaching` | filter publishes zeroes, so quiet is a real zero |
| panic | `notBreaching` | same |
| store events dropped | `notBreaching` | no `default_value` on this filter, so absence is the healthy state |
| bus events dropped | `notBreaching` | filter publishes zeroes, so quiet is a real zero |
| archive frames dropped | `notBreaching` | no `default_value`, absence is healthy |
| archive upload failed | `notBreaching` | filter publishes zeroes |
| nats disconnected | `notBreaching` | filter publishes zeroes. Two periods required, so a rolling bus deployment does not page |
| protocol finding spike | `notBreaching` | anomaly band; absence means the gateway stopped logging, which the task-count alarm owns |
| checksum errors | `notBreaching` | filter publishes zeroes |
| connections collapsed | **`breaching`** | an NLB publishes flow metrics only while flows exist. Absence is not "unknown", it is zero devices connected — the outage itself |
| reconnect storm | `notBreaching` | no flows is not a storm |
| TCP target resets | `notBreaching` | no resets reported means none happened |
| unhealthy hosts | **`breaching`** | a target group reporting no health data has no registered targets |
| running tasks low | **`missing`** | see below |
| RDS connections, CPU | `notBreaching` | absence means the instance is gone, which the storage alarm already pages for; one page is enough |
| RDS free storage | **`breaching`** | RDS reports this every minute while alive. If it stops, the instance is not answering — the loudest alarm here |
| RDS replica lag | `notBreaching` | a primary publishes no `ReplicaLag` at all. Anything else pages forever if the data module has not created a replica |

`RunningTaskCount` lives in `ECS/ContainerInsights`, which requires Container
Insights to be enabled on the cluster — owned by another module. `missing` is
chosen deliberately over `breaching` so that a configuration gap leaves the
alarm visibly in `INSUFFICIENT_DATA` instead of paging forever, and over
`notBreaching` so it does not quietly claim health it cannot observe.

### Anomaly detection on the two connection alarms

"Connections collapsed" and "reconnect storm" use
`ANOMALY_DETECTION_BAND` rather than a fixed number, because the correct
threshold *is the fleet size* and this module is not told it — and because the
fleet grows, which would leave a hardcoded number stale and unnoticed.

The consequence, stated plainly: **an anomaly band needs roughly two weeks of
history before it means anything.** These two are not a launch-day safety net.
For the first weeks, watch the dashboard, and if you need coverage sooner,
replace them with static thresholds derived from the actual device count.

### Thresholds

Static thresholds live in `locals` in `main.tf` rather than as variables. They
are tuned once against a real fleet and then left alone; exposing them invites
retuning from the root by someone who has not seen the baseline. Change them
there, with the reasoning, when the fleet size changes.

## SNS

`alarm_email` is subscribed with `count` only when non-empty, so the topic exists
either way and the root can wire PagerDuty or Chatbot instead. **An email
subscription must be confirmed by clicking a link** — this resource reaching
"created" does not mean anyone is receiving anything. Check the subscription
status after the first apply.

**Empty is not silently accepted.** With `alarm_email = ""` a successful apply
creates every alarm in this module and publishes them all into a topic with no
destination — twenty alarms, nobody paged, and a clean green apply. Two things
make that impossible to miss:

- the **`alarm_delivery` check** asserts on every plan and apply that either
  `alarm_email` is set or `alarm_delivery_acknowledged = true`, and fails with
  `NOBODY IS PAGED` otherwise. A check rather than a variable validation,
  because requiring the address would block bring-up and because a real
  deployment may legitimately subscribe PagerDuty to the topic ARN at the root,
  which this module cannot see;
- the **`alarm_delivery` output** states the delivery status in words on every
  apply, including the reminder that an email subscription still has to be
  confirmed from the inbox before it delivers anything.

`alarm_delivery_acknowledged` changes no infrastructure. It exists so that
"nobody is paged" and "somebody is paged, just not by email" stop looking like
the same clean apply.

The topic is deliberately **not** encrypted with the AWS-managed SNS key.
CloudWatch alarms cannot publish to a topic encrypted that way, and the failure
is silent: the alarm fires, the publish is denied, nobody is paged. Encrypting
this needs a customer-managed key whose policy grants
`cloudwatch.amazonaws.com`. Alarm names and descriptions carry no secrets.

Both `alarm_actions` and `ok_actions` are set on every alarm, so a recovery is
announced too. An alarm that only ever tells you about failure trains people to
ignore it.

## What is deliberately not here

- **Per-device metrics.** A CloudWatch dimension per IMEI would be tens of
  thousands of custom metrics and a bill larger than the platform. Per-device
  questions are answered from the events in Postgres and from Logs Insights,
  and the dashboard carries two Insights widgets for the common ones.
- **A synthetic JT/T 808 canary.** It is the right idea and belongs here
  eventually, but it needs a device credential in the credential store, and
  minting one for a monitor is a decision about the security posture, not about
  monitoring.
- **NATS cluster metrics.** NATS exposes them on its monitoring port, not to
  CloudWatch. `BusDropBursts` and `NatsDisconnected` are the platform's view of
  broker health; the broker's own view needs a Prometheus exporter sidecar,
  which is a change to `modules/bus` — and note that `modules/bus` now closes
  port 8222 by default, so such a sidecar must be named in
  `monitoring_security_group_ids`.

## Everything here is scraped out of log text

That is worth stating plainly, because it bounds what this module can ever do.
The platform exports **no metrics of any kind** — no Prometheus, no
OpenTelemetry, no statsd, no expvar, not even `net/http/pprof`. Every signal
above is a CloudWatch Logs metric filter matching a JSON `msg` field.

The consequences are not cosmetic:

- **No histograms and no percentiles.** A metric filter extracts one number from
  one log line. Frame decode latency, publish latency and database round-trip
  time cannot be expressed at all.
- **No runtime introspection.** Goroutine count, heap size and GC pressure
  cannot be obtained from outside the process — on a workload whose stated
  failure mode is unbounded growth over a long soak, and whose nightly test
  measures it by reading RSS from `ps`.
- **Every signal is one string literal away from silence.** Change a `msg` in
  Go and the filter matches nothing, the alarm goes to `INSUFFICIENT_DATA`, and
  nothing anywhere reports that the signal died. This module's `notBreaching`
  settings are honest about quiet periods; they cannot distinguish quiet from
  broken.

The recommended fix is a Go change, listed in `pending_gateway_changes`: expose
`promhttp` and `net/http/pprof` on the operator API port, behind the bearer
token that already protects it, and scrape it with a CloudWatch agent sidecar in
Prometheus mode. It is additive — nothing here has to be removed — and it turns
the alarms above into a floor rather than the whole ceiling.
