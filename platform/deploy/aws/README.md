# AWS deployment

Production topology for the JT/T 808 gateway and the JT/T 1078 media server.

Everything here is OpenTofu (Terraform-compatible) under `terraform/`. Read this
file first: it records the decisions that are expensive or impossible to reverse
once devices are in vehicles.

## The one decision you cannot take back

**The gateway's IP address is burned into the fleet.**

These dashcams are configured with a server address before they ship. In
practice that address is a dotted quad — vendor configuration tools commonly
accept only an IP, and firmware that does resolve a name frequently caches the
result for the life of the process, which on a device that runs for months is
indistinguishable from never resolving again.

So the address cannot be a DNS name that moves, and it cannot be an
auto-assigned load balancer address. Device-facing ingress is a Network Load
Balancer with an **Elastic IP allocated per availability zone**. Those IPs are
the first output of `tofu apply`, and they are the thing to write down.

Consequences that follow from this and are worth stating plainly:

- **Region is a one-way door.** Moving region means new IPs, which means
  reconfiguring every device — in person, for a fleet already deployed. Pick the
  region for where the vehicles are (`ap-south-1` is the default here), not for
  where it is convenient to work today.
- Keep the Elastic IPs out of any destroy path. They are cheap to hold and
  catastrophic to lose.
- The media plane needs the same treatment, because JT/T 1078 tells the device
  where to send video: the platform sends a `0x9101` naming an address, and the
  device dials it. If that address changes, live video stops for every device
  that has cached it.

## Scaling: connections, not CPU

The gateway's workload is tens of thousands of TCP sockets that are almost
always idle. A device sends a heartbeat every 30 seconds and a position report
every 10 — a few hundred bytes. CPU sits near zero at any realistic fleet size.

Autoscaling on CPU would therefore never scale out, and the node would fall over
on file descriptors and per-connection memory while the scaling metric still
read "healthy". The gateway service scales on a **target-tracking policy over
active connections per task**, computed from the NLB's `ActiveFlowCount` divided
by the running task count.

The media plane is the opposite — bandwidth and CPU bound, because it muxes
video — and scales on its own signals. That is why they are separate services
behind separate load balancers, not one service with two ports.

## Scaling in is the dangerous direction

Scaling out is free. Scaling in severs live sockets, and **every device whose
socket is cut reconnects**. Do that to several thousand devices at once and the
result is a reconnect storm: a synchronised burst of registration and
authentication against the surviving nodes, which is the worst possible response
to load that was already high enough to trigger the event.

The configuration mitigates this in three places, and they only work together:

1. A long target-group `deregistration_delay`, so a task leaving the load
   balancer drains rather than drops.
2. A `stopTimeout` long enough for the gateway's own graceful shutdown, which
   closes sessions, flushes the event and finding sinks, and drains the bus.
3. A scale-in cooldown much longer than scale-out, so the fleet is never
   repeatedly halved and doubled.

Treat aggressive scale-in as a fleet-wide outage risk, not a cost optimisation.

## The database is the fleet

`device_credential` is the most critical state the platform owns, and its
failure mode is unlike anything else here.

A JT/T 808 device registers **exactly once in its life**. The platform answers
`0x0100` with an authentication code, the device writes that code to flash, and
it replays the code on every reconnect for years. It never asks again. There is
no remote re-registration path, because a device that believes it is registered
will never send another registration message.

Lose that table and every device in the field becomes permanently
unauthenticatable, recoverable only by physically visiting each vehicle.

Hence: Multi-AZ, deletion protection, a final snapshot, 30-day backup retention,
point-in-time recovery, and `prevent_destroy` on the instance. If any of that
looks over-engineered for a telematics database, it is not; re-read the
paragraph above.

The same reasoning is written into the Go package that owns the table
(`jt-gateway/internal/store`), including why the code is stored as issued rather
than hashed.

## Security posture — read this before exposing anything

**JT/T 808 has no transport security.** No TLS, no message authentication. The
authentication code is a bearer token sent in cleartext on every reconnect, it
cannot be rotated remotely, and the IMEI that identifies a device is public and
trivially spoofable.

The protocol cannot be fixed from this side, so the network does the work:

- Devices reach the gateway over a **private M2M APN**, not the public internet.
  The Elastic IPs should be reachable only from that APN's address space. The
  security groups in `modules/ingress` are where that restriction belongs, and
  they are deliberately not wide open by default.
- VPC flow logs are enabled so the claim "devices only ever contact endpoints
  inside the private APN" is evidenced rather than asserted. The audit
  requirement in the program plan depends on this.
- `preserve_client_ip` is on for the gateway target group. Without it every
  connection appears to come from the load balancer and the above is unprovable.
- The operator API and console are **not** device-facing and must not share the
  device ingress path. Set `-api-token` on the gateway and the matching
  `NEXT_PUBLIC_GATEWAY_API_TOKEN` in the console. That token is what keeps the
  API off an open port; it is not a substitute for an authenticating proxy in
  front of anything internet-reachable, not least because a `NEXT_PUBLIC_`
  value is compiled into the browser bundle. The `-allow-credential-reveal`
  flag stays off by default for the same reason.

## Topology

```
              private M2M APN
                     │
        ┌────────────┴────────────┐
        │                         │
   NLB (EIP/AZ)              NLB (EIP/AZ)
   tcp/7808                  tcp/1078  tcp/8080
        │                         │        │
   gateway tasks             media tasks   └── console pulls FLV / fMP4
   (Fargate, private)        (Fargate, private)
        │                         │
        ├──── NATS JetStream (3 nodes, Cloud Map) ────┤
        │                         │
   RDS Postgres (Multi-AZ)   S3: media + raw captures
   ElastiCache Redis
```

Subnets are in three tiers: public for the load balancers only, private for
tasks, and an isolated data tier with no NAT route for RDS and ElastiCache.

## The media plane on the bus

The media server publishes stream lifecycle — started, changed, ended, and which
node holds the stream — on `evt.<tenant>.<imei>.media`. That is what lets the
gateway name a media address in a `0x9101` live-video command without being told
the topology, and what lets the console learn about a stream without polling.

It advertises the load balancer's address, never a task's: a device that caches
a task address is pointed at something that disappears on the next deployment.

## Why NATS is here at all

It is not a message queue for its own sake. A device's socket lives on exactly
one gateway node, and a command — reboot, start a live stream, format the card —
can only be delivered by writing to that socket on that node.

Commands are therefore addressed to a node (`cmd.node.<nodeID>`), not to a
device. Each node subscribes to its own subject and acts only if it holds the
named device's session. This is what lets the gateway scale horizontally without
node-to-node RPC and without the API server needing to know the topology.

It also means **each task must have a distinct node id**. The task definition
leaves `-node-id` unset so the binary derives one from its hostname; do not
pin the same value across tasks, or every node's command subject collapses into
one and commands are delivered to the wrong sockets.

## State is part of the security boundary

Terraform generates the database master password, so it lives in plaintext in
the state file. That makes the state backend as sensitive as the database it
describes. `backend.tf.example` is the template: encrypted S3 with a restricted
KMS key, versioning, and a lock table. Configure it before the first apply of
anything real — retrofitting a backend after the fact means moving state that
already contains the secret.

`tofu destroy` will fail on a used environment by design: the database instance
and both KMS keys carry `prevent_destroy`, and the buckets are not
`force_destroy`. Tearing an environment down is a reviewable commit that removes
those protections, not a command anyone can run by accident. HCL does not allow
`prevent_destroy` to be conditional, which is why it is a code change rather
than a variable.

## Running it

```bash
cd deploy/aws/terraform
tofu init
tofu plan  -var gateway_image=<ecr-uri>:<tag> -var media_image=<ecr-uri>:<tag>
tofu apply -var gateway_image=<ecr-uri>:<tag> -var media_image=<ecr-uri>:<tag>
```

Then record `gateway_addresses` and `media_addresses` — those are the values
that go into device provisioning.

Database migrations are applied by the gateway itself at startup (`-migrate`,
on by default), so there is no separate migration step.

## Before you ship devices

Six things that are cheap now and expensive later:

1. **Narrow `allowed_device_cidrs`.** It defaults to `0.0.0.0/0`, because a
   closed default would strand the fleet on the first apply. Set it to the
   private M2M APN's range. The protocol offers no transport security whatever,
   so this list is the security control, not a defence in depth.
2. **Record the Elastic IPs and treat `az_count` as append-only.** The number of
   AZs is the number of addresses burned into firmware. Adding zones later is
   fine — new addresses go to new device batches. Removing one orphans every
   device already carrying that address.
3. **Set `dr_region`.** Backups of the credential table are the only thing that
   makes a fleet recoverable after a catastrophic loss; see `modules/data`.
4. **Configure the state backend.** See above — the master password is in state.
5. **Set `alarm_email`, and confirm the subscription.** With it empty the SNS
   topic is created with no destination: a clean apply reports twenty alarms
   created and pages nobody. The `alarm_delivery` check warns on every plan until
   this is set or `alarm_delivery_acknowledged = true` records that PagerDuty or
   Chatbot was wired to `alarm_topic_arn` instead. Even when set, the email
   subscription must be **confirmed from the inbox** before it delivers; the
   `alarm_delivery` output says so on every apply.
6. **Do the storage arithmetic.** Read the `location_storage_capacity` output.
   The defaults cap the database at 400 GiB, which holds about **5,200 devices**
   at 30-day retention — against a program target of 100,000, which needs roughly
   7,650 GiB. The default is not raised for you: that is a twenty-fold cost
   increase and it is your decision. The `storage_capacity` check prints the
   shortfall on every plan, and the levers are `max_allocated_storage_factor`
   (billed only for what is allocated), `location_retention_days`, and
   `target_device_count` if this environment is a pilot rather than the fleet.

## What tells you something is wrong

Every signal this platform has about itself is a CloudWatch Logs metric filter
matching a `msg` field in the gateway's JSON log. There is no Prometheus, no
OpenTelemetry, no statsd, no expvar and no `net/http/pprof` — so there are no
histograms, no percentiles, and no way to read a goroutine or heap count from
outside the process. `modules/observability` documents what follows from that.

Three things are worth knowing before an incident rather than during one:

- **Data loss has four separate signals, not one.** The Postgres event sink, the
  NATS publisher and the archive ingest queue all shed load rather than blocking
  the goroutine reading a device socket, and archive segment uploads can fail
  outright. They fail for unrelated reasons and each has its own alarm and its
  own runbook. The "Data loss" widget on the dashboard is the one to open first,
  because everything on it means telemetry that no longer exists anywhere.
- **`BusDropBursts` counts occurrences, not events.** The gateway rate-limits
  that log line to one per 30 s and reports only a running total, so a value of 2
  can mean two events or two million. `BusEventsDropped` carries the magnitude
  and publishes nothing until the gateway emits a delta.
- **The gateway's health check is liveness, not readiness.** `/healthz` returns
  200 with the database down, the bus down and the archive failing. The target
  group probes it on the operator port — an improvement on the TCP check it
  replaced, which passed on a listener that had merely accepted — but a wedged
  gateway still reports healthy. `tofu output pending_gateway_changes` lists this
  and the other signals the infrastructure is wired for and the binary does not
  yet produce.

## Reaching the operator API

Port 7809 carries the gateway's operator API. **No load balancer listener points
at it**, on purpose: both balancers are internet-facing because devices dial them
from the APN, and this API lists the fleet, toggles frame capture on live
vehicles and can disclose device authentication codes behind a single shared
bearer token. The target group reaches it for health checks through a port
override, which needs no listener.

Everything else reaches it from inside the VPC — a console in a private subnet
(the intended production shape), a VPN, or an SSM port-forward through a bastion.
`modules/compute/README.md` has the detail, including why an internal load
balancer plus an authenticating proxy is the answer if a hosted console ever
needs it.

Note that client-IP preservation is on, which has two consequences worth
knowing before the first deploy: task security groups see device addresses
rather than the load balancer's, and a task cannot reach its own load
balancer's address (no hairpinning). Both are the price of being able to prove
where device traffic actually came from.

## Known gaps

Recorded rather than hidden, so nobody assumes they were considered and
rejected silently:

- **No S3 Object Lock on the capture bucket, by default.** Object Lock is
  irreversible — it can only be enabled when a bucket is created and can never be
  turned off — so it is a decision that wants a signature rather than a default.
  `capture_object_lock_days` now implements it as an opt-in, in GOVERNANCE mode,
  and `modules/storage/README.md` carries the recommendation: enable it if this
  corpus will ever be cited as evidence, leave it off if the DPDP Act's erasure
  obligation matters more than immutability. The two obligations genuinely
  conflict and this stack does not get to choose between them for you.

- **The event bus has no TLS and no authorization.** Anything a security group
  admits to NATS on 4222 can publish `cmd.node.<id>` — reboot, format SD — to any
  gateway node, and subscribe to `evt.>` for the whole fleet, in plaintext.
  Network reachability is the entire authorization model. Server TLS plus
  per-service NKey accounts was judged too large to land here: it needs a
  certificate authority, a mounted server config, an account hierarchy,
  credential distribution, and a change to `bus.NATSConfig` in `jt-runtime` so
  both clients dial `tls://` — and landing half of it severs the bus for the
  whole fleet. `modules/bus/README.md` carries the ordered follow-up and states
  the risk: a compromise of any workload in the gateway or media security group
  is a compromise of the fleet's command channel, not just that workload. The
  monitoring port (8222) has been closed in the meantime; it was open to the
  entire VPC and it discloses every connected client, subject and stream.

- **Redis is provisioned and unused.** It now has an AUTH token on a TLS
  connection, so the session directory and every vehicle's last-known position
  are no longer protected by a security group alone — but the gateway task
  definition passes no Redis configuration at all, so nothing connects to it yet.
- **Nothing starts a recording yet.** The media plane can record — it writes
  fragmented-MP4 segments to the media bucket, and every segment is
  independently playable — but recording is opt-in per stream and no policy
  calls `Start` yet. Continuous recording of every channel of every device would
  be an enormous bill for footage nobody watches, so the mechanism ships without
  a policy on purpose. Whoever owns the command path decides when to start one.
- **The `ReplicaLag` alarm has nothing to watch.** That metric is only emitted by
  a read replica and the deployment creates none, so the alarm sits in
  `INSUFFICIENT_DATA` by design (`treat_missing_data = notBreaching`, so it is
  silent rather than noisy). It becomes useful the day a replica is added.
- **Anomaly-detection alarms need history.** The two connection-count alarms use
  bands rather than thresholds, because the correct threshold *is* the fleet
  size and nothing tells the module what that is. Bands need roughly two weeks of
  data, so those two are not a launch-day safety net.

## Cost shape

The recurring costs, largest first, are: NAT gateway data processing, RDS
Multi-AZ, Fargate task-hours, and NLB capacity units. Interface VPC endpoints
for ECR and CloudWatch Logs are included specifically to keep image pulls and
log shipping off the NAT gateways, which is otherwise a persistent and easily
overlooked line item at fleet scale.

The gateway archives raw frames to the capture bucket in batched segments
(`-archive-bucket`), and each decoded event carries a `RawRef` locating its
frame inside one. That is what makes the packet-capture audit resolvable: an
event can be traced back to the exact bytes that produced it. Note that those
bytes include `0x0102` authentication frames, so the archive holds device
credentials in cleartext — the bucket is encrypted, blocks all public access,
and every upload sets server-side encryption explicitly rather than relying on
the bucket default.

Raw frame captures are kept in S3 with a short lifecycle. They are large, they
lose value quickly, and this is also why decoded events reference an archived
frame by key rather than carrying its bytes — per-GB log ingestion pricing would
otherwise dominate everything else here.
