# `modules/compute`

Runs the two platform binaries on ECS Fargate: the JT/T 808 control plane
(`jt-gateway`) and the JT/T 1078 media plane (`jt-media`). Owns their task
definitions, services, security groups, IAM roles, log groups and autoscaling.

It does **not** own the ECS cluster, the load balancers or the target groups.
The cluster comes in as `cluster_id`/`cluster_name` and the target groups as
ARNs, so this module can be replaced without touching the address device
firmware has cached.

---

## The decision that matters: scale on connections, not CPU

This is the single most important thing in the module.

The control plane is tens of thousands of persistent, mostly idle TCP sockets.
A device sends roughly 200 bytes every 10–30 seconds, so a gateway holding
100,000 devices carries about **2 MB/s in total**. CPU sits near zero. What
actually runs out is file descriptors and per-connection memory: read buffer,
write buffer, session state, and two goroutine stacks per socket — call it
20–25 KiB per device.

A CPU target-tracking policy on this workload has a specific and ugly failure
mode. It never fires. Utilisation stays in the single digits right up to the
moment tasks start failing `accept()` on descriptor exhaustion or getting
OOM-killed, and an OOM kill severs every session on that task at once. The
metric that would have told you to add capacity is flat through the entire
incident.

So the gateway scales on a **custom CloudWatch metric of active connections per
task**, expressed as metric math:

```
flows                = AWS/NetworkELB ActiveFlowCount   (Average, gateway TG)
tasks                = AWS/NetworkELB HealthyHostCount  (Average, gateway TG)
connections_per_task = IF(tasks > 0, flows / tasks, 0)      <- target metric
```

Target value is `var.connections_per_task` (default 8000).

Three details in that expression are deliberate:

**Average on both sides, not Sum.** The NLB publishes these metrics per
availability zone. Taking the mean of each and dividing gives
`(Σflows / n) / (Σtasks / n)` — algebraically exactly total flows per task,
independent of how many AZs report. A `Sum` of `ActiveFlowCount` would be
wrong: CloudWatch would add the samples *within* the period as well as across
zones, inflating the numerator by the sample rate.

**`HealthyHostCount` as the denominator, not ECS `RunningTaskCount`.** The
Container Insights metric would work, but it makes correct autoscaling depend
on a cluster setting this module does not own. `HealthyHostCount` needs no
cluster configuration, comes from the same namespace and dimension pair as the
numerator, and — more importantly — counts only the tasks *actually registered
and taking connections*. A task that is still starting, or draining, or failing
its health check is correctly excluded from both sides of the ratio rather than
diluting it.

**`IF(tasks > 0, …)`** guards the window between the first task launching and
its first health check passing. Without it the expression returns missing data
rather than a number, and target tracking treats missing data as "do nothing" —
which during a cold start is the wrong answer.

`ActiveFlowCount` counts flows, not sessions, so it is a close proxy for
connected devices rather than an exact count: a device mid-reconnect is briefly
two flows, and the NLB's idle timeout means a socket the gateway still believes
is alive can have been reaped from the NLB's flow table. Both errors are on the
conservative side (over-count → scale out sooner), which is the direction you
want them in.

---

## The second decision: scale-in is an availability event

Removing a gateway task cuts every device socket it holds. Those devices do not
wait — JT/T 808 firmware reconnects immediately, and a few thousand of them
reconnecting at once is a **reconnect storm**: a burst of register/auth traffic,
credential lookups against Postgres, and session writes landing on the tasks
that are left. That is the worst possible response to falling load, and it is
self-amplifying, because the storm looks like load and can provoke a scale-out
that later provokes another scale-in.

Three things in this module exist to damp that.

**Asymmetric cooldowns.** `gateway_scale_out_cooldown` is 60s;
`gateway_scale_in_cooldown` is 900s. Adding capacity disturbs nothing and costs
money; removing it disturbs live vehicles. A validation block refuses a
configuration where scale-in is faster than scale-out, because that combination
makes the service oscillate and every oscillation is a fleet-wide reconnect.

**`stopTimeout = 120` (Fargate's ceiling) and how it interacts with drain.**
The sequence on scale-in or deploy is: ECS deregisters the task from the target
group → the NLB stops sending it new flows and waits out the deregistration
delay → ECS sends `SIGTERM` → the gateway drains, with its own internal budget
of 20 seconds (`shutdownGrace` in `cmd/gateway/main.go`) → ECS sends `SIGKILL`
after `stopTimeout`.

The gateway's 20 seconds is not the constraint. The load balancer's
deregistration delay is, because during it the task still holds live sockets and
has not yet been told to shut down. Set `stopTimeout` below the target group's
`deregistration_delay`, and ECS `SIGKILL`s a process that was still serving
devices — which converts a graceful rollout into exactly the reconnect storm the
rest of this section is trying to prevent.

> **Contract with `modules/ingress`:** the gateway target group's
> `deregistration_delay.timeout_seconds` must be **less than 120**, and leave
> room for the gateway's own 20s drain on top. 60–90 seconds is the sane band.
> This module cannot enforce it — it only receives an ARN.

**Deployment circuit breaker with rollback**, plus
`deployment_minimum_healthy_percent = 100` / `maximum_percent = 200`. Capacity
is only ever added during a rollout, never removed first; and a build that
cannot pass its health check is rolled back automatically instead of sitting
there absorbing the fleet's reconnect attempts.

One known interaction to watch: during a deployment healthy hosts briefly
double, which halves the `connections_per_task` metric. Target tracking's
scale-in alarm needs 15 consecutive one-minute datapoints, so a rollout has to
run over 15 minutes before it can trigger one, and the 900s scale-in cooldown
bounds the damage if it does. It is a real edge, not a theoretical one, on very
large services.

**No `FARGATE_SPOT`, for either plane.** A Spot reclamation severs live device
sockets on two minutes' notice. Spot is the wrong trade when a task's cost is
almost entirely memory held open on behalf of a vehicle.

---

## The third decision: two services, two signals

| | control plane | media plane |
|---|---|---|
| Bottleneck | descriptors, per-connection memory | CPU and egress bandwidth |
| Scales on | `ActiveFlowCount / HealthyHostCount` | CPU utilisation **and** Mbit/s per task |
| Scale-in cost | fleet reconnect storm | a viewer reloads the player |
| Default size | 1024 CPU / 4096 MiB | 2048 CPU / 4096 MiB |
| `stopTimeout` | 120s | 60s |

The media plane gets two target-tracking policies, because it has two ceilings:

- `ECSServiceAverageCPUUtilization` at 60% — muxing to FLV/fMP4 genuinely burns
  CPU in proportion to concurrent streams, so the predefined metric that is
  useless for the gateway is the right primary signal here.
- Viewer egress in Mbit/s per task, as metric math over the HTTP target group's
  `ProcessedBytes` divided by `HealthyHostCount`. At 0.5–4 Mbit/s per stream a
  task saturates its share of the ENI well before CPU tops out, and the cost of
  the media plane is mostly egress anyway.

Target tracking takes the **maximum** of what its policies ask for, so whichever
ceiling is reached first wins and neither can scale the service back in while
the other still wants capacity.

Putting both planes in one task definition would mean scaling tens of thousands
of idle sockets because a handful of operators asked to watch video.

---

## Node identity

`-node-id` is **deliberately not set**.

Commands are addressed to the gateway node holding a device's socket, over
`cmd.node.<nodeID>` (see `jt-gateway/internal/bus/doc.go`). Every task therefore
needs a distinct id. Hardcoding one in the task definition would give every task
the same subject: every node would receive every command, and the
"is this device's session local to me?" check is the only thing that would stop
them acting on each other's traffic — a check that is briefly wrong every time a
device reconnects to a different node.

Left unset, the binary derives the id from the container hostname. On Fargate
with `awsvpc` the hostname is the task id, which is unique, stable for the life
of the task, and changes when the task is replaced — exactly the identity
semantics node-addressed routing needs. `nodeToken()` sanitises it into the
bus's subject-token alphabet, so a hostname containing dots (which would widen
or break the subscription) cannot escape.

The alternative — reading the task ARN from `ECS_CONTAINER_METADATA_URI_V4` in
an entrypoint wrapper — needs a shell the distroless image does not have, and
buys nothing the hostname does not already give.

---

## Blocking prerequisite: the DSN cannot reach the gateway today

**This is the one thing in this module that does not work without a code change,
and it is flagged rather than worked around because every workaround is worse.**

The connection string comes from the secret's `dsn` key and from nowhere else.
Nothing here composes one out of `db_endpoint` + `db_port` + `db_name` + a secret
password: RDS has `rds.force_ssl = 1`, so a locally-assembled DSN that got
`sslmode` wrong would be refused at connect time, and `sslmode=disable` — the
shape `docker-compose.yml` uses for local Postgres — must not travel. Making the
secret authoritative removes the class of bug entirely. `db_endpoint`, `db_port`
and `db_name` are still injected, as plain `environment` entries, purely so an
operator can see which database a task is pointed at without decrypting
anything.

ECS delivers a Secrets Manager value **as an environment variable, and only as
an environment variable**:

```
secrets:      GATEWAY_DSN  <-  <db_secret_arn>:dsn::
environment:  GATEWAY_DB_HOST, GATEWAY_DB_PORT, GATEWAY_DB_NAME   (descriptive only)
```

But `cmd/gateway/main.go` configures everything through flags and reads nothing
from the environment — there is no `os.Getenv` anywhere in `jt-gateway` or
`jt-media`. The DSN arrives via `-dsn`. So:

- Rendering the DSN into `-dsn` in the task definition would put the password in
  plaintext in the task definition JSON, in `ecs describe-task-definition`, in
  CloudTrail, and in `/proc/<pid>/cmdline` for anything running in the task. Not
  done here, and Terraform could not build it anyway without writing the
  plaintext into state.
- **The shell wrapper is not available.** `deploy/docker/Dockerfile.gateway`'s
  runtime stage is `gcr.io/distroless/static-debian12:nonroot` with
  `ENTRYPOINT ["/gateway"]`. There is no `/bin/sh`, so
  `["/bin/sh","-c","exec /gateway -dsn \"$GATEWAY_DSN\" ..."]` cannot run — the
  task would fail to start with an exec error, not a config error.

So the binary needs a `-dsn-env` flag: *read the DSN from the named environment
variable when `-dsn` is not set*. Roughly, after `flag.Parse()`:

```go
dsnEnv := flag.String("dsn-env", "", "environment variable holding the Postgres DSN; -dsn wins when both are set")
...
if *dsn == "" && *dsnEnv != "" {
    *dsn = os.Getenv(*dsnEnv)
}
```

The same constraint applies to Kubernetes and to systemd's `LoadCredential`, so
this belongs in the binary rather than in any one deployment.

Until then, `var.gateway_dsn_flag_supported` stays `false` and **no `-dsn` or
`-dsn-env` flag is passed**. It cannot be passed speculatively: the gateway is a
Go `flag` program, an unrecognised flag is a parse error and an immediate exit,
so shipping it early would turn the control plane into a crash loop. `GATEWAY_DSN`
is injected regardless, so once the flag exists, flipping that one boolean to
`true` is the entire change.

While it is `false` the gateway starts without persistence and logs the warning it
already logs — which for this platform means device authentication codes live
only in memory and a restart strands the entire fleet with no remote way to
re-register it. **This is not a state to leave production in.**

Migrations are safe to leave on across every task: `internal/store/migrate.go`
takes a Postgres advisory lock, so N tasks starting simultaneously serialise
rather than race.

### KMS

The secret is on a customer-managed key, so `secretsmanager:GetSecretValue` is
not sufficient on its own — the execution role also needs `kms:Decrypt` on that
key. Set `db_secret_kms_key_arn` and the grant is scoped to it exactly. Left
empty it falls back to `Resource: "*"` narrowed by a `kms:ViaService` condition
on Secrets Manager, which still prevents direct use of any key but is broader
than it needs to be; supply the ARN in production.

---

## Health checks

**No container-level health check is configured by default, and that is
deliberate.** `gcr.io/distroless/static-debian12:nonroot` contains no shell and
no HTTP client. Any `healthCheck.command` would fail to exec, ECS would mark
every task unhealthy, and the service would crash-loop. That is a worse outcome
than no container check.

Health is therefore determined by the **target group** check, which is the
ingress module's to configure. That contract used to be documented here and not
implemented — `modules/ingress` health-checked TCP on the traffic port. It is
implemented now:

> **Contract with `modules/ingress`** — gateway target group health check:
> ```
> protocol = "HTTP"
> port     = "7809"        # var.gateway_operator_port, NOT traffic-port
> path     = "/healthz"    # var.gateway_health_check_path
> matcher  = "200"
> ```
> The device port speaks a binary framed protocol. An HTTP probe against 7808 is
> an unparseable frame, and the gateway does not silently drop those — it records
> a *finding* with the bytes preserved, on every health check interval, for every
> task, forever. A TCP-only check against 7808 would pass while the gateway is
> wedged, because the listener accepts before the handler runs.
>
> The media target groups: HTTP `/healthz` on `var.media_http_port` for both, since
> the ingest listener is likewise a binary protocol.

**This is still not readiness, and the gap is worth naming.** `/healthz` returns
200 unconditionally — with the database down, the bus down and the archive
failing (`internal/api/api.go`, `handleHealth`; it is also exempt from the bearer
token, deliberately, so a probe needs no secret). So the check now proves the
HTTP goroutine is scheduled, where before it proved only that a listener had
accepted. A gateway that has lost every dependency it has still passes.

**Both halves are now done.** The gateway serves `GET /readyz`, returning 503
with the failing dependency named when the database is unreachable or archive
uploads are failing, and `gateway_health_check_path` defaults to `/readyz`.

The order mattered and was followed: the endpoint shipped first, because
pointing the matcher at a 404 deregisters every task in the control plane. The stack's `pending_gateway_changes` output
lists this alongside the other signals the infrastructure is wired for and the
binary does not yet produce.

## Reaching the operator API

There is **no listener and no target group** on 7809 — not on either load
balancer, and that is deliberate rather than an omission. Both balancers are
internet-facing, because devices dial them from the carrier's APN, and this API
can enumerate the fleet, toggle frame capture on live vehicles and (with
`-allow-credential-reveal`) disclose authentication codes. A listener in front of
it on an internet-facing balancer would be one security group edit away from
public. Its only authentication is a shared bearer token.

The health check reaches the port through the target group's `health_check.port`
override, which needs no listener of its own. Everything else reaches it from
inside the VPC:

| Path | Notes |
|---|---|
| A console deployed into a private subnet | Its security group is inside the VPC CIDR, so the existing rule already admits it. This is the intended production shape. |
| VPN or AWS Client VPN attached to the VPC | For humans. |
| `aws ssm start-session` port-forward through a bastion | For humans, without a VPN. |
| `aws ecs execute-command` into a gateway task, then `curl 127.0.0.1:7809` | Requires `enable_execute_command` on the gateway service, which is **not** set here — unlike `modules/bus`, the gateway has other administrative paths and a shell on a task holding thousands of live device sockets is not one worth having by default. |

If a console hosted outside the VPC ever needs this API, the answer is an
**internal** load balancer plus an authenticating proxy, not a listener on the
device-facing balancers. That is a deliberate follow-up: it needs a decision
about who authenticates the operator, and a bearer token shared by everyone is
not an answer to that question.

Both binaries serve `GET /healthz` — the gateway on the operator API port
(`internal/api/api.go`), the media plane on its HTTP delivery port
(`internal/httpd/httpd.go`).

If you want a container check as well, rebuild the runtime stage from
`gcr.io/distroless/static-debian12:debug-nonroot` (which bundles busybox) and
set:

```hcl
gateway_container_health_check_command = ["CMD", "/busybox/wget", "-q", "-O-", "http://127.0.0.1:7809/healthz"]
```

---

## Sizing

**Gateway: 1024 CPU / 4096 MiB, `nofile` raised to 65535.**

Memory is the ceiling and is sized from the connection count: 8000 connections ×
~24 KiB of buffers and goroutine stacks ≈ 200 MiB live, and Go's GC wants
roughly double the live heap before it stops running constantly. 4 GiB leaves
room for the transient doubling during a reconnect storm, when old sessions have
not yet been reaped and new ones are arriving.

CPU is headroom, not steady state — 1 vCPU is far more than 2 MB/s of parsing
needs, and exists for the register/auth burst and for the GC to have a core of
its own.

The `nofile` ulimit is set explicitly to `max(65535, connections_per_task × 2 +
1024)`. Fargate's default soft limit has historically been 1024, which would cap
a task at a fraction of its intended connection count. The symptom would be
`accept()` failing under load — not a metric crossing a threshold, and not
anything the autoscaling policy above can see. For a module whose entire premise
is that descriptors are the real ceiling, leaving that at the default would be
the bug.

**Media: 2048 CPU / 4096 MiB.** CPU-weighted because muxing is real work; memory
sized by per-viewer frame queues and in-flight fMP4 segments rather than by
connection count.

Both are variables. `cpu_architecture` defaults to `X86_64`; ARM64/Graviton is
meaningfully cheaper for a workload that is memory- and socket-bound rather than
instruction-bound, and is worth switching to as soon as the images are built
multi-arch.

---

## Security

**Security groups — and why the device ports are *not* scoped to the VPC.**

The ingress module sets `preserve_client_ip = true` on both device-facing target
groups. That is an audit requirement, not a preference: the platform has to be
able to prove devices only ever contact endpoints inside the private M2M APN,
and that is unprovable if every connection appears to originate from a load
balancer node.

The consequence lands squarely on this module. The task security group sees the
**device's** source address, so the obvious rule — admit the VPC CIDR, or
reference the NLB's security group — drops every device connection. Worse, the
only symptom is targets reporting unhealthy, with nothing in the gateway's logs,
because the packets never reach the process. That is close to the worst
misconfiguration to debug on a first deploy, so the ports are split three ways
rather than lumped together:

| Port | Source | Why |
|---|---|---|
| `gateway_port` (7808) | `allowed_device_cidrs` | Client IP preserved: devices' own addresses. |
| `media_ingest_port` (1078) | `allowed_device_cidrs` | Same — devices dial it because 0x9101 named it. |
| `gateway_operator_port` (7809) | VPC CIDR | The target group's health check, plus anything in-VPC holding the bearer token. Health check traffic is *not* client-IP-preserved even on a preserved listener, so it arrives from the NLB nodes. No listener forwards to this port; see "Reaching the operator API". |
| `media_http_port` (8080) | VPC CIDR | Pulled by the console, not by devices, and not preserved. Widening it to the device CIDRs would expose viewer streams to the whole APN for nothing. |

`allowed_device_cidrs` defaults to `["0.0.0.0/0"]`. **This default is open on
purpose and must not survive to production.** A closed default would strand the
fleet on first apply, with no remote path back in — devices reconnect to a
cached address and there is no channel to tell them otherwise. Narrow it to the
APN's range before anything ships; the root wires the same value into
`modules/ingress` so the two cannot disagree.

**Client-IP preservation also breaks hairpinning:** a task cannot reach its own
load balancer's address. If the media plane ever needs to call the gateway it
must use an internal path — service discovery or the operator port directly —
never the Elastic IPs.

Egress is open, because the tasks must reach ECR, Secrets Manager, CloudWatch
Logs, S3, NATS and RDS, several of which have no stable CIDR. Reachability of
the data stores is granted on the *ingress* side: the data module takes
`gateway_security_group_id` and `media_security_group_id` as
`client_security_group_ids`. This module grants nothing on their behalf.

**The operator port is in-VPC only.** The API has no authentication of its own,
and with `-allow-credential-reveal` set it can disclose a device's authentication
code in the clear — a code written to the device's flash once and never reissued.
Reaching the port must not be enough to read it. This module does not pass
`-allow-credential-reveal`.

**IAM: four roles, not two.** Execution and task roles are split per service so
that:

- only the gateway's *execution* role can read the DB secret — the media plane
  has no database and is granted nothing;
- each execution role can write to exactly one log group, and cannot
  `CreateLogGroup` (a task that can create log groups can route its own logs
  somewhere the retention policy does not reach);
- ECR pull is scoped to the repository parsed out of the image URI, not `*`;
- the media *task* role cannot touch the capture bucket, and the gateway task
  role cannot touch the media bucket. The capture bucket holds raw device frames
  including `0x0102` register responses, which carry credentials; a
  bandwidth-shovelling process has no business reading it. This is tighter than
  "scoped to the two buckets" and deliberately so.
- neither task role gets `s3:DeleteObject`. Captured frames and clips are
  evidence; expiry belongs to a bucket lifecycle rule, which an application bug
  cannot trigger by accident.

The KMS grants are pinned to the specific key ARNs, with the `kms:ViaService`
condition kept on top. `Resource: "*"` plus `ViaService` was too wide to hold the
line the split task roles exist to draw: it let either role ask S3 to decrypt
*any* key in the account, including the other plane's, which quietly reopened
exactly the boundary the paragraphs above describe. The ARNs were already module
outputs of `modules/storage`, so the wildcard was never necessary.

`capture_kms_key_arn`, `media_kms_key_arn` and `db_secret_kms_key_arn` each fall
back to the old `"*"`-plus-`ViaService` shape when left empty, so the module stays
callable during bring-up before the storage and data modules are wired. Supply
all three in production; the root does.

The task log groups (`/ecs/<prefix>/gateway` and `/ecs/<prefix>/media`) are
encrypted with a customer-managed key created by this module, not the CloudWatch
default. The gateway log carries session ids, IMEIs, device source addresses and
protocol findings — enough to correlate a vehicle with a place and a time, which
is personal data under the DPDP Act. "Who read it" is only answerable through a
key policy plus CloudTrail on `kms:Decrypt`, and the service-default key has no
policy anyone can inspect. The key ARN is exported as `log_kms_key_arn`: anything
that reads those logs needs `kms:Decrypt` on it.

The assume-role policy carries `aws:SourceAccount` and `aws:SourceArn`
conditions — without them any ECS task in any account that could name these role
ARNs could assume them.

`readonlyRootFilesystem = true` on both containers: neither binary writes to
disk (profiles are baked in read-only, frame capture is in memory).

---

## Prerequisites this module depends on but does not create

| Needed | Owner | Why it breaks without it |
|---|---|---|
| Target groups attached to listeners **before** this applies | `modules/ingress` | The autoscaling metric math is keyed by `{LoadBalancer, TargetGroup}`; a postcondition fails with an explicit message if the TG has no LB. |
| Gateway TG health check: HTTP `/healthz` on 7809 | `modules/ingress` | Implemented. A binary-protocol port answering HTTP probes generates a finding per interval; a TCP check on it passes while the gateway is wedged. `gateway_operator_port` must match on both sides — the root passes one value to both. |
| `preserve_client_ip = false` on the media HTTP target group | `modules/ingress` | It defaults to `true`. Left inherited, a console reaching `:8080` from outside the VPC is dropped by this module's VPC-CIDR rule with nothing but a hung request to show for it. |
| Gateway TG `deregistration_delay` < 120s | `modules/ingress` | ECS `SIGKILL`s tasks still holding live device sockets. |
| `preserve_client_ip = true` on the two device target groups | `modules/ingress` | If it is ever turned off, `allowed_device_cidrs` stops matching and every device connection is dropped. The two settings are one decision. |
| `allowed_device_cidrs` narrowed to the APN, same value in both modules | root | The open default is a bring-up convenience, not a posture. |
| NAT gateway or ECR/Secrets Manager/CloudWatch/S3 endpoints in the private subnets | `modules/network` | `assign_public_ip = false`; tasks cannot pull an image or read the secret. |
| Postgres and Redis ingress from the two exported SGs | `modules/data` | Gateway cannot reach the credential store. |
| Secret containing a `dsn` key with `sslmode=require` | `modules/data` | `rds.force_ssl = 1` refuses anything else; nothing here can repair a wrong DSN. |
| `db_secret_kms_key_arn` supplied | `modules/data` | Grant falls back to a `ViaService`-conditioned `*`, which works but is broader than necessary. |
| NATS reachable at `nats_endpoint` | `modules/bus` | Node-addressed command routing is inert; the gateway falls back to an in-process bus and no remote command is ever delivered. |
| `desired_count` left to autoscaling | root | Handled here via `ignore_changes`, but a root that sets it explicitly on every apply will reset the service to its floor and sever sessions. |

---

## Inputs

### Placement and identity

| Name | Type | Default | Description |
|---|---|---|---|
| `name_prefix` | string | — | Prefix for every resource name. Validated to 2–21 lowercase/hyphen chars. |
| `vpc_id` | string | — | Read for its CIDR, which admits the operator and delivery ports. |
| `allowed_device_cidrs` | list(string) | `["0.0.0.0/0"]` | Device source ranges for ports 7808 and 1078. Open by default; narrow to the APN before shipping. See Security. |
| `private_subnet_ids` | list(string) | — | Fargate ENIs. At least two required. |
| `cluster_id` | string | — | ECS cluster ARN, created by the root. |
| `cluster_name` | string | — | Needed for the Application Auto Scaling resource id. |

### Images

| Name | Type | Default | Description |
|---|---|---|---|
| `gateway_image` | string | — | Control plane image. Pin by digest in production. |
| `media_image` | string | — | Media plane image. |
| `cpu_architecture` | string | `X86_64` | Or `ARM64` for Graviton. |

### Load balancer wiring

| Name | Type | Default | Description |
|---|---|---|---|
| `gateway_target_group_arn` | string | — | Device control plane TG; also the connection metric source. |
| `media_ingest_target_group_arn` | string | — | TG devices dial for media. |
| `media_http_target_group_arn` | string | — | Viewer delivery TG; also the bandwidth metric source. |
| `gateway_port` | number | `7808` | JT/T 808 device port. |
| `gateway_operator_port` | number | `7809` | Operator API / `/healthz`. In-VPC only. |
| `media_ingest_port` | number | `1078` | JT/T 1078 ingest. |
| `media_http_port` | number | `8080` | HTTP-FLV / fMP4. Passed explicitly; the binary's own default is `:8090`. |

### Backing services

| Name | Type | Default | Description |
|---|---|---|---|
| `db_secret_arn` | string | — | Secrets Manager ARN of the connection JSON. Validated to be an ARN, so a raw password cannot be passed here. |
| `db_secret_dsn_key` | string | `dsn` | JSON key holding the complete DSN, sslmode included; empty means the whole value is the DSN. |
| `db_secret_kms_key_arn` | string | `""` | CMK the secret is encrypted with. Supply it — see KMS above. |
| `gateway_dsn_flag_supported` | bool | `false` | Flip to `true` once the binary has `-dsn-env`. |
| `db_endpoint` | string | — | Postgres writer host. Descriptive only; not a component of the DSN. |
| `db_port` | number | `5432` | Descriptive only. |
| `db_name` | string | — | Descriptive only. |
| `nats_endpoint` | string | — | Empty omits `-nats`, degrading the gateway to an in-process bus. |
| `media_bucket_name` | string | — | Clips and archived frames. |
| `capture_bucket_name` | string | — | Gateway frame captures. Separate bucket, separate grant — it holds credentials. |

### Sizing

| Name | Type | Default |
|---|---|---|
| `gateway_cpu` | number | `1024` |
| `gateway_memory` | number | `4096` |
| `media_cpu` | number | `2048` |
| `media_memory` | number | `4096` |

### Scaling

| Name | Type | Default | Description |
|---|---|---|---|
| `gateway_desired_count` | number | `3` | Also the autoscaling floor, and the blast radius of one task loss. |
| `gateway_max_count` | number | `30` | |
| `media_desired_count` | number | `2` | |
| `media_max_count` | number | `20` | |
| `connections_per_task` | number | `8000` | The control plane's target metric. Capped at 60000 by validation. |
| `gateway_scale_out_cooldown` | number | `60` | |
| `gateway_scale_in_cooldown` | number | `900` | Validated to be ≥ scale-out. |
| `media_scale_out_cooldown` | number | `60` | |
| `media_scale_in_cooldown` | number | `300` | |
| `media_cpu_target` | number | `60` | |
| `media_mbps_per_task` | number | `400` | Viewer egress ceiling per media task. |

### Lifecycle and observability

| Name | Type | Default | Description |
|---|---|---|---|
| `gateway_stop_timeout` | number | `120` | Fargate's ceiling. Must exceed TG deregistration delay. |
| `media_stop_timeout` | number | `60` | |
| `gateway_container_health_check_command` | list(string) | `[]` | Empty on purpose; see Health checks. |
| `media_container_health_check_command` | list(string) | `[]` | Likewise. |
| `log_retention_days` | number | `30` | Validated against CloudWatch's accepted values. |
| `tags` | map(string) | `{}` | Merged into every resource. |

## Outputs

| Name | Description |
|---|---|
| `gateway_service_name` | ECS service name of the control plane. |
| `media_service_name` | ECS service name of the media plane. |
| `gateway_security_group_id` | Pass to `modules/data` as a `client_security_group_id`. |
| `media_security_group_id` | As above. |
| `gateway_task_role_arn` | Runtime principal for bucket and KMS key policies. |
| `media_task_role_arn` | As above. |
| `gateway_log_group_name` | For metric filters and dashboards in `modules/observability`. |
| `media_log_group_name` | As above. |

---

## Known gaps

- **The media plane has no NATS or S3 wiring in the binary yet.**
  `cmd/media/main.go` now has `-nats` and records to object storage, so both the
bus endpoint and the media bucket are passed through to it. This is the one thing standing between this module and a
  production-ready control plane.
- The gateway currently hardcodes tenant `default` (`canonical.TenantID("default")`),
  so bus subjects are single-tenant regardless of what is deployed.
- ECS Exec is not enabled. Turning it on means adding `ssmmessages:*` to both
  task roles, which grants an interactive shell into a process holding live
  device credentials; it should be a deliberate, audited decision rather than a
  default.
