# modules/bus — NATS JetStream cluster

The event bus the gateway depends on, run as ECS Fargate services in a cluster
this module does not own.

Read `jt-gateway/internal/bus/doc.go` first. It explains that the bus is not
only fan-out: commands are addressed to a *node* (`cmd.node.<nodeID>`), which is
what lets the gateway scale horizontally without anything else in the platform
knowing the cluster topology. Losing the bus does not stop devices reporting —
the gateway drops events onto the floor and counts them rather than blocking a
device socket — but it does stop every operator command, every consumer, and
every alarm.

There is no managed NATS on AWS, so this is a real cluster we operate.

## What it creates

- A Cloud Map private DNS namespace, `<name_prefix>-bus.local`.
- `replica_count` ECS services, one per node, each pinned to one subnet and
  registered under a stable name: `nats-0`, `nats-1`, `nats-2`.
- One EFS file system, one access point per node, mount targets in every
  private subnet.
- A security group admitting 4222 from named client groups, 6222 from itself,
  and 8222 from the VPC.
- A log group, an execution role, and a task role.

It never creates the ECS cluster. `cluster_id` is passed in.

## Inputs

| name | type | default | notes |
|---|---|---|---|
| `name_prefix` | string | — | prefix for every name |
| `vpc_id` | string | — | read for its CIDR |
| `private_subnet_ids` | list(string) | — | **ordered**; node *i* is pinned to subnet *i* |
| `cluster_id` | string | — | existing ECS cluster |
| `cluster_name` | string | — | naming and tagging only |
| `client_security_group_ids` | list(string) | `[]` | who may reach 4222 |
| `replica_count` | number | `3` | must be odd, ≥ 3 |
| `nats_image` | string | `nats:2.10.22-alpine` | must carry a tag or digest |
| `log_retention_days` | number | `30` | |
| `tags` | map(string) | `{}` | merged into everything |

## Outputs

| name | notes |
|---|---|
| `nats_endpoint` | comma-separated seed list for the app's `-nats` flag |
| `nats_security_group_id` | the root attaches the 4222 client rule to this |
| `nats_service_name` | common name of the per-node ECS services |
| `nats_log_group_name` | server logs: elections, route drops, JetStream errors |
| `nats_service_names`, `nats_node_endpoints`, `nats_namespace_name`, `nats_monitoring_urls`, `nats_efs_file_system_id` | additive conveniences |

## Why `replica_count` must be odd, and ≥ 3

JetStream replicates each stream with RAFT and also runs a RAFT metadata group
for the cluster itself. A RAFT group accepts a write only with a strict
majority. So what a cluster of *N* tolerates is `floor((N-1)/2)` simultaneous
losses:

| N | majority | failures tolerated | cost |
|---|---|---|---|
| 1 | 1 | 0 | 1× |
| 2 | 2 | **0** | 2× |
| 3 | 2 | 1 | 3× |
| 4 | 3 | **1** | 4× |
| 5 | 3 | 2 | 5× |

An even count is not merely wasteful, it is **worse than the odd number below
it**. Four nodes need three to write, so losing two makes the cluster
read-only — exactly as fragile as three nodes, at a third more money, a third
more replication traffic, and with a larger surface of things that can fail
independently. Two nodes are the sharpest version of the same mistake: they
tolerate nothing, so they are strictly less available than one node, because
either failure stops writes instead of only one of them.

That is why `replica_count` is validated rather than documented, and why the
root's `az_count` carries the matching `>= 3` validation. Three nodes in three
AZs survives losing an AZ. Three nodes in two AZs does not — losing the AZ
holding two of them leaves one node, which is a minority and refuses writes.
This module guarantees the spread by pinning node *i* to subnet *i* rather than
trusting Fargate's best-effort balancing (see below).

Read replicas of a *stream* are a separate setting: the app passes
`StreamReplicas` when it calls `EnsureStreams`. **Set it to 3.** The Go default
is 1 (`NATSConfig.StreamReplicas`: "Zero means one"), and a 1-replica stream on
a 3-node cluster is stored on exactly one node — the cluster gives you nothing
until the app asks for replication.

## Durability: EFS, and what it costs

**Events survive a redeploy.** The JetStream file store lives on EFS, one
directory per node, and a replaced task remounts the directory its predecessor
was writing. This is the non-obvious decision in the module, so here is the
whole tradeoff.

**Why not Fargate ephemeral storage.** Each node is its own ECS service, and ECS
does not coordinate deployments across services. Any change to the shared task
definition inputs — an image bump, a log-retention change, a new tag — replaces
all `replica_count` tasks *at the same time*, because Terraform applies the N
services in parallel and each independently begins its own rolling replacement.
With ephemeral storage that is a total loss of the streams on a routine image
bump, and simultaneously a loss of quorum, which is a much worse day than either
alone. Ephemeral storage would be defensible for a single ECS service replacing
tasks one at a time; it is not defensible for this topology.

**What EFS costs.** NATS' own guidance is a local disk, and it is right to give
it: the JetStream store is a write-ahead log, EFS is NFSv4.1, and every append
pays a network round trip instead of a page-cache write. Concretely, for this
platform:

- Expect single-digit milliseconds per store operation instead of microseconds.
  At 100k devices reporting every 20 s — roughly 5k messages/second across the
  cluster — the store is the throughput ceiling, not the network and certainly
  not CPU.
- `throughput_mode = "elastic"` is set for that reason. Bursting would work in
  testing, exhaust its credits days later, and stall the cluster with no change
  to blame.
- Infrequent Access lifecycle transitions are deliberately **not** configured.
  Every byte in the store is hot: it is what a recovering peer reads to catch
  up.

**If the store becomes the bottleneck**, the fix is not to tune EFS. It is to
move JetStream off Fargate onto EC2 with local NVMe instance storage, keep the
per-node identity and per-AZ pinning this module already establishes, and accept
that a node replacement then means a full catch-up from peers. That is a change
of `aws_ecs_service` launch type and volume, not a redesign.

**What is still not durable.** Commands are core NATS with no persistence, on
purpose — see the package doc. A command in flight when a node dies is lost, and
that is correct: a stored-and-replayed "format storage" is how a card gets wiped
by a message nobody remembers sending. Only the dispatcher retries.

## How the nodes find each other

Each node gets its own Cloud Map service, so it has a name that outlives the
task: `nats-0.<name_prefix>-bus.local`. ECS registers the task's ENI address on
start and deregisters it on stop, and the A record carries a 10-second TTL
because a stale answer here is a peer that cannot rejoin.

Cluster routes are then **explicit and complete**: every node is started with
`--routes` naming every peer, exactly as the upstream Kubernetes chart does with
per-pod names.

The tempting alternative — one Cloud Map service with `replica_count` tasks
behind it, and `--routes=nats://nats.<ns>:6222` resolving to N A records — is
not used. nats-server's handling of a route hostname that resolves to multiple
addresses is not documented behaviour (nats-io/nats-server#712 requested it and
was closed stale), and route gossip converging from a partial seed is a property
we would be relying on without a guarantee. On a quorum system the failure mode
is a cluster that comes up, looks healthy per-process, and cannot elect a
metadata leader. Not worth it to save two DNS names.

The same per-node identity is what makes AZ pinning possible. One ECS service
per node, each with a single subnet in its `network_configuration`, means the
zone of every quorum member is a fact in the configuration. A single service
with three tasks would leave placement to Fargate, which balances across subnets
*on a best-effort basis* — and best-effort is not what you want deciding whether
losing an AZ costs you one node or two.

Clients do not need any of this. `nats_endpoint` is a seed list; the client
connects to whichever node answers and learns the rest from the server's INFO
gossip.

## Security group

| port | from | why |
|---|---|---|
| 4222 | `client_security_group_ids` only | the client protocol. Referenced by security group, never by CIDR |
| 6222 | the NATS security group itself | cluster routes. Only NATS talks to NATS |
| 8222 | `monitoring_security_group_ids`, **empty by default** | monitoring |

No rule anywhere admits a public CIDR, and 8222 now admits **nothing at all**
unless a group is named for it. `/varz`, `/connz` and `/jsz` disclose account
names, every connected client with its address and subscriptions, and every
stream and consumer. On a broker whose subjects are `cmd.node.<id>` and `evt.>`,
that is a map of the fleet and of which gateway node holds which device's socket
— and it is unauthenticated. It used to be open to the entire VPC CIDR, which
nothing needed: the container's health check dials `127.0.0.1:8222` and never
crosses a security group, and an operator uses ECS Exec. Name a group here only
for something that genuinely scrapes it, such as a `nats-exporter` task.

## Transport security: there is none, and that is a follow-up, not a decision

**The broker runs with no TLS and no `authorization` block.** Read
`nats_transport_security` in the outputs before treating the event stream as
confidential or the command path as authorised. Anything a security group admits
to port 4222 can:

- publish `cmd.node.<id>` to any gateway node — the command set includes reboot,
  set-server-endpoint and format-SD;
- subscribe to `evt.>` and read every position report and alarm for the whole
  fleet;

in plaintext, on the wire, inside the VPC. **Network reachability is the entire
authorization model.** The client rule is by security-group reference rather
than CIDR, which is the right shape and is doing real work — but it means any
future workload placed in the gateway or media security group inherits full
control of the bus, and nothing about that would appear in a review of this
module.

**Why it was not fixed here.** Server TLS plus per-service NKey accounts is not a
Terraform-only change. It needs a certificate authority and a rotation story, a
`nats-server` configuration file mounted from somewhere (the current container
takes flags only), an operator/account/user hierarchy with subject permissions,
credentials distributed through Secrets Manager, and — the part that makes it
cross-team — a change to `bus.NATSConfig` in `jt-runtime` so the gateway and
media clients dial `tls://` and present credentials. Landing half of it severs
the bus for the whole fleet. It is a project, and pretending otherwise by
enabling TLS on one side would have been worse than leaving it documented.

**The precise follow-up**, in the order it has to happen:

1. Add `tls` and `authorization` to a `nats-server` config file; mount it (EFS
   or an SSM-sourced init) and replace the flag list in the task definition.
2. Issue an operator/account NKey hierarchy. Two accounts: one for the gateway
   with publish on `evt.>`, `finding.>`, `cmd.ack.>` and subscribe on
   `cmd.node.>`; one for the media plane with the inverse.
3. Store the seeds in Secrets Manager, grant each task role read on its own.
4. Extend `bus.NATSConfig` with credential and TLS options; ship it; only then
   enable enforcement on the server.

**The risk while it is open**, stated so nobody has to infer it: a compromise of
any workload in the gateway or media security group is a compromise of the
entire fleet's command channel, not merely of that workload. That is a
materially larger blast radius than the same compromise would have on the
Postgres or Redis paths, both of which now require a credential.

`client_security_group_ids` defaults to `[]` and **empty is the normal
production value.** The gateway needs `nats_endpoint` to start and NATS needs
the gateway's security group to admit it; declaring both inside modules is a
cycle Terraform cannot resolve. The root breaks it by attaching a standalone
`aws_vpc_security_group_ingress_rule` on 4222 against `nats_security_group_id`
once both ends exist. Passing the list here instead works fine when the caller
already has the client group from elsewhere.

Egress is open. Narrowing it belongs with the VPC endpoint policies in the
network module; doing it here would only encode a guess about which endpoints
exist.

## Deployment behaviour worth knowing

- **`deployment_minimum_healthy_percent = 0`, `maximum = 100`** — stop then
  start, never the reverse. Two tasks carrying the same NATS server name are
  rejected by their peers as duplicates, and both would be writing the same EFS
  access point. With `desired_count = 1` per service this is the only correct
  pair.
- **The container health check is `/healthz`**, which reports unhealthy until
  *this server's JetStream assets are current* — not merely until the process is
  listening. That is what makes it meaningful to gate on. The window
  (`startPeriod` 120 s, 8 × 15 s retries) is deliberately generous: when every
  node is replaced at once, no server can be current until enough peers return,
  and a tight window would kill them in a loop and prevent the very election it
  is waiting for.
- **Applying a task-definition change replaces every node at once.** EFS makes
  that survivable, but it is still a window with no quorum and no bus. For a
  planned image upgrade, roll one node at a time:
  `tofu apply -target='module.bus.aws_ecs_service.node[0]'`, wait for
  `/healthz`, then `[1]`, then `[2]`.
- **ECS Exec is enabled.** The monitoring port is closed by default, so this is
  the only way to run `nats server report jetstream` against a broker in a
  private subnet during an incident.

  **Every session is audited — but only because the cluster is configured for
  it.** `execute_command_configuration.logging` is a property of the ECS
  cluster, which the root composition owns, not this module. Left at the ECS
  default of `DEFAULT`, sessions are logged nowhere: an interactive shell on the
  machine holding the platform's event store, with no record that it happened.
  The root sets `OVERRIDE` with a KMS-encrypted log group at 365-day retention.
  If this module is reused against a cluster that does not, `enable_execute_command`
  is an unaudited shell into the fleet's event stream.

- **The JetStream EFS and the broker log group are encrypted with a
  customer-managed key** created here (`nats_kms_key_arn`), not the AWS-managed
  default. The store is not a cache: it holds every event a consumer has not yet
  acknowledged, plus the RAFT log naming which node accepted what. On the
  AWS-managed key there is no policy to inspect and no way to answer "who could
  decrypt this". The key carries `prevent_destroy` — scheduling it for deletion
  makes the store unreadable while every node keeps trying to mount it.

- **The execution role is inline and scoped, not `AmazonECSTaskExecutionRolePolicy`.**
  The managed policy grants ECR pull and CloudWatch Logs write on `Resource: "*"`
  — every repository and every log group in the account. This role needs one log
  group and, at most, a private mirror of the NATS image. The assume-role trust
  policy also carries `aws:SourceAccount` and `aws:SourceArn` conditions, matching
  `modules/compute`; without them any ECS task in any account that could name
  these role ARNs could assume them, and the task role carries write access to
  the JetStream RAFT store.

## Streams the app expects

From `bus.DefaultStreams()`:

| stream | subjects |
|---|---|
| events | `evt.>` |
| findings | `find.>` |
| command acks | `cmd.ack.>` |

Commands are absent on purpose. The gateway creates these itself at startup, so
this module does not; it provides the cluster they live in. Two settings the
app owns and this module cannot: `StreamReplicas` (set it to 3, see above) and
`StreamMaxBytes` (zero leaves the stream unbounded, which will eventually fill
the EFS directory — set it).
