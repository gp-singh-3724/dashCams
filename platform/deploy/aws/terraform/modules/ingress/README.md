# modules/ingress

Two internet-facing Network Load Balancers with fixed Elastic IPs: one for the
JT/T 808 control plane, one for the JT/T 1078 media plane. Target groups for
the ECS services to register into, and the security groups that scope who may
reach them.

## Inputs

| Name | Type | Default | Purpose |
|---|---|---|---|
| `name_prefix` | string | — | Prefix on every resource name (≤21 chars). |
| `vpc_id` | string | — | VPC the target groups belong to. |
| `public_subnet_ids` | list(string) | — | One per AZ, in stable order. One EIP is allocated per entry. |
| `gateway_port` | number | `7808` | JT/T 808 listener. |
| `media_ingest_port` | number | `1078` | JT/T 1078 device upload listener. |
| `media_http_port` | number | `8080` | HTTP-FLV / fMP4 pull listener. |
| `media_http_health_path` | string | `/healthz` | Health check path on the HTTP target group. |
| `gateway_deregistration_delay` | number | `900` | Drain window for gateway targets, 600–3600. |
| `media_deregistration_delay` | number | `300` | Drain window for media targets. |
| `allowed_ingress_cidrs` | list(string) | `["0.0.0.0/0"]` | Sources permitted on the device-facing ports. |
| `enable_deletion_protection` | bool | `true` | Deletion protection on both load balancers. |
| `tags` | map(string) | `{}` | Merged into every resource. |

## Outputs

`gateway_nlb_arn`, `gateway_nlb_arn_suffix`, `gateway_dns_name`,
`gateway_eip_addresses`, `gateway_target_group_arn`,
`gateway_target_group_arn_suffix`, `gateway_security_group_id`,
`gateway_endpoint`, `media_nlb_arn`, `media_nlb_arn_suffix`, `media_dns_name`,
`media_eip_addresses`, `media_ingest_target_group_arn`,
`media_ingest_target_group_arn_suffix`, `media_http_target_group_arn`,
`media_http_target_group_arn_suffix`, `media_security_group_id`,
`media_ingest_endpoint`.

The `*_arn_suffix` outputs exist because CloudWatch's `AWS/NetworkELB`
namespace dimensions its metrics on the ARN suffix rather than the full ARN;
no dashboard or alarm can be built without them.

## The decision that matters: an Elastic IP per AZ, not a DNS name

**This is the most consequential choice in the whole deployment, and it is not
reversible.**

Open question 9 for the vendor is whether the firmware accepts a DNS hostname
or only a dotted quad. Fleet dashcams in this class routinely do the latter:
the server address is a configuration field holding four octets, and even where
a hostname is accepted the device typically resolves it once at boot and caches
the result for the life of the session — which, on a device that holds one TCP
socket open for days, means effectively forever.

The consequence is stated plainly in the platform README: *if only an IP, the
gateway's address is effectively burned into every device shipped, and changing
it means recovering the fleet one SMS at a time.* There is no remote
re-provisioning path that does not depend on the device already being able to
reach the platform. A vehicle that cannot reach the gateway is a vehicle
someone has to physically visit.

So the address must be one we own and can move between load balancers, not one
AWS assigns. Concretely:

- Each NLB uses `subnet_mapping` with an explicit `allocation_id`, so the
  address in each AZ is an `aws_eip` this module allocates.
- A DNS-only NLB is not an option. Its addresses are AWS-managed, are not
  guaranteed stable, and change on replacement — which is precisely the event
  the design has to survive.
- The addresses are exported as literal strings (`gateway_eip_addresses`,
  `media_eip_addresses`) rather than only as a DNS name, because they are an
  input to two external processes we do not control: the device provisioning
  run at manufacture, and the carrier's APN allow rules.
- Both EIP sets carry `lifecycle { prevent_destroy = true }`. Releasing an
  Elastic IP returns it to the AWS pool and it is not recoverable. A `tofu
  destroy` that silently takes those addresses with it would strand every
  shipped device, so it fails instead. Removing the addresses is a deliberate
  code edit, which is the correct amount of friction.

If it later turns out the firmware does accept and re-resolve DNS, keep the
EIPs anyway. They cost almost nothing while attached, and they are what makes
the carrier's allow list a one-time ticket rather than a standing dependency.

## Two load balancers, not one with more listeners

*Because the media address is a runtime value and the gateway address is not.*
JT/T 1078 has the platform name the media server's address and port inside the
`0x9101` command — the device is told where to send video at the moment a
stream is requested. That address is chosen per stream. The gateway address is
chosen once, at manufacture. Collapsing both onto one endpoint would throw away
the only freedom of movement the design has: the media plane can be moved,
resized or replaced without touching a single device.

*Because the planes scale on unrelated signals.* From the platform README: the
control plane carries tens of thousands of persistent, near-idle connections
and is bounded by file descriptors; the media plane carries tens of transient,
saturated connections and is bounded by CPU and egress bandwidth. Sharing a
load balancer couples a media traffic spike to the control plane that has to
keep working through it, and it merges the two planes' CloudWatch metrics into
an aggregate where neither signal is legible.

## Long-lived connections shape the target group settings

A JT/T 808 device opens a socket and keeps it open for days, reconnecting only
on loss. Every default in AWS's load balancing is tuned for HTTP request/
response and is wrong here.

- **`deregistration_delay = 900`** on the gateway target group (validated to at
  least 600). At the default 300 seconds a deploy or a scale-in event severs
  live sessions. Every affected device then reconnects and replays its
  authentication code, and they all do it at once — a thundering herd against
  the credential store during what should have been a routine deploy. A long
  drain instead lets sessions end by attrition as devices cycle naturally.
- **`connection_termination = false`**, so when the drain window does expire the
  remaining established connections are still not cut. The drain becomes a
  stop-accepting-new signal rather than a deadline. Combined with the long
  window this makes a deploy invisible to the fleet.
- **Cross-zone load balancing on.** Devices are pinned to one of the N
  addresses by whatever was written to their flash, and that distribution is
  arbitrary — nothing balances it. Without cross-zone, the zone whose address
  landed on a large batch overloads its own tasks while the other zones idle,
  and no amount of autoscaling fixes it because scaling is per-service, not
  per-AZ. The cost is inter-AZ data processing on roughly `(N-1)/N` of
  connections. On the control plane that is trivially affordable: 100k devices
  is about 2 MB/s in aggregate. On the media plane it is not trivial —
  0.5–4 Mbit/s per active stream — and if egress cost dominates later, the
  media load balancer is the first place to revisit, paired with zonal DNS
  client routing. It is left on for now because a saturated single zone is a
  worse failure than a larger bill.

The media target groups use a shorter 300-second drain: a stream is a transient
session a viewer can restart, not a fleet-wide reconnect.

## Health checks probe the HTTP surface, on a different port from the traffic

Two of the three target groups now health-check an application endpoint rather
than a TCP connect, and the gateway's does it on a port that carries no traffic
at all.

| Target group | Traffic port | Health check |
|---|---|---|
| `gateway` | 7808, TCP | **HTTP `/healthz` on 7809** (`gateway_operator_port`) |
| `media_ingest` | 1078, TCP | TCP connect on the traffic port |
| `media_http` | 8080, TCP | HTTP `/healthz` on the traffic port |

**Why not TCP on 7808.** JT/T 808 is a length-prefixed binary protocol framed by
`0x7E`, so there is no HTTP surface on the traffic port — and a TCP connect check
against it passes while the gateway is wedged, because the listener accepts
before the handler runs. Combined with `healthCheck = null` on the container
(correct: the distroless runtime image has no shell to exec one), that left a
gateway which had lost its database, its bus and its archive looking healthy to
every signal in the system. Descriptor exhaustion does present as a refused
accept, which a TCP check would catch — but the NLB's own connection metrics and
`UnHealthyHostCount` catch it too, so that is not a reason to prefer the
shallower probe.

**Why not HTTP on 7808 either.** An HTTP probe against a binary framed port is an
unparseable frame, and the gateway does not drop those silently: it records a
*finding* with the bytes preserved, on every interval, for every task, forever.
The corpus that exists to document what the vendor never specified would fill up
with the load balancer's own traffic.

**So the probe goes to 7809**, the operator API port, using the target group's
`health_check.port` override. That needs no listener on 7809 and creates none —
see `modules/compute/README.md` for why an unauthenticated-ish operator API must
never sit behind a listener on an internet-facing balancer, and how an operator
reaches it instead.

**`/healthz` is liveness only.** It returns 200 with the database down, the bus
down and the archive failing, so this is an improvement on the TCP check rather
than a solution. `gateway_health_check_path` exists to be moved to `/readyz` the
day the gateway serves one. Do not move it before that: a 404 fails the matcher
and deregisters every task in the control plane.

The media HTTP listener stays TCP even though its check is HTTP: the payload is a
long-lived FLV/fMP4 body that gains nothing from L7 handling and would only
inherit idle-timeout behaviour it does not want.

## `preserve_client_ip` is per target group, and `media_http` is the odd one out

| Target group | Preserved | Why |
|---|---|---|
| `gateway` | yes | Audit: prove devices only contact endpoints inside the APN. Also what makes per-device rate limiting possible. |
| `media_ingest` | yes | Same — a stream must be attributable to the device that sent it. |
| `media_http` | **no, explicitly** | Pulled by operators, not devices. |

NLB target groups default this to `true`, so `media_http` inherited preservation
by omission — which contradicted its own comment and the security group in front
of it. `modules/compute` admits only the VPC CIDR on the media HTTP port, so a
console reaching `:8080` from an `allowed_viewer_cidrs` range passed the load
balancer's security group, arrived at the task carrying its own source address,
and was dropped with nothing but a hung request to show for it. It is now `false`
on that group and stated rather than inherited.

## Client IP preservation, and what it means for the compute module

`preserve_client_ip = true` on both device-facing target groups.

The audit requirement is to prove devices only ever contact endpoints inside
the private APN. With the load balancer as the apparent source, every VPC flow
record and every gateway session log names the same handful of addresses, and
the claim becomes unfalsifiable — which is not the same as proven. Preservation
is also what makes per-device rate limiting and blocklisting possible at all,
which matters on a protocol where identity is a self-asserted, publicly known,
trivially spoofable IMEI.

**Consequence for whoever writes the ECS security groups:** with preservation
on, the task's security group sees the *device's* address, not the load
balancer's. Admitting the VPC CIDR, or the load balancer's security group by
reference, will not work — traffic will be dropped and targets will look
unhealthy for no visible reason. The task security group must admit
`allowed_ingress_cidrs` (the APN device range) on the gateway and media ingest
ports directly. This is the single most common way a client-IP-preserving NLB
is misconfigured.

## Security groups on the load balancers

Neither protocol has transport security. The authentication code is replayed in
the clear on every reconnect and the device asserts its own identity. The
private APN is what secures this path, so `allowed_ingress_cidrs` exists to
enforce that range at the edge as soon as the carrier supplies it.

The default is `0.0.0.0/0`. A closed default would silently strand the fleet on
first apply, which is a worse failure than a permissive default that is
obviously a to-do. **Narrow it before any device ships.** The media HTTP port is
scoped separately and stays open, since the console's egress addresses are not
known here; fronting it with CloudFront or an office range is the follow-up.

## Not here on purpose

- **Access logs.** NLB access logs need an S3 bucket with a specific bucket
  policy, and `modules/storage` owns buckets. Wire them once that module
  exists — they are the natural companion to the flow logs.
- **TLS.** There is nothing to terminate. Both protocols are plaintext TCP by
  specification; the APN is the boundary.
- **Autoscaling and target registration.** `modules/compute` registers the ECS
  services into the target group ARNs this module exports.

## Known limits and footguns

- **Target groups are named by `name_prefix`, not `name`.** AWS caps a target
  group `name_prefix` at six characters, so they appear as `gw-…`, `mdin-…`,
  `mdht-…` with the readable name in the `Name` tag. This is not cosmetic
  laziness: a fixed `name` cannot coexist with `create_before_destroy` (the
  replacement collides with the name the outgoing group still holds), and
  without `create_before_destroy` the destroy runs while the listener still
  references the group and fails outright. Any change that forces replacement —
  a port change, most obviously — would otherwise need manual intervention on a
  live fleet.
- **`prevent_destroy` on the Elastic IPs makes `tofu destroy` fail.** That is
  intended for the production workspace and a nuisance everywhere else. Tearing
  down a scratch environment means deleting the `lifecycle` block deliberately;
  there is no way to make `prevent_destroy` conditional in OpenTofu, and the
  wrong default here is unrecoverable rather than merely annoying.
- **`enable_deletion_protection` defaults to `true`** for the same reason. It
  *is* a variable, so a non-production workspace can set it to `false`.
- **Client IP preservation breaks hairpinning.** With preservation on, a target
  cannot reach the load balancer's own address. If the media plane ever needs to
  call the gateway, it must do so over an internal path, not through
  `gateway_eip_addresses`.
- **Shrinking `public_subnet_ids` releases an Elastic IP** — or rather, it tries
  to, and `prevent_destroy` stops it. Treat the list as append-only.
