# modules/network

The VPC the platform lives in: three subnet tiers across N availability zones,
per-AZ NAT, the VPC endpoints that keep routine traffic off NAT, and flow logs
to CloudWatch.

It creates no compute, no data stores and no load balancers. It hands out
subnet IDs and gets out of the way.

## Inputs

| Name | Type | Default | Purpose |
|---|---|---|---|
| `name_prefix` | string | — | Prefix on every resource name. |
| `vpc_cidr` | string | — | CIDR for the VPC. `/16`–`/20`. |
| `az_count` | number | — | Availability zones to span. |
| `flow_log_retention_days` | number | `90` | Retention on the flow log group. |
| `interface_endpoint_services` | list(string) | `["ecr.api","ecr.dkr","logs","secretsmanager","kms"]` | Short service names for interface endpoints. `secretsmanager` and `kms` are required and validated as such. |
| `tags` | map(string) | `{}` | Merged into every resource. |

## Outputs

`vpc_id`, `vpc_cidr`, `azs`, `public_subnet_ids`, `private_subnet_ids`,
`data_subnet_ids`, `nat_gateway_ids`, `nat_public_ips`,
`public_route_table_id`, `private_route_table_ids`, `data_route_table_id`,
`vpc_endpoint_security_group_id`, `flow_log_group_name`.

Every list output is in AZ order and the orders agree with each other, so
`private_subnet_ids[i]` and `data_subnet_ids[i]` are in `azs[i]`.

## Decisions

### Three tiers, and the third one has no way out

Public subnets hold load balancer ENIs and NAT gateways and nothing else.
Private subnets hold ECS tasks. The data tier holds RDS and ElastiCache and is
associated with a route table that has **no default route at all** — not to a
NAT gateway, not to the internet gateway.

That is the point rather than an oversight. The README of the platform is
explicit that the credential store is the one piece of state that must never be
lost, and that the JT/T 808 authentication code is an unrotatable bearer token
written once to device flash. A database that cannot route off the VPC cannot
exfiltrate that store even if the engine itself is compromised, because there
is no path — which is a stronger statement than any security group or IAM
policy can make. The S3 gateway endpoint is associated with the data route
table so backups and any S3-resident state still work; a gateway endpoint is a
route to a prefix list, not a route to the internet.

The addressing plan cuts the VPC into 64 equal blocks: 0–15 public, 16–31
private, 32–47 data, 48–63 unallocated. A subnet's tier is therefore readable
from its CIDR during an incident without looking anything up, and a fourth tier
can be added later without renumbering anything already deployed. On the
default `10.40.0.0/16` each subnet is a `/22`.

### One NAT gateway per AZ, not one shared

A shared NAT gateway is the cheaper option and it is the wrong one here.

*Availability.* A single NAT gateway lives in one AZ. When that zone degrades,
every zone loses egress, so a failure that should have cost one third of
capacity costs all of it. Per-AZ NAT keeps a zone's failure inside that zone —
which is the whole reason for spanning three AZs in the first place.

*Cost.* The obvious comparison is "3 × hourly charge versus 1 ×", and per-AZ
loses it. But a shared NAT also charges inter-AZ data transfer on every byte
the other two zones send through it, on top of the NAT processing charge those
bytes would incur anyway. The break-even is low, and this platform is
continuously pushing media objects and log volume.

*What actually reduces the bill* is not sharing a NAT but not using it. Hence
the endpoints below.

### VPC endpoints: partly reachability, mostly a cost line item

Two separate reasons, and the second is the one that bites late.

**Reachability.** The data tier has no NAT route at all, and the private tier
should not depend on one for anything that happens on every task start. Two of
the endpoints are load-bearing rather than economical:

- **`secretsmanager`** — the gateway task reads its database credentials at
  start-up. Without the endpoint the task fails at boot, which is the good
  case; the bad case is that it works in one subnet tier and not another.
- **`kms`** — the secret and the RDS storage are encrypted with a
  customer-managed key, so decrypting the secret means reaching KMS.

Both are validated as mandatory members of `interface_endpoint_services`, so
removing them is a plan-time error with an explanation rather than a runtime
failure someone has to debug.

**Cost.** NAT gateways charge per GB processed, and on a fleet this size the
traffic that recurs forever is not interesting traffic — image pulls on every
task start and log shipping on every line. That is a persistent per-GB charge
proportional to fleet size and deploy frequency, and it is exactly the kind of
line item people discover months later when someone finally reads the bill by
service. Routing it through endpoints instead is the fix, and it has to be done
at build time because retrofitting it means a change window on a live fleet.

- **S3 (gateway endpoint).** Free — no hourly charge, no processing charge.
  Container image layers live in S3, so this alone takes the bulk of every
  task start off NAT, along with media object writes.
- **`ecr.api` and `ecr.dkr` (interface).** The ECR control plane calls. Without
  them, every task launch during a scale-out event pays NAT processing.
- **`logs` (interface).** Log volume is continuous and grows with the fleet.
  This is the one that compounds.

Interface endpoints are not free — an hourly charge per AZ per endpoint plus a
processing charge — so this is a real trade, not a free win. The defaults are
the two mandatory ones plus the three whose traffic is proportional to fleet
size or deploy frequency; add more only when a flow log query shows the NAT
traffic to justify it. The list is a variable for exactly that reason.

All interface endpoints share one security group admitting 443 from the VPC
CIDR. Scoping it to the task security groups would be tighter, but it would
mean threading security group IDs from `modules/compute` back into the network
module, inverting the dependency for a marginal gain on AWS-managed endpoints
that only ever answer. There is deliberately no egress rule: an endpoint ENI
never initiates a connection.

`private_dns_enabled` is on so the standard SDK endpoint hostnames resolve to
the ENIs with no application configuration at all — an application that has to
be told about an endpoint will eventually be deployed somewhere it was not told
about. That in turn is why `enable_dns_hostnames` and `enable_dns_support` are
both set on the VPC: without them `private_dns_enabled` silently does nothing,
and the failure mode is traffic that still works and still costs money.

### Flow logs

`traffic_type = ALL`, one-minute aggregation, retained for 90 days by default.

The security posture rests on a claim — that devices only ever contact
endpoints inside the private M2M APN, and that the plaintext JT/T 808 path is
never exposed anywhere else. That claim needs evidence, and rejected flows are
not evidence: they show what was blocked, not what happened. Accepted flows
are. One-minute aggregation rather than the ten-minute default so a flow record
can be correlated against a specific gateway session event; ten-minute buckets
smear a device's connect/disconnect into uselessness.

Retention should track the audit window rather than the debugging window. The
default is generous relative to the 72-hour audit report because the expensive
question is always asked late.

### Opt-in zones are filtered out

`data "aws_availability_zones"` filters to `opt-in-not-required`. Local Zones
and Wavelength zones appear in the unfiltered list but do not offer the full
service surface; a subnet placed in one fails later at RDS or interface
endpoint creation rather than here, with a much worse error.

The AZ list is also checked against `az_count` in a `precondition` on the VPC,
so requesting more zones than the region has fails at plan time with a message
that names the region and the count.

## Known limits

- IPv6 is not configured. Neither protocol nor the device firmware profiles
  give any indication of IPv6 support, and adding it later is additive.
- Network ACLs are left at the VPC default (allow all). Security groups are
  the enforcement point; NACLs are stateless and, on a platform whose
  connections live for days, are an effective way to break something subtly.
- The data tier's isolation depends on nobody adding a route to
  `data_route_table_id` later. That is worth a policy check in CI.
