# modules/data — Postgres (PostGIS) and Redis

The platform's durable state and its cache.

- **RDS for PostgreSQL 16**, holding the schema in
  `jt-gateway/migrations/0001_init.sql`: devices, credentials, sessions, the
  daily range-partitioned `location` table, alarms, protocol findings and the
  hash-chained audit log.
- **ElastiCache for Redis**, holding the session directory and last-known
  position. A cache. Never a source of truth.

## Why this database is configured the way it is

Read this before "simplifying" anything below.

A JT/T 808-2019 device registers **exactly once in its life**. It sends
`0x0100`, the platform answers with an authentication code, the device writes
that code to flash, and it replays the same code on every reconnect for the
rest of its service life. It never asks again — and there is no remote
re-registration path, because a device that believes it is registered will
never send another registration message. The protocol has no command that says
"forget your credential and register again".

So `device_credential` is not a table that would be inconvenient to lose. If it
is lost, every device in the field becomes permanently unauthenticatable, and
the only recovery is to physically visit each vehicle and re-flash it. For a
fleet of any size that is a truck-roll per vehicle, measured in months.

That single fact buys everything here:

| Setting | Value | Why |
|---|---|---|
| `deletion_protection` | `true` | An API call or console click cannot delete the instance. |
| `lifecycle { prevent_destroy }` | on the instance | Terraform refuses to *plan* a destroy — including a destroy caused by a change that forces replacement, such as editing the identifier or the subnet group. This is the guard that catches the accident `deletion_protection` does not: a refactor, not a delete. |
| `skip_final_snapshot` | `false` | If it is ever deleted deliberately, the data still exists afterwards. |
| `final_snapshot_identifier` | suffixed | Final snapshot names are unique forever; an unsuffixed name makes the *second* teardown fail at exactly the wrong moment. |
| `backup_retention_period` | 30 days | Also the point-in-time-recovery window. The realistic failure is logical — a bad migration, a fleet import that truncates the credential table — and it is typically noticed *weeks* later, when a device that has not reconnected in a month finally does and is refused. A 7-day window expires before the symptom appears. |
| `copy_tags_to_snapshot` | `true` | A snapshot that has lost its tags is a snapshot nobody can attribute during an incident, and the `Criticality = fleet-stranding` tag is exactly the one that must travel. |
| `delete_automated_backups` | `false` | Automated backups survive the instance being deleted. |
| `storage_encrypted` + CMK | on | Migration 0001 explains why the auth code is stored as issued rather than hashed: JT/T 808 sends it in cleartext on every reconnect, so hashing defends against nothing in the real threat model while destroying the only recovery path there is — reading the code back out to re-flash a device whose storage failed. The stated mitigation is *encryption at rest plus column grants*, and this module is the encryption-at-rest half. |
| `prevent_destroy` on the KMS key | on | Scheduling the key for deletion turns every snapshot taken with it into unreadable ciphertext. That is discovered during a restore, which is the worst possible time. |

### `prevent_destroy` cannot be conditional

`prevent_destroy` accepts only a literal — it is evaluated before variables are
resolved, so `prevent_destroy = var.is_production` is not valid HCL. It is
therefore always on here, including in scratch environments.

To tear down an environment deliberately: delete the `lifecycle` block (and set
`deletion_protection = false`) in a commit, apply that, then destroy. The extra
commit is the point — it makes the decision reviewable rather than a flag
someone set months ago and forgot.

## Postgres version and PostGIS

`engine_version = "16"`, matching the local stack's `postgis/postgis:16-3.4`.
RDS ships the PostGIS extension for Postgres 16 (3.4.x), which is what
migration 0001 needs: the `location` table stores `geography(Point, 4326)` and
is indexed with GiST, because every query the console runs is spatial.

Only the **major** version is pinned, so `auto_minor_version_upgrade` can take
patch releases in the maintenance window. `allow_major_version_upgrade` is
`false`: a major upgrade on this instance is a planned event.

**Terraform does not create the extension.** `CREATE EXTENSION postgis` lives in
migration 0001 and is applied by the gateway's migration runner at startup.
That is deliberate — the runner records a checksum per migration and refuses to
start when an applied migration has changed, so schema state has exactly one
owner. Terraform has no route to a private instance anyway.

## Secrets

The master password is generated with `random_password`, written to Secrets
Manager as JSON (`engine`, `username`, `password`, `host`, `port`, `dbname`,
`dsn`), and **never exposed as an output**. Consumers get `db_secret_arn` and
grant their task role `secretsmanager:GetSecretValue` on it plus `kms:Decrypt`
on `kms_key_arn`.

Two things to know:

- **The password is in the Terraform state file, in plaintext.** That is
  unavoidable with `random_password`, and it makes the state backend part of the
  security boundary: encrypted S3 backend, bucket policy restricted to the
  people who could read the secret anyway, state never committed.
- `ignore_changes = [password]` is set, so an out-of-band rotation (Secrets
  Manager rotation, or an operator's `ALTER ROLE`) is not reverted by the next
  apply. Rotate in Secrets Manager and the RDS instance together; Terraform
  will not fight you.

The secret name carries a random suffix. Secrets Manager reserves a deleted
secret's name for its recovery window (30 days here), so a stack recreated
inside a month would otherwise fail on a name clash.

## Security groups are the boundary

Both groups admit traffic **only** from security groups named in
`client_security_group_ids` — `aws_vpc_security_group_ingress_rule` with
`referenced_security_group_id`. There is no CIDR rule and no
`cidr_ipv4 = vpc_cidr` convenience anywhere in this module. The device fleet
reaches the platform over a private M2M APN and the protocol has no transport
security of its own; the credential store must not be reachable by anything
that merely holds an address in the VPC.

**`client_security_group_ids` defaults to `[]`, and the root composition passes
an empty list.** Compute needs the database endpoint to start, and the database
needs compute's security group to admit it — expressed inside the modules, that
is a dependency cycle Terraform cannot resolve. The root breaks it by creating
the ingress rules itself against `db_security_group_id` and
`redis_security_group_id`, using `db_port` and `redis_port` rather than
hardcoded numbers. With an empty list this module creates the groups and no
rules, so **nothing can connect until the root attaches them** — an empty
security group is the intended intermediate state, not a bug.

The DB group has no egress rules: RDS never initiates a connection and security
groups are stateful. The Redis group has one, HTTPS outbound, for CloudWatch
log delivery. In a genuinely isolated subnet that still needs a NAT route or a
`com.amazonaws.<region>.logs` interface endpoint (owned by the network module);
without one, only log delivery fails, not the cache.

## Redis has an AUTH token, because reachability is not authorization

`auth_token` is generated here, written to Secrets Manager on the same CMK as
the database credential, and exposed only as `redis_auth_secret_arn` — never as
an output value. Without it, anything in the gateway's security group could read
the **entire session directory** (which device is on which node, right now) and
the **last-known position of every vehicle in the fleet**. That is location data
about identified vehicles under the DPDP Act, and the only thing standing in
front of it was a security group rule shared by every gateway task.

"It is only a cache" is true of the data's *durability* and false of its
*sensitivity*. A cache of where every vehicle is is not less sensitive than the
database it was derived from.

**AUTH requires TLS**, and this module enforces that with a `precondition`
rather than letting ElastiCache reject the pair with an API error: a token sent
over a plaintext connection crosses the wire on every connect, which is worse
than no token because it looks like protection.
`redis_transit_encryption_enabled` defaults to `true`; setting it to `false`
now fails the plan with an explanation instead of silently producing an
unauthenticated cache.

`auth_token_update_strategy = "ROTATE"` and `ignore_changes = [auth_token]`, so
a rotation performed out of band is not reverted by the next apply.

**Nothing consumes this yet.** The gateway task definition in `modules/compute`
passes no Redis configuration at all — no endpoint, no token, no flag — so the
cache is provisioned and unused. Wiring it needs a compute change to inject
`redis_auth_secret_arn` as a secret and a gateway flag to read it. Until then
the token costs nothing and closes the hole before the first client arrives,
which is the only order in which that is cheap.

## Storage capacity is arithmetic, and it is printed on every plan

The `location` table is **daily** range-partitioned and dominates the volume.
Measured against live PostgreSQL 17 + PostGIS over 500,000 rows of the same
data, after dropping two indexes that serve no query this platform issues — a
GiST index for geofencing that is not implemented, and one leading on
`tenant_id`, which is the constant `'default'` on every row in every deployment:

```
  462.2 B/row  ->  316.7 B/row
  316.7 B x 8,640 reports/device/day (one every 10 s) = 2.61 MiB per device-day
```

So a device costs `2.61 MiB x location_retention_days` of steady-state storage,
and the ceiling translates directly into a fleet size:

```
  devices = allocated_storage x max_allocated_storage_factor x 1024
            / (2.61 x location_retention_days)
```

**At the defaults that is about 5,200 devices** — 100 GiB x 4 = 400 GiB, 30-day
retention — against a stated program target of 100,000, which needs roughly
7,650 GiB. The default is deliberately **not** raised to cover the target: that
is a twenty-fold cost increase and an operator's decision, not this module's.

What the module does instead is refuse to let the number be missed:

- the **`storage_capacity` check** compares the computed capacity against
  `target_device_count` (default 100,000) and prints the shortfall on every plan
  and apply, with the three levers named;
- a second assertion fires when `location_retention_days = -1` (keep forever),
  because then the table is unbounded and no ceiling is sufficient — at the
  target fleet size it grows about 274 GB/day;
- the **`location_storage_capacity` output** states the ceiling, the per-device
  cost, the supported fleet and a one-line verdict.

Checks rather than validations, so an unrelated apply is not blocked — the point
is that nobody applies the default, ships devices, and discovers the ceiling in
production, where a full volume blocks writes to the instance holding
`device_credential`.

`location_retention_days` here is **only** used for this arithmetic.
`modules/compute` is what enforces it, by passing `-retention-days` to the
gateway, whose maintenance job drops whole daily partitions. The root passes one
value to both so the two cannot disagree; if they did, this capacity figure
would describe a retention nobody was applying. The gateway's other retention
windows — alarms 180d, sessions 30d, findings 90d — are much smaller
contributors and are left to the binary's defaults.

## Redis is a cache. Do not make it a source of truth.

`snapshot_retention_limit = 0` — no backups, no persistence — mirroring the
local stack's `redis-server --save "" --appendonly no`, and for the same
reason. Everything Redis holds is derived: the session directory can be rebuilt
from open connections, last-known position from the `location` table or from
the next heartbeat, which arrives within 30 seconds.

If Redis could survive a restart with its contents intact, something would
eventually be written that trusts those contents — and the failure mode is
nasty and quiet. A warm cache restored after a failover holds a session
directory pointing devices at gateway nodes that no longer hold their sockets,
so commands dispatch into nowhere and the console shows vehicles as connected
when they are not. A cold cache costs one repopulation and is obviously cold.

Note that modern ElastiCache does not expose `appendonly` as a parameter at
all; snapshots are the only persistence available, and they are off. If someone
later wants durability here, the answer is Postgres, not Redis.

`maxmemory-policy = allkeys-lru`: evict under pressure rather than refuse
writes. A cache returning OOM errors pushes failures into the device connection
path, where the correct behaviour is to fall through to Postgres. Access is
strongly recency-biased — an active vehicle is read every few seconds, a parked
one not for days — so LRU discards the right keys.

`transit_encryption_enabled` defaults to **true**. The cache holds per-device
session state and last-known vehicle positions, which is location data about
identified vehicles. The cost is that clients must dial `rediss://`; a client
built for plaintext gets connection failures, not a warning. There is no Redis
client in the Go tree yet, which is why turning this on now is cheap — but
whoever writes it must configure TLS.

## Observability

- Performance Insights, on the module KMS key, 7-day retention by default (the
  free tier).
- Enhanced monitoring at 60s with a role created here — OS-level counters are
  what separate "the database is slow" from "autovacuum on last month's
  `location` partition is saturating the volume".
- `enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"]`. RDS creates
  those log groups itself; this module does not manage them, so their retention
  is the observability module's business.
- `pg_stat_statements` preloaded, `log_min_duration_statement = 1000`.

`rds.force_ssl = 1` is set: the auth code crosses this connection in a readable
form, so clients must connect with `sslmode=require` or better. The DSN in the
secret already does.

Two parameters exist because of the partitioned `location` table:
`lock_timeout = 60s` so that attaching a daily partition fails fast instead of
queueing every ingest write behind an `ACCESS EXCLUSIVE` lock, and
`idle_in_transaction_session_timeout = 10m` so a console query left open cannot
hold back vacuum on the live partition.

## Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `name_prefix` | string | — | Prefix for resource names; must be a valid DNS label fragment. |
| `vpc_id` | string | — | VPC holding the data tier. |
| `subnet_ids` | list(string) | — | Isolated data-tier subnets, at least two AZs. |
| `client_security_group_ids` | list(string) | `[]` | Security groups allowed to connect. Empty creates no rules — see above. |
| `instance_class` | string | — | RDS instance class. |
| `allocated_storage` | number | — | Initial GiB, 100–65536. |
| `multi_az` | bool | `true` | RDS standby and a Redis failover replica. |
| `tags` | map(string) | `{}` | Merged into everything. |
| `engine_version` | string | `"16"` | Postgres major version; must be one RDS ships PostGIS for. |
| `db_name` | string | `"platform"` | Initial database. |
| `master_username` | string | `"platform"` | Master user. |
| `backup_retention_period` | number | `30` | Days; also the PITR window. Minimum 7. |
| `max_allocated_storage_factor` | number | `4` | Storage autoscaling ceiling multiplier. |
| `performance_insights_retention_period` | number | `7` | Days. |
| `redis_node_type` | string | `"cache.t4g.medium"` | Sized by device count, not throughput. |
| `redis_engine_version` | string | `"7.1"` | Matches the local `redis:7`. |
| `redis_transit_encryption_enabled` | bool | `true` | Clients must use `rediss://`. |
| `log_retention_days` | number | `30` | For the ElastiCache log groups created here. |
| `apply_immediately` | bool | `false` | Immediate changes can reboot, dropping every gateway's pool. |

## Outputs

| Name | Description |
|---|---|
| `db_endpoint` | Postgres address, without port. |
| `db_port` | 5432. Exported so callers do not hardcode it. |
| `db_name` | Initial database name. |
| `db_secret_arn` | Secrets Manager ARN. The password is never output. |
| `db_instance_identifier` | For CloudWatch dimensions and alarms. |
| `db_security_group_id` | Attach client ingress rules here. |
| `redis_endpoint` | Primary endpoint. |
| `redis_port` | 6379. |
| `redis_security_group_id` | Attach client ingress rules here. |
| `kms_key_arn` | Data-tier CMK; needed alongside `db_secret_arn` for `kms:Decrypt`. |

## Operational notes

- **Test the restore.** Every guard here protects the ability to recover, and
  none of them proves recovery works. Restore a snapshot into a scratch VPC and
  check that `device_credential` has the row count you expect; do it on a
  schedule, not after an incident.
- A cross-region or cross-account snapshot copy is *not* configured here. It is
  the next thing to add if the fleet's value justifies it, and it is the reason
  the CMK is customer-managed: snapshots encrypted with the AWS-managed key
  cannot be shared with another account.
- `multi_az = false` is for scratch environments. It does not reduce the backup
  guarantees, only availability.
