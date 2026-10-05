# modules/data — the platform's durable state.
#
# This module protects device_credential. A JT/T 808 device registers once in
# its life, writes the returned authentication code to flash, and replays it
# forever; there is no remote re-registration path. Losing this database does
# not degrade the platform, it strands the fleet — recovery means physically
# visiting every vehicle. Everything below that looks over-cautious is bought
# with that in mind. See README.md.

terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
      # The DR alias lets this module create a vault in another region. The
      # caller supplies it; the module never configures a provider itself.
      configuration_aliases = [aws.dr]
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

data "aws_partition" "current" {}

locals {
  db_identifier = "${var.name_prefix}-postgres"
  db_port       = 5432
  redis_port    = 6379

  # Only the major version is pinned; RDS resolves the latest supported minor
  # and auto_minor_version_upgrade keeps it there.
  engine_family = "postgres${var.engine_version}"

  # --- What a device costs, on disk ----------------------------------------
  #
  # Measured, not estimated: 500,000 rows of the same data against live
  # PostgreSQL 17 + PostGIS, after dropping two indexes that served no query
  # this platform issues (a GiST index for geofencing that is not implemented,
  # and one leading on tenant_id, which is the constant 'default' on every row
  # in every deployment). 462.2 B/row before, 316.7 B/row after.
  #
  #   316.7 B/row x 8,640 reports/device/day (one every 10 s) = 2.61 MiB/day
  #
  # Kept as locals rather than variables because they are properties of the
  # schema, not of a deployment: changing them without re-measuring makes the
  # capacity check below lie.
  location_mib_per_device_day = 2.61

  storage_ceiling_gib = ceil(var.allocated_storage * var.max_allocated_storage_factor)

  # -1 means keep forever, which is not a capacity that can be computed.
  location_capacity_devices = (
    var.location_retention_days == -1
    ? 0
    : floor(local.storage_ceiling_gib * 1024 / (local.location_mib_per_device_day * var.location_retention_days))
  )

  tags = merge(var.tags, {
    Module = "data"
    Tier   = "data"
  })
}

# A suffix on names that cannot be reused immediately after deletion.
# Secrets Manager keeps a deleted secret's name reserved for its recovery
# window, and a final snapshot identifier is unique forever; without a suffix,
# recreating this stack inside 30 days fails on a name clash at the worst
# possible moment.
resource "random_id" "suffix" {
  byte_length = 3
}

# How large a fleet this volume can actually hold.
#
# A check rather than a validation, deliberately. The right response to "the
# ceiling is smaller than the target" is to SEE it on every plan and decide —
# raise max_allocated_storage_factor, shorten retention, or accept it for a
# pilot — not to be blocked from applying an unrelated change. The failure this
# exists to prevent is applying the default, shipping devices, and discovering
# the ceiling in production, where a full volume blocks writes to the table that
# holds device_credential.
check "storage_capacity" {
  assert {
    condition = var.location_retention_days == -1 || local.location_capacity_devices >= var.target_device_count
    error_message = join(" ", [
      "STORAGE CEILING IS BELOW THE TARGET FLEET.",
      "allocated_storage ${var.allocated_storage} GiB x max_allocated_storage_factor",
      "${var.max_allocated_storage_factor} = ${local.storage_ceiling_gib} GiB, which at",
      "${var.location_retention_days}-day retention and ${local.location_mib_per_device_day} MiB",
      "per device-day holds about ${local.location_capacity_devices} devices —",
      "against a target_device_count of ${var.target_device_count}.",
      "Raise max_allocated_storage_factor (billed only for what is allocated),",
      "shorten location_retention_days, or lower target_device_count if this",
      "environment is a pilot. A full volume on this instance blocks writes to",
      "device_credential, which is the fleet.",
    ])
  }

  assert {
    condition = var.location_retention_days != -1
    error_message = join(" ", [
      "location_retention_days is -1 (keep forever), so the location table grows",
      "without bound and no storage ceiling is sufficient. At the target fleet",
      "size that is roughly 274 GB per day. This is only defensible for a",
      "short-lived environment; nothing will reclaim the space.",
    ])
  }
}

# --------------------------------------------------------------------------
# Encryption key
#
# One customer-managed key for the whole data tier: the RDS volume, its
# snapshots, Performance Insights, the master-password secret and the Redis
# at-rest data. A customer-managed key rather than the AWS-managed default
# because snapshots encrypted with the default key cannot be shared with
# another account, and account-level recovery is a scenario this data warrants.
#
# The key carries prevent_destroy for the same reason the database does:
# scheduling this key for deletion silently converts every snapshot taken with
# it into ciphertext nobody can read, and that is discovered during a restore.
# --------------------------------------------------------------------------

resource "aws_kms_key" "data" {
  description             = "${var.name_prefix} data tier: RDS volume and snapshots, Redis at rest, master password secret"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  tags = merge(local.tags, { Name = "${var.name_prefix}-data" })

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "data" {
  name          = "alias/${var.name_prefix}-data"
  target_key_id = aws_kms_key.data.key_id
}

# --------------------------------------------------------------------------
# Master credentials
#
# Generated here, written to Secrets Manager, and never surfaced as an output.
# The module exposes only the secret ARN, so a consumer grants its task role
# read access to one secret rather than passing a password through variables,
# CI logs and plan output.
# --------------------------------------------------------------------------

resource "random_password" "master" {
  length = 40

  # RDS rejects '/', '@', '"' and space in a master password, and a DSN is
  # assembled from this value, so characters that need URL escaping are
  # excluded rather than escaped at every call site.
  override_special = "!#$%&*()-_=+[]{}<>:?"
  special          = true
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
  min_special      = 2
}

resource "aws_secretsmanager_secret" "db" {
  name        = "${var.name_prefix}/postgres/master-${random_id.suffix.hex}"
  description = "Postgres master credentials for ${local.db_identifier}"
  kms_key_id  = aws_kms_key.data.arn

  # The maximum window. Deleting this secret while the database still exists
  # locks administrators out of the instance that holds device_credential.
  recovery_window_in_days = 30

  tags = local.tags
}

resource "aws_secretsmanager_secret_version" "db" {
  secret_id = aws_secretsmanager_secret.db.id

  # Same shape as the RDS-managed secret format, plus a ready-made DSN so the
  # gateway's -dsn flag is a single lookup. sslmode=require, not disable: the
  # authentication code is stored as issued (see migration 0001), so it crosses
  # this connection in a readable form.
  secret_string = jsonencode({
    engine   = "postgres"
    username = var.master_username
    password = random_password.master.result
    host     = aws_db_instance.postgres.address
    port     = aws_db_instance.postgres.port
    dbname   = var.db_name
    dsn      = "postgres://${var.master_username}:${urlencode(random_password.master.result)}@${aws_db_instance.postgres.endpoint}/${var.db_name}?sslmode=require"
  })
}

# --------------------------------------------------------------------------
# Network placement and reachability
# --------------------------------------------------------------------------

resource "aws_db_subnet_group" "postgres" {
  name       = "${var.name_prefix}-postgres"
  subnet_ids = var.subnet_ids

  tags = merge(local.tags, { Name = "${var.name_prefix}-postgres" })
}

resource "aws_security_group" "db" {
  name        = "${var.name_prefix}-postgres"
  description = "Postgres. Ingress only from named client security groups."
  vpc_id      = var.vpc_id

  # No egress rules. RDS never initiates a connection, and security groups are
  # stateful, so replies to accepted connections flow regardless.

  tags = merge(local.tags, { Name = "${var.name_prefix}-postgres" })

  lifecycle {
    create_before_destroy = true
  }
}

# One rule per client group. Empty list means no rules: the root composition
# attaches them itself to break the compute/data dependency cycle.
resource "aws_vpc_security_group_ingress_rule" "db_from_clients" {
  for_each = toset(var.client_security_group_ids)

  security_group_id            = aws_security_group.db.id
  referenced_security_group_id = each.value
  ip_protocol                  = "tcp"
  from_port                    = local.db_port
  to_port                      = local.db_port
  description                  = "Postgres from ${each.value}"

  tags = local.tags
}

resource "aws_security_group" "redis" {
  name        = "${var.name_prefix}-redis"
  description = "ElastiCache Redis. Ingress only from named client security groups."
  vpc_id      = var.vpc_id

  tags = merge(local.tags, { Name = "${var.name_prefix}-redis" })

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "redis_from_clients" {
  for_each = toset(var.client_security_group_ids)

  security_group_id            = aws_security_group.redis.id
  referenced_security_group_id = each.value
  ip_protocol                  = "tcp"
  from_port                    = local.redis_port
  to_port                      = local.redis_port
  description                  = "Redis from ${each.value}"

  tags = local.tags
}

# ElastiCache publishes slow and engine logs to CloudWatch over the node's
# network path. In an isolated subnet that needs either a NAT route or a
# com.amazonaws.<region>.logs interface endpoint; without one, log delivery is
# the only thing that fails, not the cache.
resource "aws_vpc_security_group_egress_rule" "redis_logs" {
  security_group_id = aws_security_group.redis.id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
  description       = "CloudWatch Logs delivery for slow/engine logs"

  tags = local.tags
}

# --------------------------------------------------------------------------
# Postgres
# --------------------------------------------------------------------------

resource "aws_db_parameter_group" "postgres" {
  name_prefix = "${var.name_prefix}-postgres-"
  family      = local.engine_family
  description = "PostGIS telematics workload for ${local.db_identifier}"

  # The authentication code is a bearer token the protocol already sends in
  # cleartext over the APN; there is no reason to repeat that inside the VPC.
  # Static parameter, so it lands on the next reboot.
  parameter {
    name         = "rds.force_ssl"
    value        = "1"
    apply_method = "pending-reboot"
  }

  # Query-shape statistics are what make "which console query is scanning every
  # location partition" answerable at all. Static parameter.
  parameter {
    name         = "shared_preload_libraries"
    value        = "pg_stat_statements"
    apply_method = "pending-reboot"
  }

  # Ingest is pipelined batches of a few hundred INSERTs; a statement over a
  # second is a partition-pruning or index problem, not normal load.
  parameter {
    name  = "log_min_duration_statement"
    value = "1000"
  }

  # Attaching a daily partition takes an ACCESS EXCLUSIVE lock. If the
  # maintenance job ever collides with a long console query, fail the DDL in a
  # minute rather than queue every ingest write behind it.
  parameter {
    name  = "lock_timeout"
    value = "60000"
  }

  # A console query left open holds back vacuum on the live location partition.
  parameter {
    name  = "idle_in_transaction_session_timeout"
    value = "600000"
  }

  parameter {
    name  = "log_autovacuum_min_duration"
    value = "0"
  }

  tags = local.tags

  lifecycle {
    create_before_destroy = true
  }
}

# Enhanced monitoring reports at OS level (per-process, per-device I/O), which
# is the difference between "the database is slow" and "autovacuum on last
# month's location partition is saturating the volume".
data "aws_iam_policy_document" "rds_monitoring_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["monitoring.rds.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "rds_monitoring" {
  name_prefix        = "${var.name_prefix}-rds-mon-"
  assume_role_policy = data.aws_iam_policy_document.rds_monitoring_assume.json
  tags               = local.tags
}

resource "aws_iam_role_policy_attachment" "rds_monitoring" {
  role       = aws_iam_role.rds_monitoring.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
}

resource "aws_db_instance" "postgres" {
  identifier = local.db_identifier

  engine         = "postgres"
  engine_version = var.engine_version
  instance_class = var.instance_class

  # PostGIS is available as an extension on this engine version; the extension
  # is created by the application's migration 0001 (CREATE EXTENSION postgis),
  # not here. Terraform has no way to run SQL against a private instance, and
  # the migration runner already owns schema state and refuses to start on a
  # checksum mismatch.
  db_name  = var.db_name
  username = var.master_username
  password = random_password.master.result
  port     = local.db_port

  db_subnet_group_name   = aws_db_subnet_group.postgres.name
  vpc_security_group_ids = [aws_security_group.db.id]
  publicly_accessible    = false
  multi_az               = var.multi_az

  # gp3 rather than gp2: baseline throughput does not depend on volume size, so
  # the ingest write rate is not a reason to over-provision capacity.
  storage_type          = "gp3"
  allocated_storage     = var.allocated_storage
  max_allocated_storage = ceil(var.allocated_storage * var.max_allocated_storage_factor)
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.data.arn

  parameter_group_name = aws_db_parameter_group.postgres.name

  # --- Durability. This block is the point of the module. ---
  #
  # backup_retention_period > 0 is also what enables point-in-time recovery, so
  # a bad migration can be rewound to the second before it ran.
  backup_retention_period   = var.backup_retention_period
  copy_tags_to_snapshot     = true
  delete_automated_backups  = false
  deletion_protection       = true
  skip_final_snapshot       = false
  final_snapshot_identifier = "${local.db_identifier}-final-${random_id.suffix.hex}"

  # Backups at 02:00-03:00 IST and maintenance an hour later: a fleet's quiet
  # hour, and outside it in every case the maintenance window would otherwise
  # collide with the backup.
  backup_window                   = "20:30-21:30"
  maintenance_window              = "sun:21:45-sun:22:45"
  auto_minor_version_upgrade      = true
  allow_major_version_upgrade     = false
  apply_immediately               = var.apply_immediately
  performance_insights_enabled    = true
  performance_insights_kms_key_id = aws_kms_key.data.arn

  performance_insights_retention_period = var.performance_insights_retention_period
  monitoring_interval                   = 60
  monitoring_role_arn                   = aws_iam_role.rds_monitoring.arn
  enabled_cloudwatch_logs_exports       = ["postgresql", "upgrade"]

  # Lets an operator or a task role connect with a short-lived IAM token
  # instead of the master password, so the secret stays a break-glass artefact.
  iam_database_authentication_enabled = true

  tags = merge(local.tags, {
    Name = local.db_identifier
    # Named on the instance because the tag travels to every snapshot.
    Criticality = "fleet-stranding"
  })

  lifecycle {
    # Refuses a destroy plan outright, including one caused by a change that
    # forces replacement (identifier, engine major version, subnet group). This
    # cannot be made conditional on a variable — see README.
    prevent_destroy = true

    # The master password is rotated out-of-band once the platform is live; a
    # rotation must not be reverted by the next apply.
    ignore_changes = [password]
  }
}

# --------------------------------------------------------------------------
# Redis
#
# The session directory and last-known position. A cache, never a source of
# truth: every value in it can be rebuilt from Postgres or from the next
# heartbeat. Configured to make that hard to forget — no snapshots, and an
# eviction policy that discards data under memory pressure rather than
# refusing writes.
# --------------------------------------------------------------------------

resource "aws_elasticache_subnet_group" "redis" {
  name       = "${var.name_prefix}-redis"
  subnet_ids = var.subnet_ids

  tags = local.tags
}

resource "aws_elasticache_parameter_group" "redis" {
  # ElastiCache parameter groups have no name_prefix argument, and a change
  # that forces replacement would collide with the existing name; the random
  # suffix plus create_before_destroy keeps that replacement possible.
  name        = "${var.name_prefix}-redis-${random_id.suffix.hex}"
  family      = "redis${split(".", var.redis_engine_version)[0]}"
  description = "Session directory and position cache for ${var.name_prefix}"

  # Evict rather than refuse writes. A full cache that starts returning OOM
  # errors would push failures into the device connection path, where the
  # correct behaviour is to fall through to Postgres. LRU is right because
  # access is strongly recency-biased: an active vehicle is read every few
  # seconds, a parked one not for days.
  parameter {
    name  = "maxmemory-policy"
    value = "allkeys-lru"
  }

  tags = local.tags

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_cloudwatch_log_group" "redis_slow" {
  name              = "/aws/elasticache/${var.name_prefix}/slow-log"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_cloudwatch_log_group" "redis_engine" {
  name              = "/aws/elasticache/${var.name_prefix}/engine-log"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

# --------------------------------------------------------------------------
# Redis AUTH
#
# Without a token, network reach IS authorization: anything in the gateway's
# security group can read the entire session directory (which device is on which
# node, right now) and the last-known position of every vehicle in the fleet.
# That is location data about identified vehicles under the DPDP Act, protected
# by nothing but a security group rule — and the same group is shared by every
# gateway task, so one compromised task or one over-broad rule is the whole
# cache.
#
# "It is only a cache" is true of the DATA's durability and false of its
# sensitivity: a cache of where every vehicle is is not less sensitive than the
# database it was derived from.
#
# The token is generated here and written to Secrets Manager on the same key as
# the database credential, never emitted as an output. AUTH requires TLS —
# otherwise the token itself crosses the wire in cleartext on every connection,
# which is worse than no token because it looks like protection.
# --------------------------------------------------------------------------

resource "random_password" "redis_auth" {
  # ElastiCache requires 16-128 printable characters and rejects '/', '"', '@'
  # and space. Excluding all specials is simpler than enumerating the survivors
  # and costs nothing at this length.
  length  = 64
  special = false
}

resource "aws_secretsmanager_secret" "redis_auth" {
  name        = "${var.name_prefix}/redis/auth-${random_id.suffix.hex}"
  description = "Redis AUTH token for ${var.name_prefix}-redis"
  kms_key_id  = aws_kms_key.data.arn

  # Shorter than the database secret's 30 days. Losing this locks clients out of
  # a cache that can be rebuilt, not out of the fleet's credential store.
  recovery_window_in_days = 7

  tags = local.tags
}

resource "aws_secretsmanager_secret_version" "redis_auth" {
  secret_id = aws_secretsmanager_secret.redis_auth.id

  # Same shape as the database secret: a ready-made URL alongside the parts, so
  # a consumer does no string assembly. rediss://, not redis:// — transit
  # encryption is on, and a client dialling plaintext gets a connection failure
  # rather than a warning.
  secret_string = jsonencode({
    engine     = "redis"
    auth_token = random_password.redis_auth.result
    host       = aws_elasticache_replication_group.redis.primary_endpoint_address
    port       = local.redis_port
    url        = "rediss://:${urlencode(random_password.redis_auth.result)}@${aws_elasticache_replication_group.redis.primary_endpoint_address}:${local.redis_port}"
  })
}

resource "aws_elasticache_replication_group" "redis" {
  replication_group_id = "${var.name_prefix}-redis"
  description          = "Session directory and last-known-position cache"

  engine         = "redis"
  engine_version = var.redis_engine_version
  node_type      = var.redis_node_type
  port           = local.redis_port

  # Cluster mode disabled: the working set is a few hundred bytes per device,
  # so this is sized for availability, not for sharding. A replica exists to
  # keep the cache warm through an AZ failure — losing it costs a repopulation
  # from Postgres, not data.
  num_cache_clusters         = var.multi_az ? 2 : 1
  automatic_failover_enabled = var.multi_az
  multi_az_enabled           = var.multi_az

  subnet_group_name    = aws_elasticache_subnet_group.redis.name
  security_group_ids   = [aws_security_group.redis.id]
  parameter_group_name = aws_elasticache_parameter_group.redis.name

  # No persistence, deliberately. Matching the local stack's
  # "--save '' --appendonly no", and for the same reason: if Redis could
  # survive a restart with its contents, something would eventually be built
  # that trusts those contents. Session state and last-known position are
  # derived data; a cold cache costs one repopulation, whereas a warm cache
  # holding a stale session directory after a failover is a device pinned to a
  # gateway node that no longer holds its socket.
  snapshot_retention_limit = 0

  at_rest_encryption_enabled = true
  kms_key_id                 = aws_kms_key.data.arn
  transit_encryption_enabled = var.redis_transit_encryption_enabled

  # AUTH. Only set when TLS is on: ElastiCache rejects the pair outright, and
  # the precondition below turns that into a readable message rather than an API
  # error. Without TLS the token would be sent in cleartext on every connection.
  auth_token                 = var.redis_transit_encryption_enabled ? random_password.redis_auth.result : null
  auth_token_update_strategy = "ROTATE"

  auto_minor_version_upgrade = true
  apply_immediately          = var.apply_immediately
  maintenance_window         = "sun:22:45-sun:23:45"

  log_delivery_configuration {
    destination      = aws_cloudwatch_log_group.redis_slow.name
    destination_type = "cloudwatch-logs"
    log_format       = "json"
    log_type         = "slow-log"
  }

  log_delivery_configuration {
    destination      = aws_cloudwatch_log_group.redis_engine.name
    destination_type = "cloudwatch-logs"
    log_format       = "json"
    log_type         = "engine-log"
  }

  tags = merge(local.tags, { Name = "${var.name_prefix}-redis" })

  lifecycle {
    precondition {
      condition     = var.redis_transit_encryption_enabled
      error_message = "redis_transit_encryption_enabled is false, so no AUTH token can be set: ElastiCache refuses AUTH without TLS, and sending a token over a plaintext connection would be worse than none. The result is a cache holding the session directory and every vehicle's last-known position, protected by a security group rule alone. Turn transit encryption on, or accept that reachability is the only authorization and record why."
    }

    # A rotation performed out of band must not be reverted by the next apply.
    ignore_changes = [auth_token]
  }
}

# --- Cross-region backup -----------------------------------------------------
#
# See the dr_region variable for why this is worth the complexity: the
# credential table is the only state here whose loss cannot be recovered from
# by any amount of rebuilding.

resource "aws_backup_vault" "primary" {
  count = var.dr_region == "" ? 0 : 1

  name        = "${var.name_prefix}-backup-vault"
  kms_key_arn = aws_kms_key.data.arn
  tags        = var.tags

  lifecycle {
    prevent_destroy = true
  }
}

# The destination vault is created by the aliased provider so that it lives in
# the DR region rather than the primary one.
resource "aws_backup_vault" "dr" {
  count    = var.dr_region == "" ? 0 : 1
  provider = aws.dr

  name = "${var.name_prefix}-backup-vault-dr"
  tags = var.tags

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_backup_plan" "database" {
  count = var.dr_region == "" ? 0 : 1

  name = "${var.name_prefix}-database-backup"
  tags = var.tags

  rule {
    rule_name         = "daily-with-cross-region-copy"
    target_vault_name = aws_backup_vault.primary[0].name

    # 02:00 UTC, chosen to sit outside the RDS maintenance and backup windows so
    # the two do not contend for I/O on the same instance.
    schedule = "cron(0 2 * * ? *)"

    lifecycle {
      delete_after = var.dr_retention_days
    }

    copy_action {
      destination_vault_arn = aws_backup_vault.dr[0].arn

      lifecycle {
        delete_after = var.dr_retention_days
      }
    }
  }
}

data "aws_iam_policy_document" "backup_assume" {
  count = var.dr_region == "" ? 0 : 1

  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["backup.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "backup" {
  count = var.dr_region == "" ? 0 : 1

  name               = "${var.name_prefix}-backup"
  assume_role_policy = data.aws_iam_policy_document.backup_assume[0].json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "backup" {
  count = var.dr_region == "" ? 0 : 1

  role       = aws_iam_role.backup[0].name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
}

resource "aws_backup_selection" "database" {
  count = var.dr_region == "" ? 0 : 1

  name         = "${var.name_prefix}-database"
  iam_role_arn = aws_iam_role.backup[0].arn
  plan_id      = aws_backup_plan.database[0].id
  resources    = [aws_db_instance.postgres.arn]
}
