variable "name_prefix" {
  description = "Prefix for every resource name in this module. Also seeds RDS/ElastiCache identifiers, which are DNS labels, so it must be lowercase and hyphen-safe."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}$", var.name_prefix))
    error_message = "name_prefix must be 2-21 chars, start with a letter, and contain only lowercase letters, digits and hyphens: it becomes part of RDS and ElastiCache identifiers, which are DNS labels."
  }
}

variable "vpc_id" {
  description = "VPC that holds the data tier. The security groups are created here."
  type        = string

  validation {
    condition     = can(regex("^vpc-[0-9a-f]+$", var.vpc_id))
    error_message = "vpc_id must look like vpc-0123456789abcdef0."
  }
}

variable "subnet_ids" {
  description = "Isolated data-tier subnet IDs, one per AZ. No route to the internet is expected or required."
  type        = list(string)

  validation {
    condition     = length(var.subnet_ids) >= 2
    error_message = "At least two subnets in different AZs are required: an RDS subnet group needs two AZs, and multi_az cannot fail over without a second one."
  }
}

variable "client_security_group_ids" {
  description = <<-EOT
    Security groups allowed to open connections to Postgres (5432) and Redis (6379).

    Source security groups only, never a CIDR: the device fleet reaches the
    platform over a private M2M APN with no transport security of its own, so
    the credential store must not be reachable from anything that merely
    happens to hold an address in the VPC.

    Empty is legitimate and is what the root composition passes. Compute needs
    the database endpoint before it can start, and the database needs compute's
    security group to admit it; declaring both inside the modules is a
    dependency cycle. The root breaks it by creating the ingress rules itself,
    against db_security_group_id / redis_security_group_id, once both ends
    exist. When the list is empty this module creates the groups and no rules —
    which means nothing can connect until those rules are attached.
  EOT
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for sg in var.client_security_group_ids : can(regex("^sg-[0-9a-f]+$", sg))])
    error_message = "client_security_group_ids must all look like sg-0123456789abcdef0. A CIDR is never accepted here."
  }
}

variable "instance_class" {
  description = "RDS instance class, e.g. db.m6g.large. Graviton (m6g/r6g) is the cost-per-connection default."
  type        = string

  validation {
    condition     = can(regex("^db\\.", var.instance_class))
    error_message = "instance_class must start with 'db.'."
  }

  validation {
    condition     = !can(regex("^db\\.t[23]\\.(micro|small)$", var.instance_class))
    error_message = "db.t2/t3.micro and .small cannot run PostGIS and the ingest write rate together; use at least db.t3.medium, and a non-burstable class in production."
  }
}

variable "allocated_storage" {
  description = <<-EOT
    Initial RDS storage in GiB. Storage autoscaling grows it up to
    allocated_storage x max_allocated_storage_factor, and no further.

    DO THE ARITHMETIC BEFORE SHIPPING DEVICES. The location table is DAILY
    range-partitioned and dominates this volume. Measured against live
    PostgreSQL 17 + PostGIS over 500,000 rows:

        316.7 bytes per location row
      x 8,640 reports per device per day  (one every 10 s)
      = 2.61 MiB per device-day

    So a device costs `2.61 MiB x location_retention_days` of steady-state
    storage, and the fleet the ceiling supports is

        devices = allocated_storage x max_allocated_storage_factor x 1024
                  / (2.61 x location_retention_days)

    At the defaults — 100 GiB x 4 = 400 GiB, 30-day retention — that is about
    5,200 devices, against a stated program target of 100,000. One hundred
    thousand devices at 30-day retention needs roughly 7,650 GiB.

    The default is NOT raised to cover the target, deliberately: that is a
    twenty-fold cost increase and it is the operator's decision, not this
    module's. What this module does instead is put the number in front of you —
    see the `storage_capacity` check, which prints the supported fleet size on
    every plan, and the `location_storage_capacity` output.

    The failure being designed against is applying the default, shipping
    devices, and discovering the ceiling in production. A full volume on this
    instance is not a degraded service: it blocks writes to the table that holds
    device_credential.
  EOT
  type        = number

  validation {
    condition     = var.allocated_storage >= 100 && var.allocated_storage <= 65536
    error_message = "allocated_storage must be between 100 and 65536 GiB. Below 100 GiB gp3 baseline IOPS are too low for the location ingest batch rate."
  }
}

variable "location_retention_days" {
  description = <<-EOT
    Days of raw position track retained, used here ONLY to compute how large a
    fleet the storage ceiling supports.

    MUST MATCH the gateway's `-retention-days`, which is what actually enforces
    it by dropping whole daily partitions. The root passes one value to this
    module and to modules/compute so the two cannot drift; if they do, this
    module's capacity arithmetic describes a retention nobody is applying.

    Retention is what makes the volume bounded at all. Before it existed the
    table grew at ~274 GB/day at the target fleet size, which reaches the
    default 400 GiB ceiling in well under two days.
  EOT
  type        = number
  default     = 30

  validation {
    condition     = var.location_retention_days == -1 || var.location_retention_days > 0
    error_message = "location_retention_days must be positive, or -1 for keep-forever. Zero is not accepted: in the gateway's retention config zero means 'use the default', so a zero here would describe a retention that is not the one being applied."
  }
}

variable "target_device_count" {
  description = <<-EOT
    Fleet size this deployment is expected to reach, used by the
    `storage_capacity` check to compare intent against the configured ceiling.

    Default is the program's stated target rather than something small, so the
    check speaks up on a default apply rather than staying quiet until someone
    remembers to set it. Set it to the real number for this environment — a
    50-device pilot should not be warned that it cannot hold 100,000.
  EOT
  type        = number
  default     = 100000

  validation {
    condition     = var.target_device_count > 0
    error_message = "target_device_count must be positive."
  }
}

variable "multi_az" {
  description = "Run Postgres with a standby in a second AZ and Redis with an automatic-failover replica. Off is for scratch environments only."
  type        = bool
  default     = true
}

variable "tags" {
  description = "Tags merged into every resource this module creates."
  type        = map(string)
  default     = {}
}

# --------------------------------------------------------------------------
# Optional inputs. The root module is not expected to set these; they exist so
# that a value which is defensible today can be changed without editing the
# module.
# --------------------------------------------------------------------------

variable "engine_version" {
  description = <<-EOT
    Postgres major version. 16 is chosen because it is the version the local
    stack runs (postgis/postgis:16-3.4) and because RDS ships PostGIS 3.4 for
    it; the extension itself is created by migration 0001, not by Terraform.

    Only the major version is pinned so that auto_minor_version_upgrade can
    take patch releases during the maintenance window.
  EOT
  type        = string
  default     = "16"

  validation {
    condition     = contains(["15", "16", "17"], var.engine_version)
    error_message = "Pin a major version RDS supports the PostGIS extension on: 15, 16 or 17. Migration 0001 issues CREATE EXTENSION postgis and will fail without it."
  }
}

variable "db_name" {
  description = "Initial database name. Matches the local stack so a DSN differs only by host and credentials."
  type        = string
  default     = "platform"

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]{0,62}$", var.db_name))
    error_message = "db_name must start with a letter and contain only lowercase letters, digits and underscores."
  }
}

variable "master_username" {
  description = "Postgres master user. Application roles are created by migrations; this account is for administration and break-glass."
  type        = string
  default     = "platform"

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]{0,62}$", var.master_username)) && !contains(["rdsadmin", "postgres", "admin"], var.master_username)
    error_message = "master_username must be lowercase alphanumeric/underscore and must not be a reserved RDS name (rdsadmin, postgres, admin)."
  }
}

variable "backup_retention_period" {
  description = <<-EOT
    Days of automated backups, which is also the point-in-time-recovery window.

    30 days, not the 7-day default. The failure this protects against is a
    logical one — a bad migration, an errant DELETE, a fleet import that
    truncates device_credential — and those are frequently noticed weeks later,
    when a device that has not reconnected in a month finally does and is
    refused. A 7-day window would have expired before the symptom appears.
  EOT
  type        = number
  default     = 30

  validation {
    condition     = var.backup_retention_period >= 7 && var.backup_retention_period <= 35
    error_message = "backup_retention_period must be between 7 and 35 days. Zero disables automated backups and point-in-time recovery entirely, which for the device_credential table means the fleet is one mistake away from unrecoverable."
  }
}

variable "max_allocated_storage_factor" {
  description = <<-EOT
    Storage autoscaling ceiling as a multiple of allocated_storage. This is a
    HARD ceiling: RDS grows the volume up to it and then stops, and ingest into
    a range-partitioned table cannot pause for a disk-full.

    With the default allocated_storage of 100 GiB, a factor of 4 caps the volume
    at 400 GiB — about 5,200 devices at 30-day retention (2.61 MiB per
    device-day; see allocated_storage for the measurement). Raising this is the
    cheaper of the two knobs, because autoscaling only bills for what is
    actually allocated, whereas allocated_storage is billed from day one.

    A full volume here is not a degraded service. It blocks writes to the
    instance holding device_credential, and that table is the fleet.
  EOT
  type        = number
  default     = 4

  validation {
    condition     = var.max_allocated_storage_factor >= 1 && var.max_allocated_storage_factor <= 20
    error_message = "max_allocated_storage_factor must be between 1 and 20."
  }
}

variable "performance_insights_retention_period" {
  description = "Performance Insights retention in days. 7 is the free tier; 465 or 731 are the paid long-retention options."
  type        = number
  default     = 7

  validation {
    condition     = contains([7, 31, 62, 93, 124, 155, 186, 217, 248, 279, 310, 341, 372, 403, 434, 465, 731], var.performance_insights_retention_period)
    error_message = "performance_insights_retention_period must be 7, 731, or a multiple of 31 up to 465."
  }
}

variable "redis_node_type" {
  description = "ElastiCache node type. Redis holds the session directory and last-known position — a few hundred bytes per device — so it is sized by device count, not by throughput."
  type        = string
  default     = "cache.t4g.medium"

  validation {
    condition     = can(regex("^cache\\.", var.redis_node_type))
    error_message = "redis_node_type must start with 'cache.'."
  }
}

variable "redis_engine_version" {
  description = "ElastiCache Redis version. 7.1 matches the redis:7 image the local stack runs."
  type        = string
  default     = "7.1"
}

variable "redis_transit_encryption_enabled" {
  description = <<-EOT
    Terminate Redis connections with TLS.

    Default on: the cache holds per-device session state and last-known vehicle
    positions, which is location data about identified vehicles. The cost is
    that clients must dial rediss:// — a client configured for plaintext gets
    connection failures, not a warning. Set to false only if a client cannot do
    TLS, and record why.
  EOT
  type        = bool
  default     = true
}

variable "log_retention_days" {
  description = "CloudWatch retention for the ElastiCache slow/engine logs this module creates. RDS log groups are created by RDS itself and are not managed here."
  type        = number
  default     = 30

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
    error_message = "log_retention_days must be one of the values CloudWatch Logs accepts."
  }
}

variable "apply_immediately" {
  description = "Apply RDS/ElastiCache modifications at once instead of in the maintenance window. Immediate application of some changes causes a reboot, which drops every gateway's connection pool."
  type        = bool
  default     = false
}

variable "dr_region" {
  description = <<-EOT
    Region that database backups are copied to. Empty disables the copy.

    This exists for the credential table specifically. Region is already a
    one-way door for this platform, because device firmware holds the gateway's
    IP address — so a cross-region copy buys very little continuity: devices
    could not reach a replacement stack elsewhere until they were reprovisioned
    in person anyway.

    It is worth doing regardless, because the credential data is worth more than
    the region. With the credentials, a fleet can be recovered wherever the
    platform is rebuilt. Without them, every device is unauthenticatable and the
    fleet is bricked no matter where it is rebuilt.
  EOT
  type        = string
  default     = ""
}

variable "dr_retention_days" {
  description = "How long a copied backup is retained in the DR region."
  type        = number
  default     = 90

  validation {
    condition     = var.dr_retention_days >= 30
    error_message = "dr_retention_days must be at least 30: a shorter window than the local backup retention makes the copy pointless."
  }
}
