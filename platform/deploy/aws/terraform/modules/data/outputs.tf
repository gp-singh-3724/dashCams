output "db_endpoint" {
  description = "Postgres address, without the port. Compose a DSN from this, db_port and db_name, or read the ready-made dsn field out of the secret."
  value       = aws_db_instance.postgres.address
}

output "db_port" {
  description = "Postgres TCP port. Exported rather than assumed so callers writing their own security group rules do not hardcode 5432."
  value       = aws_db_instance.postgres.port
}

output "db_name" {
  description = "Initial database name, the one migration 0001 is applied to."
  value       = aws_db_instance.postgres.db_name
}

output "db_secret_arn" {
  description = <<-EOT
    ARN of the Secrets Manager secret holding the master credentials as JSON
    (engine, username, password, host, port, dbname, dsn).

    The password itself is never an output. A consumer grants its task role
    secretsmanager:GetSecretValue on this ARN and kms:Decrypt on the key, and
    reads it at startup.
  EOT
  value       = aws_secretsmanager_secret.db.arn
}

output "db_instance_identifier" {
  description = "RDS instance identifier, for CloudWatch dimensions, alarms and snapshot commands."
  value       = aws_db_instance.postgres.identifier
}

output "db_security_group_id" {
  description = "Security group attached to Postgres. Attach ingress rules to this from client groups; it admits nothing by default."
  value       = aws_security_group.db.id
}

output "redis_endpoint" {
  description = "Primary endpoint for the replication group. Writes and reads both go here; the replica exists for failover, not for read scaling."
  value       = aws_elasticache_replication_group.redis.primary_endpoint_address
}

output "redis_port" {
  description = "Redis TCP port. Exported for the same reason as db_port."
  value       = aws_elasticache_replication_group.redis.port
}

output "redis_security_group_id" {
  description = "Security group attached to Redis. Attach ingress rules to this from client groups."
  value       = aws_security_group.redis.id
}

# Not part of the agreed interface, but a consumer that can read the secret
# must also be able to decrypt it, and that grant needs the key ARN.
output "kms_key_arn" {
  description = "Customer-managed KMS key encrypting the RDS volume and its snapshots, Performance Insights, the master-password secret and Redis at rest."
  value       = aws_kms_key.data.arn
}

output "redis_auth_secret_arn" {
  description = <<-EOT
    ARN of the Secrets Manager secret holding the Redis AUTH token as JSON
    (engine, auth_token, host, port, url).

    The token itself is never an output. A consumer grants its task role
    secretsmanager:GetSecretValue on this ARN and kms:Decrypt on kms_key_arn,
    and reads it at startup — the same pattern as the database DSN.

    NOTE: nothing consumes this yet. The gateway task definition in
    modules/compute passes no Redis configuration at all, so the cache is
    provisioned and unused. Wiring it is a compute change plus a gateway flag;
    see the deployment README.
  EOT
  value       = aws_secretsmanager_secret.redis_auth.arn
}

output "location_storage_capacity" {
  description = <<-EOT
    How large a fleet the configured storage ceiling actually supports.

    Printed on every apply because the arithmetic is the thing most likely to be
    skipped: the location table is daily range-partitioned and dominates the
    volume at 2.61 MiB per device-day (measured — 316.7 B/row x 8,640 reports),
    so the ceiling translates directly into a device count and a retention
    window. A full volume here blocks writes to device_credential.
  EOT
  value = {
    storage_ceiling_gib     = local.storage_ceiling_gib
    retention_days          = var.location_retention_days
    mib_per_device_day      = local.location_mib_per_device_day
    mib_per_device_retained = var.location_retention_days == -1 ? -1 : local.location_mib_per_device_day * var.location_retention_days
    supported_devices       = local.location_capacity_devices
    target_devices          = var.target_device_count
    verdict = (
      var.location_retention_days == -1
      ? "UNBOUNDED: retention is keep-forever, so no ceiling is sufficient"
      : local.location_capacity_devices >= var.target_device_count
      ? "sufficient for ${var.target_device_count} devices at ${var.location_retention_days}-day retention"
      : "INSUFFICIENT: holds ~${local.location_capacity_devices} devices, target is ${var.target_device_count}"
    )
  }
}
