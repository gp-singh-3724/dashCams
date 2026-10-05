# The two outputs that matter most are the device-facing IP addresses. They are
# what gets programmed into hardware, and they are the one thing here that is
# expensive to change later.

output "gateway_addresses" {
  description = "Elastic IPs devices connect to on the JT/T 808 port. Program these into device firmware."
  value       = module.ingress.gateway_eip_addresses
}

output "media_addresses" {
  description = "Elastic IPs devices stream to, named in the 0x9101 live-video command."
  value       = module.ingress.media_eip_addresses
}

output "gateway_dns_name" {
  description = "NLB DNS name for the gateway. Prefer the Elastic IPs for devices; this is for operators."
  value       = module.ingress.gateway_dns_name
}

output "media_http_endpoint" {
  description = "Where the console pulls FLV and fragmented MP4 from."
  value       = "http://${module.ingress.media_dns_name}:8080"
}

output "database_secret_arn" {
  description = "Secrets Manager ARN holding the database credentials. The password is never emitted as an output."
  value       = module.data.db_secret_arn
}

output "database_endpoint" {
  description = "RDS endpoint."
  value       = module.data.db_endpoint
}

output "capture_bucket" {
  description = "Bucket holding archived raw frames referenced by events."
  value       = module.storage.capture_bucket_name
}

output "media_bucket" {
  description = "Bucket holding uploaded video."
  value       = module.storage.media_bucket_name
}

output "dashboard_name" {
  description = "CloudWatch dashboard for platform health."
  value       = module.observability.dashboard_name
}

output "alarm_topic_arn" {
  description = "SNS topic alarms publish to."
  value       = module.observability.alarm_topic_arn
}

output "api_token_secret_arn" {
  description = <<-EOT
    Secrets Manager ARN holding the operator API bearer token.

    Read it to configure the console's NEXT_PUBLIC_GATEWAY_API_TOKEN. The token
    itself is never an output: an output lands in state and in whatever CI job
    prints it.
  EOT
  value       = aws_secretsmanager_secret.api_token.arn
}

# --- Does anyone actually find out? ------------------------------------------

output "alarm_delivery" {
  description = "Whether anything is subscribed to the alarm topic. Printed on every apply so that 'alarms created' is never read as 'alarms will reach somebody'."
  value       = module.observability.alarm_delivery
}

output "pending_gateway_changes" {
  description = "Signals this stack is wired for that the gateway binary does not yet emit. Each names a metric filter or alarm runbook here that reads nothing until the corresponding Go change lands."
  value       = module.observability.pending_gateway_changes
}

output "bus_transport_security" {
  description = "What actually protects the event bus today. Read before treating the event stream as confidential or the command path as authorised."
  value       = module.bus.nats_transport_security
}

output "redis_auth_secret_arn" {
  description = "Secrets Manager ARN holding the Redis AUTH token. Nothing consumes it yet: the gateway task definition passes no Redis configuration at all, so the cache is provisioned and unused."
  value       = module.data.redis_auth_secret_arn
}

output "location_storage_capacity" {
  description = <<-EOT
    How large a fleet the configured database storage ceiling actually supports.

    The location table is daily range-partitioned and dominates the volume at a
    measured 2.61 MiB per device-day, so `allocated_storage x
    max_allocated_storage_factor` translates directly into a device count at the
    configured retention. Read the `verdict` field: at the defaults it says
    INSUFFICIENT, which is correct and deliberate — the default is not raised to
    cover 100,000 devices because that is a twenty-fold cost increase and an
    operator's decision, not this stack's.
  EOT
  value       = module.data.location_storage_capacity
}
