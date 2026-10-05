output "nats_endpoint" {
  description = <<-EOT
    Connection string for the gateway's and media plane's `-nats` flag.

    A comma-separated seed list of every node, not a single name. The NATS
    client treats this as a seed set, connects to one, and then learns the live
    cluster topology from the server's INFO gossip — so a node being down at
    process start costs nothing. bus.NATSConfig.URL documents the
    comma-separated form explicitly.
  EOT
  value       = join(",", local.client_urls)
}

output "nats_security_group_id" {
  description = "Security group of the NATS nodes. The root attaches the client ingress rule on 4222 to this, once the gateway's security group exists."
  value       = aws_security_group.nats.id
}

output "nats_service_name" {
  description = "Common name of the per-node ECS services. Node i is `<this>-<i>`; see nats_service_names for the exact list."
  value       = "${var.name_prefix}-nats"
}

output "nats_log_group_name" {
  description = "CloudWatch log group carrying every node's server log — elections, route drops and JetStream errors."
  value       = aws_cloudwatch_log_group.nats.name
}

# --- Additive, for the root's convenience ------------------------------------

output "nats_service_names" {
  description = "ECS service name of each node, in node order."
  value       = aws_ecs_service.node[*].name
}

output "nats_node_endpoints" {
  description = "Per-node client URL, in node order. Useful for targeting one node during an incident."
  value       = local.client_urls
}

output "nats_namespace_name" {
  description = "Cloud Map private DNS namespace holding the node names."
  value       = aws_service_discovery_private_dns_namespace.bus.name
}

output "nats_monitoring_urls" {
  description = "Per-node HTTP monitoring root. `/healthz`, `/varz`, `/jsz` and `/routez` live here, reachable only from inside the VPC."
  value       = [for f in local.node_fqdns : "http://${f}:8222"]
}

output "nats_efs_file_system_id" {
  description = "EFS file system holding the JetStream store, one directory per node."
  value       = aws_efs_file_system.jetstream.id
}

output "nats_kms_key_arn" {
  description = "Customer-managed key encrypting the JetStream EFS store and the broker log group."
  value       = aws_kms_key.bus.arn
}

output "nats_transport_security" {
  description = <<-EOT
    What actually protects the bus today, stated so it cannot be assumed.

    Read this before treating the event stream as confidential or the command
    path as authorised. See modules/bus/README.md for the full follow-up.
  EOT
  value = join(" ", [
    "PLAINTEXT, UNAUTHENTICATED.",
    "The nats-server runs with no TLS and no authorization block, so anything",
    "admitted to port 4222 by a security group rule can publish cmd.node.<id>",
    "commands (reboot, format SD, set server endpoint) to any gateway node and",
    "subscribe to evt.> for the entire fleet, in the clear.",
    "Network reach is the only control. Follow-up: server TLS plus per-service",
    "NKey accounts with subject permissions.",
  ])
}
