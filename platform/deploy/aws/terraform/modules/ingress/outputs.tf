output "gateway_nlb_arn" {
  description = "ARN of the device-facing JT/T 808 network load balancer."
  value       = aws_lb.gateway.arn
}

output "gateway_nlb_arn_suffix" {
  description = "ARN suffix of the gateway load balancer. AWS/NetworkELB metrics are dimensioned on this, not the full ARN."
  value       = aws_lb.gateway.arn_suffix
}

output "gateway_dns_name" {
  description = "DNS name of the gateway load balancer. Useful for operators and the console; devices are configured with gateway_eip_addresses instead."
  value       = aws_lb.gateway.dns_name
}

output "gateway_eip_addresses" {
  description = <<-EOT
    The literal IPv4 addresses of the gateway load balancer, one per AZ, in
    subnet order.

    This is the list handed to whoever provisions devices and to the carrier
    for the APN allow rules. Once a batch ships with one of these in flash it
    cannot be reclaimed without physically revisiting vehicles.
  EOT
  value       = aws_eip.gateway[*].public_ip
}

output "gateway_target_group_arn" {
  description = "ARN of the gateway target group, for the ECS service to register into."
  value       = aws_lb_target_group.gateway.arn
}

output "gateway_target_group_arn_suffix" {
  description = "ARN suffix of the gateway target group, the TargetGroup dimension for AWS/NetworkELB metrics such as UnHealthyHostCount."
  value       = aws_lb_target_group.gateway.arn_suffix
}

output "gateway_security_group_id" {
  description = "Security group on the gateway load balancer. Note that client IP preservation is on, so gateway tasks must admit the device CIDRs directly rather than this group."
  value       = aws_security_group.gateway.id
}

output "media_nlb_arn" {
  description = "ARN of the JT/T 1078 media network load balancer."
  value       = aws_lb.media.arn
}

output "media_nlb_arn_suffix" {
  description = "ARN suffix of the media load balancer, for AWS/NetworkELB metric dimensions."
  value       = aws_lb.media.arn_suffix
}

output "media_dns_name" {
  description = "DNS name of the media load balancer."
  value       = aws_lb.media.dns_name
}

output "media_eip_addresses" {
  description = "The literal IPv4 addresses of the media load balancer, one per AZ, in subnet order. One of these is what the gateway names to a device inside the 0x9101 command, and what the carrier allows in the APN."
  value       = aws_eip.media[*].public_ip
}

output "media_ingest_target_group_arn" {
  description = "ARN of the JT/T 1078 device-upload target group."
  value       = aws_lb_target_group.media_ingest.arn
}

output "media_ingest_target_group_arn_suffix" {
  description = "ARN suffix of the media ingest target group, the TargetGroup dimension for its CloudWatch metrics."
  value       = aws_lb_target_group.media_ingest.arn_suffix
}

output "media_http_target_group_arn" {
  description = "ARN of the HTTP-FLV / fMP4 pull target group the console reads from."
  value       = aws_lb_target_group.media_http.arn
}

output "media_http_target_group_arn_suffix" {
  description = "ARN suffix of the media HTTP target group, for CloudWatch metric dimensions."
  value       = aws_lb_target_group.media_http.arn_suffix
}

output "media_security_group_id" {
  description = "Security group on the media load balancer."
  value       = aws_security_group.media.id
}

output "gateway_endpoint" {
  description = "Convenience host:port strings for the gateway, one per address, in the form device provisioning expects."
  value       = [for ip in aws_eip.gateway[*].public_ip : "${ip}:${var.gateway_port}"]
}

output "media_ingest_endpoint" {
  description = "Convenience host:port strings for the media ingest listener, the value the gateway places in a 0x9101 command."
  value       = [for ip in aws_eip.media[*].public_ip : "${ip}:${var.media_ingest_port}"]
}
