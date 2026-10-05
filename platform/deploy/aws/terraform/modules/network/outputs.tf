output "vpc_id" {
  description = "ID of the platform VPC."
  value       = aws_vpc.this.id
}

output "vpc_cidr" {
  description = "CIDR of the platform VPC, for security group rules that need to admit anything inside it."
  value       = aws_vpc.this.cidr_block
}

output "azs" {
  description = "Availability zone names spanned, in the same order as every subnet list this module returns."
  value       = local.azs
}

output "public_subnet_ids" {
  description = "Public subnet IDs, one per AZ. Load balancer ENIs only — never place a task or database here."
  value       = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  description = "Private subnet IDs, one per AZ. ECS tasks; egress via the per-AZ NAT gateway."
  value       = aws_subnet.private[*].id
}

output "data_subnet_ids" {
  description = "Data subnet IDs, one per AZ. RDS and ElastiCache; no route to a NAT gateway in either direction."
  value       = aws_subnet.data[*].id
}

output "nat_gateway_ids" {
  description = "NAT gateway IDs, one per AZ, in AZ order."
  value       = aws_nat_gateway.this[*].id
}

output "nat_public_ips" {
  description = "Public IPs of the NAT gateways. These are the source addresses the platform presents on outbound connections, so they are what an upstream (SMS provider, vendor API) allowlists."
  value       = aws_eip.nat[*].public_ip
}

output "public_route_table_id" {
  description = "ID of the shared public route table."
  value       = aws_route_table.public.id
}

output "private_route_table_ids" {
  description = "Private route table IDs, one per AZ, in AZ order."
  value       = aws_route_table.private[*].id
}

output "data_route_table_id" {
  description = "ID of the data-tier route table. It has no default route by design."
  value       = aws_route_table.data.id
}

output "vpc_endpoint_security_group_id" {
  description = "Security group attached to the interface VPC endpoints."
  value       = aws_security_group.endpoints.id
}

output "flow_log_group_name" {
  description = "CloudWatch log group holding the VPC flow records, the evidence for the private-APN claim."
  value       = aws_cloudwatch_log_group.flow.name
}

output "flow_log_kms_key_arn" {
  description = "Customer-managed key encrypting the VPC flow log group. Anything that reads those records — an audit export, a SIEM subscription — needs kms:Decrypt on this."
  value       = aws_kms_key.flow.arn
}
