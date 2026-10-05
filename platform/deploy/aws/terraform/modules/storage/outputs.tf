output "media_bucket_name" {
  description = "Bucket holding uploaded video and clips."
  value       = aws_s3_bucket.this["media"].bucket
}

output "media_bucket_arn" {
  description = "ARN of the media bucket, for task-role policies. Object-level actions need this ARN with a /* suffix as well."
  value       = aws_s3_bucket.this["media"].arn
}

output "capture_bucket_name" {
  description = "Bucket holding raw frame captures, the packet-capture audit corpus."
  value       = aws_s3_bucket.this["capture"].bucket
}

output "capture_bucket_arn" {
  description = "ARN of the capture bucket, for task-role policies."
  value       = aws_s3_bucket.this["capture"].arn
}

# Not part of the agreed interface. Objects are SSE-KMS encrypted, so a role
# that can GetObject also needs kms:Decrypt on this key, and PutObject needs
# kms:GenerateDataKey.
output "kms_key_arn" {
  description = "Customer-managed KMS key encrypting both buckets."
  value       = aws_kms_key.objects.arn
}

output "access_logs_bucket_name" {
  description = "Bucket receiving load balancer access logs."
  value       = aws_s3_bucket.logs.id
}

output "access_logs_bucket_arn" {
  description = "ARN of the load balancer access log bucket."
  value       = aws_s3_bucket.logs.arn
}
