output "state_bucket_name" {
  description = "Name of the S3 bucket created for Terraform remote state."
  value       = aws_s3_bucket.terraform_state.bucket
}

output "state_bucket_arn" {
  description = "ARN of the S3 bucket created for Terraform remote state."
  value       = aws_s3_bucket.terraform_state.arn
}

output "state_bucket_region" {
  description = "AWS region where the Terraform state bucket was created."
  value       = var.aws_region
}

# --- NEW ---

output "lock_table_name" {
  description = "Name of the DynamoDB table used for state locking."
  value       = aws_dynamodb_table.terraform_locks.name
}

output "state_kms_key_arn" {
  description = "ARN of the customer-managed KMS key protecting state."
  value       = aws_kms_key.terraform_state.arn
}

output "state_logs_bucket_name" {
  description = "Name of the bucket receiving state bucket access logs."
  value       = aws_s3_bucket.state_logs.bucket
}
