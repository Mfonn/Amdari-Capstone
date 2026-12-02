variable "project_name" {
  description = "Project name used for naming resources."
  type        = string
}

variable "environment" {
  description = "Environment name, for example dev."
  type        = string
}

variable "vpc_id" {
  description = "VPC ID where data resources will be deployed."
  type        = string
}

variable "vpc_cidr" {
  description = "VPC CIDR allowed to access private data services."
  type        = string
}

variable "private_subnet_ids" {
  description = "Private subnet IDs for RDS and ElastiCache subnet groups."
  type        = list(string)
}

variable "enable_rds" {
  description = "Whether to create the RDS PostgreSQL instance."
  type        = bool
  default     = false
}

variable "enable_elasticache" {
  description = "Whether to create the ElastiCache Redis cluster."
  type        = bool
  default     = false
}

variable "db_name" {
  description = "Initial PostgreSQL database name."
  type        = string
  default     = "sentinelpay"
}

variable "db_username" {
  description = "RDS master username."
  type        = string
  default     = "sentinel"
}

variable "db_instance_class" {
  description = "RDS instance class."
  type        = string
  default     = "db.t4g.micro"
}

variable "db_allocated_storage" {
  description = "Allocated RDS storage in GB."
  type        = number
  default     = 20
}

variable "cache_node_type" {
  description = "ElastiCache node type."
  type        = string
  default     = "cache.t4g.micro"
}

variable "allowed_security_group_ids" {
  description = "Application security groups allowed to reach PostgreSQL and Redis (access by reference, not CIDR)."
  type        = list(string)
  default     = []
}

variable "kms_admin_arns" {
  description = "IAM role ARNs that administer the data KMS key (manage the key, no general use)."
  type        = list(string)
  default     = []
}

variable "kms_user_arns" {
  description = "IAM role ARNs that use the data KMS key (encrypt and decrypt only)."
  type        = list(string)
  default     = []
}

variable "kyc_object_lock_retention_days" {
  description = "Default Object Lock (Governance) retention for KYC documents, in days. Kept short for the sandbox; set from the records-retention requirement for real data."
  type        = number
  default     = 1
}
