data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  name_prefix = "${var.project_name}-${var.environment}"
  account_id  = data.aws_caller_identity.current.account_id
  region      = data.aws_region.current.region

  common_tags = {
    Project     = var.project_name
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

###############################################################################
# KMS key for the data plane, with administrators and users kept separate
###############################################################################

data "aws_iam_policy_document" "data_kms" {
  # Kept so IAM policies in this account can delegate access and so the key
  # can never become unmanageable (lock-out protection).
  statement {
    sid       = "EnableIAMPolicies"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${local.account_id}:root"]
    }
  }

  # Administrators: manage the key and its policy. No general encrypt/decrypt.
  dynamic "statement" {
    for_each = length(var.kms_admin_arns) > 0 ? [1] : []
    content {
      sid    = "KeyAdministrators"
      effect = "Allow"
      actions = [
        "kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*",
        "kms:Put*", "kms:Update*", "kms:Revoke*", "kms:Disable*",
        "kms:Get*", "kms:TagResource", "kms:UntagResource",
        "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
      ]
      resources = ["*"]

      principals {
        type        = "AWS"
        identifiers = var.kms_admin_arns
      }
    }
  }

  # Administrators may let AWS services (RDS, ElastiCache) attach to the key
  # when they provision encrypted resources.
  dynamic "statement" {
    for_each = length(var.kms_admin_arns) > 0 ? [1] : []
    content {
      sid       = "AdministratorsProvisionAwsResources"
      effect    = "Allow"
      actions   = ["kms:CreateGrant", "kms:ListGrants", "kms:RevokeGrant", "kms:DescribeKey"]
      resources = ["*"]

      principals {
        type        = "AWS"
        identifiers = var.kms_admin_arns
      }

      condition {
        test     = "Bool"
        variable = "kms:GrantIsForAWSResource"
        values   = ["true"]
      }
    }
  }

  # Administrators (the pipeline) may only use the key through Secrets Manager,
  # which is needed to create secrets encrypted with it.
  dynamic "statement" {
    for_each = length(var.kms_admin_arns) > 0 ? [1] : []
    content {
      sid       = "AdministratorsSecretsProvisioningOnly"
      effect    = "Allow"
      actions   = ["kms:GenerateDataKey*", "kms:Decrypt", "kms:DescribeKey"]
      resources = ["*"]

      principals {
        type        = "AWS"
        identifiers = var.kms_admin_arns
      }

      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values   = ["secretsmanager.${local.region}.amazonaws.com"]
      }
    }
  }

  # Users (the ECS task roles): encrypt and decrypt only, through S3 and
  # Secrets Manager. No administration.
  dynamic "statement" {
    for_each = length(var.kms_user_arns) > 0 ? [1] : []
    content {
      sid    = "KeyUsers"
      effect = "Allow"
      actions = [
        "kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
        "kms:GenerateDataKey*", "kms:DescribeKey",
      ]
      resources = ["*"]

      principals {
        type        = "AWS"
        identifiers = var.kms_user_arns
      }

      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values = [
          "s3.${local.region}.amazonaws.com",
          "secretsmanager.${local.region}.amazonaws.com",
        ]
      }
    }
  }
}

resource "aws_kms_key" "data" {
  description             = "KMS key for ${local.name_prefix} data encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.data_kms.json

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-data-kms"
  })
}

resource "aws_kms_alias" "data" {
  name          = "alias/${local.name_prefix}-data"
  target_key_id = aws_kms_key.data.key_id
}

###############################################################################
# KYC documents bucket: KMS, versioning, access logging, Object Lock (Governance)
###############################################################################

# Access log bucket. S3 server access log delivery supports SSE-S3 (AES256)
# only, so this bucket is the one documented exception to the CMK rule.
resource "aws_s3_bucket" "kyc_logs" {
  bucket        = "${local.name_prefix}-kyc-logs-${local.account_id}"
  force_destroy = true

  tags = merge(local.common_tags, {
    Name    = "${local.name_prefix}-kyc-logs"
    Purpose = "Access logs for the KYC documents bucket"
  })
}

resource "aws_s3_bucket_public_access_block" "kyc_logs" {
  bucket = aws_s3_bucket.kyc_logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "kyc_logs" {
  bucket = aws_s3_bucket.kyc_logs.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "kyc_logs" {
  bucket = aws_s3_bucket.kyc_logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "kyc_logs" {
  bucket = aws_s3_bucket.kyc_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

data "aws_iam_policy_document" "kyc_logs" {
  statement {
    sid       = "AllowS3ServerAccessLogs"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.kyc_logs.arn}/*"]

    principals {
      type        = "Service"
      identifiers = ["logging.s3.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [aws_s3_bucket.kyc_documents.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.kyc_logs.arn, "${aws_s3_bucket.kyc_logs.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "kyc_logs" {
  bucket = aws_s3_bucket.kyc_logs.id
  policy = data.aws_iam_policy_document.kyc_logs.json

  depends_on = [aws_s3_bucket_public_access_block.kyc_logs]
}

resource "aws_s3_bucket" "kyc_documents" {
  bucket              = "${local.name_prefix}-kyc-documents-${local.account_id}"
  object_lock_enabled = true

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-kyc-documents"
  })
}

resource "aws_s3_bucket_public_access_block" "kyc_documents" {
  bucket = aws_s3_bucket.kyc_documents.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "kyc_documents" {
  bucket = aws_s3_bucket.kyc_documents.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "kyc_documents" {
  bucket = aws_s3_bucket.kyc_documents.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.data.arn
      sse_algorithm     = "aws:kms"
    }

    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_ownership_controls" "kyc_documents" {
  bucket = aws_s3_bucket.kyc_documents.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# NEW: Object Lock in Governance mode (requires versioning)
resource "aws_s3_bucket_object_lock_configuration" "kyc_documents" {
  bucket = aws_s3_bucket.kyc_documents.id

  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.kyc_object_lock_retention_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.kyc_documents]
}

# NEW: server access logging
resource "aws_s3_bucket_logging" "kyc_documents" {
  bucket        = aws_s3_bucket.kyc_documents.id
  target_bucket = aws_s3_bucket.kyc_logs.id
  target_prefix = "kyc-access/"

  depends_on = [aws_s3_bucket_policy.kyc_logs]
}

# NEW: refuse any request that is not made over TLS
data "aws_iam_policy_document" "kyc_documents" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.kyc_documents.arn, "${aws_s3_bucket.kyc_documents.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "kyc_documents" {
  bucket = aws_s3_bucket.kyc_documents.id
  policy = data.aws_iam_policy_document.kyc_documents.json

  depends_on = [aws_s3_bucket_public_access_block.kyc_documents]
}

###############################################################################
# Database credentials
#
# With RDS enabled, RDS creates and ROTATES the master password itself in
# Secrets Manager (managed rotation, every 7 days by default), encrypted with
# the data key. The app must read THAT secret. When RDS is off, a placeholder
# secret keeps the rest of the configuration valid.
###############################################################################

resource "aws_secretsmanager_secret" "database_credentials" {
  count = var.enable_rds ? 0 : 1

  name                    = "${local.name_prefix}/database/credentials"
  description             = "Placeholder database credentials for ${local.name_prefix} (RDS disabled)"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 0

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-database-credentials"
  })
}

###############################################################################
# PostgreSQL
###############################################################################

resource "aws_db_subnet_group" "main" {
  name       = "${local.name_prefix}-db-subnet-group"
  subnet_ids = var.private_subnet_ids

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-db-subnet-group"
  })
}

# No inline rules: access is granted by reference to the application security
# group (below), never by CIDR. With no egress rule the database cannot
# initiate any outbound connection.
resource "aws_security_group" "rds" {
  name        = "${local.name_prefix}-rds-sg"
  description = "PostgreSQL access from the application security group only"
  vpc_id      = var.vpc_id

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-rds-sg"
  })
}

resource "aws_vpc_security_group_ingress_rule" "rds_from_app" {
  count = length(var.allowed_security_group_ids)

  security_group_id            = aws_security_group.rds.id
  referenced_security_group_id = var.allowed_security_group_ids[count.index]
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  description                  = "PostgreSQL from application tasks"
}

resource "aws_db_instance" "postgres" {
  count = var.enable_rds ? 1 : 0

  identifier = "${local.name_prefix}-postgres"

  engine         = "postgres"
  engine_version = "16"
  instance_class = var.db_instance_class

  db_name  = var.db_name
  username = var.db_username

  manage_master_user_password   = true
  master_user_secret_kms_key_id = aws_kms_key.data.key_id

  allocated_storage     = var.db_allocated_storage
  max_allocated_storage = 100
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.data.arn

  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.rds.id]

  publicly_accessible = false
  multi_az            = false

  backup_retention_period = 7
  deletion_protection     = false
  skip_final_snapshot     = true

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-postgres"
  })
}

###############################################################################
# Redis (ElastiCache)
###############################################################################

resource "aws_elasticache_subnet_group" "main" {
  name       = "${local.name_prefix}-cache-subnet-group"
  subnet_ids = var.private_subnet_ids

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-cache-subnet-group"
  })
}

resource "aws_security_group" "elasticache" {
  name        = "${local.name_prefix}-elasticache-sg"
  description = "Redis access from the application security group only"
  vpc_id      = var.vpc_id

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-elasticache-sg"
  })
}

resource "aws_vpc_security_group_ingress_rule" "redis_from_app" {
  count = length(var.allowed_security_group_ids)

  security_group_id            = aws_security_group.elasticache.id
  referenced_security_group_id = var.allowed_security_group_ids[count.index]
  ip_protocol                  = "tcp"
  from_port                    = 6379
  to_port                      = 6379
  description                  = "Redis from application tasks"
}

# NEW: AUTH token, generated here and stored in Secrets Manager (CMK-encrypted).
# Note: the token value is also held in Terraform state. The state bucket is
# KMS-encrypted and tightly restricted; record this in an ADR.
resource "random_password" "redis_auth" {
  count = var.enable_elasticache ? 1 : 0

  length  = 32
  special = false
}

resource "aws_secretsmanager_secret" "redis_auth_token" {
  count = var.enable_elasticache ? 1 : 0

  name                    = "${local.name_prefix}/elasticache/auth-token"
  description             = "AUTH token for the ${local.name_prefix} Redis replication group"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 0

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-redis-auth-token"
  })
}

resource "aws_secretsmanager_secret_version" "redis_auth_token" {
  count = var.enable_elasticache ? 1 : 0

  secret_id = aws_secretsmanager_secret.redis_auth_token[0].id
  secret_string = jsonencode({
    auth_token = random_password.redis_auth[0].result
  })
}

resource "aws_elasticache_replication_group" "redis" {
  count = var.enable_elasticache ? 1 : 0

  replication_group_id = "${local.name_prefix}-redis"
  description          = "Redis replication group for ${local.name_prefix}"

  engine         = "redis"
  engine_version = "7.1"
  node_type      = var.cache_node_type
  port           = 6379

  num_cache_clusters = 1

  subnet_group_name  = aws_elasticache_subnet_group.main.name
  security_group_ids = [aws_security_group.elasticache.id]

  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
  transit_encryption_mode    = "required"
  kms_key_id                 = aws_kms_key.data.arn

  auth_token = random_password.redis_auth[0].result

  automatic_failover_enabled = false

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-redis"
  })
}
