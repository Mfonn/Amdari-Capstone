# Day 12, round 2: a customer-managed key for the CloudTrail and Config logs.

locals {
  detection_kms_needed = var.enable_cloudtrail || var.enable_config
}

data "aws_iam_policy_document" "detection_kms" {
  # Lets IAM policies in this account delegate access; protects against lock-out.
  statement {
    sid       = "EnableIAMPolicies"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
  }

  # CloudTrail may encrypt its log files with this key, for this trail only.
  statement {
    sid       = "AllowCloudTrailToEncryptLogs"
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey*"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.cloudtrail_arn]
    }

    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:cloudtrail:arn"
      values   = ["arn:${local.partition}:cloudtrail:*:${local.account_id}:trail/*"]
    }
  }

  statement {
    sid       = "AllowCloudTrailToDescribeKey"
    effect    = "Allow"
    actions   = ["kms:DescribeKey"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
}

resource "aws_kms_key" "detection" {
  count = local.detection_kms_needed ? 1 : 0

  description             = "KMS key for ${local.name_prefix} CloudTrail and Config logs"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.detection_kms.json

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-detection-kms"
  })
}

resource "aws_kms_alias" "detection" {
  count = local.detection_kms_needed ? 1 : 0

  name          = "alias/${local.name_prefix}-detection"
  target_key_id = aws_kms_key.detection[0].key_id
}

# AWS Config writes its files with the role it already has, so that role
# needs permission to use the key.
data "aws_iam_policy_document" "config_kms" {
  count = var.enable_config ? 1 : 0

  statement {
    sid       = "UseDetectionKeyForConfigLogs"
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"]
    resources = [aws_kms_key.detection[0].arn]
  }
}

resource "aws_iam_role_policy" "config_kms" {
  count = var.enable_config ? 1 : 0

  name   = "${local.name_prefix}-config-kms"
  role   = aws_iam_role.config[0].id
  policy = data.aws_iam_policy_document.config_kms[0].json
}

output "detection_kms_key_arn" {
  description = "KMS key protecting CloudTrail and Config log buckets."
  value       = local.detection_kms_needed ? aws_kms_key.detection[0].arn : null
}
