# Day 12, round 1: switch on the missing protections.
# This is a NEW file. It adds to the detection module without editing main.tf.

###############################################################################
# GuardDuty: turn on the extra protection plans
# (Runtime Monitoring for Fargate is added in a later round, because it also
#  needs a private network endpoint.)
###############################################################################

locals {
  guardduty_protection_plans = var.enable_guardduty ? toset([
    "S3_DATA_EVENTS",
    "EBS_MALWARE_PROTECTION",
    "RDS_LOGIN_EVENTS",
    "LAMBDA_NETWORK_LOGS",
    "EKS_AUDIT_LOGS",
  ]) : toset([])
}

resource "aws_guardduty_detector_feature" "protection" {
  for_each = local.guardduty_protection_plans

  detector_id = aws_guardduty_detector.main[0].id
  name        = each.value
  status      = "ENABLED"
}

###############################################################################
# Security Hub: add the CIS AWS Foundations Benchmark
# (the AWS Foundational Security Best Practices standard is already on)
###############################################################################

resource "aws_securityhub_standards_subscription" "cis" {
  count = var.enable_securityhub ? 1 : 0

  standards_arn = "arn:${local.partition}:securityhub:${local.region}::standards/cis-aws-foundations-benchmark/v/3.0.0"

  depends_on = [
    aws_securityhub_account.main,
    aws_config_configuration_recorder_status.main,
  ]
}

###############################################################################
# AWS Config: three extra rules (the Security Hub CIS standard brings its own
# set of Config-backed checks, so only the most relevant gaps are added here)
###############################################################################

locals {
  # Every entry has the same shape: the AWS rule name, and optional settings as text.
  cis_config_rules_all = {
    "root-mfa-enabled"      = { id = "ROOT_ACCOUNT_MFA_ENABLED", settings = "" }
    "cloudtrail-encryption" = { id = "CLOUD_TRAIL_ENCRYPTION_ENABLED", settings = "" }
    "vpc-flow-logs-enabled" = { id = "VPC_FLOW_LOGS_ENABLED", settings = "" }
  }

  # Switched off together with Config itself
  cis_config_rules = { for name, rule in local.cis_config_rules_all : name => rule if var.enable_config }
}

resource "aws_config_config_rule" "cis_aligned" {
  for_each = local.cis_config_rules

  name = "${local.name_prefix}-${each.key}"

  source {
    owner             = "AWS"
    source_identifier = each.value.id
  }

  input_parameters = each.value.settings == "" ? null : each.value.settings

  depends_on = [
    aws_config_configuration_recorder_status.main
  ]
}
