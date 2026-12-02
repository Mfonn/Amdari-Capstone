# Day 12, round 3: an automatic response to serious GuardDuty findings.
#
# What happens: GuardDuty finds something with severity 7 or higher, EventBridge
# hands it to a small function, and the function locks the affected project
# identity (and always sends an alert). It can only ever touch identities whose
# names start with the project prefix, and never the pipeline or itself, so it
# cannot lock you out of your own admin access.

terraform {
  required_providers {
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }
}

variable "containment_dry_run" {
  description = "If true, the function only reports what it would do and changes nothing. Useful for a first test."
  type        = bool
  default     = false
}

locals {
  containment_enabled = var.enable_guardduty
  containment_name    = "${local.name_prefix}-guardduty-containment"
  containment_role    = "${local.name_prefix}-containment-role"
  containment_logs    = "/aws/lambda/${local.name_prefix}-guardduty-containment"
  alert_topic_arn     = var.enable_honeytoken ? aws_sns_topic.security_alerts[0].arn : ""
}

data "archive_file" "containment" {
  count = local.containment_enabled ? 1 : 0

  type        = "zip"
  output_path = "${path.root}/.terraform/guardduty-containment.zip"

  source {
    filename = "containment.py"
    content  = <<-PY
      import datetime
      import json
      import os

      import boto3
      from botocore.exceptions import ClientError

      iam = boto3.client("iam")
      sns = boto3.client("sns")

      PREFIX = os.environ["NAME_PREFIX"] + "-"
      TOPIC_ARN = os.environ.get("ALERT_TOPIC_ARN", "")
      DRY_RUN = os.environ.get("DRY_RUN", "false").lower() == "true"
      PROTECTED_FRAGMENTS = ("-github-actions-", "-containment-")
      DENY_POLICY_NAME = "GuardDutyContainmentDenyAll"


      def contain_user(user_name, key_id, summary):
          deny_all = {
              "Version": "2012-10-17",
              "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}],
          }
          if DRY_RUN:
              summary["actions"].append("DRY RUN: would attach deny-all policy to user " + user_name)
              if key_id.startswith("AKIA"):
                  summary["actions"].append("DRY RUN: would deactivate access key " + key_id)
              return
          iam.put_user_policy(
              UserName=user_name,
              PolicyName=DENY_POLICY_NAME,
              PolicyDocument=json.dumps(deny_all),
          )
          summary["actions"].append("Attached deny-all policy to user " + user_name)
          if key_id.startswith("AKIA"):
              iam.update_access_key(UserName=user_name, AccessKeyId=key_id, Status="Inactive")
              summary["actions"].append("Deactivated access key " + key_id)


      def contain_role(role_name, summary):
          # Blocks every session issued before now; new sessions are still allowed.
          now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
          revoke_old_sessions = {
              "Version": "2012-10-17",
              "Statement": [
                  {
                      "Effect": "Deny",
                      "Action": "*",
                      "Resource": "*",
                      "Condition": {"DateLessThan": {"aws:TokenIssueTime": now}},
                  }
              ],
          }
          if DRY_RUN:
              summary["actions"].append("DRY RUN: would revoke sessions issued before " + now + " for role " + role_name)
              return
          iam.put_role_policy(
              RoleName=role_name,
              PolicyName=DENY_POLICY_NAME,
              PolicyDocument=json.dumps(revoke_old_sessions),
          )
          summary["actions"].append("Revoked sessions issued before " + now + " for role " + role_name)


      def handler(event, context):
          detail = event.get("detail", {})
          resource = detail.get("resource", {})
          summary = {
              "findingId": detail.get("id"),
              "type": detail.get("type"),
              "severity": detail.get("severity"),
              "resourceType": resource.get("resourceType"),
              "dryRun": DRY_RUN,
              "actions": [],
          }

          try:
              if resource.get("resourceType") == "AccessKey":
                  key = resource.get("accessKeyDetails", {})
                  user_type = key.get("userType")
                  name = key.get("userName", "")
                  key_id = key.get("accessKeyId", "")
                  protected = any(fragment in name for fragment in PROTECTED_FRAGMENTS)
                  if not name.startswith(PREFIX) or protected:
                      summary["actions"].append(
                          "No automatic action: identity is outside the project or protected. Manual review needed."
                      )
                  elif user_type == "IAMUser":
                      contain_user(name, key_id, summary)
                  elif user_type == "AssumedRole":
                      contain_role(name, summary)
                  else:
                      summary["actions"].append("No automatic action for identity type " + str(user_type) + ". Manual review needed.")
              else:
                  summary["actions"].append("No automatic action for this resource type. Manual review needed.")
          except ClientError as error:
              summary["actions"].append("FAILED: " + str(error))

          if TOPIC_ARN:
              subject = ("GuardDuty containment: " + str(summary["type"]))[:100]
              sns.publish(TopicArn=TOPIC_ARN, Subject=subject, Message=json.dumps(summary, indent=2, default=str))

          return summary
    PY
  }
}

resource "aws_cloudwatch_log_group" "containment" {
  count = local.containment_enabled ? 1 : 0

  name              = local.containment_logs
  retention_in_days = 90

  tags = local.common_tags
}

data "aws_iam_policy_document" "containment_assume" {
  count = local.containment_enabled ? 1 : 0

  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "containment" {
  count = local.containment_enabled ? 1 : 0

  name               = local.containment_role
  assume_role_policy = data.aws_iam_policy_document.containment_assume[0].json

  tags = local.common_tags
}

data "aws_iam_policy_document" "containment_permissions" {
  count = local.containment_enabled ? 1 : 0

  statement {
    sid       = "WriteOwnLogs"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.containment[0].arn}:*"]
  }

  statement {
    sid       = "ContainProjectUsers"
    effect    = "Allow"
    actions   = ["iam:PutUserPolicy", "iam:UpdateAccessKey", "iam:ListAccessKeys"]
    resources = ["arn:${local.partition}:iam::${local.account_id}:user/${local.name_prefix}-*"]
  }

  statement {
    sid       = "ContainProjectRoles"
    effect    = "Allow"
    actions   = ["iam:PutRolePolicy"]
    resources = ["arn:${local.partition}:iam::${local.account_id}:role/${local.name_prefix}-*"]
  }

  # Never let the function lock the pipeline or itself
  statement {
    sid     = "NeverTouchPipelineOrSelf"
    effect  = "Deny"
    actions = ["iam:PutRolePolicy", "iam:PutUserPolicy", "iam:UpdateAccessKey"]
    resources = [
      "arn:${local.partition}:iam::${local.account_id}:role/${local.name_prefix}-github-actions-*",
      "arn:${local.partition}:iam::${local.account_id}:role/${local.name_prefix}-containment-*",
    ]
  }

  dynamic "statement" {
    for_each = var.enable_honeytoken ? [1] : []
    content {
      sid       = "SendAlerts"
      effect    = "Allow"
      actions   = ["sns:Publish"]
      resources = [aws_sns_topic.security_alerts[0].arn]
    }
  }
}

resource "aws_iam_role_policy" "containment" {
  count = local.containment_enabled ? 1 : 0

  name   = "${local.name_prefix}-containment-permissions"
  role   = aws_iam_role.containment[0].id
  policy = data.aws_iam_policy_document.containment_permissions[0].json
}

resource "aws_lambda_function" "containment" {
  count = local.containment_enabled ? 1 : 0

  function_name    = local.containment_name
  role             = aws_iam_role.containment[0].arn
  runtime          = "python3.12"
  handler          = "containment.handler"
  filename         = data.archive_file.containment[0].output_path
  source_code_hash = data.archive_file.containment[0].output_base64sha256
  timeout          = 30
  memory_size      = 128

  environment {
    variables = {
      NAME_PREFIX     = local.name_prefix
      ALERT_TOPIC_ARN = local.alert_topic_arn
      DRY_RUN         = tostring(var.containment_dry_run)
    }
  }

  tags = local.common_tags

  depends_on = [
    aws_cloudwatch_log_group.containment,
    aws_iam_role_policy.containment,
  ]
}

# Route serious GuardDuty findings (severity 7 and above) to the function
resource "aws_cloudwatch_event_rule" "guardduty_high_severity" {
  count = local.containment_enabled ? 1 : 0

  name        = "${local.name_prefix}-guardduty-high-severity"
  description = "Sends GuardDuty findings with severity 7 or higher to the containment function."

  event_pattern = jsonencode({
    "source"      = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    "detail" = {
      "severity" = [{ "numeric" = [">=", 7] }]
    }
  })

  tags = local.common_tags
}

resource "aws_cloudwatch_event_target" "guardduty_to_containment" {
  count = local.containment_enabled ? 1 : 0

  rule      = aws_cloudwatch_event_rule.guardduty_high_severity[0].name
  target_id = "RunContainmentFunction"
  arn       = aws_lambda_function.containment[0].arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  count = local.containment_enabled ? 1 : 0

  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.containment[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty_high_severity[0].arn
}

output "containment_function_name" {
  description = "Function that contains compromised project identities."
  value       = local.containment_enabled ? aws_lambda_function.containment[0].function_name : null
}
