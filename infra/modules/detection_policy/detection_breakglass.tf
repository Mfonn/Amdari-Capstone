# Alert whenever the break-glass role is assumed, so every emergency shell is noticed.

locals {
  break_glass_role_arn = "arn:${local.partition}:iam::${local.account_id}:role/${local.name_prefix}-break-glass-ecs-exec"
}

resource "aws_cloudwatch_event_rule" "break_glass_used" {
  count = var.enable_honeytoken ? 1 : 0

  name        = "${local.name_prefix}-break-glass-used"
  description = "Raises an alert when the break-glass role is assumed."

  event_pattern = jsonencode({
    "source"      = ["aws.sts"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    "detail" = {
      "eventSource" = ["sts.amazonaws.com"]
      "eventName"   = ["AssumeRole"]
      "requestParameters" = {
        "roleArn" = [local.break_glass_role_arn]
      }
    }
  })

  tags = local.common_tags
}

resource "aws_cloudwatch_event_target" "break_glass_to_alerts" {
  count = var.enable_honeytoken ? 1 : 0

  rule      = aws_cloudwatch_event_rule.break_glass_used[0].name
  target_id = "SendBreakGlassAlert"
  arn       = aws_sns_topic.security_alerts[0].arn

  input_transformer {
    input_paths = {
      who  = "$.detail.userIdentity.arn"
      when = "$.time"
      role = "$.detail.requestParameters.roleArn"
    }
    input_template = "\"Break-glass role <role> was assumed by <who> at <when>. Confirm that an approval was recorded.\""
  }
}
