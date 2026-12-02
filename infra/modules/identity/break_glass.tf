# Break-glass access: the one documented way to open a shell inside a running
# container. Day to day, ECS Exec stays off. In an emergency, an approved person
# assumes this role, switches the shell on for one service, and switches it off again.
# Every use raises an alert (see the detection module).

locals {
  break_glass_role_name = "${local.name_prefix}-break-glass-ecs-exec"
  ecs_cluster_name      = "${local.name_prefix}-ecs-cluster"
  ecs_cluster_arn       = "arn:aws:ecs:${local.region}:${local.account_id}:cluster/${local.name_prefix}-ecs-cluster"
  ecs_service_arns      = "arn:aws:ecs:${local.region}:${local.account_id}:service/${local.name_prefix}-ecs-cluster/*"
  ecs_task_arns         = "arn:aws:ecs:${local.region}:${local.account_id}:task/${local.name_prefix}-ecs-cluster/*"
}

# The permission a task needs before a shell session can open. It is created
# here but attached to NOTHING. Only the break-glass procedure attaches it.
data "aws_iam_policy_document" "ecs_exec_ssm_messages" {
  statement {
    sid    = "AllowShellSessionChannels"
    effect = "Allow"
    actions = [
      "ssmmessages:CreateControlChannel",
      "ssmmessages:CreateDataChannel",
      "ssmmessages:OpenControlChannel",
      "ssmmessages:OpenDataChannel",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "ecs_exec_ssm_messages" {
  name        = "${local.name_prefix}-ecs-exec-ssm-messages"
  description = "Lets a task open an ECS Exec shell. Attached only during an approved break-glass session."
  policy      = data.aws_iam_policy_document.ecs_exec_ssm_messages.json

  tags = local.common_tags
}

# Only people signed in through the administrator permission set may assume the role
data "aws_iam_policy_document" "break_glass_trust" {
  statement {
    sid     = "OnlyIdentityCenterAdministrators"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${local.account_id}:root"]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::${local.account_id}:role/aws-reserved/sso.amazonaws.com/*/AWSReservedSSO_SandboxAdmin_*"]
    }
  }
}

resource "aws_iam_role" "break_glass" {
  name                 = local.break_glass_role_name
  description          = "Emergency shell access to running containers. Approval required; alerts on use."
  assume_role_policy   = data.aws_iam_policy_document.break_glass_trust.json
  max_session_duration = 3600

  tags = merge(local.common_tags, {
    Name = local.break_glass_role_name
  })
}

data "aws_iam_policy_document" "break_glass_permissions" {
  statement {
    sid    = "FindTasksAndServices"
    effect = "Allow"
    actions = [
      "ecs:ListTasks",
      "ecs:DescribeTasks",
      "ecs:DescribeServices",
      "ecs:DescribeClusters",
    ]
    resources = [local.ecs_cluster_arn, local.ecs_service_arns, local.ecs_task_arns]
  }

  statement {
    sid       = "OpenShellInThisClusterOnly"
    effect    = "Allow"
    actions   = ["ecs:ExecuteCommand"]
    resources = [local.ecs_cluster_arn, local.ecs_task_arns]
  }

  statement {
    sid       = "SwitchShellOnOrOffForAService"
    effect    = "Allow"
    actions   = ["ecs:UpdateService"]
    resources = [local.ecs_service_arns]
  }

  # May attach or remove only the shell permission, and only on the two task roles
  statement {
    sid     = "GiveAndRemoveShellPermissionOnly"
    effect  = "Allow"
    actions = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]
    resources = [
      aws_iam_role.payments_task.arn,
      aws_iam_role.kyc_task.arn,
    ]

    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values   = [aws_iam_policy.ecs_exec_ssm_messages.arn]
    }
  }
}

resource "aws_iam_role_policy" "break_glass" {
  name   = "${local.name_prefix}-break-glass-permissions"
  role   = aws_iam_role.break_glass.id
  policy = data.aws_iam_policy_document.break_glass_permissions.json
}

output "break_glass_role_arn" {
  description = "Emergency shell role. Assumed only through the documented break-glass procedure."
  value       = aws_iam_role.break_glass.arn
}
