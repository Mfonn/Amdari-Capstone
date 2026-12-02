# Week 3: a third pipeline identity, used only to publish container images.
#
# Why a separate role: building images runs project code on a GitHub machine. That job
# should be able to push images and do nothing else, so it never holds the power to
# change the environment (the apply role) or even to read it (the plan role).

variable "github_apply_environment" {
  description = "Name of the GitHub environment whose approval gates the apply role. The apply job must use this exact name."
  type        = string
  default     = "production"
}

resource "aws_iam_role" "github_actions_publish" {
  name = "${local.name_prefix}-github-actions-publish-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Federated = aws_iam_openid_connect_provider.github.arn
        }
        Action = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
            # The image job runs only on the main branch (after review), never on pull requests
            "token.actions.githubusercontent.com:sub" = "repo:${var.github_owner}/${var.github_repo}:ref:refs/heads/${var.github_branch}"
          }
        }
      }
    ]
  })

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-github-actions-publish-role"
  })
}

data "aws_iam_policy_document" "github_publish" {
  statement {
    sid       = "EcrLogin"
    effect    = "Allow"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  statement {
    sid    = "PushScanAndSignProjectImages"
    effect = "Allow"
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:InitiateLayerUpload",
      "ecr:UploadLayerPart",
      "ecr:CompleteLayerUpload",
      "ecr:PutImage",
      "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer",
      "ecr:DescribeRepositories",
      "ecr:DescribeImages",
    ]
    resources = ["arn:aws:ecr:${local.region}:${local.account_id}:repository/${local.name_prefix}/*"]
  }
}

resource "aws_iam_role_policy" "github_publish" {
  name   = "publish-images"
  role   = aws_iam_role.github_actions_publish.id
  policy = data.aws_iam_policy_document.github_publish.json
}

output "github_actions_publish_role_arn" {
  description = "Role the image job assumes. Store it as the AWS_PUBLISH_ROLE_ARN repository variable."
  value       = aws_iam_role.github_actions_publish.arn
}
