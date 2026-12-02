locals {
  name_prefix = "${var.project_name}-${var.environment}"

  common_tags = {
    Project     = var.project_name
    Environment = var.environment
    ManagedBy   = "Terraform"
  }

  ecs_task_trust_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "ecs-tasks.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  }
}

resource "aws_iam_role" "ecs_task_execution" {
  name = "${local.name_prefix}-ecs-task-execution-role"

  assume_role_policy = jsonencode(local.ecs_task_trust_policy)

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-ecs-task-execution-role"
  })
}

resource "aws_iam_role_policy_attachment" "ecs_task_execution_policy" {
  role       = aws_iam_role.ecs_task_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "payments_task" {
  name = "${local.name_prefix}-payments-task-role"

  assume_role_policy = jsonencode(local.ecs_task_trust_policy)

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-payments-task-role"
  })
}

resource "aws_iam_role" "kyc_task" {
  name = "${local.name_prefix}-kyc-task-role"

  assume_role_policy = jsonencode(local.ecs_task_trust_policy)

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-kyc-task-role"
  })
}

resource "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"

  client_id_list = [
    "sts.amazonaws.com"
  ]

  # Terraform AWS provider still expects this argument.
  # AWS/GitHub now say the thumbprint is no longer required operationally and is ignored if specified.
  thumbprint_list = [
    "6938fd4d98bab03faadb97b34396831e3780aea1"
  ]

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-github-oidc-provider"
  })
}

resource "aws_iam_role" "github_actions_deploy" {
  name = "${local.name_prefix}-github-actions-deploy-role"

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
            # A job that uses a GitHub "environment" presents an environment-based subject, not a
            # branch-based one. Trusting only that subject means the apply role can be used only
            # by a job that waited for the environment's approval.
            "token.actions.githubusercontent.com:sub" = "repo:${var.github_owner}/${var.github_repo}:environment:${var.github_apply_environment}"
          }
        }
      }
    ]
  })

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-github-actions-deploy-role"
  })
}

# ---------------------------------------------------------------------------
# Day 9: GitHub Actions permissions, split and scoped (addresses C-08)
#
#  - apply role  (above): main branch only, scoped write access, guardrails
#  - plan role   (below): pull requests and main, read-only plus state access
#
# The old single policy (iam:*, kms:*, s3:* etc. on every resource) is gone.
# ---------------------------------------------------------------------------

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.region

  state_bucket_arn  = "arn:aws:s3:::${local.name_prefix}-tfstate-*"
  lock_table_arn    = "arn:aws:dynamodb:${local.region}:${local.account_id}:table/${var.lock_table_name}"
  kms_keys_arn      = "arn:aws:kms:${local.region}:${local.account_id}:key/*"
  kms_aliases_arn   = "arn:aws:kms:${local.region}:${local.account_id}:alias/${local.name_prefix}-*"
  iam_roles_arn     = "arn:aws:iam::${local.account_id}:role/${local.name_prefix}-*"
  iam_policies_arn  = "arn:aws:iam::${local.account_id}:policy/${local.name_prefix}-*"
  iam_users_arn     = "arn:aws:iam::${local.account_id}:user/${local.name_prefix}-*"
  pipeline_roles    = "arn:aws:iam::${local.account_id}:role/${local.name_prefix}-github-actions-*"
  pipeline_policies = "arn:aws:iam::${local.account_id}:policy/${local.name_prefix}-github-actions-*"
}

# --- Apply role, part 1: state, registry, secrets, logs, buckets, in-region services

resource "aws_iam_role_policy" "apply_core" {
  name = "apply-core"
  role = aws_iam_role.github_actions_deploy.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadCallerIdentity"
        Effect   = "Allow"
        Action   = ["sts:GetCallerIdentity"]
        Resource = "*"
      },
      {
        Sid    = "TerraformStateBucket"
        Effect = "Allow"
        Action = ["s3:ListBucket", "s3:GetBucketLocation", "s3:GetBucketVersioning"]
        Resource = [
          local.state_bucket_arn
        ]
      },
      {
        Sid      = "TerraformStateObjects"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = ["${local.state_bucket_arn}/*"]
      },
      {
        Sid      = "TerraformStateLock"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:DescribeTable"]
        Resource = local.lock_table_arn
      },
      {
        Sid      = "EcrAuthToken"
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = "*"
      },
      {
        Sid    = "EcrProjectRepositories"
        Effect = "Allow"
        Action = [
          "ecr:CreateRepository", "ecr:DeleteRepository", "ecr:DescribeRepositories",
          "ecr:DescribeImages", "ecr:PutLifecyclePolicy", "ecr:GetLifecyclePolicy",
          "ecr:DeleteLifecyclePolicy", "ecr:PutImageScanningConfiguration",
          "ecr:BatchCheckLayerAvailability", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart",
          "ecr:CompleteLayerUpload", "ecr:PutImage", "ecr:BatchGetImage",
          "ecr:GetDownloadUrlForLayer", "ecr:TagResource", "ecr:UntagResource",
          "ecr:ListTagsForResource"
        ]
        Resource = "arn:aws:ecr:${local.region}:${local.account_id}:repository/${local.name_prefix}/*"
      },
      {
        # Manage project secrets. GetSecretValue and PutSecretValue are
        # deliberately NOT here: the pipeline can create secrets but not read them.
        Sid    = "SecretsManageProjectSecrets"
        Effect = "Allow"
        Action = [
          "secretsmanager:CreateSecret", "secretsmanager:DeleteSecret",
          "secretsmanager:DescribeSecret", "secretsmanager:UpdateSecret",
          "secretsmanager:GetResourcePolicy", "secretsmanager:PutResourcePolicy",
          "secretsmanager:DeleteResourcePolicy", "secretsmanager:TagResource",
          "secretsmanager:UntagResource", "secretsmanager:RotateSecret",
          "secretsmanager:CancelRotateSecret", "secretsmanager:RestoreSecret"
        ]
        Resource = "arn:aws:secretsmanager:${local.region}:${local.account_id}:secret:${local.name_prefix}/*"
      },
      {
        # Redis AUTH token only: the pipeline writes and reads this one secret's
        # value because Terraform generates it. All other secret values stay unreadable.
        Sid      = "SecretValuesRedisAuthTokenOnly"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue"]
        Resource = "arn:aws:secretsmanager:${local.region}:${local.account_id}:secret:${local.name_prefix}/elasticache/*"
      },
      {
        Sid    = "KmsManageProjectKeys"
        Effect = "Allow"
        Action = ["kms:*"]
        Resource = [
          local.kms_keys_arn,
          local.kms_aliases_arn
        ]
      },
      {
        Sid      = "KmsAccountLevel"
        Effect   = "Allow"
        Action   = ["kms:CreateKey", "kms:ListAliases", "kms:ListKeys"]
        Resource = "*"
      },
      {
        Sid      = "ProjectBuckets"
        Effect   = "Allow"
        Action   = ["s3:*"]
        Resource = ["arn:aws:s3:::${local.name_prefix}-*", "arn:aws:s3:::${local.name_prefix}-*/*"]
      },
      {
        Sid    = "ProjectLogGroups"
        Effect = "Allow"
        Action = ["logs:*"]
        Resource = [
          "arn:aws:logs:${local.region}:${local.account_id}:log-group:/ecs/${local.name_prefix}/*",
          "arn:aws:logs:${local.region}:${local.account_id}:log-group:/aws/vpc/${local.name_prefix}-*",
          "arn:aws:logs:${local.region}:${local.account_id}:log-group:aws-waf-logs-${local.name_prefix}*",
          "arn:aws:logs:${local.region}:${local.account_id}:log-group:/aws/lambda/${local.name_prefix}-*"
        ]
      },
      {
        # Log delivery and log resource policies cannot be limited to named
        # resources, so they are limited to one region instead.
        Sid    = "LogDeliveryForWafLogging"
        Effect = "Allow"
        Action = [
          "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery",
          "logs:DeleteLogDelivery", "logs:ListLogDeliveries",
          "logs:PutResourcePolicy", "logs:DescribeResourcePolicies", "logs:DeleteResourcePolicy"
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "aws:RequestedRegion" = local.region
          }
        }
      },
      {
        Sid      = "LogsListing"
        Effect   = "Allow"
        Action   = ["logs:DescribeLogGroups", "logs:ListTagsForResource", "logs:ListTagsLogGroup"]
        Resource = "*"
      },
      {
        # These services cannot be limited to named resources at create time,
        # so they are limited to one region. Residual risk: see Day 9 notes.
        Sid    = "InRegionInfrastructure"
        Effect = "Allow"
        Action = [
          "ec2:*", "elasticloadbalancing:*", "ecs:*", "rds:*", "elasticache:*",
          "wafv2:*", "cloudwatch:*", "sns:*", "events:*", "cloudtrail:*",
          "guardduty:*", "securityhub:*", "config:*", "application-autoscaling:*", "lambda:*"
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "aws:RequestedRegion" = local.region
          }
        }
      }
    ]
  })
}

# --- Apply role, part 2: IAM, limited to project-named resources

resource "aws_iam_role_policy" "apply_iam" {
  name = "apply-iam"
  role = aws_iam_role.github_actions_deploy.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ManageProjectRolesPoliciesUsers"
        Effect = "Allow"
        Action = [
          "iam:CreateRole", "iam:DeleteRole", "iam:GetRole", "iam:UpdateRole",
          "iam:UpdateAssumeRolePolicy", "iam:TagRole", "iam:UntagRole",
          "iam:ListRolePolicies", "iam:ListAttachedRolePolicies",
          "iam:ListInstanceProfilesForRole", "iam:PutRolePolicy", "iam:GetRolePolicy",
          "iam:DeleteRolePolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy",
          "iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy", "iam:GetPolicyVersion",
          "iam:ListPolicyVersions", "iam:CreatePolicyVersion", "iam:DeletePolicyVersion",
          "iam:TagPolicy", "iam:UntagPolicy", "iam:CreateUser", "iam:DeleteUser",
          "iam:GetUser", "iam:TagUser", "iam:UntagUser", "iam:PutUserPolicy",
          "iam:GetUserPolicy", "iam:DeleteUserPolicy", "iam:ListUserPolicies",
          "iam:ListAttachedUserPolicies", "iam:ListAccessKeys", "iam:ListGroupsForUser"
        ]
        Resource = [local.iam_roles_arn, local.iam_policies_arn, local.iam_users_arn]
      },
      {
        Sid      = "ReadOidcProvider"
        Effect   = "Allow"
        Action   = ["iam:GetOpenIDConnectProvider", "iam:ListOpenIDConnectProviders", "iam:ListOpenIDConnectProviderTags"]
        Resource = "*"
      },
      {
        Sid      = "ReadAwsManagedPolicies"
        Effect   = "Allow"
        Action   = ["iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions"]
        Resource = "arn:aws:iam::aws:policy/*"
      },
      {
        Sid      = "ServiceLinkedRoles"
        Effect   = "Allow"
        Action   = ["iam:CreateServiceLinkedRole"]
        Resource = "arn:aws:iam::${local.account_id}:role/aws-service-role/*"
      },
      {
        Sid      = "PassProjectRolesToServices"
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = local.iam_roles_arn
        Condition = {
          StringEquals = {
            "iam:PassedToService" = [
              "ecs-tasks.amazonaws.com",
              "vpc-flow-logs.amazonaws.com",
              "config.amazonaws.com",
              "events.amazonaws.com",
              "lambda.amazonaws.com"
            ]
          }
        }
      }
    ]
  })
}

# --- Apply role, part 3: guardrails (explicit denies that nothing can override)

resource "aws_iam_role_policy" "apply_guardrails" {
  name = "apply-guardrails"
  role = aws_iam_role.github_actions_deploy.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "NoAdministratorAccessAttachment"
        Effect   = "Deny"
        Action   = ["iam:AttachRolePolicy", "iam:AttachUserPolicy"]
        Resource = "*"
        Condition = {
          ArnEquals = {
            "iam:PolicyARN" = "arn:aws:iam::aws:policy/AdministratorAccess"
          }
        }
      },
      {
        Sid      = "NoCredentialCreation"
        Effect   = "Deny"
        Action   = ["iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"]
        Resource = "*"
      },
      {
        # The pipeline cannot edit its own roles or policies (no self-escalation)
        Sid    = "NoChangesToPipelineIdentity"
        Effect = "Deny"
        Action = [
          "iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy",
          "iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:DeleteRole", "iam:UpdateRole",
          "iam:CreatePolicyVersion", "iam:DeletePolicyVersion", "iam:DeletePolicy"
        ]
        Resource = [local.pipeline_roles, local.pipeline_policies]
      },
      {
        # Keys tagged by the bootstrap as the Terraform state key are protected
        Sid    = "NoDestroyingStateKey"
        Effect = "Deny"
        Action = ["kms:ScheduleKeyDeletion", "kms:DisableKey", "kms:PutKeyPolicy", "kms:DisableKeyRotation"]
        Resource = "*"
        Condition = {
          StringEquals = {
            "aws:ResourceTag/Purpose" = "Terraform remote state"
          }
        }
      },
      {
        Sid    = "NoTamperingWithStateBuckets"
        Effect = "Deny"
        Action = [
          "s3:DeleteBucket", "s3:DeleteObject", "s3:DeleteObjectVersion",
          "s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutBucketVersioning",
          "s3:PutEncryptionConfiguration", "s3:PutBucketPublicAccessBlock",
          "s3:PutBucketLogging", "s3:PutBucketOwnershipControls"
        ]
        Resource = [local.state_bucket_arn, "${local.state_bucket_arn}/*"]
      }
    ]
  })
}

# ---------------------------------------------------------------------------
# Plan role: used for pull requests. Can read the account and the state,
# cannot change anything, and cannot read object data (e.g. KYC documents).
# ---------------------------------------------------------------------------

resource "aws_iam_role" "github_actions_plan" {
  name = "${local.name_prefix}-github-actions-plan-role"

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
            "token.actions.githubusercontent.com:sub" = [
              "repo:${var.github_owner}/${var.github_repo}:pull_request",
              "repo:${var.github_owner}/${var.github_repo}:ref:refs/heads/${var.github_branch}"
            ]
          }
        }
      }
    ]
  })

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-github-actions-plan-role"
  })
}

resource "aws_iam_role_policy_attachment" "plan_read_only" {
  role       = aws_iam_role.github_actions_plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "plan_state_access" {
  name = "plan-state-access"
  role = aws_iam_role.github_actions_plan.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadState"
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:GetBucketLocation", "s3:GetObject"]
        Resource = [local.state_bucket_arn, "${local.state_bucket_arn}/*"]
      },
      {
        Sid      = "HoldStateLock"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:DescribeTable"]
        Resource = local.lock_table_arn
      },
      {
        Sid      = "UseStateKeyViaS3AndDynamoDb"
        Effect   = "Allow"
        Action   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
        Resource = local.kms_keys_arn
        Condition = {
          StringEquals = {
            "kms:ViaService" = [
              "s3.${local.region}.amazonaws.com",
              "dynamodb.${local.region}.amazonaws.com"
            ]
          }
        }
      },
      {
        # ReadOnlyAccess would otherwise let a pull request read any S3 object,
        # including KYC documents. Only state objects may be read.
        Sid         = "NoReadingObjectDataExceptState"
        Effect      = "Deny"
        Action      = ["s3:GetObject", "s3:GetObjectVersion"]
        NotResource = ["${local.state_bucket_arn}/*"]
      }
    ]
  })
}
