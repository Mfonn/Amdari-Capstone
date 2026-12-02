data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

# Used so tasks can reach S3 (image layers, KYC bucket) through the gateway endpoint
# Honeytoken bait. The secret is created by hand AFTER the honeytoken user exists,
# so this lookup is off until enable_honeytoken_decoy is switched on.
data "aws_secretsmanager_secret" "honeytoken_decoy" {
  count = var.enable_honeytoken_decoy ? 1 : 0

  name = "${local.name_prefix}/decoy/legacy-backup-credentials"
}

data "aws_prefix_list" "s3" {
  name = "com.amazonaws.${data.aws_region.current.region}.s3"
}

data "aws_secretsmanager_secret" "jwt_private_key" {
  name = "${local.name_prefix}/jwt/private-key"
}

data "aws_secretsmanager_secret" "jwt_public_key" {
  name = "${local.name_prefix}/jwt/public-key"
}

data "aws_secretsmanager_secret" "jwt_public_keys_json" {
  name = "${local.name_prefix}/jwt/public-keys-json"
}

data "aws_secretsmanager_secret" "internal_signing_secret" {
  name = "${local.name_prefix}/internal/signing-secret"
}

locals {
  name_prefix = "${var.project_name}-${var.environment}"

  honeytoken_secret_arns = var.enable_honeytoken_decoy ? [data.aws_secretsmanager_secret.honeytoken_decoy[0].arn] : []

  # Looks like a forgotten backup credential. It sits in the container's
  # environment (and so in the app's memory) where an intruder would look.
  honeytoken_container_secrets = var.enable_honeytoken_decoy ? [
    {
      name      = "LEGACY_BACKUP_AWS_ACCESS_KEY_ID"
      valueFrom = "${data.aws_secretsmanager_secret.honeytoken_decoy[0].arn}:access_key_id::"
    },
    {
      name      = "LEGACY_BACKUP_AWS_SECRET_ACCESS_KEY"
      valueFrom = "${data.aws_secretsmanager_secret.honeytoken_decoy[0].arn}:secret_access_key::"
    }
  ] : []

  common_tags = {
    Project     = var.project_name
    Environment = var.environment
    ManagedBy   = "Terraform"
  }

  payments_task_role_name = element(split("/", var.payments_task_role_arn), length(split("/", var.payments_task_role_arn)) - 1)
  kyc_task_role_name      = element(split("/", var.kyc_task_role_arn), length(split("/", var.kyc_task_role_arn)) - 1)
  ecs_execution_role_name = element(split("/", var.ecs_task_execution_role_arn), length(split("/", var.ecs_task_execution_role_arn)) - 1)

  payments_image = "${aws_ecr_repository.payments.repository_url}:${var.payments_image_tag}"
  kyc_image      = "${aws_ecr_repository.kyc.repository_url}:${var.kyc_image_tag}"
}

resource "aws_ecr_repository" "payments" {
  name                 = "${local.name_prefix}/payments-api"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = var.ecr_force_delete

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = var.kms_key_arn
  }

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-payments-ecr"
  })
}

resource "aws_ecr_repository" "kyc" {
  name                 = "${local.name_prefix}/kyc-api"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = var.ecr_force_delete

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = var.kms_key_arn
  }

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-kyc-ecr"
  })
}

resource "aws_ecr_lifecycle_policy" "payments" {
  repository = aws_ecr_repository.payments.name

  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Expire untagged images after 7 days"
        selection = {
          tagStatus   = "untagged"
          countType   = "sinceImagePushed"
          countUnit   = "days"
          countNumber = 7
        }
        action = {
          type = "expire"
        }
      }
    ]
  })
}

resource "aws_ecr_lifecycle_policy" "kyc" {
  repository = aws_ecr_repository.kyc.name

  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Expire untagged images after 7 days"
        selection = {
          tagStatus   = "untagged"
          countType   = "sinceImagePushed"
          countUnit   = "days"
          countNumber = 7
        }
        action = {
          type = "expire"
        }
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "payments" {
  name              = "/ecs/${local.name_prefix}/payments-api"
  retention_in_days = var.log_retention_days

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-payments-logs"
  })
}

resource "aws_cloudwatch_log_group" "kyc" {
  name              = "/ecs/${local.name_prefix}/kyc-api"
  retention_in_days = var.log_retention_days

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-kyc-logs"
  })
}

resource "aws_iam_role_policy" "ecs_execution_jwt_secret_access" {
  name = "${local.name_prefix}-ecs-execution-app-secret-access"
  role = local.ecs_execution_role_name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadAppSecrets"
        Effect = "Allow"
        Action = [
          "secretsmanager:GetSecretValue",
          "secretsmanager:DescribeSecret"
        ]
        Resource = concat([
          data.aws_secretsmanager_secret.jwt_private_key.arn,
          data.aws_secretsmanager_secret.jwt_public_key.arn,
          data.aws_secretsmanager_secret.jwt_public_keys_json.arn,
          data.aws_secretsmanager_secret.internal_signing_secret.arn
        ], local.honeytoken_secret_arns)
      }
    ]
  })
}

resource "aws_iam_role_policy" "payments_data_access" {
  name = "${local.name_prefix}-payments-data-access"
  role = local.payments_task_role_name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadDatabaseSecret"
        Effect = "Allow"
        Action = [
          "secretsmanager:GetSecretValue",
          "secretsmanager:DescribeSecret"
        ]
        Resource = var.database_secret_arn
      },
      {
        # Key can only be used on behalf of Secrets Manager, not directly
        Sid    = "DecryptDatabaseSecretOnly"
        Effect = "Allow"
        Action = [
          "kms:Decrypt",
          "kms:DescribeKey"
        ]
        Resource = var.kms_key_arn
        Condition = {
          StringEquals = {
            "kms:ViaService" = "secretsmanager.${data.aws_region.current.region}.amazonaws.com"
          }
        }
      },
      {
        # Explicit deny: payments-api must never touch KYC documents
        Sid    = "DenyKycDocumentsBucket"
        Effect = "Deny"
        Action = "s3:*"
        Resource = [
          "arn:aws:s3:::${var.kyc_documents_bucket_name}",
          "arn:aws:s3:::${var.kyc_documents_bucket_name}/*"
        ]
      }
    ]
  })
}

resource "aws_iam_role_policy" "kyc_data_access" {
  name = "${local.name_prefix}-kyc-data-access"
  role = local.kyc_task_role_name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadDatabaseSecret"
        Effect = "Allow"
        Action = [
          "secretsmanager:GetSecretValue",
          "secretsmanager:DescribeSecret"
        ]
        Resource = var.database_secret_arn
      },
      {
        Sid      = "ListKycDocumentsBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = "arn:aws:s3:::${var.kyc_documents_bucket_name}"
      },
      {
        # DeleteObject removed: KYC documents are regulated records, and the
        # app should not be able to destroy them. Deletion = manual, audited.
        Sid    = "ReadWriteKycDocumentObjects"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject"
        ]
        Resource = "arn:aws:s3:::${var.kyc_documents_bucket_name}/*"
      },
      {
        # Key usable only through S3 (documents) and Secrets Manager (DB secret)
        Sid    = "UseDataKeyViaS3AndSecretsManagerOnly"
        Effect = "Allow"
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:GenerateDataKey",
          "kms:DescribeKey"
        ]
        Resource = var.kms_key_arn
        Condition = {
          StringEquals = {
            "kms:ViaService" = [
              "s3.${data.aws_region.current.region}.amazonaws.com",
              "secretsmanager.${data.aws_region.current.region}.amazonaws.com"
            ]
          }
        }
      }
    ]
  })
}

resource "aws_security_group" "alb" {
  name        = "${local.name_prefix}-alb-sg"
  description = "Allow public HTTP traffic to the SentinelPay ALB"
  vpc_id      = var.vpc_id

  ingress {
    description = "HTTP from allowed CIDRs"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = var.allowed_http_cidrs
  }

  egress {
    description = "payments-api port to VPC targets"
    from_port   = var.payments_container_port
    to_port     = var.payments_container_port
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    description = "kyc-api port to VPC targets"
    from_port   = var.kyc_container_port
    to_port     = var.kyc_container_port
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-alb-sg"
  })
}

resource "aws_security_group" "ecs_tasks" {
  name        = "${local.name_prefix}-ecs-tasks-sg"
  description = "Allow traffic from ALB to ECS Fargate tasks"
  vpc_id      = var.vpc_id

  ingress {
    description     = "payments-api traffic from ALB"
    from_port       = var.payments_container_port
    to_port         = var.payments_container_port
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }

  ingress {
    description     = "kyc-api traffic from ALB"
    from_port       = var.kyc_container_port
    to_port         = var.kyc_container_port
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }

  egress {
    description = "HTTPS to VPC endpoints (ECR, Secrets Manager, logs)"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    description     = "HTTPS to S3 through the gateway endpoint"
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    prefix_list_ids = [data.aws_prefix_list.s3.id]
  }

  egress {
    description = "PostgreSQL inside the VPC"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    description = "Redis inside the VPC"
    from_port   = 6379
    to_port     = 6379
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  # Off by default. Turn on only if tasks reach AWS through a NAT gateway.
  dynamic "egress" {
    for_each = var.allow_internet_https_egress ? [1] : []
    content {
      description = "HTTPS to the internet (via NAT)"
      from_port   = 443
      to_port     = 443
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-ecs-tasks-sg"
  })
}

resource "aws_lb" "app" {
  name               = "${local.name_prefix}-alb"
  internal           = false
  load_balancer_type = "application"

  security_groups = [
    aws_security_group.alb.id
  ]

  subnets = var.public_subnet_ids

  enable_deletion_protection = false
  drop_invalid_header_fields = true
  enable_http2               = true

  access_logs {
    bucket  = aws_s3_bucket.alb_logs.id
    prefix  = "alb"
    enabled = true
  }

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-alb"
  })

  depends_on = [aws_s3_bucket_policy.alb_logs]
}

resource "aws_lb_target_group" "payments" {
  name        = "${local.name_prefix}-payments-tg"
  port        = var.payments_container_port
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = var.vpc_id

  deregistration_delay = 30

  health_check {
    enabled             = true
    path                = "/health"
    protocol            = "HTTP"
    matcher             = "200-399"
    interval            = 30
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-payments-tg"
  })
}

resource "aws_lb_target_group" "kyc" {
  name        = "${local.name_prefix}-kyc-tg"
  port        = var.kyc_container_port
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = var.vpc_id

  deregistration_delay = 30

  health_check {
    enabled             = true
    path                = "/health"
    protocol            = "HTTP"
    matcher             = "200-399"
    interval            = 30
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-kyc-tg"
  })
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.app.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "fixed-response"

    fixed_response {
      content_type = "application/json"
      message_body = "{\"message\":\"SentinelPay edge is online\"}"
      status_code  = "200"
    }
  }

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-http-listener"
  })
}

resource "aws_lb_listener_rule" "payments" {
  listener_arn = aws_lb_listener.http.arn
  priority     = 100

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.payments.arn
  }

  condition {
    path_pattern {
      values = var.payments_path_patterns
    }
  }

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-payments-rule"
  })
}

resource "aws_lb_listener_rule" "kyc" {
  listener_arn = aws_lb_listener.http.arn
  priority     = 110

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.kyc.arn
  }

  condition {
    path_pattern {
      values = var.kyc_path_patterns
    }
  }

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-kyc-rule"
  })
}

resource "aws_ecs_cluster" "main" {
  name = "${local.name_prefix}-ecs-cluster"

  setting {
    name  = "containerInsights"
    value = var.enable_container_insights ? "enabled" : "disabled"
  }

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-ecs-cluster"
  })
}

resource "aws_ecs_task_definition" "payments" {
  family                   = "${local.name_prefix}-payments-api"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.task_cpu
  memory                   = var.task_memory
  execution_role_arn       = var.ecs_task_execution_role_arn
  task_role_arn            = var.payments_task_role_arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.cpu_architecture
  }

  container_definitions = jsonencode([
    {
      name      = "payments-api"
      image     = var.payments_image_uri
      essential = true

      portMappings = [
        {
          containerPort = var.payments_container_port
          hostPort      = var.payments_container_port
          protocol      = "tcp"
        }
      ]

      environment = [
        {
          name  = "APP_ENV"
          value = var.environment
        },
        {
          name  = "AWS_REGION"
          value = data.aws_region.current.region
        },
        {
          name  = "APP_HOST"
          value = "0.0.0.0"
        },
        {
          name  = "PORT"
          value = tostring(var.payments_container_port)
        },
        {
          name  = "DATABASE_SECRET_ARN"
          value = var.database_secret_arn
        },
        {
          name  = "KYC_DOCUMENTS_BUCKET"
          value = var.kyc_documents_bucket_name
        }
      ]

      secrets = concat([
        {
          name      = "JWT_PRIVATE_KEY_PEM"
          valueFrom = data.aws_secretsmanager_secret.jwt_private_key.arn
        },
        {
          name      = "JWT_PUBLIC_KEY_PEM"
          valueFrom = data.aws_secretsmanager_secret.jwt_public_key.arn
        },
        {
          name      = "JWT_PUBLIC_KEYS_JSON"
          valueFrom = data.aws_secretsmanager_secret.jwt_public_keys_json.arn
        },
        {
          name      = "INTERNAL_SIGNING_SECRET"
          valueFrom = data.aws_secretsmanager_secret.internal_signing_secret.arn
        }
      ], local.honeytoken_container_secrets)

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.payments.name
          awslogs-region        = data.aws_region.current.region
          awslogs-stream-prefix = "payments-api"
        }
      }

      readonlyRootFilesystem = true

      linuxParameters = {
        initProcessEnabled = true
      }
    }
  ])

  depends_on = [
    aws_iam_role_policy.ecs_execution_jwt_secret_access
  ]

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-payments-task"
  })
}

resource "aws_ecs_task_definition" "kyc" {
  family                   = "${local.name_prefix}-kyc-api"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.task_cpu
  memory                   = var.task_memory
  execution_role_arn       = var.ecs_task_execution_role_arn
  task_role_arn            = var.kyc_task_role_arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.cpu_architecture
  }

  container_definitions = jsonencode([
    {
      name      = "kyc-api"
      image     = var.kyc_image_uri
      essential = true

      portMappings = [
        {
          containerPort = var.kyc_container_port
          hostPort      = var.kyc_container_port
          protocol      = "tcp"
        }
      ]

      environment = [
        {
          name  = "APP_ENV"
          value = var.environment
        },
        {
          name  = "AWS_REGION"
          value = data.aws_region.current.region
        },
        {
          name  = "APP_HOST"
          value = "0.0.0.0"
        },
        {
          name  = "PORT"
          value = tostring(var.kyc_container_port)
        },
        {
          name  = "DATABASE_SECRET_ARN"
          value = var.database_secret_arn
        },
        {
          name  = "KYC_DOCUMENTS_BUCKET"
          value = var.kyc_documents_bucket_name
        }
      ]

      secrets = concat([
        {
          name      = "JWT_PUBLIC_KEY_PEM"
          valueFrom = data.aws_secretsmanager_secret.jwt_public_key.arn
        },
        {
          name      = "JWT_PUBLIC_KEYS_JSON"
          valueFrom = data.aws_secretsmanager_secret.jwt_public_keys_json.arn
        },
        {
          name      = "INTERNAL_SIGNING_SECRET"
          valueFrom = data.aws_secretsmanager_secret.internal_signing_secret.arn
        }
      ], local.honeytoken_container_secrets)

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.kyc.name
          awslogs-region        = data.aws_region.current.region
          awslogs-stream-prefix = "kyc-api"
        }
      }

      readonlyRootFilesystem = true

      linuxParameters = {
        initProcessEnabled = true
      }
    }
  ])

  depends_on = [
    aws_iam_role_policy.ecs_execution_jwt_secret_access
  ]

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-kyc-task"
  })
}

resource "aws_ecs_service" "payments" {
  name            = "${local.name_prefix}-payments-service"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.payments.arn
  desired_count   = var.payments_desired_count
  launch_type     = "FARGATE"

  platform_version = "LATEST"

  enable_execute_command             = var.enable_execute_command
  enable_ecs_managed_tags            = true
  propagate_tags                     = "SERVICE"
  health_check_grace_period_seconds  = 60
  deployment_minimum_healthy_percent = 50
  deployment_maximum_percent         = 200

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.ecs_tasks.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.payments.arn
    container_name   = "payments-api"
    container_port   = var.payments_container_port
  }

  depends_on = [
    aws_lb_listener_rule.payments
  ]

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-payments-service"
  })
}

resource "aws_ecs_service" "kyc" {
  name            = "${local.name_prefix}-kyc-service"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.kyc.arn
  desired_count   = var.kyc_desired_count
  launch_type     = "FARGATE"

  platform_version = "LATEST"

  enable_execute_command             = var.enable_execute_command
  enable_ecs_managed_tags            = true
  propagate_tags                     = "SERVICE"
  health_check_grace_period_seconds  = 60
  deployment_minimum_healthy_percent = 50
  deployment_maximum_percent         = 200

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.ecs_tasks.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.kyc.arn
    container_name   = "kyc-api"
    container_port   = var.kyc_container_port
  }

  depends_on = [
    aws_lb_listener_rule.kyc
  ]

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-kyc-service"
  })
}

resource "aws_wafv2_web_acl" "app" {
  name        = "${local.name_prefix}-web-acl"
  description = "WAF protection for ${local.name_prefix} ALB"
  scope       = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "PaymentsRateLimit"
    priority = 0

    action {
      block {}
    }

    statement {
      rate_based_statement {
        limit              = var.waf_rate_limit
        aggregate_key_type = "IP"

        # Count only requests to the money-moving paths
        scope_down_statement {
          or_statement {
            dynamic "statement" {
              for_each = var.waf_rate_limit_path_prefixes
              content {
                byte_match_statement {
                  search_string         = statement.value
                  positional_constraint = "STARTS_WITH"

                  field_to_match {
                    uri_path {}
                  }

                  text_transformation {
                    priority = 0
                    type     = "NONE"
                  }
                }
              }
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-payments-rate-limit"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AuthRateLimit"
    priority = 1

    action {
      block {}
    }

    statement {
      rate_based_statement {
        limit              = var.waf_auth_rate_limit
        aggregate_key_type = "IP"

        # Count only login, register and OTP requests (password-guessing target)
        scope_down_statement {
          byte_match_statement {
            search_string         = var.waf_auth_rate_limit_path_prefix
            positional_constraint = "STARTS_WITH"

            field_to_match {
              uri_path {}
            }

            text_transformation {
              priority = 0
              type     = "NONE"
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-auth-rate-limit"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 10

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-common-rules"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 20

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-bad-inputs"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesSQLiRuleSet"
    priority = 30

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-sqli-rules"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesAmazonIpReputationList"
    priority = 40

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesAmazonIpReputationList"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-ip-reputation"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${local.name_prefix}-web-acl"
    sampled_requests_enabled   = true
  }

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-web-acl"
  })
}

resource "aws_wafv2_web_acl_association" "alb" {
  resource_arn = aws_lb.app.arn
  web_acl_arn  = aws_wafv2_web_acl.app.arn
}