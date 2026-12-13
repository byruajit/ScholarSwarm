# ScholarSwarm on AWS: Bedrock guardrail + ECS Fargate service behind an ALB, state on EFS.
#
# STATUS: written for this repository but NOT applied or validated against AWS during the build
# (no AWS credentials were available). Run `terraform validate` and `terraform plan` and review
# before use. Single task by design: the service keeps state in SQLite (see docs/ARCHITECTURE.md).

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.80" }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type    = string
  default = "us-east-1"
}
variable "image" {
  type        = string
  description = "Container image URI (push the Dockerfile build to ECR first)"
}
variable "vpc_id" { type = string }
variable "private_subnet_ids" { type = list(string) }
variable "public_subnet_ids" { type = list(string) }
variable "certificate_arn" {
  type        = string
  description = "ACM certificate for the HTTPS listener"
}
variable "admin_key_secret_arn" {
  type        = string
  description = "Secrets Manager secret holding the admin API key"
}
variable "allowed_cidrs" {
  type        = list(string)
  description = "Who may reach the load balancer (e.g. the corporate network)"
}

data "aws_caller_identity" "me" {}

locals {
  name = "scholarswarm"
  spec = jsondecode(file("${path.module}/../../config/guardrail.json"))
}

# ---------------------------------------------------------------- Bedrock guardrail
resource "aws_bedrock_guardrail" "this" {
  name                      = local.spec.name
  description               = local.spec.description
  blocked_input_messaging   = local.spec.blockedInputMessaging
  blocked_outputs_messaging = local.spec.blockedOutputsMessaging

  content_policy_config {
    dynamic "filters_config" {
      for_each = local.spec.contentPolicyConfig.filtersConfig
      content {
        type            = filters_config.value.type
        input_strength  = filters_config.value.inputStrength
        output_strength = filters_config.value.outputStrength
      }
    }
  }

  topic_policy_config {
    dynamic "topics_config" {
      for_each = local.spec.topicPolicyConfig.topicsConfig
      content {
        name       = topics_config.value.name
        type       = topics_config.value.type
        definition = topics_config.value.definition
        examples   = topics_config.value.examples
      }
    }
  }

  sensitive_information_policy_config {
    dynamic "pii_entities_config" {
      for_each = local.spec.sensitiveInformationPolicyConfig.piiEntitiesConfig
      content {
        type   = pii_entities_config.value.type
        action = pii_entities_config.value.action
      }
    }
    dynamic "regexes_config" {
      for_each = local.spec.sensitiveInformationPolicyConfig.regexesConfig
      content {
        name        = regexes_config.value.name
        description = regexes_config.value.description
        pattern     = regexes_config.value.pattern
        action      = regexes_config.value.action
      }
    }
  }

  contextual_grounding_policy_config {
    dynamic "filters_config" {
      for_each = local.spec.contextualGroundingPolicyConfig.filtersConfig
      content {
        type      = filters_config.value.type
        threshold = filters_config.value.threshold
      }
    }
  }
}

resource "aws_bedrock_guardrail_version" "v" {
  guardrail_arn = aws_bedrock_guardrail.this.guardrail_arn
  description   = "managed by terraform"
}

# ---------------------------------------------------------------- IAM (least privilege)
data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "task" {
  name               = "${local.name}-task"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

data "aws_iam_policy_document" "task" {
  statement {
    sid     = "InvokeRoutedModelsOnly"
    actions = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
    resources = [
      "arn:aws:bedrock:*::foundation-model/anthropic.claude-*",
      "arn:aws:bedrock:*::foundation-model/amazon.nova-*",
      "arn:aws:bedrock:${var.region}:${data.aws_caller_identity.me.account_id}:inference-profile/us.anthropic.claude-*",
      "arn:aws:bedrock:${var.region}:${data.aws_caller_identity.me.account_id}:inference-profile/us.amazon.nova-*",
    ]
  }
  statement {
    sid       = "ApplyThisGuardrailOnly"
    actions   = ["bedrock:ApplyGuardrail"]
    resources = [aws_bedrock_guardrail.this.guardrail_arn]
  }
  statement {
    sid       = "MountState"
    actions   = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]
    resources = [aws_efs_file_system.data.arn]
  }
}

resource "aws_iam_role_policy" "task" {
  role   = aws_iam_role.task.id
  policy = data.aws_iam_policy_document.task.json
}

resource "aws_iam_role" "execution" {
  name               = "${local.name}-execution"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

data "aws_iam_policy_document" "execution_secret" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [var.admin_key_secret_arn]
  }
}

resource "aws_iam_role_policy" "execution_secret" {
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution_secret.json
}

# ---------------------------------------------------------------- network
resource "aws_security_group" "alb" {
  name   = "${local.name}-alb"
  vpc_id = var.vpc_id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.allowed_cidrs
  }
  egress {
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "task" {
  name   = "${local.name}-task"
  vpc_id = var.vpc_id
  ingress {
    from_port       = 8080
    to_port         = 8080
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }
  egress { # HTTPS out to Bedrock and the allowlisted sources (the app enforces the host allowlist)
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port = 2049
    to_port   = 2049
    protocol  = "tcp"
    self      = true
  }
  ingress {
    from_port = 2049
    to_port   = 2049
    protocol  = "tcp"
    self      = true
  }
}

# ---------------------------------------------------------------- state
resource "aws_efs_file_system" "data" {
  encrypted = true
  tags      = { Name = "${local.name}-data" }
}

resource "aws_efs_mount_target" "data" {
  for_each        = toset(var.private_subnet_ids)
  file_system_id  = aws_efs_file_system.data.id
  subnet_id       = each.value
  security_groups = [aws_security_group.task.id]
}

resource "aws_efs_access_point" "data" {
  file_system_id = aws_efs_file_system.data.id
  posix_user {
    uid = 10001
    gid = 10001
  }
  root_directory {
    path = "/scholarswarm"
    creation_info {
      owner_uid   = 10001
      owner_gid   = 10001
      permissions = "0700"
    }
  }
}

# ---------------------------------------------------------------- compute
resource "aws_cloudwatch_log_group" "this" {
  name              = "/ecs/${local.name}"
  retention_in_days = 30
}

resource "aws_ecs_cluster" "this" {
  name = local.name
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_ecs_task_definition" "this" {
  family                   = local.name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 1024
  memory                   = 2048
  task_role_arn            = aws_iam_role.task.arn
  execution_role_arn       = aws_iam_role.execution.arn

  volume {
    name = "data"
    efs_volume_configuration {
      file_system_id     = aws_efs_file_system.data.id
      transit_encryption = "ENABLED"
      authorization_config {
        access_point_id = aws_efs_access_point.data.id
        iam             = "ENABLED"
      }
    }
  }

  container_definitions = jsonencode([{
    name                   = local.name
    image                  = var.image
    essential              = true
    readonlyRootFilesystem = true
    portMappings           = [{ containerPort = 8080, protocol = "tcp" }]
    mountPoints            = [{ sourceVolume = "data", containerPath = "/data" }]
    linuxParameters        = { capabilities = { drop = ["ALL"] }, tmpfs = [{ containerPath = "/tmp", size = 64 }] }
    environment = [
      { name = "SCHOLARSWARM_PROVIDER", value = "bedrock" },
      { name = "AWS_REGION", value = var.region },
      { name = "SCHOLARSWARM_GUARDRAIL_ID", value = aws_bedrock_guardrail.this.guardrail_id },
      { name = "SCHOLARSWARM_GUARDRAIL_VERSION", value = aws_bedrock_guardrail_version.v.version },
      { name = "SCHOLARSWARM_GUARDRAIL_FAIL_MODE", value = "closed" },
    ]
    secrets = [{ name = "SCHOLARSWARM_ADMIN_KEY", valueFrom = var.admin_key_secret_arn }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.this.name
        "awslogs-region"        = var.region
        "awslogs-stream-prefix" = "api"
      }
    }
  }])
}

resource "aws_lb" "this" {
  name                       = local.name
  load_balancer_type         = "application"
  subnets                    = var.public_subnet_ids
  security_groups            = [aws_security_group.alb.id]
  drop_invalid_header_fields = true
}

resource "aws_lb_target_group" "this" {
  name        = local.name
  port        = 8080
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = var.vpc_id
  health_check {
    path    = "/healthz"
    matcher = "200"
  }
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.this.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.certificate_arn
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.this.arn
  }
}

resource "aws_ecs_service" "this" {
  name            = local.name
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.this.arn
  desired_count   = 1 # SQLite state: one writer. See docs/ARCHITECTURE.md before raising this.
  launch_type     = "FARGATE"
  # stop the old task before starting the new one so two tasks never write the same database
  deployment_minimum_healthy_percent = 0
  deployment_maximum_percent         = 100
  network_configuration {
    subnets         = var.private_subnet_ids
    security_groups = [aws_security_group.task.id]
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.this.arn
    container_name   = local.name
    container_port   = 8080
  }
  depends_on = [aws_lb_listener.https, aws_efs_mount_target.data]
}

output "url" { value = "https://${aws_lb.this.dns_name}" }
output "guardrail_id" { value = aws_bedrock_guardrail.this.guardrail_id }
output "guardrail_version" { value = aws_bedrock_guardrail_version.v.version }
