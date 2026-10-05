# Root composition for the dashcam telematics platform.
#
# The wiring order below is the dependency order that matters operationally:
# network, then the addresses devices are pointed at, then the state that must
# never be lost, then the things that can be replaced freely.

locals {
  name = var.name_prefix
}

module "network" {
  source = "./modules/network"

  name_prefix = local.name
  vpc_cidr    = var.vpc_cidr
  az_count    = var.az_count
  tags        = var.tags
}

# Ingress is created early and deliberately kept stable. Its Elastic IPs are the
# addresses burned into device firmware; every other resource here can be
# replaced without touching a vehicle, and these cannot.
module "ingress" {
  source = "./modules/ingress"

  name_prefix           = local.name
  vpc_id                = module.network.vpc_id
  public_subnet_ids     = module.network.public_subnet_ids
  allowed_ingress_cidrs = var.allowed_device_cidrs
  vpc_cidr              = var.vpc_cidr
  allowed_viewer_cidrs  = var.allowed_viewer_cidrs
  access_logs_bucket    = module.storage.access_logs_bucket_name

  # Both ports are passed to ingress AND to compute from this one place. They
  # have matching defaults in both modules, which is exactly how they would
  # drift: the gateway target group health-checks the operator port, so a
  # divergence means the check probes a closed port, every target goes
  # unhealthy, and the whole fleet has nowhere to connect.
  gateway_port          = var.gateway_port
  gateway_operator_port = var.gateway_operator_port

  # /healthz is liveness-only — it returns 200 with the database, the bus and the
  # archive all down. Move this to /readyz once the gateway serves one; see the
  # pending_gateway_changes output.
  gateway_health_check_path = var.gateway_health_check_path

  tags = var.tags
}

module "storage" {
  source = "./modules/storage"

  name_prefix = local.name
  tags        = var.tags
}

# One ECS cluster hosts the gateway, the media servers and the NATS nodes, so it
# is created here rather than inside any one module that would then own it.
#
# The exec-command configuration is not optional decoration. modules/bus sets
# enable_execute_command = true on every NATS node, because the monitoring port
# is closed and ECS Exec is the only administrative path to the broker. Left at
# the ECS default of "DEFAULT", those sessions are logged NOWHERE: an interactive
# shell on the machine holding the platform's event store, with no record that it
# happened. "OVERRIDE" with a named log group is what makes that auditable.
resource "aws_ecs_cluster" "main" {
  name = "${local.name}-cluster"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }

  configuration {
    execute_command_configuration {
      # Encrypts the interactive data channel itself, not just the record of it.
      kms_key_id = aws_kms_key.exec.arn
      logging    = "OVERRIDE"

      log_configuration {
        cloud_watch_log_group_name     = aws_cloudwatch_log_group.exec.name
        cloud_watch_encryption_enabled = true
      }
    }
  }

  tags = var.tags
}

# --- ECS Exec session audit --------------------------------------------------

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

data "aws_iam_policy_document" "exec_key" {
  statement {
    sid    = "AllowAccountAdministration"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"]
    }

    actions   = ["kms:*"]
    resources = ["*"]
  }

  statement {
    sid    = "AllowCloudWatchLogs"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }

    actions = [
      "kms:Encrypt*",
      "kms:Decrypt*",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:Describe*",
    ]

    resources = ["*"]

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${data.aws_partition.current.partition}:logs:${var.region}:${data.aws_caller_identity.current.account_id}:log-group:*"]
    }
  }
}

resource "aws_kms_key" "exec" {
  description             = "${local.name} ECS Exec session channel and audit log"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.exec_key.json

  tags = var.tags
}

resource "aws_kms_alias" "exec" {
  name          = "alias/${local.name}-ecs-exec"
  target_key_id = aws_kms_key.exec.key_id
}

# Longer retention than the service log groups on purpose: this is the record of
# who had a shell on the platform, which is exactly the log an incident review
# wants and the one nobody thinks about until then.
resource "aws_cloudwatch_log_group" "exec" {
  name              = "/aws/ecs/${local.name}/exec"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.exec.arn

  tags = var.tags
}

resource "aws_ecs_cluster_capacity_providers" "main" {
  cluster_name       = aws_ecs_cluster.main.name
  capacity_providers = ["FARGATE"]

  default_capacity_provider_strategy {
    capacity_provider = "FARGATE"
    weight            = 1
  }
}

module "bus" {
  source = "./modules/bus"

  name_prefix        = local.name
  vpc_id             = module.network.vpc_id
  private_subnet_ids = module.network.private_subnet_ids
  cluster_id         = aws_ecs_cluster.main.id
  cluster_name       = aws_ecs_cluster.main.name
  replica_count      = var.az_count

  # Empty on purpose. Naming compute's security group here would make bus
  # depend on compute while compute depends on bus for its endpoint, which is a
  # cycle Terraform cannot resolve. The rules are attached at the bottom of this
  # file instead, once both sides exist.
  client_security_group_ids = []

  tags = var.tags
}

module "data" {
  source = "./modules/data"

  providers = {
    aws    = aws
    aws.dr = aws.dr
  }

  dr_region = var.dr_region

  name_prefix       = local.name
  vpc_id            = module.network.vpc_id
  subnet_ids        = module.network.data_subnet_ids
  instance_class    = var.db_instance_class
  allocated_storage = var.db_allocated_storage
  multi_az          = true

  # The same retention value goes to the data module and to compute. The data
  # module only uses it to compute how large a fleet the storage ceiling
  # supports; compute is what actually enforces it, via the gateway's
  # -retention-days. If the two disagreed, the capacity figure printed on every
  # plan would describe a retention nobody was applying.
  location_retention_days = var.location_retention_days
  target_device_count     = var.target_device_count

  # Empty for the same reason as the bus: compute needs the database endpoint,
  # so the database cannot also need compute's security group. See the rules at
  # the bottom of this file.
  client_security_group_ids = []

  tags = var.tags
}

module "compute" {
  source = "./modules/compute"

  name_prefix        = local.name
  vpc_id             = module.network.vpc_id
  private_subnet_ids = module.network.private_subnet_ids
  cluster_id         = aws_ecs_cluster.main.id
  cluster_name       = aws_ecs_cluster.main.name

  gateway_image = var.gateway_image
  media_image   = var.media_image

  gateway_target_group_arn      = module.ingress.gateway_target_group_arn
  media_ingest_target_group_arn = module.ingress.media_ingest_target_group_arn
  media_http_target_group_arn   = module.ingress.media_http_target_group_arn

  db_secret_arn = module.data.db_secret_arn
  # Naming the key narrows kms:Decrypt to this one key rather than granting it
  # on "*" with a ViaService condition, which is the fallback when it is unset.
  db_secret_kms_key_arn = module.data.kms_key_arn
  db_endpoint           = module.data.db_endpoint
  db_port               = module.data.db_port
  db_name               = module.data.db_name
  nats_endpoint         = module.bus.nats_endpoint

  gateway_port          = var.gateway_port
  gateway_operator_port = var.gateway_operator_port

  # See modules/data: this is the number that bounds the location table's
  # growth, and the one its capacity arithmetic assumes.
  location_retention_days = var.location_retention_days

  media_bucket_name = module.storage.media_bucket_name
  media_kms_key_arn = module.storage.kms_key_arn
  # Both buckets are on the same storage key. Naming it pins the task roles'
  # kms:Decrypt/GenerateDataKey to that key instead of granting them on "*" with
  # only a ViaService condition, which would let either plane decrypt the
  # other's objects.
  capture_kms_key_arn  = module.storage.kms_key_arn
  media_advertise_host = module.ingress.media_eip_addresses[0]
  media_advertise_url  = "http://${module.ingress.media_dns_name}:8080"
  capture_bucket_name  = module.storage.capture_bucket_name

  allowed_device_cidrs = var.allowed_device_cidrs

  # The binary understands -dsn-env, so the DSN is injected from Secrets Manager
  # as an environment variable rather than a flag. A flag would put the database
  # password into the process argument list and into this task definition.
  gateway_dsn_flag_supported = true
  api_token_secret_arn       = aws_secretsmanager_secret.api_token.arn

  gateway_desired_count = var.gateway_desired_count
  gateway_max_count     = var.gateway_max_count
  media_desired_count   = var.media_desired_count
  media_max_count       = var.media_max_count
  connections_per_task  = var.connections_per_task

  tags = var.tags
}

# --- Operator API token ------------------------------------------------------
#
# Generated here rather than supplied, so that a deployment is authenticated by
# default and nobody has to remember to invent a secret. It is a bearer token
# for a surface that lists the fleet, toggles frame capture on live devices and
# can disclose device credentials — none of which should be reachable by
# anything that merely finds the port.

resource "random_password" "api_token" {
  length  = 48
  special = false
}

resource "aws_secretsmanager_secret" "api_token" {
  name_prefix = "${local.name}-api-token-"
  description = "Bearer token for the gateway operator API"
  tags        = var.tags
}

resource "aws_secretsmanager_secret_version" "api_token" {
  secret_id     = aws_secretsmanager_secret.api_token.id
  secret_string = random_password.api_token.result

  lifecycle {
    # Rotating out of band must not be reverted on the next apply.
    ignore_changes = [secret_string]
  }
}

module "observability" {
  source = "./modules/observability"

  name_prefix            = local.name
  region                 = var.region
  cluster_name           = aws_ecs_cluster.main.name
  gateway_service_name   = module.compute.gateway_service_name
  media_service_name     = module.compute.media_service_name
  gateway_log_group_name = module.compute.gateway_log_group_name
  db_instance_identifier = module.data.db_instance_identifier
  gateway_nlb_arn_suffix = module.ingress.gateway_nlb_arn_suffix
  media_nlb_arn_suffix   = module.ingress.media_nlb_arn_suffix

  # Target-group metrics are dimensioned on the target group AND its balancer,
  # so both suffixes are needed for the health widgets and the unhealthy-host
  # alarms. Without them the dashboard renders an explanation in that slot
  # rather than an empty graph.
  gateway_target_group_arn_suffix      = module.ingress.gateway_target_group_arn_suffix
  media_ingest_target_group_arn_suffix = module.ingress.media_ingest_target_group_arn_suffix

  alarm_email                 = var.alarm_email
  alarm_delivery_acknowledged = var.alarm_delivery_acknowledged

  # The RDS connection alarm threshold is derived from these rather than being a
  # flat number that the fleet could exceed simply by scaling out successfully.
  # gateway_db_pool_max_conns must track store.Config.MaxConns in the gateway
  # binary; there is no way to read it from here.
  gateway_max_count         = var.gateway_max_count
  gateway_db_pool_max_conns = var.gateway_db_pool_max_conns
  db_max_connections        = var.db_max_connections

  tags = var.tags
}

# --- Cross-tier access -------------------------------------------------------
#
# These rules exist here rather than inside the data and bus modules because the
# dependency runs both ways: compute needs the database and bus endpoints to
# start, and they need compute's security group to admit it. Declaring the edge
# at the root, where both ends are already known, is what keeps the graph
# acyclic. Each rule names a security group rather than a CIDR, so widening the
# VPC never silently widens access to the credential store.

resource "aws_vpc_security_group_ingress_rule" "db_from_gateway" {
  security_group_id            = module.data.db_security_group_id
  referenced_security_group_id = module.compute.gateway_security_group_id
  from_port                    = module.data.db_port
  to_port                      = module.data.db_port
  ip_protocol                  = "tcp"
  description                  = "Gateway to Postgres"
  tags                         = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "db_from_media" {
  security_group_id            = module.data.db_security_group_id
  referenced_security_group_id = module.compute.media_security_group_id
  from_port                    = module.data.db_port
  to_port                      = module.data.db_port
  ip_protocol                  = "tcp"
  description                  = "Media server to Postgres"
  tags                         = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "redis_from_gateway" {
  security_group_id            = module.data.redis_security_group_id
  referenced_security_group_id = module.compute.gateway_security_group_id
  from_port                    = module.data.redis_port
  to_port                      = module.data.redis_port
  ip_protocol                  = "tcp"
  description                  = "Gateway to Redis session directory"
  tags                         = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "nats_from_gateway" {
  security_group_id            = module.bus.nats_security_group_id
  referenced_security_group_id = module.compute.gateway_security_group_id
  from_port                    = 4222
  to_port                      = 4222
  ip_protocol                  = "tcp"
  description                  = "Gateway to NATS"
  tags                         = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "nats_from_media" {
  security_group_id            = module.bus.nats_security_group_id
  referenced_security_group_id = module.compute.media_security_group_id
  from_port                    = 4222
  to_port                      = 4222
  ip_protocol                  = "tcp"
  description                  = "Media server to NATS"
  tags                         = var.tags
}
