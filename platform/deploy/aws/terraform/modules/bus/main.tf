terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
  }
}

data "aws_vpc" "this" {
  id = var.vpc_id
}

data "aws_region" "current" {}

data "aws_partition" "current" {}

locals {
  # Each node is a separately identified cluster member, not an interchangeable
  # replica. A JetStream peer is named, holds a RAFT log, and is expected back
  # under the same name with the same data — so the unit of deployment here is
  # "node i", one ECS service each, rather than one service with N tasks.
  node_indexes = range(var.replica_count)

  # Private DNS namespace for the bus. Kept separate from any application
  # namespace so that deleting the platform's services cannot take the broker's
  # names with it.
  namespace_name = "${var.name_prefix}-bus.local"

  node_names = [for i in local.node_indexes : "nats-${i}"]
  node_fqdns = [for n in local.node_names : "${n}.${local.namespace_name}"]

  # Cluster routes are explicit, one per peer, by stable DNS name. See the
  # README: a single name resolving to N A records is not a documented
  # nats-server behaviour, and getting it wrong on a quorum system produces a
  # cluster that looks up and cannot elect.
  route_urls  = [for f in local.node_fqdns : "nats://${f}:6222"]
  client_urls = [for f in local.node_fqdns : "nats://${f}:4222"]

  # The NATS cluster name. Deliberately not var.cluster_name: that is the ECS
  # cluster, and two unrelated things sharing a name is how the wrong one gets
  # changed at 3am.
  nats_cluster_name = "${var.name_prefix}-jetstream"

  jetstream_store_dir = "/data/jetstream"

  # NATS is memory-hungry and CPU-cheap: it holds subscription state, the
  # JetStream write path, and per-connection buffers. 0.5 vCPU / 2 GiB is the
  # smallest Fargate shape that leaves headroom for the RAFT log and the
  # in-flight window at fleet scale.
  task_cpu    = 512
  task_memory = 2048

  # The access point forces every file operation to this uid/gid regardless of
  # the uid the container runs as, which is what makes the mount work without
  # assuming anything about the image's USER directive.
  efs_uid = 1000
  efs_gid = 1000

  tags = merge(var.tags, {
    Module = "bus"
  })
}

# --- Service discovery -------------------------------------------------------

resource "aws_service_discovery_private_dns_namespace" "bus" {
  name        = local.namespace_name
  description = "Private DNS for the NATS JetStream cluster backing the ${var.name_prefix} platform."
  vpc         = var.vpc_id

  tags = merge(local.tags, { Name = local.namespace_name })
}

# One discovery service per node, so every peer has a name that outlives the
# task holding it. ECS registers the task's ENI address on start and deregisters
# it on stop, so a replaced node reappears under the same name with a new IP.
resource "aws_service_discovery_service" "node" {
  count = var.replica_count

  name = local.node_names[count.index]

  dns_config {
    namespace_id = aws_service_discovery_private_dns_namespace.bus.id

    dns_records {
      type = "A"
      # Short, because this record changes on every task replacement and a
      # stale answer here is a peer that cannot rejoin the quorum.
      ttl = 10
    }

    routing_policy = "MULTIVALUE"
  }

  # ECS is the only thing that registers or deregisters instances here, so
  # Cloud Map's own health checking would only duplicate the container health
  # check and delay deregistration.
  health_check_custom_config {
    failure_threshold = 1
  }

  # Otherwise a destroy fails while ECS still has instances registered.
  force_destroy = true

  tags = local.tags
}

# --- Network access ----------------------------------------------------------

resource "aws_security_group" "nats" {
  name        = "${var.name_prefix}-nats"
  description = "NATS JetStream cluster nodes."
  vpc_id      = var.vpc_id

  tags = merge(local.tags, { Name = "${var.name_prefix}-nats" })

  lifecycle {
    create_before_destroy = true
  }
}

# 4222, clients. Referenced by security group, never by CIDR: the whole point of
# a private APN deployment is that "inside the VPC" is not an authorisation.
#
# Empty is the normal production value — the root attaches this rule itself to
# break the module-level dependency cycle between the gateway and the broker.
resource "aws_vpc_security_group_ingress_rule" "client" {
  for_each = toset(var.client_security_group_ids)

  security_group_id            = aws_security_group.nats.id
  description                  = "NATS client protocol from an admitted service."
  referenced_security_group_id = each.value
  from_port                    = 4222
  to_port                      = 4222
  ip_protocol                  = "tcp"

  tags = local.tags
}

# 6222, cluster routes. Self-referencing: only NATS talks to NATS here, and a
# route accepted from anything else is a node joining the quorum uninvited.
resource "aws_vpc_security_group_ingress_rule" "routes" {
  security_group_id            = aws_security_group.nats.id
  description                  = "NATS cluster routes between nodes."
  referenced_security_group_id = aws_security_group.nats.id
  from_port                    = 6222
  to_port                      = 6222
  ip_protocol                  = "tcp"

  tags = local.tags
}

# 8222, monitoring. Closed by default.
#
# This endpoint is unauthenticated and read-only, and "read-only" understates it:
# /varz names every account, /connz lists every connected client with its address
# and its subscriptions, /jsz enumerates streams and consumers. On a broker where
# subject names are `cmd.node.<id>` and `evt.>`, that is a map of the fleet and of
# every gateway node holding a socket — handed to anything in the VPC that can
# open a TCP connection.
#
# It used to be open to the whole VPC CIDR. Nothing needs that: the container's
# own health check dials 127.0.0.1:8222, which never traverses a security group,
# and an operator reaches the broker through ECS Exec. So the rule is now
# per-consumer and the list is empty unless something is genuinely scraping it
# (a Prometheus nats-exporter task, say), which makes adding a scraper a
# deliberate act with a named source group rather than a property of being
# anywhere inside the network.
resource "aws_vpc_security_group_ingress_rule" "monitoring" {
  for_each = toset(var.monitoring_security_group_ids)

  security_group_id            = aws_security_group.nats.id
  description                  = "NATS HTTP monitoring from an admitted scraper."
  referenced_security_group_id = each.value
  from_port                    = 8222
  to_port                      = 8222
  ip_protocol                  = "tcp"

  tags = local.tags
}

# Egress is open because the task must reach ECR, CloudWatch Logs, EFS and SSM.
# Narrowing this belongs with the VPC endpoint policy in the network module, not
# here, where it would only encode a guess about which endpoints exist.
resource "aws_vpc_security_group_egress_rule" "all" {
  security_group_id = aws_security_group.nats.id
  description       = "Image pulls, logs, EFS and SSM."
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"

  tags = local.tags
}

resource "aws_security_group" "efs" {
  name        = "${var.name_prefix}-nats-efs"
  description = "EFS mount targets for the NATS JetStream store."
  vpc_id      = var.vpc_id

  tags = merge(local.tags, { Name = "${var.name_prefix}-nats-efs" })

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "efs_from_nats" {
  security_group_id            = aws_security_group.efs.id
  description                  = "NFS from the NATS nodes only."
  referenced_security_group_id = aws_security_group.nats.id
  from_port                    = 2049
  to_port                      = 2049
  ip_protocol                  = "tcp"

  tags = local.tags
}

# --- Durable storage for the JetStream file store ----------------------------

# A customer-managed key for the broker's durable state and its log group.
#
# The JetStream store is not a cache. It holds the canonical event stream — every
# position report and alarm the fleet produced that a consumer has not yet
# acknowledged — plus the RAFT log naming which node accepted what. Encrypted
# with the AWS-managed aws/elasticfilesystem key, there is no policy to inspect
# and no way to answer "who could decrypt this". The log group is here for the
# same reason as the task log groups in modules/compute.
data "aws_iam_policy_document" "bus_key" {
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
      identifiers = ["logs.${data.aws_region.current.name}.amazonaws.com"]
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
      values   = ["arn:${data.aws_partition.current.partition}:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:*"]
    }
  }
}

resource "aws_kms_key" "bus" {
  description             = "${var.name_prefix} NATS JetStream store and broker logs"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.bus_key.json

  tags = merge(local.tags, { Name = "${var.name_prefix}-bus" })

  lifecycle {
    # Scheduling this key for deletion makes the JetStream file store
    # permanently unreadable while every node keeps trying to mount it. That is
    # a total bus outage discovered at the moment of recovery.
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "bus" {
  name          = "alias/${var.name_prefix}-bus"
  target_key_id = aws_kms_key.bus.key_id
}

# See the README for the tradeoff. Short version: events survive a redeploy.
resource "aws_efs_file_system" "jetstream" {
  creation_token = "${var.name_prefix}-nats-jetstream"
  encrypted      = true
  kms_key_id     = aws_kms_key.bus.arn

  # Elastic rather than bursting: the JetStream write path is a steady append,
  # and a burst-credit deployment stalls the whole cluster once credits run out
  # — a failure that arrives days after the change that caused it.
  throughput_mode = "elastic"

  # No lifecycle_policy on purpose. Every byte here is hot: JetStream reads the
  # RAFT log to catch a peer up. Transitioning it to Infrequent Access would
  # add first-byte latency to exactly the recovery path that has to be fast.

  tags = merge(local.tags, { Name = "${var.name_prefix}-nats-jetstream" })

  lifecycle {
    precondition {
      condition     = var.replica_count <= length(var.private_subnet_ids)
      error_message = "replica_count must not exceed the number of private subnets, or two quorum members land in the same AZ and losing that AZ loses the quorum."
    }
  }
}

resource "aws_efs_mount_target" "this" {
  count = length(var.private_subnet_ids)

  file_system_id  = aws_efs_file_system.jetstream.id
  subnet_id       = var.private_subnet_ids[count.index]
  security_groups = [aws_security_group.efs.id]
}

# One access point per node, each rooted at its own directory. Two nats-servers
# sharing a store directory corrupt each other's RAFT log, so this isolation is
# a correctness requirement rather than tidiness.
resource "aws_efs_access_point" "node" {
  count = var.replica_count

  file_system_id = aws_efs_file_system.jetstream.id

  posix_user {
    uid = local.efs_uid
    gid = local.efs_gid
  }

  root_directory {
    path = "/jetstream/${local.node_names[count.index]}"

    creation_info {
      owner_uid   = local.efs_uid
      owner_gid   = local.efs_gid
      permissions = "0750"
    }
  }

  tags = merge(local.tags, { Name = "${var.name_prefix}-${local.node_names[count.index]}" })
}

# A file system policy replaces EFS's default allow-all, so it has to grant the
# access it intends to keep. This one grants exactly the task role, only over
# TLS, and only through the access points above.
data "aws_iam_policy_document" "efs" {
  statement {
    sid    = "AllowNatsTasksOverTLS"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.task.arn]
    }

    actions = [
      "elasticfilesystem:ClientMount",
      "elasticfilesystem:ClientWrite",
    ]

    resources = [aws_efs_file_system.jetstream.arn]

    condition {
      test     = "Bool"
      variable = "elasticfilesystem:AccessedViaMountTarget"
      values   = ["true"]
    }
  }

  statement {
    sid    = "DenyUnencryptedTransport"
    effect = "Deny"

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    actions   = ["*"]
    resources = [aws_efs_file_system.jetstream.arn]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_efs_file_system_policy" "jetstream" {
  file_system_id = aws_efs_file_system.jetstream.id
  policy         = data.aws_iam_policy_document.efs.json

  # Without this a policy error locks the tasks out of their own store and the
  # only way back is deleting the policy by hand.
  bypass_policy_lockout_safety_check = false
}

# --- IAM ---------------------------------------------------------------------

data "aws_caller_identity" "current" {}

data "aws_iam_policy_document" "ecs_tasks_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }

    // Confused-deputy guard, matching modules/compute. Without these, any ECS
    // task in ANY account that could name these role ARNs could assume them —
    // and the task role below carries write access to the JetStream RAFT store.
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${data.aws_partition.current.partition}:ecs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:*"]
    }
  }
}

resource "aws_iam_role" "execution" {
  name               = "${var.name_prefix}-nats-execution"
  description        = "Pulls the NATS image and writes the container's log stream."
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json

  tags = local.tags
}

// Inline and scoped, not AmazonECSTaskExecutionRolePolicy.
//
// The managed policy grants ecr:GetAuthorizationToken, ecr:BatchGetImage,
// ecr:GetDownloadUrlForLayer, ecr:BatchCheckLayerAvailability, logs:CreateLogStream
// and logs:PutLogEvents on Resource "*" — every repository in the account and
// every log group in the account. modules/compute already scopes both; this role
// was the outlier. It needs strictly less than compute's: the NATS image comes
// from a public registry by default, and there is exactly one log group.
data "aws_iam_policy_document" "execution" {
  // GetAuthorizationToken takes no resource. Kept so a private mirror of the
  // NATS image still works without editing this policy.
  statement {
    sid       = "EcrAuth"
    effect    = "Allow"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  statement {
    sid    = "EcrPull"
    effect = "Allow"
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer",
    ]
    // Scoped to this account's repositories. nats_image defaults to Docker Hub,
    // which needs none of this; the grant exists for a private mirror and is
    // bounded to repositories this account owns either way.
    resources = ["arn:${data.aws_partition.current.partition}:ecr:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:repository/*"]
  }

  // One log group, created by Terraform. CreateLogGroup is deliberately absent:
  // a task that can create log groups can route its own logs somewhere the
  // retention policy does not apply.
  statement {
    sid       = "Logs"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${trimsuffix(aws_cloudwatch_log_group.nats.arn, ":*")}:*"]
  }
}

resource "aws_iam_role_policy" "execution" {
  name   = "execution"
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution.json
}

resource "aws_iam_role" "task" {
  name               = "${var.name_prefix}-nats-task"
  description        = "Identity of a running NATS node: EFS client access and ECS Exec."
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json

  tags = local.tags
}

data "aws_iam_policy_document" "task" {
  statement {
    sid    = "MountOwnJetStreamDirectory"
    effect = "Allow"

    actions = [
      "elasticfilesystem:ClientMount",
      "elasticfilesystem:ClientWrite",
    ]

    resources = [aws_efs_file_system.jetstream.arn]

    # Scoped to this module's access points, so a task that somehow acquires
    # this role still cannot read another node's RAFT log.
    condition {
      test     = "StringEquals"
      variable = "elasticfilesystem:AccessPointArn"
      values   = aws_efs_access_point.node[*].arn
    }
  }

  # A broker in a private subnet has no other admin surface. ECS Exec is how an
  # operator runs `nats server report jetstream` during an incident instead of
  # guessing from logs.
  statement {
    sid    = "ECSExec"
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

resource "aws_iam_role_policy" "task" {
  name   = "${var.name_prefix}-nats-task"
  role   = aws_iam_role.task.id
  policy = data.aws_iam_policy_document.task.json
}

# --- Logs --------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "nats" {
  name              = "/aws/ecs/${var.name_prefix}/nats"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.bus.arn

  tags = merge(local.tags, { Name = "${var.name_prefix}-nats" })

  depends_on = [aws_kms_key.bus]
}

# --- Tasks and services ------------------------------------------------------

resource "aws_ecs_task_definition" "node" {
  count = var.replica_count

  family                   = "${var.name_prefix}-${local.node_names[count.index]}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = local.task_cpu
  memory                   = local.task_memory
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn

  volume {
    name = "jetstream"

    efs_volume_configuration {
      file_system_id = aws_efs_file_system.jetstream.id
      # Must stay "/" when an access point is used; the access point supplies
      # the real root.
      root_directory     = "/"
      transit_encryption = "ENABLED"

      authorization_config {
        access_point_id = aws_efs_access_point.node[count.index].id
        iam             = "ENABLED"
      }
    }
  }

  container_definitions = jsonencode([
    {
      name      = "nats"
      image     = var.nats_image
      essential = true

      command = [
        # A JetStream peer is identified by its server name in the RAFT
        # metadata. It must be stable across replacements or the returning node
        # is treated as a new peer and the old one lingers as offline.
        "--name=${local.node_names[count.index]}",
        "--port=4222",
        "--http_port=8222",
        "--jetstream",
        "--store_dir=${local.jetstream_store_dir}",
        "--cluster_name=${local.nats_cluster_name}",
        "--cluster=nats://0.0.0.0:6222",
        "--routes=${join(",", local.route_urls)}",
      ]

      portMappings = [
        { containerPort = 4222, protocol = "tcp" },
        { containerPort = 6222, protocol = "tcp" },
        { containerPort = 8222, protocol = "tcp" },
      ]

      mountPoints = [
        {
          sourceVolume  = "jetstream"
          containerPath = local.jetstream_store_dir
          readOnly      = false
        },
      ]

      # NATS holds one file descriptor per client connection, and this cluster
      # fronts a fleet of tens of thousands of persistent sockets.
      ulimits = [
        # 65535 rather than 65536: older Fargate platform versions cap the
        # nofile hard limit there and reject the task definition outright.
        { name = "nofile", softLimit = 65535, hardLimit = 65535 },
      ]

      # /healthz reports unhealthy until this server's JetStream assets are
      # current, not merely until the process is listening. That is what makes
      # it safe to gate a replacement on: a node still catching up from its
      # peers is not yet a quorum member.
      #
      # The window is deliberately generous. When every node is replaced at once
      # no server can be current until enough peers return, and a tight window
      # would kill them in a loop and prevent the very election it is waiting
      # for.
      healthCheck = {
        command     = ["CMD-SHELL", "wget -q -O- http://127.0.0.1:8222/healthz || exit 1"]
        interval    = 15
        timeout     = 5
        retries     = 8
        startPeriod = 120
      }

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.nats.name
          awslogs-region        = data.aws_region.current.name
          awslogs-stream-prefix = local.node_names[count.index]
        }
      }

      # PID 1 in this container is nats-server; without an init process a
      # SIGTERM during shutdown can leave the mount's NFS client wedged.
      linuxParameters = {
        initProcessEnabled = true
      }

      # Long enough for the server to flush the JetStream store and hand off
      # leadership rather than being killed mid-write.
      stopTimeout = 60
    },
  ])

  tags = merge(local.tags, { Name = "${var.name_prefix}-${local.node_names[count.index]}" })
}

resource "aws_ecs_service" "node" {
  count = var.replica_count

  name            = "${var.name_prefix}-${local.node_names[count.index]}"
  cluster         = var.cluster_id
  task_definition = aws_ecs_task_definition.node[count.index].arn
  desired_count   = 1
  launch_type     = "FARGATE"

  # Stop-then-start, never start-then-stop. Two tasks carrying the same NATS
  # server name are rejected by their peers as a duplicate, and both would be
  # writing the same EFS access point. desired_count is 1 by construction, so
  # 0/100 is the only correct pair here.
  deployment_minimum_healthy_percent = 0
  deployment_maximum_percent         = 100

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  # A quorum member that never reaches steady state must fail the apply rather
  # than leave the operator believing the cluster is healthy.
  wait_for_steady_state = true

  # See the task role: the monitoring port is closed by default, so this is the
  # only way to run an administrative command against the broker.
  #
  # Every session is audited, but ONLY because the ECS cluster is configured with
  # execute_command_configuration.logging = "OVERRIDE" pointing at a log group —
  # which is a cluster property, created by the root composition, not by this
  # module. Without it the default is "DEFAULT", meaning sessions are logged
  # nowhere and an interactive shell on the broker leaves no record at all. The
  # root sets it; if this module is reused against a cluster that does not, this
  # flag is an unaudited shell into the platform's event store.
  enable_execute_command = true

  network_configuration {
    # Exactly one subnet, so this node's availability zone is a property of the
    # configuration rather than of Fargate's best-effort balancing. Fargate
    # spreads a multi-task service across subnets on a best-effort basis only,
    # and "best effort" is not a quorum guarantee.
    subnets          = [var.private_subnet_ids[count.index % length(var.private_subnet_ids)]]
    security_groups  = [aws_security_group.nats.id]
    assign_public_ip = false
  }

  service_registries {
    registry_arn = aws_service_discovery_service.node[count.index].arn
  }

  propagate_tags = "SERVICE"

  tags = merge(local.tags, {
    Name    = "${var.name_prefix}-${local.node_names[count.index]}"
    NatsOrd = tostring(count.index)
  })

  depends_on = [
    aws_iam_role_policy.task,
    aws_efs_mount_target.this,
    aws_efs_file_system_policy.jetstream,
  ]
}
