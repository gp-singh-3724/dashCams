terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
  }
}

data "aws_region" "current" {}
data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

// The module is handed a vpc_id rather than a CIDR so that the ingress rules
// below cannot drift from the network the tasks actually run in.
data "aws_vpc" "this" {
  id = var.vpc_id
}

// Both autoscaling policies divide a load balancer metric by a load balancer
// metric, and CloudWatch only publishes ELB metrics under the dimension pair
// {LoadBalancer, TargetGroup} — TargetGroup alone is not a published dimension
// set. So the owning load balancer has to be resolved from the target group.
data "aws_lb_target_group" "gateway" {
  arn = var.gateway_target_group_arn

  lifecycle {
    postcondition {
      condition     = length(self.load_balancer_arns) > 0
      error_message = "The gateway target group is not attached to a listener yet. Connection-based autoscaling reads AWS/NetworkELB metrics keyed by load balancer, so the ingress module must create the listener before the compute module applies."
    }
  }
}

data "aws_lb" "gateway" {
  arn = tolist(data.aws_lb_target_group.gateway.load_balancer_arns)[0]
}

data "aws_lb_target_group" "media_http" {
  arn = var.media_http_target_group_arn

  lifecycle {
    postcondition {
      condition     = length(self.load_balancer_arns) > 0
      error_message = "The media HTTP target group is not attached to a listener yet; the bandwidth scaling policy has no metric source without it."
    }
  }
}

data "aws_lb" "media_http" {
  arn = tolist(data.aws_lb_target_group.media_http.load_balancer_arns)[0]
}

locals {
  gateway_name = "${var.name_prefix}-gateway"
  media_name   = "${var.name_prefix}-media"

  region     = data.aws_region.current.name
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition

  capture_bucket_arn = "arn:${local.partition}:s3:::${var.capture_bucket_name}"
  media_bucket_arn   = "arn:${local.partition}:s3:::${var.media_bucket_name}"

  // Scope the ECR pull grant to the repository the image actually lives in.
  // Anything that is not an ECR URI (a public mirror, a local build during
  // bring-up) falls back to the account's repositories rather than failing.
  ecr_image_re = "^([0-9]{12})\\.dkr\\.ecr\\.([a-z0-9-]+)\\.amazonaws\\.com/([^:@]+)"

  ecr_repository_arns = {
    for k, image in { gateway = var.gateway_image, media = var.media_image } :
    k => try(
      format("arn:%s:ecr:%s:%s:repository/%s",
        local.partition,
        regex(local.ecr_image_re, image)[1],
        regex(local.ecr_image_re, image)[0],
        regex(local.ecr_image_re, image)[2],
      ),
      "arn:${local.partition}:ecr:${local.region}:${local.account_id}:repository/*"
    )
  }

  // A gateway task is descriptor-bound by design, and Fargate's default
  // RLIMIT_NOFILE has historically been 1024 soft. Leaving it at the default
  // would cap a task at a fraction of its intended connection count and the
  // symptom would be accept() failing under load, not a metric crossing a
  // threshold. Doubling connections_per_task leaves room for the transient
  // overlap during a reconnect storm, where old sockets are not yet reaped.
  gateway_nofile = max(65535, var.connections_per_task * 2 + 1024)

  // The secret's `dsn` key is the whole connection string, sslmode included, so
  // nothing here composes one out of a plaintext host and a secret password.
  // rds.force_ssl = 1 on the parameter group means a DSN assembled here with the
  // wrong sslmode would be refused by the server at connect time, and the local
  // compose file's sslmode=disable is exactly the shape that must not travel.
  //
  // ECS delivers a Secrets Manager value as an environment variable and nothing
  // else. See the README: the DSN is never rendered into the task definition,
  // into `ecs describe-task-definition`, into CloudTrail, or into
  // /proc/<pid>/cmdline, which is what passing it as a -dsn flag would do.
  db_dsn_ref = var.db_secret_dsn_key == "" ? var.db_secret_arn : "${var.db_secret_arn}:${var.db_secret_dsn_key}::"

  tags = var.tags
}

// ---------------------------------------------------------------------------
// Security groups
//
// Egress is open because the tasks must reach ECR, Secrets Manager, CloudWatch
// Logs, S3, NATS and RDS, several of which have no stable CIDR. Reachability of
// the data stores is gated on the ingress side: the data module takes these two
// group ids as client_security_group_ids, which is why they are outputs.
// ---------------------------------------------------------------------------

resource "aws_security_group" "gateway" {
  name        = "${local.gateway_name}-tasks"
  description = "JT/T 808 control-plane tasks"
  vpc_id      = var.vpc_id

  tags = merge(local.tags, { Name = "${local.gateway_name}-tasks", Plane = "control" })

  lifecycle {
    create_before_destroy = true
  }
}

// preserve_client_ip = true on the device target groups, so what arrives here is
// the DEVICE's source address, not the load balancer node's. Admitting the VPC
// CIDR — or referencing the NLB's security group — would drop every device
// connection, and the only symptom would be targets going unhealthy with nothing
// in the logs to explain it.
resource "aws_vpc_security_group_ingress_rule" "gateway_devices" {
  for_each = toset(var.allowed_device_cidrs)

  security_group_id = aws_security_group.gateway.id
  description       = "JT/T 808 device connections, client IP preserved"
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = var.gateway_port
  to_port           = var.gateway_port

  tags = local.tags
}

// The operator API carries device state and, with -allow-credential-reveal set,
// authentication codes in the clear. Its only authentication is the bearer token
// from api_token_secret_arn, and /healthz is exempt from even that.
//
// WHAT REACHES THIS PORT, precisely — the previous comment claimed a target group
// and a console, and neither was true at the time:
//
//   1. The gateway target group's HEALTH CHECK, which modules/ingress now points
//      at HTTP ${var.gateway_health_check_path} on this port. Health probes are
//      not client-IP-preserved even on a preserved listener, so they arrive from
//      the NLB nodes inside the VPC and the VPC CIDR is the correct source.
//   2. Anything else already inside the VPC that holds the bearer token.
//
// There is deliberately NO LISTENER and NO TARGET GROUP forwarding traffic to
// this port, on either load balancer. Both are internet-facing (they must be —
// devices dial them from the carrier's APN), and a listener on an internet-facing
// balancer in front of an API that can enumerate the fleet, toggle frame capture
// on live vehicles and disclose authentication codes is one security group edit
// away from being public. The health check reaches the port through the target
// group's health_check.port override, which needs no listener of its own.
//
// SO HOW DOES AN OPERATOR REACH IT? From inside the VPC, over one of:
//
//   - a console deployed into a private subnet (its security group is inside the
//     VPC CIDR, so it is already admitted);
//   - a VPN or Client VPN endpoint attached to the VPC;
//   - `aws ecs execute-command` into a gateway task and curl 127.0.0.1:7809 —
//     which needs enable_execute_command on the gateway service, deliberately NOT
//     set here (see the services below);
//   - an SSM port-forward through a bastion in a private subnet.
//
// If a hosted console outside the VPC ever needs this API, the answer is an
// INTERNAL load balancer plus an authenticating proxy, not a listener on the
// device-facing balancers. That is a deliberate follow-up, not an oversight:
// it needs a decision about who authenticates the operator, and bearer tokens
// shared by every operator are not it.
resource "aws_vpc_security_group_ingress_rule" "gateway_operator" {
  security_group_id = aws_security_group.gateway.id
  description       = "Operator API and /healthz, in-VPC only"
  cidr_ipv4         = data.aws_vpc.this.cidr_block
  ip_protocol       = "tcp"
  from_port         = var.gateway_operator_port
  to_port           = var.gateway_operator_port

  tags = local.tags
}

resource "aws_vpc_security_group_egress_rule" "gateway_all" {
  security_group_id = aws_security_group.gateway.id
  description       = "ECR, Secrets Manager, CloudWatch, S3, NATS, Postgres"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"

  tags = local.tags
}

resource "aws_security_group" "media" {
  name        = "${local.media_name}-tasks"
  description = "JT/T 1078 media-plane tasks"
  vpc_id      = var.vpc_id

  tags = merge(local.tags, { Name = "${local.media_name}-tasks", Plane = "media" })

  lifecycle {
    create_before_destroy = true
  }
}

// Devices dial this port because 0x9101 named it, and it is client-IP-preserved
// for the same audit reason as the control plane. Same source list, deliberately.
resource "aws_vpc_security_group_ingress_rule" "media_ingest" {
  for_each = toset(var.allowed_device_cidrs)

  security_group_id = aws_security_group.media.id
  description       = "JT/T 1078 device media connections, client IP preserved"
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = var.media_ingest_port
  to_port           = var.media_ingest_port

  tags = local.tags
}

// The delivery port is a separate rule on purpose: it is pulled by the console,
// not by devices, and is not client-IP-preserved. Its callers are inside the
// VPC, so widening it to allowed_device_cidrs would expose viewer streams to
// the whole APN for no reason.
resource "aws_vpc_security_group_ingress_rule" "media_http" {
  security_group_id = aws_security_group.media.id
  description       = "HTTP-FLV and fMP4 delivery to the console, and /healthz"
  cidr_ipv4         = data.aws_vpc.this.cidr_block
  ip_protocol       = "tcp"
  from_port         = var.media_http_port
  to_port           = var.media_http_port

  tags = local.tags
}

resource "aws_vpc_security_group_egress_rule" "media_all" {
  security_group_id = aws_security_group.media.id
  description       = "ECR, CloudWatch, S3, NATS"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"

  tags = local.tags
}

// ---------------------------------------------------------------------------
// Logs
// ---------------------------------------------------------------------------

// A customer-managed key on both log groups, not the CloudWatch default.
//
// These groups are not incidental telemetry. The gateway log carries session
// ids, terminal ids (IMEIs), device source addresses, protocol findings with
// their detail strings, and — on the authentication path — enough to correlate a
// vehicle with a place and a time. Under the DPDP Act that is personal data
// about identified individuals, and the question an audit asks is "who read it",
// which only a key policy plus CloudTrail on kms:Decrypt can answer. The
// service-default key cannot: it has no policy anyone can inspect or restrict.
//
// The cost of getting this wrong is loud rather than silent — CreateLogStream
// fails and the task cannot start — so the key policy below is written to grant
// the logs service exactly what it needs and nothing else.
data "aws_iam_policy_document" "logs_key" {
  // Without this the key has no administrator and cannot be managed, rotated or
  // deleted by anyone, including the account that created it.
  statement {
    sid    = "AllowAccountAdministration"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }

    actions   = ["kms:*"]
    resources = ["*"]
  }

  statement {
    sid    = "AllowCloudWatchLogs"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }

    actions = [
      "kms:Encrypt*",
      "kms:Decrypt*",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:Describe*",
    ]

    resources = ["*"]

    // Confines the grant to log groups in this account and region. Without it,
    // any log group anywhere that named this key could be encrypted with it.
    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:*"]
    }
  }
}

resource "aws_kms_key" "logs" {
  description             = "${var.name_prefix} ECS task logs: gateway and media plane"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.logs_key.json

  tags = merge(local.tags, { Name = "${var.name_prefix}-task-logs" })
}

resource "aws_kms_alias" "logs" {
  name          = "alias/${var.name_prefix}-task-logs"
  target_key_id = aws_kms_key.logs.key_id
}

resource "aws_cloudwatch_log_group" "gateway" {
  name              = "/ecs/${var.name_prefix}/gateway"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.logs.arn

  tags = merge(local.tags, { Name = "${local.gateway_name}-logs" })

  // The key must carry its policy before a group can reference it, or
  // AssociateKmsKey fails with an unhelpful InvalidParameterException.
  depends_on = [aws_kms_key.logs]
}

resource "aws_cloudwatch_log_group" "media" {
  name              = "/ecs/${var.name_prefix}/media"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.logs.arn

  tags = merge(local.tags, { Name = "${local.media_name}-logs" })

  depends_on = [aws_kms_key.logs]
}

// ---------------------------------------------------------------------------
// IAM
//
// Four roles, not two. The execution roles are split so that only the gateway's
// can read the database credential, and so that each can write to exactly one
// log group. The task roles are split so that the media plane cannot touch the
// capture bucket, which holds raw device frames including the 0x0102 register
// response that carries an authentication code.
// ---------------------------------------------------------------------------

data "aws_iam_policy_document" "ecs_tasks_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }

    // Confused-deputy guard: without it any ECS task in any account that could
    // name this role ARN could assume it.
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:ecs:${local.region}:${local.account_id}:*"]
    }
  }
}

// --- Execution roles -------------------------------------------------------

data "aws_iam_policy_document" "gateway_execution" {
  // GetAuthorizationToken takes no resource; every other ECR action is scoped
  // to the repository the image was resolved from.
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
    resources = [local.ecr_repository_arns.gateway]
  }

  // The group is created by Terraform, so CreateLogGroup is deliberately absent:
  // a task that can create log groups can also route its own logs somewhere the
  // retention policy does not apply.
  statement {
    sid       = "Logs"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${trimsuffix(aws_cloudwatch_log_group.gateway.arn, ":*")}:*"]
  }

  statement {
    sid       = "DbSecret"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [var.db_secret_arn]
  }

  // The API token, when one is configured. Separate statement rather than
  // another resource on the one above, so that removing the token removes the
  // permission with it instead of leaving a dangling grant.
  dynamic "statement" {
    for_each = var.api_token_secret_arn == "" ? [] : [1]

    content {
      sid       = "ApiTokenSecret"
      effect    = "Allow"
      actions   = ["secretsmanager:GetSecretValue"]
      resources = [var.api_token_secret_arn]
    }
  }

  // The secret sits on a customer-managed key, not the AWS-managed one, so
  // GetSecretValue alone is not enough. Scoped to that key when its ARN is
  // supplied; otherwise narrowed by the calling service, so that even the
  // fallback only lets this role decrypt on behalf of Secrets Manager and never
  // directly. The ViaService condition is kept in both cases.
  statement {
    sid       = "DbSecretKms"
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = var.db_secret_kms_key_arn == "" ? ["*"] : [var.db_secret_kms_key_arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${local.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "gateway_execution" {
  name               = "${local.gateway_name}-execution"
  description        = "Pulls the gateway image, writes its logs, reads the database credential"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json

  tags = merge(local.tags, { Name = "${local.gateway_name}-execution" })
}

resource "aws_iam_role_policy" "gateway_execution" {
  name   = "execution"
  role   = aws_iam_role.gateway_execution.id
  policy = data.aws_iam_policy_document.gateway_execution.json
}

data "aws_iam_policy_document" "media_execution" {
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
    resources = [local.ecr_repository_arns.media]
  }

  statement {
    sid       = "Logs"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${trimsuffix(aws_cloudwatch_log_group.media.arn, ":*")}:*"]
  }
}

resource "aws_iam_role" "media_execution" {
  name               = "${local.media_name}-execution"
  description        = "Pulls the media image and writes its logs. No database credential: the media plane has no database."
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json

  tags = merge(local.tags, { Name = "${local.media_name}-execution" })
}

resource "aws_iam_role_policy" "media_execution" {
  name   = "execution"
  role   = aws_iam_role.media_execution.id
  policy = data.aws_iam_policy_document.media_execution.json
}

// --- Task roles ------------------------------------------------------------

data "aws_iam_policy_document" "gateway_task" {
  statement {
    sid       = "CaptureBucketList"
    effect    = "Allow"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation"]
    resources = [local.capture_bucket_arn]
  }

  statement {
    sid    = "CaptureBucketObjects"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:GetObject",
      "s3:AbortMultipartUpload",
    ]
    resources = ["${local.capture_bucket_arn}/*"]
  }

  // Deliberately no s3:DeleteObject. Captured frames are evidence for the
  // findings report; expiry belongs to a bucket lifecycle rule, which an
  // application bug cannot trigger by accident.

  // Pinned to the key that actually encrypts the capture bucket, with the
  // ViaService condition KEPT on top of it.
  //
  // Resource "*" narrowed only by ViaService was too wide: it let this role
  // decrypt ANY key in the account that S3 will call on its behalf, which
  // includes the media bucket's key and any future bucket's key. The whole
  // reason the task roles are split is that the media plane must not be able to
  // read raw device frames — 0x0102 register responses carry an authentication
  // code — and a wildcard here reopened that in the other direction.
  //
  // The ARN is already a module output (modules/storage kms_key_arn); "*" was
  // never necessary. Empty falls back to the old shape so the module stays
  // callable before storage is wired, and the ViaService condition means even
  // the fallback can only decrypt on behalf of S3, never directly.
  statement {
    sid       = "CaptureBucketKms"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = var.capture_kms_key_arn == "" ? ["*"] : [var.capture_kms_key_arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${local.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "gateway_task" {
  name               = "${local.gateway_name}-task"
  description        = "Runtime identity of the gateway container"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json

  tags = merge(local.tags, { Name = "${local.gateway_name}-task" })
}

resource "aws_iam_role_policy" "gateway_task" {
  name   = "task"
  role   = aws_iam_role.gateway_task.id
  policy = data.aws_iam_policy_document.gateway_task.json
}

data "aws_iam_policy_document" "media_task" {
  statement {
    sid       = "MediaBucketList"
    effect    = "Allow"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation"]
    resources = [local.media_bucket_arn]
  }

  statement {
    sid    = "MediaBucketObjects"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:GetObject",
      "s3:AbortMultipartUpload",
    ]
    resources = ["${local.media_bucket_arn}/*"]
  }

  // Same narrowing as the gateway role, and the same reason in reverse: with
  // Resource "*" the media plane could ask S3 to decrypt the capture bucket's
  // objects, which is exactly the boundary the split roles exist to draw.
  // media_kms_key_arn is already an input here — it is passed to the container
  // as -record-kms-key — so nothing new is needed to scope this.
  statement {
    sid       = "MediaBucketKms"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = var.media_kms_key_arn == "" ? ["*"] : [var.media_kms_key_arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${local.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "media_task" {
  name               = "${local.media_name}-task"
  description        = "Runtime identity of the media container"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json

  tags = merge(local.tags, { Name = "${local.media_name}-task" })
}

resource "aws_iam_role_policy" "media_task" {
  name   = "task"
  role   = aws_iam_role.media_task.id
  policy = data.aws_iam_policy_document.media_task.json
}

// ---------------------------------------------------------------------------
// Task definitions
// ---------------------------------------------------------------------------

resource "aws_ecs_task_definition" "gateway" {
  family                   = local.gateway_name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.gateway_cpu
  memory                   = var.gateway_memory
  execution_role_arn       = aws_iam_role.gateway_execution.arn
  task_role_arn            = aws_iam_role.gateway_task.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.cpu_architecture
  }

  container_definitions = jsonencode([
    {
      name      = "gateway"
      image     = var.gateway_image
      essential = true

      // -node-id is deliberately absent. Commands are addressed to the node
      // holding a device's socket over cmd.node.<nodeID>, so every task needs a
      // distinct id; a hardcoded one would collapse all of them onto a single
      // subject and every node would act on every other node's commands. Left
      // unset the binary derives the id from the container hostname — which on
      // Fargate awsvpc is the task id — and sanitises it into a valid subject
      // token, so identity is per-task without a metadata lookup or an
      // entrypoint wrapper the distroless image has no shell to run.
      //
      // There is deliberately no shell wrapper here. The runtime image is
      // gcr.io/distroless/static-debian12:nonroot, which contains no /bin/sh, so
      // `sh -c 'exec /gateway -dsn "$GATEWAY_DSN"'` cannot run. The DSN is
      // injected as GATEWAY_DSN below and -dsn-env is passed only once the binary
      // understands it; see var.gateway_dsn_flag_supported and the README.
      command = concat(
        [
          "-addr", ":${var.gateway_port}",
          "-api-addr", ":${var.gateway_operator_port}",
          "-profiles", "/profiles",
          "-log-format", "json",
          "-log-level", "info",
          "-stats-interval", "30s",
        ],
        // Empty means the in-process bus, which silently disables every remote
        // command path, so the flag is omitted rather than passed empty.
        var.nats_endpoint == "" ? [] : ["-nats", var.nats_endpoint],
        var.gateway_dsn_flag_supported ? ["-dsn-env", "GATEWAY_DSN"] : [],
        // Without this the task role holds bucket permissions it never uses and
        // the archive runs empty, so canonical.RawRef stays zero on every event
        // and the packet-capture audit has nothing to resolve against.
        var.capture_bucket_name == "" ? [] : ["-archive-bucket", var.capture_bucket_name],
        // The operator API is unauthenticated without this, and it can list the
        // fleet, toggle capture, and disclose device credentials.
        var.api_token_secret_arn == "" ? [] : ["-api-token-env", "GATEWAY_API_TOKEN"],
        // Retention is what makes the location table's growth bounded at all:
        // the maintenance job drops whole daily partitions past this age. Zero
        // omits the flag and takes the binary's own default (30 days), which is
        // the value modules/data assumes when it computes how large a fleet the
        // storage ceiling supports — so if this is set, set the data module's
        // location_retention_days to match, which the root does.
        var.location_retention_days == 0 ? [] : ["-retention-days", tostring(var.location_retention_days)],
        // How often that job runs. Omitted means the binary's default; a value
        // here only matters when partitions need dropping faster than daily.
        var.maintenance_interval == "" ? [] : ["-maintenance-interval", var.maintenance_interval],
      )

      portMappings = [
        {
          name          = "devices"
          containerPort = var.gateway_port
          hostPort      = var.gateway_port
          protocol      = "tcp"
        },
        {
          name          = "operator"
          containerPort = var.gateway_operator_port
          hostPort      = var.gateway_operator_port
          protocol      = "tcp"
        },
      ]

      // Descriptive only. These are here so an operator reading `describe-tasks`
      // or a log line can tell which database a task is pointed at without
      // decrypting anything; nothing composes a connection string from them.
      environment = [
        { name = "AWS_REGION", value = local.region },
        { name = "GATEWAY_DB_HOST", value = var.db_endpoint },
        { name = "GATEWAY_DB_PORT", value = tostring(var.db_port) },
        { name = "GATEWAY_DB_NAME", value = var.db_name },
        { name = "GATEWAY_CAPTURE_BUCKET", value = var.capture_bucket_name },
      ]

      secrets = concat(
        [{ name = "GATEWAY_DSN", valueFrom = local.db_dsn_ref }],
        var.api_token_secret_arn == "" ? [] : [
          { name = "GATEWAY_API_TOKEN", valueFrom = var.api_token_secret_arn },
        ],
      )

      // The whole design is descriptor-bound; see local.gateway_nofile.
      ulimits = [
        {
          name      = "nofile"
          softLimit = local.gateway_nofile
          hardLimit = local.gateway_nofile
        },
      ]

      // ECS sends SIGTERM and waits this long. The gateway's own drain budget is
      // 20s, but the task must also outlive the target group's deregistration
      // delay or ECS kills a process still holding live device sockets.
      stopTimeout = var.gateway_stop_timeout

      linuxParameters = {
        initProcessEnabled = true
      }

      readonlyRootFilesystem = true

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.gateway.name
          "awslogs-region"        = local.region
          "awslogs-stream-prefix" = "gateway"
        }
      }

      healthCheck = length(var.gateway_container_health_check_command) == 0 ? null : {
        command     = var.gateway_container_health_check_command
        interval    = 30
        timeout     = 5
        retries     = 3
        startPeriod = 60
      }
    },
  ])

  tags = merge(local.tags, { Name = local.gateway_name, Plane = "control" })
}

resource "aws_ecs_task_definition" "media" {
  family                   = local.media_name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.media_cpu
  memory                   = var.media_memory
  execution_role_arn       = aws_iam_role.media_execution.arn
  task_role_arn            = aws_iam_role.media_task.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.cpu_architecture
  }

  container_definitions = jsonencode([
    {
      name      = "media"
      image     = var.media_image
      essential = true

      // -http is passed explicitly because the binary's own default is :8090,
      // which would leave the target group health check pointing at a closed
      // port with no obvious symptom other than tasks never going healthy.
      command = concat(
        [
          "-ingest-addr", ":${var.media_ingest_port}",
          "-http", ":${var.media_http_port}",
          "-log-json=true",
          "-log-level", "info",
          "-stats-interval", "30s",
          "-shutdown-grace", "10s",
        ],
        // Without -nats the media plane keeps its streams to itself: the
        // console can only poll, and the gateway has no way to learn which node
        // holds a stream when it needs to name one in a 0x9101 command.
        var.nats_endpoint == "" ? [] : ["-nats", var.nats_endpoint],
        // What a device is told to dial and what a viewer fetches from. These
        // are load balancer addresses, not task addresses: a task address is
        // useless to a device the moment the task is replaced.
        var.media_advertise_host == "" ? [] : ["-advertise-host", var.media_advertise_host],
        var.media_advertise_url == "" ? [] : ["-advertise-url", var.media_advertise_url],
        // Recording is opt-in per stream at runtime; this only names where a
        // started recording is written.
        var.media_bucket_name == "" ? [] : ["-record-bucket", var.media_bucket_name],
        var.media_kms_key_arn == "" ? [] : ["-record-kms-key", var.media_kms_key_arn],
      )

      portMappings = [
        {
          name          = "ingest"
          containerPort = var.media_ingest_port
          hostPort      = var.media_ingest_port
          protocol      = "tcp"
        },
        {
          name          = "http"
          containerPort = var.media_http_port
          hostPort      = var.media_http_port
          protocol      = "tcp"
        },
      ]

      environment = [
        { name = "AWS_REGION", value = local.region },
        { name = "MEDIA_BUCKET", value = var.media_bucket_name },
      ]

      stopTimeout = var.media_stop_timeout

      linuxParameters = {
        initProcessEnabled = true
      }

      readonlyRootFilesystem = true

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.media.name
          "awslogs-region"        = local.region
          "awslogs-stream-prefix" = "media"
        }
      }

      healthCheck = length(var.media_container_health_check_command) == 0 ? null : {
        command     = var.media_container_health_check_command
        interval    = 30
        timeout     = 5
        retries     = 3
        startPeriod = 30
      }
    },
  ])

  tags = merge(local.tags, { Name = local.media_name, Plane = "media" })
}

// ---------------------------------------------------------------------------
// Services
//
// Two services, not one task definition with two containers. The planes have
// opposite resource profiles and opposite scaling signals; co-locating them
// would mean scaling tens of thousands of idle sockets because a handful of
// viewers asked for video.
//
// FARGATE only, never FARGATE_SPOT for either plane: a Spot reclamation severs
// live device sockets on two minutes' notice, and the fleet's response to that
// is a reconnect storm. Spot is the wrong trade when the workload's cost is
// almost entirely memory a task is holding open on behalf of a vehicle.
// ---------------------------------------------------------------------------

resource "aws_ecs_service" "gateway" {
  name            = local.gateway_name
  cluster         = var.cluster_id
  task_definition = aws_ecs_task_definition.gateway.arn
  desired_count   = var.gateway_desired_count
  launch_type     = "FARGATE"

  // Startup loads every device profile and, on the task that wins the advisory
  // lock, applies pending migrations. Failing a health check during that is not
  // a reason to kill the task.
  health_check_grace_period_seconds = 120

  // Never take capacity away to make room for a deployment: a task removed
  // first is a task whose device sessions were severed for a rollout.
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200

  // A bad image that cannot pass a health check would otherwise sit there
  // holding half the fleet's reconnect attempts. Roll back automatically.
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.gateway.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = var.gateway_target_group_arn
    container_name   = "gateway"
    container_port   = var.gateway_port
  }

  enable_ecs_managed_tags = true
  propagate_tags          = "SERVICE"

  tags = merge(local.tags, { Name = local.gateway_name, Plane = "control" })

  lifecycle {
    // Autoscaling owns desired_count at runtime. Without this, the next apply
    // resets the service to the floor and severs every session on the tasks it
    // removes.
    ignore_changes = [desired_count]
  }

  depends_on = [
    aws_iam_role_policy.gateway_execution,
    aws_iam_role_policy.gateway_task,
  ]
}

resource "aws_ecs_service" "media" {
  name            = local.media_name
  cluster         = var.cluster_id
  task_definition = aws_ecs_task_definition.media.arn
  desired_count   = var.media_desired_count
  launch_type     = "FARGATE"

  health_check_grace_period_seconds = 60

  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.media.id]
    assign_public_ip = false
  }

  // Devices dial the ingest listener because 0x9101 named that address; viewers
  // pull from the HTTP listener. Both front the same task.
  load_balancer {
    target_group_arn = var.media_ingest_target_group_arn
    container_name   = "media"
    container_port   = var.media_ingest_port
  }

  load_balancer {
    target_group_arn = var.media_http_target_group_arn
    container_name   = "media"
    container_port   = var.media_http_port
  }

  enable_ecs_managed_tags = true
  propagate_tags          = "SERVICE"

  tags = merge(local.tags, { Name = local.media_name, Plane = "media" })

  lifecycle {
    ignore_changes = [desired_count]
  }

  depends_on = [
    aws_iam_role_policy.media_execution,
    aws_iam_role_policy.media_task,
  ]
}

// ---------------------------------------------------------------------------
// Autoscaling: control plane
//
// The signal is connections per task, computed in CloudWatch metric math as
//
//   AWS/NetworkELB ActiveFlowCount  /  AWS/NetworkELB HealthyHostCount
//
// both Average, both on the gateway target group. Averages are used rather
// than sums because the NLB publishes these per availability zone: taking the
// mean of each and dividing gives (Sum(flows)/n) / (Sum(hosts)/n), which is
// exactly total flows per task, while a Sum of ActiveFlowCount would add up the
// samples within the period rather than across zones.
//
// HealthyHostCount rather than ECS RunningTaskCount as the denominator: it needs
// no Container Insights on the cluster, and it counts only the tasks actually
// registered and taking connections, which is the set the numerator is spread
// over. A task that is starting, draining, or failing its health check is
// correctly excluded from both sides.
// ---------------------------------------------------------------------------

resource "aws_appautoscaling_target" "gateway" {
  service_namespace  = "ecs"
  resource_id        = "service/${var.cluster_name}/${aws_ecs_service.gateway.name}"
  scalable_dimension = "ecs:service:DesiredCount"
  min_capacity       = var.gateway_desired_count
  max_capacity       = var.gateway_max_count

  tags = local.tags
}

resource "aws_appautoscaling_policy" "gateway_connections" {
  name               = "${local.gateway_name}-connections-per-task"
  policy_type        = "TargetTrackingScaling"
  service_namespace  = aws_appautoscaling_target.gateway.service_namespace
  resource_id        = aws_appautoscaling_target.gateway.resource_id
  scalable_dimension = aws_appautoscaling_target.gateway.scalable_dimension

  target_tracking_scaling_policy_configuration {
    target_value = var.connections_per_task

    scale_out_cooldown = var.gateway_scale_out_cooldown
    scale_in_cooldown  = var.gateway_scale_in_cooldown

    customized_metric_specification {
      metrics {
        id          = "flows"
        label       = "Active device connections"
        return_data = false

        metric_stat {
          stat = "Average"

          metric {
            namespace   = "AWS/NetworkELB"
            metric_name = "ActiveFlowCount"

            dimensions {
              name  = "LoadBalancer"
              value = data.aws_lb.gateway.arn_suffix
            }

            dimensions {
              name  = "TargetGroup"
              value = data.aws_lb_target_group.gateway.arn_suffix
            }
          }
        }
      }

      metrics {
        id          = "tasks"
        label       = "Gateway tasks taking connections"
        return_data = false

        metric_stat {
          stat = "Average"

          metric {
            namespace   = "AWS/NetworkELB"
            metric_name = "HealthyHostCount"

            dimensions {
              name  = "LoadBalancer"
              value = data.aws_lb.gateway.arn_suffix
            }

            dimensions {
              name  = "TargetGroup"
              value = data.aws_lb_target_group.gateway.arn_suffix
            }
          }
        }
      }

      // IF guards the divide-by-zero window between the first task launching
      // and the first health check passing, where tasks is 0 and the ratio
      // would be missing data rather than a number.
      metrics {
        id          = "connections_per_task"
        label       = "Device connections per gateway task"
        expression  = "IF(tasks > 0, flows / tasks, 0)"
        return_data = true
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Autoscaling: media plane
//
// Two policies, both correct signals for this plane and both wrong for the
// gateway. Target tracking takes the maximum of the capacities the policies ask
// for, so whichever ceiling is hit first wins.
// ---------------------------------------------------------------------------

resource "aws_appautoscaling_target" "media" {
  service_namespace  = "ecs"
  resource_id        = "service/${var.cluster_name}/${aws_ecs_service.media.name}"
  scalable_dimension = "ecs:service:DesiredCount"
  min_capacity       = var.media_desired_count
  max_capacity       = var.media_max_count

  tags = local.tags
}

// Muxing is genuinely CPU-bound, so the predefined metric that would never fire
// for the gateway is the right primary signal here.
resource "aws_appautoscaling_policy" "media_cpu" {
  name               = "${local.media_name}-cpu"
  policy_type        = "TargetTrackingScaling"
  service_namespace  = aws_appautoscaling_target.media.service_namespace
  resource_id        = aws_appautoscaling_target.media.resource_id
  scalable_dimension = aws_appautoscaling_target.media.scalable_dimension

  target_tracking_scaling_policy_configuration {
    target_value       = var.media_cpu_target
    scale_out_cooldown = var.media_scale_out_cooldown
    scale_in_cooldown  = var.media_scale_in_cooldown

    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageCPUUtilization"
    }
  }
}

// Egress bandwidth is the other ceiling and it is reached first when viewers
// pull high-bitrate streams the task barely has to transform. ProcessedBytes is
// a per-minute Sum, so the expression converts it to Mbit/s per healthy task.
resource "aws_appautoscaling_policy" "media_bandwidth" {
  name               = "${local.media_name}-egress-mbps-per-task"
  policy_type        = "TargetTrackingScaling"
  service_namespace  = aws_appautoscaling_target.media.service_namespace
  resource_id        = aws_appautoscaling_target.media.resource_id
  scalable_dimension = aws_appautoscaling_target.media.scalable_dimension

  target_tracking_scaling_policy_configuration {
    target_value       = var.media_mbps_per_task
    scale_out_cooldown = var.media_scale_out_cooldown
    scale_in_cooldown  = var.media_scale_in_cooldown

    customized_metric_specification {
      metrics {
        id          = "bytes"
        label       = "Bytes delivered to viewers"
        return_data = false

        metric_stat {
          stat = "Sum"

          metric {
            namespace   = "AWS/NetworkELB"
            metric_name = "ProcessedBytes"

            dimensions {
              name  = "LoadBalancer"
              value = data.aws_lb.media_http.arn_suffix
            }

            dimensions {
              name  = "TargetGroup"
              value = data.aws_lb_target_group.media_http.arn_suffix
            }
          }
        }
      }

      metrics {
        id          = "tasks"
        label       = "Media tasks serving viewers"
        return_data = false

        metric_stat {
          stat = "Average"

          metric {
            namespace   = "AWS/NetworkELB"
            metric_name = "HealthyHostCount"

            dimensions {
              name  = "LoadBalancer"
              value = data.aws_lb.media_http.arn_suffix
            }

            dimensions {
              name  = "TargetGroup"
              value = data.aws_lb_target_group.media_http.arn_suffix
            }
          }
        }
      }

      metrics {
        id          = "mbps_per_task"
        label       = "Viewer egress Mbit/s per media task"
        expression  = "IF(tasks > 0, (bytes * 8 / 60 / 1000000) / tasks, 0)"
        return_data = true
      }
    }
  }
}
