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

# Opt-in zones (Local Zones, Wavelength) are excluded: they do not offer the
# full service surface this platform needs, and a subnet placed in one silently
# fails later at RDS or interface-endpoint creation rather than here.
data "aws_availability_zones" "available" {
  state = "available"

  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

locals {
  azs = slice(data.aws_availability_zones.available.names, 0, var.az_count)

  # One flat addressing plan, so a subnet's purpose is readable from its CIDR
  # during an incident without consulting state. The VPC is cut into 64 equal
  # blocks; the first 16 are public, the next 16 private, the next 16 data, and
  # the last 16 are left unallocated for a future tier (a transit or
  # inspection VPC attachment) without renumbering anything already deployed.
  subnet_newbits = 6
  tier_offsets = {
    public  = 0
    private = 16
    data    = 32
  }

  public_cidrs  = [for i in range(var.az_count) : cidrsubnet(var.vpc_cidr, local.subnet_newbits, local.tier_offsets.public + i)]
  private_cidrs = [for i in range(var.az_count) : cidrsubnet(var.vpc_cidr, local.subnet_newbits, local.tier_offsets.private + i)]
  data_cidrs    = [for i in range(var.az_count) : cidrsubnet(var.vpc_cidr, local.subnet_newbits, local.tier_offsets.data + i)]

  tags = merge(var.tags, {
    Module = "network"
  })
}

resource "aws_vpc" "this" {
  cidr_block = var.vpc_cidr

  # Interface endpoints are useless without private DNS, and private DNS needs
  # both of these on the VPC. Turning them off breaks image pulls, not just
  # convenience.
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = merge(local.tags, { Name = "${var.name_prefix}-vpc" })

  lifecycle {
    precondition {
      condition     = length(data.aws_availability_zones.available.names) >= var.az_count
      error_message = "Region ${data.aws_region.current.name} exposes ${length(data.aws_availability_zones.available.names)} usable availability zones, fewer than the requested az_count."
    }
  }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id

  tags = merge(local.tags, { Name = "${var.name_prefix}-igw" })
}

# ---------------------------------------------------------------------------
# Subnets
# ---------------------------------------------------------------------------

# Public: load balancer ENIs only. Nothing this platform runs is ever placed
# here, so auto-assigned public IPs are off — an instance or task that lands in
# a public subnet by mistake should fail to reach the internet loudly rather
# than quietly become internet-reachable.
resource "aws_subnet" "public" {
  count = var.az_count

  vpc_id                  = aws_vpc.this.id
  cidr_block              = local.public_cidrs[count.index]
  availability_zone       = local.azs[count.index]
  map_public_ip_on_launch = false

  tags = merge(local.tags, {
    Name = "${var.name_prefix}-public-${local.azs[count.index]}"
    Tier = "public"
  })
}

# Private: ECS tasks. Egress via NAT for anything not covered by a VPC
# endpoint. One ENI per Fargate task, so this tier is the one that runs out of
# addresses first as the gateway scales out on connection count.
resource "aws_subnet" "private" {
  count = var.az_count

  vpc_id            = aws_vpc.this.id
  cidr_block        = local.private_cidrs[count.index]
  availability_zone = local.azs[count.index]

  tags = merge(local.tags, {
    Name = "${var.name_prefix}-private-${local.azs[count.index]}"
    Tier = "private"
  })
}

# Data: RDS and ElastiCache. Deliberately has no route to a NAT gateway, so the
# credential store — the one piece of state that must never be lost or leaked —
# has no path to the internet at all, in either direction. Exfiltration from a
# compromised database engine is a routing impossibility rather than a policy
# question.
resource "aws_subnet" "data" {
  count = var.az_count

  vpc_id            = aws_vpc.this.id
  cidr_block        = local.data_cidrs[count.index]
  availability_zone = local.azs[count.index]

  tags = merge(local.tags, {
    Name = "${var.name_prefix}-data-${local.azs[count.index]}"
    Tier = "data"
  })
}

# ---------------------------------------------------------------------------
# NAT: one gateway per AZ
# ---------------------------------------------------------------------------

# A single shared NAT gateway would be cheaper, but it makes one AZ's failure
# an outage for the egress of every AZ, and it charges cross-AZ data processing
# on every byte the other zones send. Per-AZ keeps a zone's failure contained
# to that zone. See the README for the numbers.
resource "aws_eip" "nat" {
  count = var.az_count

  domain = "vpc"

  tags = merge(local.tags, { Name = "${var.name_prefix}-nat-${local.azs[count.index]}" })
}

resource "aws_nat_gateway" "this" {
  count = var.az_count

  allocation_id = aws_eip.nat[count.index].id
  subnet_id     = aws_subnet.public[count.index].id

  tags = merge(local.tags, { Name = "${var.name_prefix}-nat-${local.azs[count.index]}" })

  depends_on = [aws_internet_gateway.this]
}

# ---------------------------------------------------------------------------
# Routing
# ---------------------------------------------------------------------------

# One public table for all zones: the only route is the IGW, which is not
# zonal, so per-AZ tables here would carry no information.
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id

  tags = merge(local.tags, { Name = "${var.name_prefix}-public" })
}

resource "aws_route" "public_default" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

resource "aws_route_table_association" "public" {
  count = var.az_count

  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

# Private tables are per-AZ specifically so each zone egresses through its own
# NAT gateway. Sharing one table would send every zone's traffic across an AZ
# boundary to a single NAT, reintroducing both the cross-AZ charge and the
# single point of failure that per-AZ NAT exists to remove.
resource "aws_route_table" "private" {
  count = var.az_count

  vpc_id = aws_vpc.this.id

  tags = merge(local.tags, { Name = "${var.name_prefix}-private-${local.azs[count.index]}" })
}

resource "aws_route" "private_default" {
  count = var.az_count

  route_table_id         = aws_route_table.private[count.index].id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.this[count.index].id
}

resource "aws_route_table_association" "private" {
  count = var.az_count

  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private[count.index].id
}

# A single data table, and only one, because the isolation is the point: with
# no default route there is nothing zonal to express, and one table makes the
# absence of an egress route trivial to audit.
resource "aws_route_table" "data" {
  vpc_id = aws_vpc.this.id

  tags = merge(local.tags, { Name = "${var.name_prefix}-data" })
}

resource "aws_route_table_association" "data" {
  count = var.az_count

  subnet_id      = aws_subnet.data[count.index].id
  route_table_id = aws_route_table.data.id
}

# ---------------------------------------------------------------------------
# VPC endpoints
# ---------------------------------------------------------------------------

# S3 is a gateway endpoint: no hourly charge, no data processing charge, and it
# takes container layer pulls (ECR stores layers in S3) and media object writes
# off the NAT gateways entirely. On a fleet writing clips continuously that is
# the largest single line item this module removes.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${data.aws_region.current.name}.s3"
  vpc_endpoint_type = "Gateway"

  # The data tier is included so RDS backups and any future S3-resident state
  # stay reachable from subnets that have no other route off the VPC.
  route_table_ids = concat(aws_route_table.private[*].id, [aws_route_table.data.id])

  tags = merge(local.tags, { Name = "${var.name_prefix}-s3" })
}

resource "aws_security_group" "endpoints" {
  name_prefix = "${var.name_prefix}-vpce-"
  description = "Ingress to interface VPC endpoints from inside the VPC."
  vpc_id      = aws_vpc.this.id

  tags = merge(local.tags, { Name = "${var.name_prefix}-vpce" })

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_https" {
  security_group_id = aws_security_group.endpoints.id
  description       = "HTTPS from within the VPC."

  cidr_ipv4   = var.vpc_cidr
  ip_protocol = "tcp"
  from_port   = 443
  to_port     = 443
}

# No egress rule: an interface endpoint ENI only ever answers, it never
# initiates. An empty egress set is the correct configuration, not an omission.

# ecr.api/ecr.dkr/logs are here to keep per-task and per-log-line traffic off
# the NAT gateways, which is a per-GB charge that grows with the fleet forever.
# secretsmanager and kms are here for reachability rather than cost: the
# gateway task reads its database credentials at start-up and decrypts them
# with a customer-managed key, and the data tier has no NAT route at all.
resource "aws_vpc_endpoint" "interface" {
  for_each = toset(var.interface_endpoint_services)

  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${data.aws_region.current.name}.${each.value}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true

  tags = merge(local.tags, { Name = "${var.name_prefix}-${replace(each.value, ".", "-")}" })
}

# ---------------------------------------------------------------------------
# Flow logs
# ---------------------------------------------------------------------------

# A customer-managed key on the flow log group.
#
# Flow records are the evidence for the audit claim that devices only ever
# contact endpoints inside the private APN — which means every record pairs a
# device's source address with a time. With preserve_client_ip on the device
# target groups, those really are per-vehicle addresses, not load balancer ones.
# That is the whole point of collecting them, and it is also why the group should
# not sit on a key with no inspectable policy: "who read the flow logs" has to be
# answerable, and only a key policy plus CloudTrail on kms:Decrypt answers it.
data "aws_iam_policy_document" "flow_key" {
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

resource "aws_kms_key" "flow" {
  description             = "${var.name_prefix} VPC flow logs"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.flow_key.json

  tags = merge(local.tags, { Name = "${var.name_prefix}-flow" })
}

resource "aws_kms_alias" "flow" {
  name          = "alias/${var.name_prefix}-flow"
  target_key_id = aws_kms_key.flow.key_id
}

resource "aws_cloudwatch_log_group" "flow" {
  name              = "/aws/vpc/${var.name_prefix}/flow"
  retention_in_days = var.flow_log_retention_days
  kms_key_id        = aws_kms_key.flow.arn

  tags = merge(local.tags, { Name = "${var.name_prefix}-flow" })

  depends_on = [aws_kms_key.flow]
}

data "aws_iam_policy_document" "flow_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "flow_write" {
  statement {
    sid = "WriteFlowRecords"

    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogStreams",
    ]

    resources = ["${aws_cloudwatch_log_group.flow.arn}:*"]
  }

  # DescribeLogGroups is not resource-scopable in CloudWatch Logs; the delivery
  # service calls it once to locate the destination.
  statement {
    sid       = "LocateDestination"
    actions   = ["logs:DescribeLogGroups"]
    resources = ["*"]
  }
}

resource "aws_iam_role" "flow" {
  name_prefix        = "${var.name_prefix}-flow-"
  assume_role_policy = data.aws_iam_policy_document.flow_assume.json

  tags = merge(local.tags, { Name = "${var.name_prefix}-flow" })
}

resource "aws_iam_role_policy" "flow" {
  name_prefix = "write-"
  role        = aws_iam_role.flow.id
  policy      = data.aws_iam_policy_document.flow_write.json
}

# ALL, not REJECT: the audit claim is that devices only ever reach endpoints
# inside the private APN, and proving what did happen needs the accepted flows.
# Rejects alone only prove what was blocked.
resource "aws_flow_log" "this" {
  vpc_id       = aws_vpc.this.id
  traffic_type = "ALL"

  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.flow.arn
  iam_role_arn         = aws_iam_role.flow.arn

  # 10 minutes of aggregation is unusable for correlating a device session
  # against a specific connection; one minute keeps records aligned with the
  # gateway's own session events.
  max_aggregation_interval = 60

  tags = merge(local.tags, { Name = "${var.name_prefix}-flow" })
}
