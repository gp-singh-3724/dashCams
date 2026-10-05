terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
  }
}

locals {
  tags = merge(var.tags, {
    Module = "ingress"
  })
}

# ---------------------------------------------------------------------------
# Elastic IPs
# ---------------------------------------------------------------------------
#
# These are the platform's most durable artefacts: once a batch of devices
# ships with one of these addresses in flash, the address cannot be given up
# without physically revisiting vehicles. prevent_destroy is therefore set on
# both sets — a `tofu destroy` or an accidental subnet-list change must fail
# loudly rather than release an address back to the AWS pool, where it is gone
# for good.

resource "aws_eip" "gateway" {
  count = length(var.public_subnet_ids)

  domain = "vpc"

  tags = merge(local.tags, {
    Name = "${var.name_prefix}-gw-${count.index}"
    Role = "device-facing-control-plane"
  })

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_eip" "media" {
  count = length(var.public_subnet_ids)

  domain = "vpc"

  tags = merge(local.tags, {
    Name = "${var.name_prefix}-media-${count.index}"
    Role = "device-facing-media-plane"
  })

  lifecycle {
    prevent_destroy = true
  }
}

# ---------------------------------------------------------------------------
# Security groups
# ---------------------------------------------------------------------------
#
# The load balancers carry their own security groups so the APN's device range
# can be enforced at the edge. Note the interaction with client IP
# preservation: because the gateway target group preserves the client address,
# the ECS task security group sees the *device's* IP, not the load balancer's.
# The compute module must admit allowed_ingress_cidrs (or the load balancer
# security group by reference), not the VPC CIDR.

resource "aws_security_group" "gateway" {
  name_prefix = "${var.name_prefix}-gw-nlb-"
  description = "Device ingress to the JT/T 808 control plane."
  vpc_id      = var.vpc_id

  tags = merge(local.tags, { Name = "${var.name_prefix}-gw-nlb" })

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "gateway" {
  for_each = toset(var.allowed_ingress_cidrs)

  security_group_id = aws_security_group.gateway.id
  description       = "JT/T 808 from ${each.value}"

  cidr_ipv4   = each.value
  ip_protocol = "tcp"
  from_port   = var.gateway_port
  to_port     = var.gateway_port
}

# Unconstrained egress: the destination is the target ENI set, which changes
# on every scale event, so pinning it here would only encode a snapshot.
resource "aws_vpc_security_group_egress_rule" "gateway" {
  security_group_id = aws_security_group.gateway.id
  description       = "To registered gateway targets."

  cidr_ipv4   = "0.0.0.0/0"
  ip_protocol = "-1"
}

resource "aws_security_group" "media" {
  name_prefix = "${var.name_prefix}-media-nlb-"
  description = "Device and console ingress to the JT/T 1078 media plane."
  vpc_id      = var.vpc_id

  tags = merge(local.tags, { Name = "${var.name_prefix}-media-nlb" })

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "media_ingest" {
  for_each = toset(var.allowed_ingress_cidrs)

  security_group_id = aws_security_group.media.id
  description       = "JT/T 1078 device upload from ${each.value}"

  cidr_ipv4   = each.value
  ip_protocol = "tcp"
  from_port   = var.media_ingest_port
  to_port     = var.media_ingest_port
}

# The HTTP pull port faces the console, not devices.
#
# It is closed to the internet by default and that default is load-bearing: the
# media server has NO authentication of its own. Anyone who can reach this port
# can list every streaming vehicle over GET /streams and watch any of them over
# GET /live/{imei}/{channel}. An earlier revision left this at 0.0.0.0/0 on an
# internet-facing balancer, which put live camera feeds of a customer's fleet on
# the open internet.
#
# Empty means VPC-only, which is what a console behind a VPN or a bastion wants.
# Naming viewer ranges here is an explicit decision to widen it; putting an
# authenticating proxy in front is the better answer for anything public.
resource "aws_vpc_security_group_ingress_rule" "media_http_vpc" {
  security_group_id = aws_security_group.media.id
  description       = "HTTP-FLV / fMP4 pulls from inside the VPC."

  cidr_ipv4   = var.vpc_cidr
  ip_protocol = "tcp"
  from_port   = var.media_http_port
  to_port     = var.media_http_port
}

resource "aws_vpc_security_group_ingress_rule" "media_http_viewers" {
  for_each = toset(var.allowed_viewer_cidrs)

  security_group_id = aws_security_group.media.id
  description       = "HTTP-FLV / fMP4 pulls from an operator range."

  cidr_ipv4   = each.value
  ip_protocol = "tcp"
  from_port   = var.media_http_port
  to_port     = var.media_http_port
}

resource "aws_vpc_security_group_egress_rule" "media" {
  security_group_id = aws_security_group.media.id
  description       = "To registered media targets."

  cidr_ipv4   = "0.0.0.0/0"
  ip_protocol = "-1"
}

# ---------------------------------------------------------------------------
# Gateway load balancer — JT/T 808 control plane
# ---------------------------------------------------------------------------

resource "aws_lb" "gateway" {
  # Connection-level evidence for the private-APN audit claim, complementing VPC
  # flow logs. Empty bucket disables delivery rather than failing, so the module
  # stays usable before the storage module is wired.
  dynamic "access_logs" {
    for_each = var.access_logs_bucket == "" ? [] : [1]

    content {
      bucket  = var.access_logs_bucket
      prefix  = "gateway"
      enabled = true
    }
  }

  name               = "${var.name_prefix}-gw"
  load_balancer_type = "network"
  internal           = false
  security_groups    = [aws_security_group.gateway.id]

  # An allocated EIP per AZ, not a DNS-only load balancer. See the README: the
  # address is effectively burned into every device shipped, so the one thing
  # this platform can never do is let AWS choose (and later change) it.
  dynamic "subnet_mapping" {
    for_each = var.public_subnet_ids

    content {
      subnet_id     = subnet_mapping.value
      allocation_id = aws_eip.gateway[subnet_mapping.key].id
    }
  }

  # Devices are pinned to one of the three addresses by whatever was written to
  # their flash, and that distribution is arbitrary. Without cross-zone, an AZ
  # whose address happens to be on a large batch of devices overloads its own
  # tasks while the other zones idle. The cost is inter-AZ data processing on
  # roughly two-thirds of connections — about 2 MB/s in total for 100k devices,
  # which is negligible on the control plane.
  enable_cross_zone_load_balancing = true

  enable_deletion_protection = var.enable_deletion_protection

  tags = merge(local.tags, { Name = "${var.name_prefix}-gw" })
}

# name_prefix rather than name, and it is capped at six characters by AWS. A
# fixed name cannot coexist with create_before_destroy — the replacement
# collides with the name the outgoing group still holds — and without
# create_before_destroy the destroy runs while the listener still references the
# group and fails. The full, readable name lives in the Name tag instead.
resource "aws_lb_target_group" "gateway" {
  name_prefix = "gw-"
  vpc_id      = var.vpc_id
  port        = var.gateway_port
  protocol    = "TCP"
  target_type = "ip"

  # Long drain, and never cut established connections when it expires. A device
  # holds its socket for days; the drain window lets sessions end naturally as
  # devices cycle rather than dumping the whole fleet onto the remaining tasks
  # at once.
  deregistration_delay   = var.gateway_deregistration_delay
  connection_termination = false

  # The audit requirement is to show devices only ever contact endpoints inside
  # the private APN. With the load balancer as the apparent source, every flow
  # record and every gateway session log names the same handful of addresses
  # and the claim is unprovable. This is also what lets the gateway rate-limit
  # and blocklist a misbehaving device at all.
  preserve_client_ip = true

  # HTTP /healthz on the OPERATOR port, not TCP on the traffic port.
  #
  # This is the contract modules/compute's README has always documented and this
  # module did not implement. The two failure modes are not equivalent:
  #
  #   - The traffic port speaks a 0x7E-framed binary protocol. An HTTP probe
  #     against it is an unparseable frame, and the gateway does not drop those
  #     silently — it records a *finding* with the bytes preserved, on every
  #     interval, for every task, forever. So the check cannot go there.
  #   - A TCP connect check against the traffic port passes while the gateway is
  #     wedged, because the listener accepts before the handler runs. Combined
  #     with healthCheck = null on the container (correct: the distroless image
  #     has no shell to exec one), that left a gateway that had lost its
  #     database, its bus and its archive looking healthy to every signal in the
  #     system.
  #
  # It is still true that descriptor exhaustion presents as a refused accept —
  # but that is caught by the NLB's own connection metrics and by
  # UnHealthyHostCount here, not by preferring a shallower check.
  #
  # The probe is not client-IP-preserved even though the traffic listener is, so
  # it arrives from the NLB nodes and the task security group's VPC-CIDR rule on
  # this port is the correct source.
  health_check {
    protocol            = "HTTP"
    port                = tostring(var.gateway_operator_port)
    path                = var.gateway_health_check_path
    matcher             = "200"
    interval            = 10
    timeout             = 6
    healthy_threshold   = 3
    unhealthy_threshold = 3
  }

  tags = merge(local.tags, { Name = "${var.name_prefix}-gw" })

  # The load balancer holds a reference to the target group, so a change that
  # forces replacement deadlocks without this.
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_lb_listener" "gateway" {
  load_balancer_arn = aws_lb.gateway.arn
  port              = var.gateway_port
  protocol          = "TCP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.gateway.arn
  }

  tags = merge(local.tags, { Name = "${var.name_prefix}-gw" })
}

# ---------------------------------------------------------------------------
# Media load balancer — JT/T 1078 media plane
# ---------------------------------------------------------------------------
#
# Deliberately a second load balancer rather than two more listeners on the
# first. Two reasons, both structural:
#
#   1. JT/T 1078 names the media server's address and port inside the 0x9101
#      command — the device is *told* where to send video at the moment a
#      stream is requested, rather than having it configured. That makes the
#      media address a runtime value the platform controls, and the gateway
#      address a permanent one it does not. Collapsing them onto one endpoint
#      would throw away the only freedom of movement this design has.
#   2. The planes scale on unrelated signals (connection count versus
#      concurrent viewers) and have opposite traffic profiles. Sharing a load
#      balancer would couple a media traffic spike to the control plane that
#      has to keep working through it.

resource "aws_lb" "media" {
  # Connection-level evidence for the private-APN audit claim, complementing VPC
  # flow logs. Empty bucket disables delivery rather than failing, so the module
  # stays usable before the storage module is wired.
  dynamic "access_logs" {
    for_each = var.access_logs_bucket == "" ? [] : [1]

    content {
      bucket  = var.access_logs_bucket
      prefix  = "media"
      enabled = true
    }
  }

  name               = "${var.name_prefix}-media"
  load_balancer_type = "network"
  internal           = false
  security_groups    = [aws_security_group.media.id]

  # Fixed addresses here too: the 0x9101 target is chosen per stream, but the
  # set it is chosen from must be stable enough to appear in the APN's allow
  # rules, which are changed by a carrier ticket rather than by us.
  dynamic "subnet_mapping" {
    for_each = var.public_subnet_ids

    content {
      subnet_id     = subnet_mapping.value
      allocation_id = aws_eip.media[subnet_mapping.key].id
    }
  }

  # Streams are few, large and long-lived, so the placement of any single one
  # matters much more than on the control plane; cross-zone keeps a single
  # busy zone from saturating while others idle. Inter-AZ charges are real here
  # (0.5-4 Mbit/s per stream) — if egress cost dominates later, this is the
  # first knob to revisit, paired with zonal DNS routing.
  enable_cross_zone_load_balancing = true

  enable_deletion_protection = var.enable_deletion_protection

  tags = merge(local.tags, { Name = "${var.name_prefix}-media" })
}

resource "aws_lb_target_group" "media_ingest" {
  name_prefix = "mdin-"
  vpc_id      = var.vpc_id
  port        = var.media_ingest_port
  protocol    = "TCP"
  target_type = "ip"

  deregistration_delay   = var.media_deregistration_delay
  connection_termination = false

  # Same reasoning as the gateway: the ingest port is device-facing, and a
  # stream has to be attributable to the device that sent it.
  preserve_client_ip = true

  # 1078 ingest is raw binary RTP-like framing, so TCP again.
  health_check {
    protocol            = "TCP"
    port                = "traffic-port"
    interval            = 10
    healthy_threshold   = 3
    unhealthy_threshold = 3
  }

  tags = merge(local.tags, { Name = "${var.name_prefix}-media-in" })

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_lb_target_group" "media_http" {
  name_prefix = "mdht-"
  vpc_id      = var.vpc_id
  port        = var.media_http_port
  protocol    = "TCP"
  target_type = "ip"

  deregistration_delay   = var.media_deregistration_delay
  connection_termination = false

  # Explicitly OFF, unlike the two device-facing groups.
  #
  # NLB target groups default preserve_client_ip to true, so leaving this unset
  # inherited preservation — which contradicted both this resource's own comment
  # ("not client-IP-preserved") and the security group in front of it, whose
  # media_http rule admits only the VPC CIDR. The combination silently breaks the
  # case allowed_viewer_cidrs exists for: a console reaching :8080 from outside
  # the VPC passes the load balancer's security group, arrives at the task with
  # its own source address, and is dropped by the task group with nothing but a
  # hung request to show for it.
  #
  # There is no audit argument for preservation here either. This port is pulled
  # by operators, not by devices, so it is not part of the "devices only ever
  # contact endpoints inside the private APN" claim that justifies preservation
  # on 7808 and 1078.
  preserve_client_ip = false

  # This one has a real application-level check available, so use it: a muxer
  # that has wedged still accepts TCP. The listener stays TCP because the
  # payload is a long-lived FLV/fMP4 body that gains nothing from L7 handling.
  health_check {
    protocol            = "HTTP"
    path                = var.media_http_health_path
    port                = "traffic-port"
    interval            = 10
    timeout             = 6
    healthy_threshold   = 3
    unhealthy_threshold = 3
    matcher             = "200"
  }

  tags = merge(local.tags, { Name = "${var.name_prefix}-media-http" })

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_lb_listener" "media_ingest" {
  load_balancer_arn = aws_lb.media.arn
  port              = var.media_ingest_port
  protocol          = "TCP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.media_ingest.arn
  }

  tags = merge(local.tags, { Name = "${var.name_prefix}-media-in" })
}

resource "aws_lb_listener" "media_http" {
  load_balancer_arn = aws_lb.media.arn
  port              = var.media_http_port
  protocol          = "TCP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.media_http.arn
  }

  tags = merge(local.tags, { Name = "${var.name_prefix}-media-http" })
}
