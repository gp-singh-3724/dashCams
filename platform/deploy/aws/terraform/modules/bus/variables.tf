variable "name_prefix" {
  description = "Prefix for every resource name created by this module."
  type        = string
}

variable "vpc_id" {
  description = "VPC the NATS nodes run in. Read for its CIDR, which is what the monitoring port is admitted from."
  type        = string
}

variable "private_subnet_ids" {
  description = <<-EOT
    Private subnets, one per availability zone, in a stable order.

    Order matters: node i is pinned to subnet i, so this list is what actually
    places the quorum across AZs. Reordering it in a later apply moves nodes
    between zones one replacement at a time.
  EOT
  type        = list(string)

  validation {
    condition     = length(var.private_subnet_ids) >= 3
    error_message = "private_subnet_ids needs at least 3 subnets: a JetStream quorum that survives losing one AZ has to be spread across three."
  }
}

variable "cluster_id" {
  description = "ARN or id of an existing ECS cluster to run the NATS nodes in. This module never creates a cluster."
  type        = string
}

variable "cluster_name" {
  description = "Name of that ECS cluster. Used for resource naming and tagging only; the NATS cluster name is derived from name_prefix so the two never get confused."
  type        = string
}

variable "client_security_group_ids" {
  description = <<-EOT
    Security groups allowed to reach the client port (4222).

    Defaults to empty, and empty is a supported production value: the gateway
    needs the NATS endpoint to start and NATS needs the gateway's security
    group to admit it, which is a cycle if both ends are declared inside
    modules. The root composition breaks it by attaching the client rule itself
    with a standalone aws_vpc_security_group_ingress_rule against
    nats_security_group_id, once both ends exist.
  EOT
  type        = list(string)
  default     = []
}

variable "replica_count" {
  description = <<-EOT
    Number of NATS nodes. Must be odd and at least 3.

    JetStream elects a RAFT leader per stream and per the metadata group, so it
    needs a strict majority to accept a write at all. Three tolerates one loss;
    five tolerates two. See the README for why an even count is worse than
    useless.
  EOT
  type        = number
  default     = 3

  validation {
    condition     = var.replica_count >= 3 && var.replica_count % 2 == 1
    error_message = "replica_count must be an odd number >= 3. An even count raises the majority threshold without raising the number of failures tolerated, so it costs money and lowers availability."
  }

  validation {
    condition     = var.replica_count <= 9
    error_message = "replica_count above 9 is almost certainly a typo. JetStream streams cap at 5 replicas, and a larger metadata group only makes elections slower."
  }
}

variable "nats_image" {
  description = <<-EOT
    NATS server container image. Pinned by digest or a narrow tag on purpose:
    a floating tag means an unattended task replacement can rejoin the quorum
    running a different server version than its peers.
  EOT
  type        = string
  default     = "nats:2.10.22-alpine"

  validation {
    condition     = can(regex("^[^:@]+(:[^:@]+|@sha256:[a-f0-9]{64})$", var.nats_image))
    error_message = "nats_image must carry an explicit tag or digest. An untagged image resolves to :latest, which silently version-skews the cluster on the next task replacement."
  }
}

variable "log_retention_days" {
  description = "CloudWatch retention for the NATS log group. Broker logs are how a split-brain or a failed election is reconstructed afterwards, so this should outlive an incident review."
  type        = number
  default     = 30

  validation {
    condition     = contains([0, 1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
    error_message = "log_retention_days must be a value CloudWatch Logs accepts (0 means never expire)."
  }
}

variable "tags" {
  description = "Tags merged into every resource this module creates."
  type        = map(string)
  default     = {}
}

variable "monitoring_security_group_ids" {
  description = <<-EOT
    Security groups permitted to reach the NATS HTTP monitoring port (8222).

    Empty by default, and empty is the right production value. The endpoint is
    unauthenticated: /connz lists every connected client with its address and
    subscriptions, /jsz enumerates every stream and consumer, /varz names the
    accounts. On this broker the subjects are `cmd.node.<id>` and `evt.>`, so
    that is a map of the fleet handed to anything that can open a socket.

    It used to be open to the whole VPC CIDR. Nothing needed it: the container's
    health check dials 127.0.0.1:8222, which never crosses a security group, and
    an operator uses ECS Exec. Name a group here only for something that
    genuinely scrapes it, such as a nats-exporter task.
  EOT
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for sg in var.monitoring_security_group_ids : can(regex("^sg-[0-9a-f]+$", sg))])
    error_message = "monitoring_security_group_ids must all look like sg-0123456789abcdef0. A CIDR is never accepted here: 'inside the VPC' is not an authorisation for this endpoint."
  }
}
