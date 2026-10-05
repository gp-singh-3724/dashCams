variable "name_prefix" {
  description = "Prefix for every resource name created by this module."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.name_prefix))
    error_message = "name_prefix must be lowercase alphanumeric with hyphens, 2-31 characters, starting with a letter: it is embedded in load balancer and target group names, which AWS restricts to that alphabet."
  }
}

variable "vpc_cidr" {
  description = <<-EOT
    CIDR for the platform VPC.

    Must not overlap the M2M APN's device address range or any carrier transit
    range. Devices reach the gateway over the APN; an overlap is only
    discovered when a vehicle in the field cannot route, which is the most
    expensive possible time to discover it.
  EOT
  type        = string

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0))
    error_message = "vpc_cidr must be a valid IPv4 CIDR block, e.g. 10.40.0.0/16."
  }

  validation {
    condition     = tonumber(split("/", var.vpc_cidr)[1]) >= 16 && tonumber(split("/", var.vpc_cidr)[1]) <= 20
    error_message = "vpc_cidr prefix must be between /16 and /20. The addressing plan carves 64 equal blocks out of it; anything smaller than /20 leaves subnets too small for one ENI per Fargate task at fleet scale."
  }
}

variable "az_count" {
  description = <<-EOT
    Number of availability zones to span.

    Three is the practical floor: the event bus (NATS JetStream) needs three
    replicas to keep quorum through the loss of one AZ, and the gateway's
    Elastic IPs are allocated per AZ, so the count is visible to devices and
    awkward to change later.
  EOT
  type        = number

  validation {
    condition     = var.az_count >= 2 && var.az_count <= 16 && floor(var.az_count) == var.az_count
    error_message = "az_count must be a whole number between 2 and 16: the addressing plan reserves 16 subnet blocks per tier."
  }
}

variable "flow_log_retention_days" {
  description = <<-EOT
    Retention for the VPC flow log group, in days.

    Flow logs are the evidence for the private-APN claim in the security
    posture: that devices only ever contact endpoints inside the APN and that
    nothing else reaches the gateway. Retention should therefore match the
    audit window, not the debugging window. 90 days is the default because the
    72-hour audit report is generated from a rolling window well inside it.
  EOT
  type        = number
  default     = 90

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.flow_log_retention_days)
    error_message = "flow_log_retention_days must be one of the retention periods CloudWatch Logs accepts."
  }
}

variable "interface_endpoint_services" {
  description = <<-EOT
    Short service names for the interface VPC endpoints to create, resolved
    against the current region.

    Each one costs an hourly charge per AZ plus data processing, and each one
    removes a class of traffic from the NAT gateways. The defaults are the
    traffic that recurs on every task start and every log line, which is where
    NAT egress actually accumulates on a fleet this size.
  EOT
  type        = list(string)
  default     = ["ecr.api", "ecr.dkr", "logs", "secretsmanager", "kms"]

  validation {
    condition     = alltrue([for s in var.interface_endpoint_services : !startswith(s, "com.amazonaws.")])
    error_message = "interface_endpoint_services takes short service names such as \"ecr.dkr\"; the region-qualified prefix is added by the module so the configuration stays region-agnostic."
  }

  validation {
    condition     = length(setintersection(toset(var.interface_endpoint_services), toset(["secretsmanager", "kms"]))) == 2
    error_message = "secretsmanager and kms must stay in the list: the gateway task reads its database credentials from Secrets Manager at start-up and decrypts them with a customer-managed key, and the data tier has no NAT route to reach either."
  }
}

variable "tags" {
  description = "Tags merged into every resource this module creates."
  type        = map(string)
  default     = {}
}
