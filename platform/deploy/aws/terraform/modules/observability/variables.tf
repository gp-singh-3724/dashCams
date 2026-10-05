variable "name_prefix" {
  description = "Prefix for every resource name created by this module."
  type        = string
}

variable "region" {
  description = "Region the dashboard's widgets query. Passed in rather than read from the provider so the dashboard can be rendered for a region other than the one holding this state."
  type        = string
}

variable "cluster_name" {
  description = "ECS cluster name, the ClusterName dimension on every ECS metric."
  type        = string
}

variable "gateway_service_name" {
  description = "ECS service name of the JT/T 808 control plane."
  type        = string
}

variable "media_service_name" {
  description = "ECS service name of the JT/T 1078 media plane."
  type        = string
}

variable "gateway_log_group_name" {
  description = <<-EOT
    CloudWatch log group the gateway writes to.

    Every metric filter in this module reads it, and every one of them assumes
    the gateway runs with `-log-format=json`. With text logs the filters match
    nothing and the alarms sit silent, which is the worst possible failure for
    an alarm — so the module raises the log format explicitly here rather than
    leaving it to be discovered.
  EOT
  type        = string
}

variable "db_instance_identifier" {
  description = "RDS instance identifier, the DBInstanceIdentifier dimension. This is the credential store: a JT/T 808 device registers exactly once in its life and never asks again, so losing it strands the fleet."
  type        = string
}

variable "gateway_nlb_arn_suffix" {
  description = "`arn_suffix` of the gateway NLB. AWS/NetworkELB metrics are dimensioned on the suffix (`net/name/id`), not the full ARN."
  type        = string

  validation {
    condition     = can(regex("^net/", var.gateway_nlb_arn_suffix))
    error_message = "gateway_nlb_arn_suffix must be an aws_lb arn_suffix and start with `net/`. A full ARN here produces a dashboard whose widgets are silently empty."
  }
}

variable "media_nlb_arn_suffix" {
  description = "`arn_suffix` of the media NLB."
  type        = string

  validation {
    condition     = can(regex("^net/", var.media_nlb_arn_suffix))
    error_message = "media_nlb_arn_suffix must be an aws_lb arn_suffix and start with `net/`."
  }
}

variable "gateway_target_group_arn_suffix" {
  description = <<-EOT
    Optional `arn_suffix` of the gateway's target group.

    UnHealthyHostCount is dimensioned on LoadBalancer *and* TargetGroup, so
    without this the health widgets and the unhealthy-host alarm are skipped.
    Empty keeps the module callable before the ingress module exposes it.
  EOT
  type        = string
  default     = ""

  validation {
    condition     = var.gateway_target_group_arn_suffix == "" || can(regex("^targetgroup/", var.gateway_target_group_arn_suffix))
    error_message = "gateway_target_group_arn_suffix must be empty or an aws_lb_target_group arn_suffix starting with `targetgroup/`."
  }
}

variable "media_ingest_target_group_arn_suffix" {
  description = "Optional `arn_suffix` of the media ingest target group — the port devices dial after a 0x9101. Empty skips its widgets."
  type        = string
  default     = ""

  validation {
    condition     = var.media_ingest_target_group_arn_suffix == "" || can(regex("^targetgroup/", var.media_ingest_target_group_arn_suffix))
    error_message = "media_ingest_target_group_arn_suffix must be empty or an aws_lb_target_group arn_suffix starting with `targetgroup/`."
  }
}

variable "alarm_email" {
  description = <<-EOT
    Address subscribed to the alarm topic. Empty creates the topic with no
    subscription, which is the right shape when notification is wired to
    PagerDuty or Chatbot at the root instead.

    Empty is NOT silently accepted: the `alarm_delivery` check block warns on
    every plan and apply that nothing is subscribed, because a successful apply
    that pages nobody is the failure mode this whole module exists to prevent.
    Set alarm_delivery_acknowledged once you have subscribed something else.
  EOT
  type        = string
  default     = ""

  validation {
    condition     = var.alarm_email == "" || can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alarm_email))
    error_message = "alarm_email must be empty or a valid address. A malformed address creates a subscription that never confirms and alarms that reach nobody."
  }
}

variable "alarm_delivery_acknowledged" {
  description = <<-EOT
    Records that alarm delivery was wired up outside this module — PagerDuty, a
    Chatbot channel, or a second subscription attached to the topic ARN at the
    root — and silences the `alarm_delivery` check.

    It changes no infrastructure. It exists so that "nobody is paged" and
    "somebody is paged, just not by email" are distinguishable states, instead
    of both looking like a clean apply.
  EOT
  type        = bool
  default     = false
}

# --- Inputs the connection-count threshold is derived from -------------------

variable "gateway_max_count" {
  description = <<-EOT
    Upper bound on gateway tasks, from the compute module.

    Used to derive the RDS connection alarm threshold: the control plane at
    maximum scale-out holds gateway_max_count x gateway_db_pool_max_conns
    Postgres connections, and an alarm below that number pages for a successful
    scale-out rather than for a fault.
  EOT
  type        = number
  default     = 30

  validation {
    condition     = var.gateway_max_count >= 1
    error_message = "gateway_max_count must be at least 1."
  }
}

variable "gateway_db_pool_max_conns" {
  description = <<-EOT
    Maximum Postgres connections a single gateway task's pool will open.

    THIS MUST TRACK store.Config.MaxConns IN jt-gateway/internal/store. There is
    no way to read a Go constant from Terraform, so this is the coupling made
    explicit rather than left implicit: if the pool size changes in the binary
    and this does not, the RDS connection alarm is wrong in whichever direction
    the change went, and the `db_connection_ceiling` check stops protecting
    anything.
  EOT
  type        = number
  default     = 16

  validation {
    condition     = var.gateway_db_pool_max_conns >= 1
    error_message = "gateway_db_pool_max_conns must be at least 1."
  }
}

variable "db_max_connections" {
  description = <<-EOT
    Connections the RDS instance will actually accept, for the
    `db_connection_ceiling` check.

    RDS computes this from the instance class as
    LEAST({DBInstanceClassMemory/9531392}, 5000), which Terraform cannot read —
    hence a variable. The default is the value for db.m6g.large (8 GiB, ~845),
    rounded down for headroom. CHANGE IT WITH db_instance_class: a smaller class
    silently lowers the real ceiling while this number stays put, and the first
    symptom is authentication failures during a reconnect storm.
  EOT
  type        = number
  default     = 800

  validation {
    condition     = var.db_max_connections > 0
    error_message = "db_max_connections must be positive."
  }
}

variable "tags" {
  description = "Tags merged into every resource this module creates."
  type        = map(string)
  default     = {}
}
