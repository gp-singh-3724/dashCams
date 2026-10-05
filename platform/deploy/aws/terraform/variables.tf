variable "region" {
  description = "AWS region. The gateway's address is effectively burned into device firmware, so moving region later means revisiting vehicles."
  type        = string
  default     = "ap-south-1"
}

variable "name_prefix" {
  description = "Prefix for every resource name."
  type        = string
  default     = "dashcam"
}

variable "vpc_cidr" {
  description = "CIDR for the platform VPC."
  type        = string
  default     = "10.40.0.0/16"
}

variable "az_count" {
  description = "Availability zones to span. Three is the minimum for a NATS JetStream quorum that survives losing one."
  type        = number
  default     = 3

  validation {
    condition     = var.az_count >= 3
    error_message = "az_count must be at least 3: JetStream needs three replicas to keep quorum through a single-AZ failure."
  }
}

variable "gateway_image" {
  description = "Container image for the JT/T 808 gateway."
  type        = string
}

variable "media_image" {
  description = "Container image for the JT/T 1078 media server."
  type        = string
}

variable "gateway_desired_count" {
  description = "Gateway tasks to start with."
  type        = number
  default     = 3
}

variable "gateway_max_count" {
  description = "Upper bound on gateway tasks."
  type        = number
  default     = 30
}

variable "connections_per_task" {
  description = <<-EOT
    Target device connections per gateway task, the scaling signal.

    CPU is the wrong metric for this workload: tens of thousands of mostly idle
    TCP sockets leave CPU near zero while file descriptors and per-connection
    memory are the real ceiling. Scaling on CPU would never scale out, then fall
    over on memory.
  EOT
  type        = number
  default     = 8000
}

variable "media_desired_count" {
  description = "Media tasks to start with."
  type        = number
  default     = 2
}

variable "media_max_count" {
  description = "Upper bound on media tasks."
  type        = number
  default     = 20
}

variable "db_instance_class" {
  description = "RDS instance class."
  type        = string
  default     = "db.m6g.large"
}

variable "db_allocated_storage" {
  description = "RDS storage in GiB."
  type        = number
  default     = 100
}

variable "alarm_email" {
  description = <<-EOT
    Address subscribed to platform alarms.

    Empty creates the topic without a subscription, which means a successful
    apply reports every alarm created and pages nobody. That is not silently
    accepted: modules/observability carries an `alarm_delivery` check that warns
    on every plan until either this is set or alarm_delivery_acknowledged
    records that notification was wired up some other way.

    Even when set, an email subscription must be CONFIRMED from the inbox before
    it delivers anything. The `alarm_delivery` output says so on every apply.
  EOT
  type        = string
  default     = ""
}

variable "alarm_delivery_acknowledged" {
  description = <<-EOT
    Records that alarm delivery was wired outside this stack — PagerDuty, a
    Chatbot channel, a rotation subscribed to alarm_topic_arn — and silences the
    `alarm_delivery` check.

    Changes no infrastructure. It exists so "nobody is paged" and "somebody is
    paged, just not by email" stop looking like the same clean apply.
  EOT
  type        = bool
  default     = false
}

# --- Ports -------------------------------------------------------------------
#
# Declared here and passed to BOTH modules/ingress and modules/compute. Each has
# its own matching default, which is precisely how the two would drift apart on
# a future edit — and the gateway target group health-checks the operator port,
# so a drift means the check probes a closed port, every target reports
# unhealthy, and the control plane has nowhere for the fleet to connect.

variable "gateway_port" {
  description = "TCP port devices connect to for JT/T 808. Effectively burned into device firmware alongside the address: changing it means recovering the fleet one SMS at a time."
  type        = number
  default     = 7808

  validation {
    condition     = var.gateway_port > 0 && var.gateway_port < 65536
    error_message = "gateway_port must be a valid TCP port."
  }
}

variable "gateway_operator_port" {
  description = <<-EOT
    Port the gateway serves its operator API and health endpoint on.

    No load balancer listener is created on this port, deliberately: both
    balancers are internet-facing because devices dial them from the carrier's
    APN, and this API can enumerate the fleet, toggle frame capture on live
    vehicles and disclose device authentication codes. It is reachable from
    inside the VPC only. modules/ingress uses it solely as the gateway target
    group's health check port. See modules/compute/README.md for how an operator
    actually reaches it.
  EOT
  type        = number
  default     = 7809

  validation {
    condition     = var.gateway_operator_port > 0 && var.gateway_operator_port < 65536
    error_message = "gateway_operator_port must be a valid TCP port."
  }
}

variable "gateway_health_check_path" {
  description = <<-EOT
    Path the gateway target group health-checks on gateway_operator_port.

    `/healthz` is LIVENESS ONLY: it returns 200 with the database down, the bus
    down and the archive failing. It is still strictly better than the TCP
    connect check it replaced, which passed on a listener that had accepted but
    never served — but a wedged gateway still looks healthy.

    Set this to `/readyz` the moment the gateway serves a readiness endpoint that
    reflects its dependencies. NOT before: a 404 fails the matcher and
    deregisters every task in the control plane.
  EOT
  type        = string
  default     = "/healthz"
}

# --- Database connection budget ----------------------------------------------

variable "gateway_db_pool_max_conns" {
  description = <<-EOT
    Maximum Postgres connections a single gateway task's pool will open.

    MUST TRACK store.Config.MaxConns IN jt-gateway/internal/store. Terraform
    cannot read a Go constant, so this is the coupling written down rather than
    assumed. It feeds the RDS connection alarm threshold and the
    `db_connection_ceiling` check: gateway_max_count x this is the largest number
    of connections the control plane can hold at full scale-out, and an alarm
    below that number pages for a successful scale-out instead of a fault.
  EOT
  type        = number
  default     = 16
}

variable "db_max_connections" {
  description = <<-EOT
    Connections the RDS instance will actually accept, for the
    `db_connection_ceiling` check in modules/observability.

    RDS derives this from the instance class as
    LEAST({DBInstanceClassMemory/9531392}, 5000), which Terraform cannot read.
    The default is the db.m6g.large figure (~845), rounded down. CHANGE IT
    ALONGSIDE db_instance_class: a smaller class lowers the real ceiling while
    this number stays put, and the first symptom is authentication failures
    during a reconnect storm — which is also when the fleet reconnects hardest.
  EOT
  type        = number
  default     = 800
}

variable "tags" {
  description = "Tags applied to every resource."
  type        = map(string)
  default = {
    Platform  = "dashcam-telematics"
    ManagedBy = "opentofu"
  }
}

variable "dr_region" {
  description = "Region database backups are copied to. Empty disables the copy; see modules/data."
  type        = string
  default     = ""
}

variable "allowed_device_cidrs" {
  description = <<-EOT
    Source ranges permitted to reach the device-facing ports.

    Default is open because a closed default would strand the fleet on the first
    apply. Narrow this to the private M2M APN's address range before any device
    ships: JT/T 808 has no transport security, its authentication code is a
    cleartext bearer token that cannot be rotated remotely, and the IMEI that
    identifies a device is public and trivially spoofable. The network is the
    only control there is.

    The same value goes to both the load balancer and the tasks. Client IP
    preservation means the task security group sees the device address rather
    than the balancer's, so the two must agree or traffic is dropped with
    nothing but an unhealthy target to show for it.
  EOT
  type        = list(string)
  default     = ["0.0.0.0/0"]

  validation {
    condition     = length(var.allowed_device_cidrs) > 0
    error_message = "allowed_device_cidrs must not be empty; an empty list would make the platform unreachable."
  }
}

variable "allowed_viewer_cidrs" {
  description = "Ranges outside the VPC allowed to pull media over HTTP. Empty means VPC-only; see modules/ingress."
  type        = list(string)
  default     = []
}

# --- Retention and fleet size ------------------------------------------------

variable "location_retention_days" {
  description = <<-EOT
    Days of raw position track kept in Postgres.

    Passed to BOTH modules/compute — where the gateway's `-retention-days` flag
    actually enforces it by dropping whole daily partitions — and modules/data,
    which uses it to compute how large a fleet the storage ceiling supports.
    Declared once here so the enforcement and the arithmetic cannot disagree.

    This is the number that makes the database's growth bounded at all. At the
    target fleet size the location table grows at roughly 274 GB/day; without
    retention no storage ceiling is sufficient. -1 means keep forever, and
    modules/data warns about it on every plan.
  EOT
  type        = number
  default     = 30
}

variable "target_device_count" {
  description = <<-EOT
    Fleet size this deployment is expected to reach.

    Used by modules/data's `storage_capacity` check to compare intent against
    the configured storage ceiling, and printed by the
    `location_storage_capacity` output. Default is the program's stated target
    rather than something small, so a default apply is told plainly that its
    400 GiB ceiling holds about 5,200 devices at 30-day retention. Lower it for
    a pilot; that is a real answer, not a workaround.
  EOT
  type        = number
  default     = 100000
}
