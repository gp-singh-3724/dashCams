variable "name_prefix" {
  description = "Prefix for every resource name created by this module."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}$", var.name_prefix))
    error_message = "name_prefix must be lowercase alphanumeric with hyphens, 2-21 characters, starting with a letter. Load balancer names are capped at 32 characters and this module appends up to 6."
  }
}

variable "vpc_id" {
  description = "VPC the target groups are registered in."
  type        = string
}

variable "public_subnet_ids" {
  description = <<-EOT
    Public subnet IDs, one per AZ, in a stable order.

    One Elastic IP is allocated per entry, and those IPs are handed to whoever
    provisions devices. Reordering or shrinking this list churns the addresses
    devices are configured with, so it must come straight from the network
    module's output and not be reordered.
  EOT
  type        = list(string)

  validation {
    condition     = length(var.public_subnet_ids) >= 2
    error_message = "public_subnet_ids must contain at least two subnets: a single-AZ load balancer has no failure domain to fail over into."
  }
}

variable "gateway_port" {
  description = "TCP port the JT/T 808 control plane listens on. Burned into device configuration alongside the address; changing it means recovering the fleet one SMS at a time."
  type        = number
  default     = 7808

  validation {
    condition     = var.gateway_port > 0 && var.gateway_port <= 65535
    error_message = "gateway_port must be a valid TCP port."
  }
}

variable "gateway_operator_port" {
  description = <<-EOT
    Port the gateway serves its operator API and health endpoint on.

    Nothing is listened for here — no listener and no target group is created on
    this port. It exists in this module solely as the gateway target group's
    health check port: the check has to probe an HTTP surface, and the device
    port has none.

    MUST equal modules/compute's gateway_operator_port. The root passes one value
    to both; if they ever diverge the health check probes a closed port, every
    target goes unhealthy, and the fleet has nowhere to connect.
  EOT
  type        = number
  default     = 7809

  validation {
    condition     = var.gateway_operator_port > 0 && var.gateway_operator_port <= 65535
    error_message = "gateway_operator_port must be a valid TCP port."
  }
}

variable "gateway_health_check_path" {
  description = <<-EOT
    Path the gateway target group health-checks on gateway_operator_port.

    `/healthz` is LIVENESS ONLY. It returns 200 unconditionally — with the
    database down, the bus down and the archive failing — so it proves the HTTP
    goroutine is scheduled and nothing else. That is still strictly better than
    the TCP connect check this replaced, which passed on a listener that had
    accepted but never served.

    Change this to `/readyz` the moment the gateway grows a readiness endpoint
    that reflects its dependencies; that is the only remaining step before a
    wedged gateway is actually removed from the load balancer.

    Now /readyz, which the gateway serves: it returns 503 when the database is
    unreachable or the archive is failing, so a node that cannot record what
    devices tell it stops being handed new ones — while the connections it
    already holds keep being served, because 503 removes a target without
    killing the process.

    /healthz remains liveness only and must stay that way. A probe that
    restarts the process because the database blinked turns a recoverable
    outage into a fleet-wide reconnect storm.
  EOT
  type        = string
  default     = "/readyz"

  validation {
    condition     = startswith(var.gateway_health_check_path, "/")
    error_message = "gateway_health_check_path must be an absolute path beginning with /."
  }
}

variable "media_ingest_port" {
  description = "TCP port the JT/T 1078 media plane accepts device uploads on. Named to the device inside the 0x9101 command, so it is chosen here and reported to the gateway, never guessed by firmware."
  type        = number
  default     = 1078

  validation {
    condition     = var.media_ingest_port > 0 && var.media_ingest_port <= 65535
    error_message = "media_ingest_port must be a valid TCP port."
  }
}

variable "media_http_port" {
  description = "TCP port the media plane serves HTTP-FLV / fMP4 pulls on, for the console rather than for devices."
  type        = number
  default     = 8080

  validation {
    condition     = var.media_http_port > 0 && var.media_http_port <= 65535
    error_message = "media_http_port must be a valid TCP port."
  }
}

variable "media_http_health_path" {
  description = "Path the media HTTP target group health-checks. This is the only listener in the module with an HTTP surface to check."
  type        = string
  default     = "/healthz"

  validation {
    condition     = startswith(var.media_http_health_path, "/")
    error_message = "media_http_health_path must be an absolute path beginning with /."
  }
}

variable "gateway_deregistration_delay" {
  description = <<-EOT
    Seconds a draining gateway target keeps serving established connections.

    A JT/T 808 device holds one TCP socket open for days and only reconnects on
    loss. Severing it forces the whole fleet on that task to reconnect and
    re-authenticate at once, which is a thundering herd against the credential
    store during what should be a routine deploy. Long drain plus
    connection_termination = false turns a deploy into attrition instead.

    This does NOT eat into the task's stopTimeout. ECS deregisters the target
    and waits for draining to finish BEFORE it sends SIGTERM, so the two budgets
    are sequential rather than shared, and a long drain cannot cause a task to be
    killed while it still holds live sockets. What it does cost is deploy time:
    every batch waits out this delay. That trade is deliberate — a slow rollout
    is recoverable, a fleet-wide reconnect storm against the credential store is
    the failure this whole configuration exists to avoid. Confirm the interaction
    on the first real deploy rather than taking it on trust.
  EOT
  type        = number
  default     = 900

  validation {
    condition     = var.gateway_deregistration_delay >= 600 && var.gateway_deregistration_delay <= 3600
    error_message = "gateway_deregistration_delay must be between 600 and 3600 seconds. Below 600 a deploy severs live device sessions; 3600 is the AWS maximum."
  }
}

variable "media_deregistration_delay" {
  description = "Seconds a draining media target keeps serving. Shorter than the gateway's: a stream is a transient session a viewer can restart, not a fleet-wide reconnect."
  type        = number
  default     = 300

  validation {
    condition     = var.media_deregistration_delay >= 0 && var.media_deregistration_delay <= 3600
    error_message = "media_deregistration_delay must be between 0 and 3600 seconds."
  }
}

variable "allowed_ingress_cidrs" {
  description = <<-EOT
    Source CIDRs permitted to reach the device-facing listeners.

    Neither protocol has transport security: the authentication code is an
    unrotatable bearer token replayed in the clear, and a device asserts its own
    identity with a public, spoofable IMEI. The private APN is what actually
    secures this path, so this should be narrowed to the APN's device range as
    soon as the carrier supplies it. The default is open because a closed
    default silently strands the fleet.
  EOT
  type        = list(string)
  default     = ["0.0.0.0/0"]

  validation {
    condition     = length(var.allowed_ingress_cidrs) > 0 && alltrue([for c in var.allowed_ingress_cidrs : can(cidrhost(c, 0))])
    error_message = "allowed_ingress_cidrs must be a non-empty list of valid IPv4 CIDR blocks."
  }
}

variable "enable_deletion_protection" {
  description = "Deletion protection on both load balancers. Left on by default: the gateway's addresses are burned into shipped firmware, and a destroy that releases them is unrecoverable without physically revisiting vehicles."
  type        = bool
  default     = true
}

variable "tags" {
  description = "Tags merged into every resource this module creates."
  type        = map(string)
  default     = {}
}

variable "access_logs_bucket" {
  description = <<-EOT
    Bucket receiving load balancer access logs. Empty disables delivery.

    Must be SSE-S3 encrypted: Network Load Balancer log delivery does not
    support KMS, and against a KMS-encrypted bucket it fails silently — logs
    simply never appear, which is the worst way for an audit trail to break.
  EOT
  type        = string
  default     = ""
}

variable "vpc_cidr" {
  description = "The VPC's CIDR, used to admit in-VPC viewers to the media HTTP port."
  type        = string
}

variable "allowed_viewer_cidrs" {
  description = <<-EOT
    Source ranges outside the VPC permitted to pull media over HTTP. Empty
    means VPC-only.

    The media server has no authentication of its own: anything that reaches
    this port can enumerate every streaming vehicle and watch any of them. So
    the default is closed, and widening it is a deliberate act. For anything
    genuinely public, put an authenticating proxy in front rather than listing
    ranges here.
  EOT
  type        = list(string)
  default     = []

  validation {
    condition     = !contains(var.allowed_viewer_cidrs, "0.0.0.0/0")
    error_message = "allowed_viewer_cidrs must not be 0.0.0.0/0: the media plane is unauthenticated, so that publishes live camera feeds to the internet. Front it with an authenticating proxy instead."
  }
}
