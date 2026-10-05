// ---------------------------------------------------------------------------
// Identity and placement
// ---------------------------------------------------------------------------

variable "name_prefix" {
  description = "Prefix for every resource name created by this module."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,20}$", var.name_prefix))
    error_message = "name_prefix must be 2-21 lowercase alphanumeric or hyphen characters; it is concatenated into target group, log group and IAM role names."
  }
}

variable "vpc_id" {
  description = "VPC the tasks run in. Read for its CIDR, which is the only source permitted to reach the device and operator ports."
  type        = string
}

variable "allowed_device_cidrs" {
  description = <<-EOT
    Source ranges permitted to reach the two device-facing ports: JT/T 808 on
    gateway_port and JT/T 1078 ingest on media_ingest_port.

    These are the DEVICES' own addresses, not the load balancer's. The ingress
    module sets preserve_client_ip = true on both device target groups, because
    the audit requirement is to prove devices only ever contact endpoints inside
    the private APN — which is unprovable if every connection appears to
    originate from the load balancer. The consequence is that this security group
    sees the device's source address, so a rule admitting the VPC CIDR or
    referencing the NLB's security group would drop every device connection and
    the only symptom would be targets reporting unhealthy.

    Default open, because a closed default strands the whole fleet on first apply
    with no remote way back in. Narrow it to the private M2M APN's range before
    anything ships; the root wires the same value into modules/ingress.
  EOT
  type        = list(string)
  default     = ["0.0.0.0/0"]

  validation {
    condition     = length(var.allowed_device_cidrs) > 0
    error_message = "allowed_device_cidrs must contain at least one CIDR; an empty list produces a service no device can reach."
  }

  validation {
    condition     = alltrue([for c in var.allowed_device_cidrs : can(cidrnetmask(c))])
    error_message = "Every entry in allowed_device_cidrs must be an IPv4 CIDR, e.g. 10.128.0.0/12."
  }
}

variable "private_subnet_ids" {
  description = "Private subnets for the Fargate ENIs. Must have a NAT gateway or the ECR/Secrets Manager/CloudWatch/S3 interface endpoints, or task startup cannot pull an image or read the DB secret."
  type        = list(string)

  validation {
    condition     = length(var.private_subnet_ids) >= 2
    error_message = "private_subnet_ids needs at least two subnets: a single-subnet service loses every device session in the fleet when that AZ fails."
  }
}

variable "cluster_id" {
  description = "ARN of the ECS cluster, created by the root module."
  type        = string
}

variable "cluster_name" {
  description = "Name of the ECS cluster. Application Auto Scaling addresses a service as service/<cluster_name>/<service_name>, so the name is needed as well as the ARN."
  type        = string
}

// ---------------------------------------------------------------------------
// Images
// ---------------------------------------------------------------------------

variable "gateway_image" {
  description = "Fully qualified container image for the JT/T 808 control plane. Pin by digest in production: a device fleet reconnecting onto an unexpected build is not recoverable by rolling a tag back."
  type        = string
}

variable "media_image" {
  description = "Fully qualified container image for the JT/T 1078 media plane."
  type        = string
}

variable "cpu_architecture" {
  description = "Fargate CPU architecture. ARM64 (Graviton) is materially cheaper for this workload, which is memory- and socket-bound rather than instruction-bound, but the images must be built for it."
  type        = string
  default     = "X86_64"

  validation {
    condition     = contains(["X86_64", "ARM64"], var.cpu_architecture)
    error_message = "cpu_architecture must be X86_64 or ARM64."
  }
}

// ---------------------------------------------------------------------------
// Load balancer wiring
// ---------------------------------------------------------------------------

variable "gateway_target_group_arn" {
  description = "NLB target group for the device control plane. Also the source of the ActiveFlowCount metric the gateway scales on, so it must be attached to a listener before this module applies."
  type        = string
}

variable "media_ingest_target_group_arn" {
  description = "NLB target group devices dial for media, named back to them in the 0x9101 request."
  type        = string
}

variable "media_http_target_group_arn" {
  description = "Target group for HTTP-FLV / fMP4 delivery to viewers. Also the source of the egress-bandwidth scaling signal for the media plane."
  type        = string
}

variable "gateway_port" {
  description = "TCP port devices connect to for JT/T 808. Device firmware commonly caches a dotted quad and a port, so changing this later means recovering the fleet one SMS at a time."
  type        = number
  default     = 7808

  validation {
    condition     = var.gateway_port > 0 && var.gateway_port < 65536
    error_message = "gateway_port must be a valid TCP port."
  }
}

variable "gateway_operator_port" {
  description = "Operator API port. Serves GET /healthz and the console's read APIs. It has no authentication of its own, so it is reachable from inside the VPC only and must never be placed behind an internet-facing listener."
  type        = number
  default     = 7809

  validation {
    condition     = var.gateway_operator_port > 0 && var.gateway_operator_port < 65536
    error_message = "gateway_operator_port must be a valid TCP port."
  }
}

variable "media_ingest_port" {
  description = "TCP port devices dial for JT/T 1078 media."
  type        = number
  default     = 1078

  validation {
    condition     = var.media_ingest_port > 0 && var.media_ingest_port < 65536
    error_message = "media_ingest_port must be a valid TCP port."
  }
}

variable "media_http_port" {
  description = "Port serving HTTP-FLV and fMP4 to viewers. Note the binary's own default is :8090; this module passes -http explicitly so the two never drift."
  type        = number
  default     = 8080

  validation {
    condition     = var.media_http_port > 0 && var.media_http_port < 65536
    error_message = "media_http_port must be a valid TCP port."
  }
}

// ---------------------------------------------------------------------------
// Backing services
// ---------------------------------------------------------------------------

variable "db_secret_arn" {
  description = "Secrets Manager ARN of the JSON document holding the Postgres connection. Its `dsn` key is the single source of truth for the connection string; ECS delivers it to the task as an environment variable and it is never rendered into the task definition or a command line."
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:secretsmanager:", var.db_secret_arn))
    error_message = "db_secret_arn must be a Secrets Manager ARN. A raw password here would be written to the task definition in plaintext."
  }
}

variable "db_secret_dsn_key" {
  description = "JSON key inside the secret holding the complete DSN, sslmode included. Empty means the secret value is the DSN itself rather than a JSON document."
  type        = string
  default     = "dsn"
}

variable "db_secret_kms_key_arn" {
  description = "CMK the secret is encrypted with. The secret is not on the AWS-managed key, so the execution role needs kms:Decrypt on this. Empty falls back to a `*` grant narrowed by a kms:ViaService condition on Secrets Manager, which is weaker; supply the ARN in production."
  type        = string
  default     = ""

  validation {
    condition     = var.db_secret_kms_key_arn == "" || can(regex("^arn:aws[a-z-]*:kms:", var.db_secret_kms_key_arn))
    error_message = "db_secret_kms_key_arn must be a KMS key ARN or empty."
  }
}

variable "gateway_dsn_flag_supported" {
  description = <<-EOT
    Whether the gateway binary understands `-dsn-env`.

    Leave false until the flag ships. The gateway is a Go `flag` program: an
    unrecognised flag is a parse error and an immediate exit, so passing it early
    turns the whole control plane into a crash loop. The DSN secret is injected as
    GATEWAY_DSN either way, so flipping this to true is the only change needed
    once the binary can read it.

    While false the gateway runs with no persistence, which for this platform means
    device authentication codes live only in memory and a restart strands the fleet.
    See the README.
  EOT
  type        = bool
  default     = false
}

variable "db_endpoint" {
  description = "Postgres hostname (writer endpoint), for readability in logs and for operator tooling. Deliberately NOT a component of the connection string: the secret's `dsn` key is."
  type        = string
}

variable "db_port" {
  description = "Postgres port."
  type        = number
  default     = 5432

  validation {
    condition     = var.db_port > 0 && var.db_port < 65536
    error_message = "db_port must be a valid TCP port."
  }
}

variable "db_name" {
  description = "Postgres database name, for readability and operator tooling. Not a component of the connection string."
  type        = string
}

variable "nats_endpoint" {
  description = "NATS URL, e.g. nats://nats.internal:4222. Carries canonical events out and node-addressed commands back in; empty degrades the gateway to an in-process bus, which silently disables all remote command delivery."
  type        = string
}

variable "media_bucket_name" {
  description = "Bucket for recorded clips and archived frames written by the media plane."
  type        = string
}

variable "capture_bucket_name" {
  description = "Bucket for gateway frame captures backing the console's packet inspector. Holds raw device traffic, including 0x0102 frames that carry an authentication code, so it is deliberately a separate bucket with a separate grant."
  type        = string
}

// ---------------------------------------------------------------------------
// Sizing
// ---------------------------------------------------------------------------

variable "gateway_cpu" {
  description = "Fargate CPU units per gateway task. Headroom for reconnect storms and GC, not for steady state: 100k idle devices generate roughly 2 MB/s in total."
  type        = number
  default     = 1024

  validation {
    condition     = contains([256, 512, 1024, 2048, 4096, 8192, 16384], var.gateway_cpu)
    error_message = "gateway_cpu must be a valid Fargate CPU value."
  }
}

variable "gateway_memory" {
  description = "Fargate memory (MiB) per gateway task. This is the real ceiling: per-connection read buffers plus goroutine stacks run to roughly 20-25 KiB per device, so 8000 connections is ~200 MiB live and Go wants about double that before the GC stops fighting."
  type        = number
  default     = 4096

  validation {
    condition     = var.gateway_memory >= 2048
    error_message = "gateway_memory must be at least 2048 MiB; below that a task holding thousands of sockets is one reconnect storm away from an OOM kill, which severs every session on the node at once."
  }
}

variable "media_cpu" {
  description = "Fargate CPU units per media task. The media plane reassembles JT/T 1078 packets and muxes to FLV/fMP4, so it is genuinely CPU-bound."
  type        = number
  default     = 2048

  validation {
    condition     = contains([256, 512, 1024, 2048, 4096, 8192, 16384], var.media_cpu)
    error_message = "media_cpu must be a valid Fargate CPU value."
  }
}

variable "media_memory" {
  description = "Fargate memory (MiB) per media task. Sized by per-viewer frame queues and in-flight fMP4 segments rather than by connection count."
  type        = number
  default     = 4096

  validation {
    condition     = var.media_memory >= 1024
    error_message = "media_memory must be at least 1024 MiB."
  }
}

// ---------------------------------------------------------------------------
// Scaling
// ---------------------------------------------------------------------------

variable "gateway_desired_count" {
  description = "Gateway tasks to start with, and the autoscaling floor. Also the blast radius of a single task loss: 1/N of the fleet reconnects when one dies."
  type        = number
  default     = 3
}

variable "gateway_max_count" {
  description = "Upper bound on gateway tasks."
  type        = number
  default     = 30

  validation {
    condition     = var.gateway_max_count >= 1
    error_message = "gateway_max_count must be at least 1."
  }
}

variable "media_desired_count" {
  description = "Media tasks to start with, and the autoscaling floor."
  type        = number
  default     = 2
}

variable "media_max_count" {
  description = "Upper bound on media tasks."
  type        = number
  default     = 20

  validation {
    condition     = var.media_max_count >= 1
    error_message = "media_max_count must be at least 1."
  }
}

variable "connections_per_task" {
  description = <<-EOT
    Target device connections per gateway task: the scaling signal for the
    control plane.

    CPU is the wrong metric here. Tens of thousands of mostly idle TCP sockets
    leave CPU near zero while file descriptors and per-connection memory are the
    real ceiling, so a CPU policy would never scale out and the service would
    then fall over on memory instead.
  EOT
  type        = number
  default     = 8000

  validation {
    condition     = var.connections_per_task > 0 && var.connections_per_task <= 60000
    error_message = "connections_per_task must be between 1 and 60000. Above that a single task is close to the per-process descriptor ceiling with no room for the transient doubling a reconnect storm causes."
  }
}

variable "gateway_scale_out_cooldown" {
  description = "Seconds after a gateway scale-out before another is considered. Short: adding capacity costs nothing but money and disturbs no live session."
  type        = number
  default     = 60
}

variable "gateway_scale_in_cooldown" {
  description = <<-EOT
    Seconds after a gateway scale-in before another is considered.

    Deliberately long. Removing a task severs every device socket it holds and
    those devices reconnect immediately, so an aggressive scale-in converts a
    lull into a reconnect storm — the worst possible response to falling load.
    Scale-in is a cost optimisation with an availability cost, and is paced
    accordingly.
  EOT
  type        = number
  default     = 900

  validation {
    condition     = var.gateway_scale_in_cooldown >= var.gateway_scale_out_cooldown
    error_message = "gateway_scale_in_cooldown must be at least gateway_scale_out_cooldown: shedding gateway tasks faster than they are added makes the service oscillate, and every oscillation is a reconnect storm across the fleet."
  }
}

variable "media_scale_out_cooldown" {
  description = "Seconds after a media scale-out before another is considered."
  type        = number
  default     = 60
}

variable "media_scale_in_cooldown" {
  description = "Seconds after a media scale-in before another is considered. Shorter than the gateway's: a dropped viewer reloads the player, it does not trigger a fleet-wide reconnect."
  type        = number
  default     = 300
}

variable "media_cpu_target" {
  description = "Target average CPU utilisation for the media plane. Unlike the gateway this is a correct signal: muxing burns CPU in proportion to concurrent streams."
  type        = number
  default     = 60

  validation {
    condition     = var.media_cpu_target > 0 && var.media_cpu_target <= 90
    error_message = "media_cpu_target must be between 1 and 90; leaving less than 10% headroom means the mux falls behind before the scale-out lands."
  }
}

variable "media_mbps_per_task" {
  description = "Target viewer egress in Mbit/s per media task, the second media signal. At 0.5-4 Mbit/s per stream a task saturates its share of the ENI long before CPU tops out, so bandwidth needs its own policy."
  type        = number
  default     = 400

  validation {
    condition     = var.media_mbps_per_task > 0
    error_message = "media_mbps_per_task must be positive."
  }
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

variable "gateway_stop_timeout" {
  description = <<-EOT
    Seconds ECS waits between SIGTERM and SIGKILL for a gateway task.

    The gateway's own shutdown budget is 20s, but the task is not free to exit
    until the load balancer has finished deregistering it, and that draining is
    what actually takes the time. Set below the target group's deregistration
    delay and ECS kills tasks that are still holding live device sockets.
    120 is Fargate's hard maximum.
  EOT
  type        = number
  default     = 120

  validation {
    condition     = var.gateway_stop_timeout >= 30 && var.gateway_stop_timeout <= 120
    error_message = "gateway_stop_timeout must be between 30 and 120 seconds (120 is Fargate's ceiling; below 30 the gateway's own 20s drain cannot complete)."
  }
}

variable "media_stop_timeout" {
  description = "Seconds ECS waits between SIGTERM and SIGKILL for a media task. The binary's -shutdown-grace is 10s; the remainder is viewer drain."
  type        = number
  default     = 60

  validation {
    condition     = var.media_stop_timeout >= 15 && var.media_stop_timeout <= 120
    error_message = "media_stop_timeout must be between 15 and 120 seconds."
  }
}

variable "gateway_container_health_check_command" {
  description = <<-EOT
    Optional ECS container health check for the gateway, as a raw command list.

    Empty by default, and that is not an oversight: the runtime image is
    gcr.io/distroless/static-debian12:nonroot, which contains no shell and no
    HTTP client, so any health check command would fail to exec and ECS would
    kill every task in a loop. Health is therefore determined by the target
    group check described in the README.

    Rebuild the runtime stage from :debug-nonroot (busybox) and this becomes
    correct and safe:
      ["CMD", "/busybox/wget", "-q", "-O-", "http://127.0.0.1:7809/healthz"]

    Never point a check at the device port: it speaks a binary framed protocol
    and an HTTP probe against it is an unparseable frame, which the gateway
    records as a finding on every interval.
  EOT
  type        = list(string)
  default     = []
}

variable "media_container_health_check_command" {
  description = "Optional ECS container health check for the media plane. Empty for the same distroless reason as the gateway; /healthz is served on the HTTP delivery port."
  type        = list(string)
  default     = []
}

// ---------------------------------------------------------------------------
// Observability
// ---------------------------------------------------------------------------

variable "log_retention_days" {
  description = "CloudWatch Logs retention for both services. Protocol findings are the evidence trail for what the vendor never documented, so retaining less than a device's reporting cycle loses the argument."
  type        = number
  default     = 30

  validation {
    condition     = contains([0, 1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
    error_message = "log_retention_days must be one of the values CloudWatch Logs accepts (0 means never expire)."
  }
}

variable "tags" {
  description = "Tags merged into every resource this module creates."
  type        = map(string)
  default     = {}
}

variable "api_token_secret_arn" {
  description = <<-EOT
    Secrets Manager ARN holding the operator API bearer token. Empty leaves the
    API unauthenticated.

    Injected as GATEWAY_API_TOKEN and read with -api-token-env rather than
    passed as a flag, for the same reason as the DSN: a flag value lands in the
    process argument list and in this task definition.
  EOT
  type        = string
  default     = ""

  validation {
    condition     = var.api_token_secret_arn == "" || can(regex("^arn:aws[a-z-]*:secretsmanager:", var.api_token_secret_arn))
    error_message = "api_token_secret_arn must be a Secrets Manager ARN."
  }
}

variable "media_advertise_host" {
  description = <<-EOT
    Host a device is told to dial for media, named in the gateway's 0x9101
    live-video command. Empty advertises no ingest address.

    This must be the media load balancer's address, never a task's: a device
    that caches a task address is pointed at something that disappears on the
    next deployment.
  EOT
  type        = string
  default     = ""
}

variable "media_advertise_url" {
  description = "Public origin viewers fetch streams from, e.g. https://media.example.net. Empty advertises none."
  type        = string
  default     = ""
}

variable "media_kms_key_arn" {
  description = "KMS key encrypting recorded segments. Empty uses SSE-S3."
  type        = string
  default     = ""

  validation {
    condition     = var.media_kms_key_arn == "" || can(regex("^arn:aws[a-z-]*:kms:", var.media_kms_key_arn))
    error_message = "media_kms_key_arn must be a KMS key ARN."
  }
}

variable "capture_kms_key_arn" {
  description = <<-EOT
    KMS key encrypting the capture bucket, so the gateway task role's
    kms:Decrypt / kms:GenerateDataKey grant can be pinned to it.

    Empty falls back to `Resource: "*"` narrowed by a `kms:ViaService` condition
    on S3, which still prevents direct use of any key but lets this role decrypt
    every S3 key in the account — including the media plane's. The capture bucket
    holds raw device frames, and 0x0102 register responses in it carry
    authentication codes, so that fallback undoes the reason the two task roles
    are separate. modules/storage already exports the ARN; supply it.
  EOT
  type        = string
  default     = ""

  validation {
    condition     = var.capture_kms_key_arn == "" || can(regex("^arn:aws[a-z-]*:kms:", var.capture_kms_key_arn))
    error_message = "capture_kms_key_arn must be a KMS key ARN or empty."
  }
}

variable "location_retention_days" {
  description = <<-EOT
    Days of raw position track the gateway keeps, passed as `-retention-days`.
    Zero omits the flag and takes the binary's default (30).

    This is what actually bounds the database's growth: the maintenance job
    drops whole daily partitions past this age. modules/data uses the same
    number to compute how large a fleet the storage ceiling supports — at
    2.61 MiB per device-day, a device costs `2.61 x this` MiB of steady-state
    storage — so the two must agree or that capacity figure describes a
    retention nobody is applying. The root passes one value to both.

    -1 means keep forever, which makes the volume unbounded. modules/data warns
    about it on every plan.
  EOT
  type        = number
  default     = 0

  validation {
    condition     = var.location_retention_days >= -1
    error_message = "location_retention_days must be -1 (keep forever), 0 (use the binary's default), or a positive number of days."
  }
}

variable "maintenance_interval" {
  description = <<-EOT
    How often the gateway's maintenance job runs, passed as
    `-maintenance-interval` (a Go duration, e.g. \"1h\"). Empty omits the flag and
    takes the binary's default.

    The job creates upcoming daily partitions and drops expired ones. Running it
    less often than daily means a partition can be missing when ingest needs it,
    which fails writes rather than degrading them.
  EOT
  type        = string
  default     = ""

  validation {
    condition     = var.maintenance_interval == "" || can(regex("^[0-9]+(ns|us|ms|s|m|h)$", var.maintenance_interval))
    error_message = "maintenance_interval must be empty or a Go duration such as 30m or 1h."
  }
}
