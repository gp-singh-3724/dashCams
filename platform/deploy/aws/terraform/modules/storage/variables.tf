variable "name_prefix" {
  description = "Prefix for bucket names. Bucket names are DNS labels and are globally unique, so this must be lowercase; the account id and region are appended to make the full name unique."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,20}$", var.name_prefix))
    error_message = "name_prefix must be 2-21 chars of lowercase letters, digits and hyphens: S3 bucket names are DNS labels and reject anything else."
  }
}

variable "tags" {
  description = "Tags merged into every resource this module creates."
  type        = map(string)
  default     = {}
}

# --------------------------------------------------------------------------
# Retention. Defaults carry an argument, not a guess — see README.md. They are
# variables because two of them are ultimately legal answers, not engineering
# ones, and those answers should arrive as a tfvars change.
# --------------------------------------------------------------------------

variable "media_ia_transition_days" {
  description = "Days before uploaded media moves to STANDARD_IA. 30: a clip is reviewed within days of the alarm that produced it, and IA has a 30-day minimum billable duration anyway, so moving earlier saves nothing."
  type        = number
  default     = 30

  validation {
    condition     = var.media_ia_transition_days >= 30
    error_message = "STANDARD_IA has a 30-day minimum billable duration; transitioning earlier is billed as 30 days and costs more than it saves."
  }
}

variable "media_archive_transition_days" {
  description = "Days before uploaded media moves to GLACIER_IR. 180: past the point where a clip is still operational data, but still instantly retrievable for a claim."
  type        = number
  default     = 180

  validation {
    condition     = var.media_archive_transition_days > var.media_ia_transition_days
    error_message = "media_archive_transition_days must be greater than media_ia_transition_days; S3 applies transitions in order and rejects an overlapping pair."
  }
}

variable "media_expiration_days" {
  description = <<-EOT
    Days before uploaded media is deleted. 730 (two years).

    Two forces meet here. Motor-accident and insurance disputes in India run
    well past a year, so footage deleted at twelve months is footage missing
    from the claim it was captured for. Against that, the DPDP Act's storage
    limitation says personal data — and cabin-facing video is exactly that —
    must not be kept beyond the purpose it was collected for. Two years is the
    longer of the operational windows and short enough to be defensible as a
    retention policy. It is a variable because the real answer is the fleet
    operator's counsel's, not an engineer's.
  EOT
  type        = number
  default     = 730

  validation {
    condition     = var.media_expiration_days > var.media_archive_transition_days
    error_message = "media_expiration_days must be greater than media_archive_transition_days."
  }
}

variable "capture_ia_transition_days" {
  description = "Days before a raw capture moves to STANDARD_IA. 30, the IA minimum: a capture is read hard while a protocol finding is being investigated and essentially never afterwards."
  type        = number
  default     = 30

  validation {
    condition     = var.capture_ia_transition_days >= 30
    error_message = "STANDARD_IA has a 30-day minimum billable duration; transitioning earlier costs more than it saves."
  }
}

variable "capture_archive_transition_days" {
  description = "Days before a raw capture moves to GLACIER_IR. 90: one quarter is long enough for a vendor round-trip on an open protocol question."
  type        = number
  default     = 90

  validation {
    condition     = var.capture_archive_transition_days > var.capture_ia_transition_days
    error_message = "capture_archive_transition_days must be greater than capture_ia_transition_days."
  }
}

variable "capture_expiration_days" {
  description = <<-EOT
    Days before a raw capture is deleted. 180.

    Captures are the largest and least durable-value objects the platform
    writes: bytes off the wire, at fleet volume, most of which decode cleanly
    and prove nothing. Their worth is concentrated in the days after a protocol
    finding, when one is turned into a device-profile change and a committed
    test fixture. Once that fixture exists in testdata/ it is the durable
    artefact and the raw corpus is a cost. Six months leaves room for a slow
    vendor and still bounds the bill.
  EOT
  type        = number
  default     = 180

  validation {
    condition     = var.capture_expiration_days > var.capture_archive_transition_days
    error_message = "capture_expiration_days must be greater than capture_archive_transition_days."
  }
}

variable "access_log_retention_days" {
  description = <<-EOT
    How long load balancer access logs are kept.

    These are the connection-level evidence behind the private-APN claim, so the
    period should cover at least one audit cycle. They are also small relative to
    media and captures, which is why the retention is longer than the capture
    bucket's despite serving a similar purpose.
  EOT
  type        = number
  default     = 365

  validation {
    condition     = var.access_log_retention_days >= 30
    error_message = "access_log_retention_days must be at least 30; a shorter window cannot evidence anything an audit would ask about."
  }
}

variable "capture_object_lock_days" {
  description = <<-EOT
    Days of S3 Object Lock GOVERNANCE retention on the capture bucket. 0 (the
    default) disables Object Lock entirely.

    Non-zero makes captured frames immutable for this many days: nothing can
    overwrite or delete them, including the gateway task role, which holds
    s3:PutObject and would otherwise be able to overwrite the evidence a finding
    was raised from — 0x0102 register responses carrying cleartext device
    authentication codes among it.

    THIS IS IRREVERSIBLE AND MUST BE DECIDED ON DAY ONE. `object_lock_enabled`
    can only be set when the bucket is created, and cannot be turned off
    afterwards; changing this from 0 later forces bucket replacement, which
    force_destroy = false will refuse while objects remain.

    Recommended: enable it, at a value comfortably below capture_expiration_days,
    if this corpus will ever be cited as evidence in a vendor dispute or a
    regulator's question. Leave it at 0 if the frames are working data and the
    DPDP erasure obligation matters more than immutability — a locked object
    cannot be deleted to satisfy an erasure request until retention expires.

    GOVERNANCE, never COMPLIANCE: governance can be overridden with
    s3:BypassGovernanceRetention (which no role in this stack holds), so there is
    a documented human path. Compliance mode cannot be lifted by anyone, ever,
    including the account root.
  EOT
  type        = number
  default     = 0

  validation {
    condition     = var.capture_object_lock_days >= 0
    error_message = "capture_object_lock_days must be zero (disabled) or a positive number of days."
  }

  validation {
    condition     = var.capture_object_lock_days < var.capture_expiration_days
    error_message = "capture_object_lock_days must be shorter than capture_expiration_days. A retention at or beyond the expiry produces a lifecycle rule that fails on every object forever: S3 cannot delete a locked object, so storage is never reclaimed and the failure is silent."
  }
}
