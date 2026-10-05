# modules/storage — the two object stores.
#
#   media    uploaded video and clips pulled off devices (JT/T 1078 plane)
#   capture  raw frame captures, the packet-capture audit corpus
#
# The capture bucket is why the log pipeline stays cheap. Raw frames are bytes
# off the wire at fleet volume; keeping them out of CloudWatch and referencing
# them by object key instead is the difference between a storage bill and a
# log-ingest bill. See README.md.

terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  # Bucket names are globally unique across all of AWS, so they are qualified
  # by account and region rather than by a random suffix: the name stays
  # reproducible, and a bucket in a second region for the same platform does
  # not collide.
  suffix = "${data.aws_caller_identity.current.account_id}-${data.aws_region.current.name}"

  media_bucket   = "${var.name_prefix}-media-${local.suffix}"
  capture_bucket = "${var.name_prefix}-capture-${local.suffix}"

  buckets = {
    media = {
      name    = local.media_bucket
      purpose = "Device video and clips"
    }
    capture = {
      name    = local.capture_bucket
      purpose = "Raw frame captures, protocol audit corpus"
    }
  }

  tags = merge(var.tags, { Module = "storage" })
}

# --------------------------------------------------------------------------
# Encryption
#
# One customer-managed key for both buckets. SSE-KMS rather than SSE-S3
# because media from a cabin-facing camera is personal data under the DPDP Act:
# a key policy and CloudTrail data events on kms:Decrypt are what make "who
# read this footage" answerable, which bucket-level SSE-S3 cannot express.
#
# Bucket keys are enabled on both buckets, which collapses per-object KMS calls
# to roughly one per bucket per five minutes. Without that, KMS request charges
# on a high-object-count capture bucket exceed its storage cost.
# --------------------------------------------------------------------------

resource "aws_kms_key" "objects" {
  description             = "${var.name_prefix} object storage: media and capture buckets"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  tags = merge(local.tags, { Name = "${var.name_prefix}-objects" })

  lifecycle {
    # Scheduling this key for deletion makes every object in both buckets
    # permanently unreadable while still being billed for. Incident footage is
    # evidence; this is not a resource to lose to a stray destroy.
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "objects" {
  name          = "alias/${var.name_prefix}-objects"
  target_key_id = aws_kms_key.objects.key_id
}

# --------------------------------------------------------------------------
# Buckets
#
# The two differ only in lifecycle policy, so everything else is one for_each.
# force_destroy is left at its default of false: a bucket holding objects then
# refuses to be destroyed, which is the behaviour worth having on an evidence
# store and makes a separate prevent_destroy unnecessary.
# --------------------------------------------------------------------------

resource "aws_s3_bucket" "this" {
  for_each = local.buckets

  bucket = each.value.name

  # Object Lock, on the capture bucket only, and OFF by default. See
  # var.capture_object_lock_days and the README for the recommendation.
  #
  # This flag can only be set at bucket CREATION. Turning it on later replaces
  # the bucket, which force_destroy = false correctly refuses to do while it
  # holds objects — so this is a decision made once, on day one, or not at all.
  object_lock_enabled = each.key == "capture" ? var.capture_object_lock_days > 0 : null

  tags = merge(local.tags, {
    Name    = each.value.name
    Purpose = each.value.purpose
  })
}

# --------------------------------------------------------------------------
# Object Lock on the capture bucket
#
# THE PROBLEM IT SOLVES. The gateway task role holds s3:PutObject on this
# bucket, and a segment key is derived from the capture id. A bug that reused a
# key would overwrite the raw frames a finding was raised from — including the
# 0x0102 register responses that carry a device's cleartext authentication code,
# which is the single most sensitive artefact the platform stores. Versioning
# already makes an overwrite recoverable, but noncurrent_version_expiration is 7
# days, so the recovery window is a week and nothing announces the overwrite.
#
# THE RECOMMENDATION. Enable it, in GOVERNANCE mode, at a retention shorter than
# capture_expiration_days, IF this bucket is going to be cited as evidence — in a
# vendor dispute, an insurance claim, or a regulator's question about what a
# device actually sent. Governance rather than Compliance: Compliance mode cannot
# be shortened or lifted by anyone including the account root, for the full
# retention, and that is a genuinely dangerous property to hold over personal
# data. Governance can be overridden with s3:BypassGovernanceRetention, which no
# role in this stack has, so it stops the application bug this exists to stop
# while leaving a documented human path.
#
# WHY IT IS NOT THE DEFAULT, stated plainly:
#
#   1. It is irreversible. object_lock_enabled cannot be turned off, and the
#      bucket cannot be replaced while it holds locked objects.
#   2. Cabin-facing frames are personal data under the DPDP Act. A locked object
#      cannot be deleted to satisfy an erasure request until its retention
#      expires — a compliance obligation traded against a compliance obligation,
#      and not one this module can decide on anyone's behalf.
#   3. Lifecycle expiration stops being able to reclaim storage on schedule, so
#      the bill becomes retention-shaped rather than lifecycle-shaped.
#
# The retention is validated against capture_expiration_days below, because a
# lock longer than the expiry produces a lifecycle rule that silently fails
# forever on every object.
# --------------------------------------------------------------------------

resource "aws_s3_bucket_object_lock_configuration" "capture" {
  count = var.capture_object_lock_days > 0 ? 1 : 0

  bucket = aws_s3_bucket.this["capture"].id

  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.capture_object_lock_days
    }
  }

  # Object Lock requires versioning, and the versioning resource must exist
  # first or the API rejects the configuration.
  depends_on = [aws_s3_bucket_versioning.this]
}

resource "aws_s3_bucket_public_access_block" "this" {
  for_each = aws_s3_bucket.this

  bucket = each.value.id

  # All four, unconditionally. Nothing here is ever served to the public: the
  # console fetches clips through presigned URLs with a short expiry.
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "this" {
  for_each = aws_s3_bucket.this

  bucket = each.value.id

  # ACLs disabled outright. Object ownership is the bucket owner's, so access
  # is decided by policy and IAM alone, and a per-object ACL cannot quietly
  # widen it.
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  for_each = aws_s3_bucket.this

  bucket = each.value.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.objects.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "this" {
  for_each = aws_s3_bucket.this

  bucket = each.value.id

  # Versioning turns an overwrite or a delete into something recoverable. It is
  # also what makes the noncurrent-version expiry rules below meaningful:
  # without expiry, versioning on a media bucket is an unbounded bill.
  versioning_configuration {
    status = "Enabled"
  }
}

# Refuse anything that is not TLS. S3 is a public endpoint; a presigned URL for
# cabin footage fetched over plaintext HTTP is the URL and the footage exposed.
data "aws_iam_policy_document" "tls_only" {
  for_each = aws_s3_bucket.this

  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    actions = ["s3:*"]
    resources = [
      each.value.arn,
      "${each.value.arn}/*",
    ]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "tls_only" {
  for_each = aws_s3_bucket.this

  bucket = each.value.id
  policy = data.aws_iam_policy_document.tls_only[each.key].json

  # A bucket policy cannot be attached while public access is still being
  # blocked in the same apply without ordering; make it explicit.
  depends_on = [aws_s3_bucket_public_access_block.this]
}

# --------------------------------------------------------------------------
# Lifecycle
#
# Two different retention arguments, so two different policies. The numbers are
# defaults with reasoning, exposed as variables so a legal or commercial answer
# can change them without touching this file.
# --------------------------------------------------------------------------

resource "aws_s3_bucket_lifecycle_configuration" "media" {
  bucket = aws_s3_bucket.this["media"].id

  rule {
    id     = "media-retention"
    status = "Enabled"

    filter {}

    # Clips are pulled and reviewed within days of the alarm that prompted
    # them. After that they are evidence held against a claim, not working
    # data, so they are read at most a handful of times.
    transition {
      days          = var.media_ia_transition_days
      storage_class = "STANDARD_IA"
    }

    transition {
      days          = var.media_archive_transition_days
      storage_class = "GLACIER_IR"
    }

    # Instant Retrieval rather than Flexible: an insurer or a court asking for
    # footage wants it now, and a 12-hour restore on a two-year-old clip is the
    # kind of detail that turns into a compliance failure.
    expiration {
      days = var.media_expiration_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    abort_incomplete_multipart_upload {
      # Clip uploads from a vehicle on a mobile link fail part-way routinely.
      # Orphaned parts are invisible in the console and billed forever.
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "capture" {
  bucket = aws_s3_bucket.this["capture"].id

  rule {
    id     = "capture-retention"
    status = "Enabled"

    filter {}

    # A capture is read hard for a few days — while a finding is being turned
    # into a profile change — and then effectively never again.
    transition {
      days          = var.capture_ia_transition_days
      storage_class = "STANDARD_IA"
    }

    transition {
      days          = var.capture_archive_transition_days
      storage_class = "GLACIER_IR"
    }

    # Captures expire, and that is intentional. A capture is only evidence for
    # the profile version that decoded it; once the vendor question it
    # documents is answered, the durable artefact is the fixture committed to
    # testdata/, not the raw corpus.
    expiration {
      days = var.capture_expiration_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 7
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 3
    }
  }
}

# --- Load balancer access logs -----------------------------------------------
#
# A separate bucket rather than another entry in the set above, because Network
# Load Balancer access logs support only S3-managed encryption (SSE-S3). Pointing
# them at a KMS-encrypted bucket does not fail loudly — delivery simply never
# happens — so the encryption difference is the reason this bucket exists apart.
#
# These logs are the connection-level companion to VPC flow logs: together they
# are what turns "devices only ever contact endpoints inside the private APN"
# from an assertion into something an audit can check.

resource "aws_s3_bucket" "logs" {
  bucket        = "${var.name_prefix}-lb-logs-${data.aws_caller_identity.current.account_id}-${data.aws_region.current.name}"
  force_destroy = false
  tags          = var.tags
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket = aws_s3_bucket.logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    apply_server_side_encryption_by_default {
      # SSE-S3, not KMS. See the comment above: NLB log delivery silently stops
      # against a KMS-encrypted bucket.
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    id     = "expire-access-logs"
    status = "Enabled"

    filter {}

    transition {
      days          = 30
      storage_class = "STANDARD_IA"
    }

    expiration {
      days = var.access_log_retention_days
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

data "aws_iam_policy_document" "logs" {
  # Elastic Load Balancing delivers through the log delivery service rather than
  # from a regional account, which is the modern form for Network Load Balancers.
  statement {
    sid    = "AWSLogDeliveryWrite"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }

    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.logs.arn}/*"]

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }

  statement {
    sid    = "AWSLogDeliveryAclCheck"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }

    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.logs.arn]
  }

  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    actions   = ["s3:*"]
    resources = [aws_s3_bucket.logs.arn, "${aws_s3_bucket.logs.arn}/*"]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = data.aws_iam_policy_document.logs.json

  depends_on = [aws_s3_bucket_public_access_block.logs]
}
