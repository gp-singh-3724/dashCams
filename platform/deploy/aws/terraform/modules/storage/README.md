# modules/storage — object storage

Two buckets, and the reason they are two.

| Bucket | Holds | Written by |
|---|---|---|
| `<prefix>-media-<account>-<region>` | Uploaded video and clips pulled off devices | media plane / clip upload |
| `<prefix>-capture-<account>-<region>` | Raw frame captures, the packet-capture audit corpus | gateway / `jtdump` tooling |

They are separate because their retention arguments are different and
irreconcilable — media is evidence held for years, captures are diagnostic
bytes worth six months — and because a single bucket with prefix-scoped
lifecycle rules makes that difference invisible to anyone reading a policy
later.

Bucket names are qualified with the account id and region (from
`aws_caller_identity` / `aws_region`, never hardcoded) because S3 names are
globally unique across all of AWS.

## Why raw frames live here and not in the log pipeline

The gateway never drops unexplained traffic: an unknown message id, an unmapped
alarm bit, an undocumented TLV, a bad checksum all become *findings* and the
bytes that produced them are preserved. That corpus is the engineering artefact
that turns "the vendor never documented this" into a profile change and a test
fixture — and it is genuinely large, because it is bytes off the wire at fleet
volume.

Putting those bytes into CloudWatch Logs would be the single most expensive
line on the bill. Log ingest is charged per GB at roughly two orders of
magnitude above S3 storage, and it is charged *again* on every query that scans
it. So the design is:

- the raw frames go to this bucket as objects, and
- the log line and the `protocol_finding` row reference them **by object key**.

That is why a finding carries a key rather than a hexdump, and why nobody
should "helpfully" start logging frame contents to make debugging easier. The
key is the pointer; the object is the payload.

## Security posture

Identical on both buckets:

- **All four public access blocks on.** Nothing here is ever served publicly —
  the console fetches clips through short-expiry presigned URLs.
- **`BucketOwnerEnforced` ownership.** ACLs are disabled outright, so access is
  decided by IAM and bucket policy alone and a per-object ACL cannot quietly
  widen it.
- **SSE-KMS with a customer-managed key**, `bucket_key_enabled = true`.
  SSE-KMS rather than SSE-S3 because cabin-facing footage is personal data
  under the DPDP Act, and a key policy plus CloudTrail data events on
  `kms:Decrypt` are what make "who read this footage" answerable. Bucket keys
  collapse per-object KMS calls to roughly one per bucket per five minutes;
  without them, KMS request charges on the high-object-count capture bucket
  would exceed its storage cost.
- **Versioning enabled**, with noncurrent-version expiry so it does not become
  an unbounded bill.
- **A bucket policy denying `aws:SecureTransport = false`.** S3 is a public
  endpoint; a presigned URL for cabin footage fetched over plaintext HTTP
  exposes both the URL and the footage.

The KMS key carries `prevent_destroy`: scheduling it for deletion makes every
object in both buckets permanently unreadable while still billing for them.

`force_destroy` is left at `false`, so a bucket holding objects refuses to be
destroyed. That is the behaviour worth having on an evidence store, and it is
why the buckets themselves do not also need `prevent_destroy` — note that this
means `tofu destroy` on a used environment will fail until the objects are
removed deliberately.

## Lifecycle, and why these numbers

Every number is a variable, because two of them are ultimately legal answers
rather than engineering ones.

### Media — 30d → IA, 180d → Glacier IR, expire at 730d

A clip is pulled and reviewed within days of the alarm that produced it. After
that it is evidence held against a possible claim, read at most a handful of
times — the access pattern IA exists for. IA's 30-day minimum billable duration
is why the first transition is not earlier: moving at day 7 is still billed as
30 days.

Glacier **Instant Retrieval**, not Flexible: an insurer or a court asking for
footage wants it now, and a 12-hour restore on a two-year-old clip is the kind
of detail that becomes a compliance failure.

Two years for expiry is where two forces meet. Motor-accident and insurance
disputes in India run well past a year, so deleting at twelve months means
footage missing from the claim it was captured for. Against that, the DPDP
Act's storage limitation principle says personal data must not be kept beyond
the purpose it was collected for, and cabin-facing video is squarely personal
data. 730 days is the longer of the operational windows and short enough to
defend as a policy. **The real answer is the fleet operator's counsel's**, which
is exactly why it is `media_expiration_days` and not a literal.

There is deliberately **no Object Lock**. A legal hold on incident footage is a
real requirement, but Object Lock cannot be turned off once a bucket has it and
compliance-mode objects cannot be deleted by anyone, including the root
account, until they expire. That is a policy decision with a signature on it,
not a default.

### Captures — 30d → IA, 90d → Glacier IR, expire at 180d

Captures are the largest and least durable-value objects the platform writes:
mostly frames that decode cleanly and prove nothing. Their worth is
concentrated in the days after a finding, when one is turned into a device
profile change and a committed test fixture. **Once that fixture exists in
`testdata/`, it is the durable artefact and the raw corpus is pure cost.**

90 days to archive is one quarter — long enough for a vendor round trip on an
open protocol question, of which there are currently nine. 180 days to expiry
leaves room for a slow vendor while bounding the bill.

Both rules also abort incomplete multipart uploads (7 days for media, 3 for
captures). Clip uploads from a vehicle on a mobile link fail part-way as a
matter of routine; orphaned parts are invisible in the console and billed
forever.

## Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `name_prefix` | string | — | Prefix for bucket names; lowercase DNS-safe. |
| `tags` | map(string) | `{}` | Merged into every resource. |
| `media_ia_transition_days` | number | `30` | Media → STANDARD_IA. Minimum 30. |
| `media_archive_transition_days` | number | `180` | Media → GLACIER_IR. |
| `media_expiration_days` | number | `730` | Media deletion. |
| `capture_ia_transition_days` | number | `30` | Captures → STANDARD_IA. Minimum 30. |
| `capture_archive_transition_days` | number | `90` | Captures → GLACIER_IR. |
| `capture_expiration_days` | number | `180` | Capture deletion. |

Each transition/expiry pair is validated to be strictly increasing; S3 rejects
overlapping transitions, and it does so at apply time rather than plan time.

## Outputs

| Name | Description |
|---|---|
| `media_bucket_name` | Media bucket name. |
| `media_bucket_arn` | Media bucket ARN. Object-level actions need it with a `/*` suffix too. |
| `capture_bucket_name` | Capture bucket name. |
| `capture_bucket_arn` | Capture bucket ARN. |
| `kms_key_arn` | CMK encrypting both buckets. |

A consumer role needs more than the bucket ARNs: objects are SSE-KMS, so
reading needs `kms:Decrypt` and writing needs `kms:GenerateDataKey` on
`kms_key_arn`. A policy with S3 permissions alone produces `AccessDenied` on
`PutObject`, which is a confusing way to find out.

## Object Lock on the capture bucket: off by default, and a real recommendation

`capture_object_lock_days` defaults to `0`, which disables S3 Object Lock
entirely. This section is the decision, not a shrug.

**The exposure.** The gateway task role holds `s3:PutObject` on the capture
bucket, and a segment key is derived from the capture id. A bug that reused a key
would overwrite the raw frames a finding was raised from — including the `0x0102`
register responses that carry a device's cleartext authentication code, which is
the most sensitive artefact this platform stores. Versioning is on, so an
overwrite is recoverable, but `noncurrent_version_expiration` is 7 days: the
recovery window is a week, and nothing announces that the overwrite happened.

**The recommendation.** Enable it, in **GOVERNANCE** mode, at a retention
comfortably below `capture_expiration_days`, **if this corpus will ever be cited
as evidence** — in a vendor dispute about what firmware actually sent, an
insurance claim, or a regulator's question. Governance rather than Compliance:
Compliance mode cannot be shortened or lifted by anyone, including the account
root, for the full retention period, and that is a genuinely dangerous property
to hold over personal data. Governance can be overridden with
`s3:BypassGovernanceRetention`, which no role in this stack has — so it stops the
application bug it exists to stop while leaving a documented human path.

**Why it is not the default.** Three reasons, all of which have to be somebody's
decision rather than this module's:

1. **It is irreversible.** `object_lock_enabled` can only be set when the bucket
   is created and can never be turned off. Changing this from `0` later forces
   bucket replacement, which `force_destroy = false` will correctly refuse while
   the bucket holds objects. So it is a day-one decision or no decision.
2. **DPDP Act erasure.** Cabin-facing frames are personal data. A locked object
   cannot be deleted to satisfy an erasure request until its retention expires —
   one compliance obligation traded against another.
3. **Cost shape.** Lifecycle expiration stops being able to reclaim storage on
   schedule, so the bill becomes retention-shaped rather than lifecycle-shaped.

`capture_object_lock_days` is validated to be strictly less than
`capture_expiration_days`. A retention at or beyond the expiry produces a
lifecycle rule that fails on every object forever — S3 cannot delete a locked
object — and it fails silently, so storage is simply never reclaimed.
