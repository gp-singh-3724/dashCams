package objstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// S3API is the slice of the S3 client this package uses.
//
// Depending on an interface rather than on *s3.Client is what keeps the promise
// that no test needs AWS credentials or a network: the encryption settings, the
// range header and the not-found mapping — the parts worth getting wrong — are
// all exercised against a fake that records what it was asked for.
type S3API interface {
	PutObject(ctx context.Context, in *s3.PutObjectInput, opts ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	GetObject(ctx context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

// S3Config configures an [S3Sink].
type S3Config struct {
	// Client performs the requests. Required; see [LoadS3Client].
	Client S3API
	// Bucket holds the segments. Required.
	Bucket string
	// KMSKeyID selects SSE-KMS with a customer-managed key. Empty falls back
	// to SSE-S3, which is weaker in exactly one way that matters here: it
	// leaves no per-object CloudTrail record of who decrypted a frame, and
	// these frames contain device credentials.
	KMSKeyID string
	// StorageClass overrides the bucket's default. Empty uses STANDARD.
	StorageClass string
}

// S3Sink writes segments to an S3 bucket.
type S3Sink struct {
	client       S3API
	bucket       string
	kmsKeyID     string
	storageClass types.StorageClass
}

// NewS3Sink returns a sink writing to cfg.Bucket.
func NewS3Sink(cfg S3Config) (*S3Sink, error) {
	if cfg.Client == nil {
		return nil, fmt.Errorf("%w: nil s3 client", ErrInvalidArgument)
	}
	if cfg.Bucket == "" {
		return nil, fmt.Errorf("%w: empty bucket", ErrInvalidArgument)
	}
	return &S3Sink{
		client:       cfg.Client,
		bucket:       cfg.Bucket,
		kmsKeyID:     cfg.KMSKeyID,
		storageClass: types.StorageClass(cfg.StorageClass),
	}, nil
}

// Put implements [Writer].
//
// Server-side encryption is set on every request rather than left to the
// bucket's default. The bucket the Terraform provisions does default to
// SSE-KMS, but a sink that relies on that stores device authentication codes in
// cleartext the first time somebody points it at a bucket created by hand — and
// a mis-provisioned bucket is invisible, because the write succeeds. Requesting
// encryption explicitly makes the failure loud instead: a bucket policy that
// denies unencrypted puts rejects nothing we send, and a bucket without a
// default still encrypts.
func (s *S3Sink) Put(ctx context.Context, key string, seg []byte) error {
	in := &s3.PutObjectInput{
		Bucket:        aws.String(s.bucket),
		Key:           aws.String(key),
		Body:          bytes.NewReader(seg),
		ContentLength: aws.Int64(int64(len(seg))),
		ContentType:   aws.String("application/octet-stream"),
		// CRC-32C matches the checksums already inside the segment, so S3
		// verifies the same value the reader will verify rather than a second
		// independent one that could agree while the payload is wrong.
		ChecksumAlgorithm:    types.ChecksumAlgorithmCrc32c,
		ServerSideEncryption: types.ServerSideEncryptionAes256,
	}
	if s.kmsKeyID != "" {
		in.ServerSideEncryption = types.ServerSideEncryptionAwsKms
		in.SSEKMSKeyId = aws.String(s.kmsKeyID)
	}
	if s.storageClass != "" {
		in.StorageClass = s.storageClass
	}

	if _, err := s.client.PutObject(ctx, in); err != nil {
		return fmt.Errorf("archive: put s3://%s/%s: %w", s.bucket, key, err)
	}
	return nil
}

// GetRange implements [Reader].
func (s *S3Sink) GetRange(ctx context.Context, key string, off, length int64) ([]byte, error) {
	if err := checkRange(off, length); err != nil {
		return nil, err
	}
	in := &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)}
	if off > 0 || length > 0 {
		in.Range = aws.String(rangeHeader(off, length))
	}

	out, err := s.client.GetObject(ctx, in)
	if err != nil {
		var missing *types.NoSuchKey
		if errors.As(err, &missing) {
			return nil, fmt.Errorf("%w: s3://%s/%s", ErrNotFound, s.bucket, key)
		}
		return nil, fmt.Errorf("archive: get s3://%s/%s: %w", s.bucket, key, err)
	}
	defer func() { _ = out.Body.Close() }()

	// Bounded by the requested range. An unbounded ReadAll here would let a
	// wrong key — a media object, say — pull a multi-gigabyte body into the
	// gateway's heap to satisfy a request for four hundred bytes.
	var body io.Reader = out.Body
	if length > 0 {
		body = io.LimitReader(out.Body, length)
	}
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, fmt.Errorf("archive: read s3://%s/%s: %w", s.bucket, key, err)
	}
	if length > 0 && int64(len(data)) != length {
		return nil, fmt.Errorf("%w: s3://%s/%s returned %d bytes for a %d-byte range",
			ErrBadRange, s.bucket, key, len(data), length)
	}
	return data, nil
}

// rangeHeader renders an HTTP byte range. A non-positive length is an open
// range, which is how [ReadSegment] fetches a whole object.
//
// off+length-1 is only meaningful once [checkRange] has ruled out the overflow,
// which every caller reaches this function through; the clamp here is what
// stops a future caller that forgets from emitting a header naming a negative
// last byte, which S3-compatible stores answer inconsistently.
func rangeHeader(off, length int64) string {
	if length <= 0 || length > math.MaxInt64-off {
		return "bytes=" + strconv.FormatInt(off, 10) + "-"
	}
	return "bytes=" + strconv.FormatInt(off, 10) + "-" + strconv.FormatInt(off+length-1, 10)
}

// LoadS3Client builds an S3 client from the ambient AWS configuration.
//
// Credentials come from the environment, the instance role or the shared
// config, in the SDK's usual order. The gateway deliberately has no flag for an
// access key: a long-lived key in a process argument list is exactly the thing
// the task role in deploy/aws exists to avoid.
func LoadS3Client(ctx context.Context, region string) (*s3.Client, error) {
	var opts []func(*awsconfig.LoadOptions) error
	if region != "" {
		opts = append(opts, awsconfig.WithRegion(region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("archive: load aws configuration: %w", err)
	}
	return s3.NewFromConfig(cfg), nil
}
