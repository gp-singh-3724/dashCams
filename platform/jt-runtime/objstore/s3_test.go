package objstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// fakeS3 is an in-memory stand-in for the S3 client.
//
// Every assertion about the sink — that encryption is always requested, that
// ranges are rendered correctly, that a missing key becomes [ErrNotFound] — is
// made against this, which is what makes "no test needs AWS credentials or a
// network" true rather than aspirational.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	puts    []*s3.PutObjectInput
	gets    []*s3.GetObjectInput
	putErr  error
	getErr  error
	// shortBy truncates the next response, standing in for a proxy that
	// honours a range request badly.
	shortBy int
}

func newFakeS3() *fakeS3 { return &fakeS3{objects: make(map[string][]byte)} }

func (f *fakeS3) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.puts = append(f.puts, in)
	if f.putErr != nil {
		return nil, f.putErr
	}
	body, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, fmt.Errorf("fake s3: read body: %w", err)
	}
	f.objects[aws.ToString(in.Key)] = body
	return &s3.PutObjectOutput{}, nil
}

func (f *fakeS3) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.gets = append(f.gets, in)
	if f.getErr != nil {
		return nil, f.getErr
	}
	data, ok := f.objects[aws.ToString(in.Key)]
	if !ok {
		return nil, &types.NoSuchKey{}
	}
	if in.Range != nil {
		var err error
		if data, err = sliceRange(data, *in.Range); err != nil {
			return nil, err
		}
	}
	if f.shortBy > 0 && len(data) > f.shortBy {
		data = data[:len(data)-f.shortBy]
	}
	return &s3.GetObjectOutput{
		Body:          io.NopCloser(bytes.NewReader(data)),
		ContentLength: aws.Int64(int64(len(data))),
	}, nil
}

// sliceRange applies an HTTP byte range the way S3 does.
func sliceRange(data []byte, header string) ([]byte, error) {
	spec, ok := strings.CutPrefix(header, "bytes=")
	if !ok {
		return nil, fmt.Errorf("fake s3: unsupported range %q", header)
	}
	first, last, _ := strings.Cut(spec, "-")
	off, err := strconv.Atoi(first)
	if err != nil || off > len(data) {
		return nil, fmt.Errorf("fake s3: bad range %q over %d bytes", header, len(data))
	}
	if last == "" {
		return data[off:], nil
	}
	end, err := strconv.Atoi(last)
	if err != nil {
		return nil, fmt.Errorf("fake s3: bad range %q", header)
	}
	return data[off:min(end+1, len(data))], nil
}

func TestNewS3SinkValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		cfg  S3Config
	}{
		{"no client", S3Config{Bucket: "b"}},
		{"no bucket", S3Config{Client: newFakeS3()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := NewS3Sink(tc.cfg); !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("NewS3Sink error = %v, want one wrapping %v", err, ErrInvalidArgument)
			}
		})
	}
}

// TestS3SinkAlwaysRequestsEncryption is the credential test. These segments
// carry 0x0102 authentication frames in cleartext, and a sink that relied on
// the bucket's default encryption would store them unencrypted the first time
// somebody pointed it at a hand-made bucket — silently, because the write
// succeeds either way.
func TestS3SinkAlwaysRequestsEncryption(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name         string
		cfg          S3Config
		wantSSE      types.ServerSideEncryption
		wantKey      string
		wantStorage  types.StorageClass
		wantChecksum types.ChecksumAlgorithm
	}{
		{
			name:         "no kms key falls back to sse-s3",
			cfg:          S3Config{Bucket: "capture"},
			wantSSE:      types.ServerSideEncryptionAes256,
			wantChecksum: types.ChecksumAlgorithmCrc32c,
		},
		{
			name:         "kms key selects sse-kms",
			cfg:          S3Config{Bucket: "capture", KMSKeyID: "arn:aws:kms:eu-west-1:1:key/abc"},
			wantSSE:      types.ServerSideEncryptionAwsKms,
			wantKey:      "arn:aws:kms:eu-west-1:1:key/abc",
			wantChecksum: types.ChecksumAlgorithmCrc32c,
		},
		{
			name:         "storage class is passed through",
			cfg:          S3Config{Bucket: "capture", StorageClass: string(types.StorageClassIntelligentTiering)},
			wantSSE:      types.ServerSideEncryptionAes256,
			wantStorage:  types.StorageClassIntelligentTiering,
			wantChecksum: types.ChecksumAlgorithmCrc32c,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeS3()
			tc.cfg.Client = fake
			sink, err := NewS3Sink(tc.cfg)
			if err != nil {
				t.Fatalf("NewS3Sink: %v", err)
			}

			seg := []byte("segment bytes")
			if err := sink.Put(t.Context(), "frames/a.jtseg", seg); err != nil {
				t.Fatalf("Put: %v", err)
			}
			if len(fake.puts) != 1 {
				t.Fatalf("issued %d PutObject calls, want 1", len(fake.puts))
			}

			in := fake.puts[0]
			if in.ServerSideEncryption != tc.wantSSE {
				t.Errorf("ServerSideEncryption = %q, want %q", in.ServerSideEncryption, tc.wantSSE)
			}
			if got := aws.ToString(in.SSEKMSKeyId); got != tc.wantKey {
				t.Errorf("SSEKMSKeyId = %q, want %q", got, tc.wantKey)
			}
			if in.StorageClass != tc.wantStorage {
				t.Errorf("StorageClass = %q, want %q", in.StorageClass, tc.wantStorage)
			}
			if in.ChecksumAlgorithm != tc.wantChecksum {
				t.Errorf("ChecksumAlgorithm = %q, want %q", in.ChecksumAlgorithm, tc.wantChecksum)
			}
			if got := aws.ToString(in.Bucket); got != "capture" {
				t.Errorf("Bucket = %q, want %q", got, "capture")
			}
			if got := aws.ToInt64(in.ContentLength); got != int64(len(seg)) {
				t.Errorf("ContentLength = %d, want %d", got, len(seg))
			}
		})
	}
}

func TestS3SinkErrors(t *testing.T) {
	t.Parallel()

	boom := errors.New("throttled")

	t.Run("put failure is wrapped", func(t *testing.T) {
		t.Parallel()

		fake := newFakeS3()
		fake.putErr = boom
		sink := mustS3Sink(t, S3Config{Client: fake, Bucket: "capture"})

		err := sink.Put(t.Context(), "a.jtseg", []byte("x"))
		if !errors.Is(err, boom) {
			t.Fatalf("Put error = %v, want one wrapping %v", err, boom)
		}
		if !strings.Contains(err.Error(), "s3://capture/a.jtseg") {
			t.Errorf("Put error %q does not name the object", err)
		}
	})

	t.Run("missing key becomes ErrNotFound", func(t *testing.T) {
		t.Parallel()

		sink := mustS3Sink(t, S3Config{Client: newFakeS3(), Bucket: "capture"})
		if _, err := sink.GetRange(t.Context(), "gone.jtseg", 0, 0); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetRange error = %v, want one wrapping %v", err, ErrNotFound)
		}
	})

	t.Run("other get failures are wrapped", func(t *testing.T) {
		t.Parallel()

		fake := newFakeS3()
		fake.getErr = boom
		sink := mustS3Sink(t, S3Config{Client: fake, Bucket: "capture"})

		if _, err := sink.GetRange(t.Context(), "a.jtseg", 0, 0); !errors.Is(err, boom) {
			t.Fatalf("GetRange error = %v, want one wrapping %v", err, boom)
		}
	})

	t.Run("negative offset", func(t *testing.T) {
		t.Parallel()

		sink := mustS3Sink(t, S3Config{Client: newFakeS3(), Bucket: "capture"})
		if _, err := sink.GetRange(t.Context(), "a.jtseg", -1, 4); !errors.Is(err, ErrBadRange) {
			t.Fatalf("GetRange error = %v, want one wrapping %v", err, ErrBadRange)
		}
	})

	t.Run("a short range response is refused", func(t *testing.T) {
		t.Parallel()

		fake := newFakeS3()
		fake.shortBy = 2
		sink := mustS3Sink(t, S3Config{Client: fake, Bucket: "capture"})
		if err := sink.Put(t.Context(), "a.jtseg", []byte("0123456789")); err != nil {
			t.Fatalf("Put: %v", err)
		}
		// Silently accepting a short body would hand a caller a truncated
		// frame that still parsed as far as it went.
		if _, err := sink.GetRange(t.Context(), "a.jtseg", 0, 8); !errors.Is(err, ErrBadRange) {
			t.Fatalf("GetRange error = %v, want one wrapping %v", err, ErrBadRange)
		}
	})
}

func TestRangeHeader(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		off, length int64
		want        string
	}{
		{0, 0, "bytes=0-"},
		{0, -1, "bytes=0-"},
		{32, 0, "bytes=32-"},
		{80, 42, "bytes=80-121"},
		{0, 1, "bytes=0-0"},
	} {
		if got := rangeHeader(tc.off, tc.length); got != tc.want {
			t.Errorf("rangeHeader(%d, %d) = %q, want %q", tc.off, tc.length, got, tc.want)
		}
	}
}

// TestS3SinkSendsNoRangeForAWholeObject checks that the common bulk read does
// not carry a pointless range header, which some S3-compatible stores handle
// differently from a plain GET.
func TestS3SinkSendsNoRangeForAWholeObject(t *testing.T) {
	t.Parallel()

	fake := newFakeS3()
	sink := mustS3Sink(t, S3Config{Client: fake, Bucket: "capture"})
	ctx := t.Context()

	if err := sink.Put(ctx, "a.jtseg", []byte("0123456789")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := sink.GetRange(ctx, "a.jtseg", 0, 0); err != nil {
		t.Fatalf("GetRange: %v", err)
	}
	if fake.gets[0].Range != nil {
		t.Errorf("whole-object read sent Range %q, want none", *fake.gets[0].Range)
	}

	if _, err := sink.GetRange(ctx, "a.jtseg", 2, 3); err != nil {
		t.Fatalf("ranged GetRange: %v", err)
	}
	if got := aws.ToString(fake.gets[1].Range); got != "bytes=2-4" {
		t.Errorf("Range = %q, want %q", got, "bytes=2-4")
	}
}

// TestLoadS3Client checks the constructor main uses. It is hermetic by
// construction: the credential and config sources are pointed at values and
// paths that resolve without a network, so the SDK never reaches IMDS.
func TestLoadS3Client(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	t.Setenv("AWS_CONFIG_FILE", missing)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", missing)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_REGION", "eu-west-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")

	for _, region := range []string{"", "us-east-1"} {
		client, err := LoadS3Client(t.Context(), region)
		if err != nil {
			t.Fatalf("LoadS3Client(%q): %v", region, err)
		}
		if client == nil {
			t.Fatalf("LoadS3Client(%q) returned no client", region)
		}
		sink, err := NewS3Sink(S3Config{Client: client, Bucket: "capture"})
		if err != nil {
			t.Fatalf("NewS3Sink over the loaded client: %v", err)
		}
		if sink == nil {
			t.Fatal("NewS3Sink returned no sink")
		}
	}
}

func mustS3Sink(t *testing.T, cfg S3Config) *S3Sink {
	t.Helper()

	s, err := NewS3Sink(cfg)
	if err != nil {
		t.Fatalf("NewS3Sink: %v", err)
	}
	return s
}
