package objstore

import (
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewDirSink(t *testing.T) {
	t.Parallel()

	if _, err := NewDirSink(""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("NewDirSink(\"\") error = %v, want one wrapping %v", err, ErrInvalidArgument)
	}

	root := filepath.Join(t.TempDir(), "nested", "archive")
	s, err := NewDirSink(root)
	if err != nil {
		t.Fatalf("NewDirSink: %v", err)
	}
	if s.Root() != root {
		t.Errorf("Root() = %q, want %q", s.Root(), root)
	}
	if _, err := os.Stat(root); err != nil {
		t.Errorf("the sink did not create its root: %v", err)
	}

	// A path that exists as a file cannot become a directory.
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	if _, err := NewDirSink(file); err == nil {
		t.Error("NewDirSink accepted a path that is a regular file")
	}
}

// TestDirSinkRoundTrip covers whole and partial reads, including the open range
// [ReadSegment] uses.
func TestDirSinkRoundTrip(t *testing.T) {
	t.Parallel()

	s := mustDirSink(t, t.TempDir())
	ctx := t.Context()

	const key = "frames/2026/08/19/10/gw-1-aabbccdd-000001.jtseg"
	want := []byte("0123456789abcdef")
	if err := s.Put(ctx, key, want); err != nil {
		t.Fatalf("Put: %v", err)
	}

	for _, tc := range []struct {
		name   string
		off    int64
		length int64
		want   string
	}{
		{"whole object", 0, 0, "0123456789abcdef"},
		{"open range from an offset", 10, 0, "abcdef"},
		{"exact range", 4, 4, "4567"},
		{"range past the end is clamped", 12, 99, "cdef"},
		{"empty at the end", 16, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := s.GetRange(ctx, key, tc.off, tc.length)
			if err != nil {
				t.Fatalf("GetRange: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("GetRange(%d, %d) = %q, want %q", tc.off, tc.length, got, tc.want)
			}
		})
	}

	// The write is atomic: no temporary file survives it.
	entries, readErr := os.ReadDir(filepath.Dir(filepath.Join(s.Root(), filepath.FromSlash(key))))
	if readErr != nil {
		t.Fatalf("read segment directory: %v", readErr)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("Put left the temporary file %q behind", e.Name())
		}
	}
}

// TestDirSinkOverwriteIsAtomic checks that a second Put replaces the segment
// wholesale rather than leaving a mixture of two.
func TestDirSinkOverwriteIsAtomic(t *testing.T) {
	t.Parallel()

	s := mustDirSink(t, t.TempDir())
	ctx := t.Context()

	if err := s.Put(ctx, "a/b.jtseg", bytes.Repeat([]byte{1}, 64)); err != nil {
		t.Fatalf("first Put: %v", err)
	}
	if err := s.Put(ctx, "a/b.jtseg", []byte{2, 2}); err != nil {
		t.Fatalf("second Put: %v", err)
	}
	got, err := s.GetRange(ctx, "a/b.jtseg", 0, 0)
	if err != nil {
		t.Fatalf("GetRange: %v", err)
	}
	if !bytes.Equal(got, []byte{2, 2}) {
		t.Errorf("segment = % x, want 02 02", got)
	}
}

// TestDirSinkRejectsEscapingKeys is a security test, not a hygiene one. A
// segment key reaches this sink from a database row by way of the API, so
// "read any file on the host as an archived frame" is a real shape if the key
// is not constrained.
func TestDirSinkRejectsEscapingKeys(t *testing.T) {
	t.Parallel()

	s := mustDirSink(t, t.TempDir())
	ctx := t.Context()

	for _, tc := range []struct {
		name string
		key  string
	}{
		{"empty", ""},
		{"absolute", "/etc/passwd"},
		{"parent traversal", "frames/../../etc/passwd"},
		{"bare parent", ".."},
		{"current directory element", "frames/./x.jtseg"},
		{"backslash", `frames\x.jtseg`},
		{"nul byte", "frames/x\x00.jtseg"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if err := s.Put(ctx, tc.key, []byte("x")); !errors.Is(err, ErrBadKey) {
				t.Errorf("Put(%q) error = %v, want one wrapping %v", tc.key, err, ErrBadKey)
			}
			if _, err := s.GetRange(ctx, tc.key, 0, 0); !errors.Is(err, ErrBadKey) {
				t.Errorf("GetRange(%q) error = %v, want one wrapping %v", tc.key, err, ErrBadKey)
			}
		})
	}
}

func TestDirSinkReadErrors(t *testing.T) {
	t.Parallel()

	s := mustDirSink(t, t.TempDir())
	ctx := t.Context()
	if err := s.Put(ctx, "a.jtseg", []byte("0123")); err != nil {
		t.Fatalf("Put: %v", err)
	}

	for _, tc := range []struct {
		name string
		key  string
		off  int64
		want error
	}{
		{"missing segment", "gone.jtseg", 0, ErrNotFound},
		{"negative offset", "a.jtseg", -1, ErrBadRange},
		{"offset past the end", "a.jtseg", 99, ErrBadRange},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := s.GetRange(ctx, tc.key, tc.off, 1); !errors.Is(err, tc.want) {
				t.Errorf("GetRange error = %v, want one wrapping %v", err, tc.want)
			}
		})
	}
}

// TestDirSinkHonoursContextCancellation checks that a shutdown already past its
// deadline does not start more filesystem work.
func TestDirSinkHonoursContextCancellation(t *testing.T) {
	t.Parallel()

	s := mustDirSink(t, t.TempDir())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if err := s.Put(ctx, "a.jtseg", []byte("x")); !errors.Is(err, context.Canceled) {
		t.Errorf("Put error = %v, want one wrapping %v", err, context.Canceled)
	}
	if _, err := s.GetRange(ctx, "a.jtseg", 0, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("GetRange error = %v, want one wrapping %v", err, context.Canceled)
	}
}

// TestDirSinkPermissions checks the tight modes. The archive holds device
// authentication codes in cleartext, so on a bring-up rig it is a credential
// store sitting in somebody's home directory.
func TestDirSinkPermissions(t *testing.T) {
	t.Parallel()

	s := mustDirSink(t, filepath.Join(t.TempDir(), "archive"))
	if err := s.Put(t.Context(), "frames/a.jtseg", []byte("x")); err != nil {
		t.Fatalf("Put: %v", err)
	}

	for _, tc := range []struct {
		path string
		want os.FileMode
	}{
		{s.Root(), dirMode},
		{filepath.Join(s.Root(), "frames"), dirMode},
		{filepath.Join(s.Root(), "frames", "a.jtseg"), fileMode},
	} {
		info, err := os.Stat(tc.path)
		if err != nil {
			t.Fatalf("stat %q: %v", tc.path, err)
		}
		if got := info.Mode().Perm(); got != tc.want {
			t.Errorf("%q mode = %v, want %v", tc.path, got, tc.want)
		}
	}
}

// mustDirSink builds a filesystem sink, failing the test rather than the
// caller.
func mustDirSink(t *testing.T, dir string) *DirSink {
	t.Helper()

	s, err := NewDirSink(dir)
	if err != nil {
		t.Fatalf("NewDirSink(%q): %v", dir, err)
	}
	return s
}

// TestGetRangeRejectsOverflowingLength pins the int64 overflow both sinks used
// to walk into.
//
// off+length wraps negative for a large length, and the wrapped value passes
// every "is this range longer than the object" comparison. On [DirSink] that
// skipped the clamp and reached make([]byte, length), which panics; on
// [S3Sink] it rendered a Range header naming a negative last byte. Neither is a
// caller bug that a review would catch: the offset and length come out of a
// stored [canonical.RawRef], which is attacker-influenced exactly as far as the
// keys DirSink.resolve already defends against.
//
// Both sinks are asserted together because they share [checkRange] and must not
// be allowed to drift apart on which ranges are legal.
func TestGetRangeRejectsOverflowingLength(t *testing.T) {
	t.Parallel()

	dir := mustDirSink(t, t.TempDir())
	fake := newFakeS3()
	s3sink := mustS3Sink(t, S3Config{Client: fake, Bucket: "capture"})
	ctx := t.Context()

	for _, sink := range []Sink{dir, s3sink} {
		if err := sink.Put(ctx, "a.jtseg", []byte("0123")); err != nil {
			t.Fatalf("%T Put: %v", sink, err)
		}
	}

	for _, tc := range []struct {
		name        string
		off, length int64
	}{
		{"maximum length from a non-zero offset", 1, math.MaxInt64},
		{"maximum length from the maximum offset", math.MaxInt64, math.MaxInt64},
		{"one byte past the representable end", 4, math.MaxInt64 - 3},
	} {
		for _, sink := range []Sink{dir, s3sink} {
			if _, err := sink.GetRange(ctx, "a.jtseg", tc.off, tc.length); !errors.Is(err, ErrBadRange) {
				t.Errorf("%T GetRange(%s) error = %v, want one wrapping %v",
					sink, tc.name, err, ErrBadRange)
			}
		}
	}

	// The largest range that does not overflow is still clamped rather than
	// rejected, so the fix did not turn a merely-too-long read into an error.
	got, err := dir.GetRange(ctx, "a.jtseg", 1, math.MaxInt64-1)
	if err != nil {
		t.Fatalf("GetRange at the overflow boundary: %v", err)
	}
	if string(got) != "123" {
		t.Errorf("GetRange at the overflow boundary = %q, want %q", got, "123")
	}
}

// TestDirSinkPutSyncsTheParentDirectory checks the half of the durability story
// that the file's own fsync does not cover.
//
// POSIX does not make a rename durable until the containing directory is
// synced, so without this the bytes survive a power loss and the name does not:
// the segment is silently lost while every event referencing it insists it is
// there. An fsync has no effect any process can observe from outside, so the
// call itself is what gets asserted.
func TestDirSinkPutSyncsTheParentDirectory(t *testing.T) {
	// Not parallel: it swaps a package-level seam.
	s := mustDirSink(t, t.TempDir())

	realSync := syncDir
	var synced []string
	syncDir = func(dir string) error {
		synced = append(synced, dir)
		return realSync(dir)
	}
	t.Cleanup(func() { syncDir = realSync })

	if err := s.Put(t.Context(), "frames/a.jtseg", []byte("x")); err != nil {
		t.Fatalf("Put: %v", err)
	}

	want := filepath.Join(s.Root(), "frames")
	if len(synced) != 1 || synced[0] != want {
		t.Fatalf("Put synced %v, want exactly [%q] — the directory holding the rename", synced, want)
	}

	// A directory that cannot be synced is a failed write, not a silent one.
	syncDir = func(string) error { return errors.New("boom") }
	if err := s.Put(t.Context(), "frames/b.jtseg", []byte("x")); err == nil {
		t.Error("Put reported success when the directory sync failed")
	}
}
