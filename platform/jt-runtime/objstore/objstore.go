package objstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Writer stores whole segments.
//
// A segment is written once and never appended to, which is what lets the same
// interface sit over a filesystem and over an object store: S3 has no append,
// and a design that needed one would not survive the move from the bring-up rig
// to production.
type Writer interface {
	// Put stores seg under key. It must be atomic from a reader's point of
	// view: a reader either sees the whole segment or does not see the key.
	Put(ctx context.Context, key string, seg []byte) error
}

// Reader fetches byte ranges of stored segments.
//
// Ranged reads rather than whole-object reads are the point of segmenting: the
// console resolves one [canonical.RawRef] out of a multi-megabyte segment and
// must not pay for the rest of it.
type Reader interface {
	// GetRange returns length bytes of key beginning at off. A length of zero
	// or less means "to the end of the segment". It returns an error wrapping
	// [ErrNotFound] when key does not exist.
	GetRange(ctx context.Context, key string, off, length int64) ([]byte, error)
}

// Sink is archive storage: segments in, byte ranges out.
type Sink interface {
	Writer
	Reader
}

// Compile-time proof both implementations satisfy the interface.
// Sentinel errors. Callers distinguish these with errors.Is rather than by
// inspecting messages, so that a caller can tell "this object does not exist"
// from "you asked for a range that cannot be served" — the first is routine
// during a replay, the second is a bug in whatever produced the reference.
var (
	// ErrInvalidArgument reports a sink constructed with unusable configuration.
	ErrInvalidArgument = errors.New("objstore: invalid argument")
	// ErrNotFound reports a key that does not exist.
	ErrNotFound = errors.New("objstore: object not found")
	// ErrBadRange reports an offset or length the object cannot satisfy.
	ErrBadRange = errors.New("objstore: invalid range")
	// ErrBadKey reports a key that is empty or escapes the sink's root.
	ErrBadKey = errors.New("objstore: invalid key")
)

var (
	_ Sink = (*DirSink)(nil)
	_ Sink = (*S3Sink)(nil)
)

// Directory permissions for the filesystem sink.
//
// These are tight because the archive holds device authentication codes in
// cleartext — see the package documentation. On a bring-up rig the archive is
// that credential store sitting in somebody's home directory, so the sink does
// not rely on the umask to be right.
const (
	dirMode  os.FileMode = 0o700
	fileMode os.FileMode = 0o600
)

// DirSink writes segments to a directory tree.
//
// This is the bring-up rig's sink and the one every test uses. It is not a
// stub: a single-node gateway with a mounted volume is a supported deployment,
// and having the filesystem and the object store behind one interface is what
// keeps the archive testable without AWS credentials or a network.
type DirSink struct{ root string }

// NewDirSink returns a sink rooted at dir, creating it if necessary.
func NewDirSink(dir string) (*DirSink, error) {
	if dir == "" {
		return nil, fmt.Errorf("%w: empty directory", ErrInvalidArgument)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("archive: resolve %q: %w", dir, err)
	}
	if err := os.MkdirAll(root, dirMode); err != nil {
		return nil, fmt.Errorf("archive: create %q: %w", root, err)
	}
	return &DirSink{root: root}, nil
}

// Root returns the absolute directory segments are written under.
func (d *DirSink) Root() string { return d.root }

// Put implements [Writer].
//
// The segment is written to a temporary file, fsynced, renamed, and then the
// containing directory is fsynced too. Each step buys something different and
// none of them is redundant:
//
// The rename is what makes the write atomic for a reader. The file fsync is
// what stops the rename from publishing a name whose bytes are not yet on disk
// — a segment whose name exists but whose contents do not is worse than no
// segment at all, because every event referencing it then points at a file that
// reads as corrupt rather than missing.
//
// The directory fsync is what makes the rename itself survive. POSIX does not
// guarantee a directory entry is durable until the containing directory has
// been synced, so without it a power loss can leave the bytes safely on disk
// under no name at all: the object is silently lost while every event that
// references it says it should be there.
func (d *DirSink) Put(ctx context.Context, key string, seg []byte) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("archive: put %q: %w", key, err)
	}
	path, err := d.resolve(key)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if mkErr := os.MkdirAll(dir, dirMode); mkErr != nil {
		return fmt.Errorf("archive: create %q: %w", dir, mkErr)
	}

	tmp, err := os.CreateTemp(dir, ".segment-*.tmp")
	if err != nil {
		return fmt.Errorf("archive: create temporary segment in %q: %w", dir, err)
	}
	// Remove is unconditional and ignored: on the success path the file has
	// already been renamed away and this is a no-op, and on every failure path
	// it is the only thing that stops a crash-loop filling the volume with
	// partial segments.
	defer func() { _ = os.Remove(tmp.Name()) }()

	if wErr := writeSegmentFile(tmp, seg); wErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("archive: write %q: %w", tmp.Name(), wErr)
	}
	if cErr := tmp.Close(); cErr != nil {
		return fmt.Errorf("archive: close %q: %w", tmp.Name(), cErr)
	}
	if rErr := os.Rename(tmp.Name(), path); rErr != nil {
		return fmt.Errorf("archive: rename into %q: %w", path, rErr)
	}
	if sErr := syncDir(dir); sErr != nil {
		return fmt.Errorf("archive: sync directory %q: %w", dir, sErr)
	}
	return nil
}

// syncDir forces dir's entries — the rename Put just performed — to stable
// storage.
//
// It is a variable rather than a plain function so that the test can prove Put
// actually calls it. An fsync has no effect any process can observe, so "the
// rename is durable" is exactly the kind of claim that stays untested until a
// power loss disproves it in production; a seam here is the cheapest way to
// keep the assertion honest.
var syncDir = func(dir string) error {
	//nolint:gosec // G304: dir is derived from a key resolve already validated.
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	if sErr := f.Sync(); sErr != nil {
		_ = f.Close()
		// A directory fsync is not universally supported — some filesystems and
		// some platforms reject it on a directory handle rather than doing
		// nothing. Refusing the write in that case would break a working
		// deployment over a durability guarantee the filesystem was never going
		// to give, so an unsupported operation is not an error.
		if errors.Is(sErr, syscall.EINVAL) || errors.Is(sErr, syscall.ENOTSUP) ||
			errors.Is(sErr, syscall.ENOTTY) || errors.Is(sErr, os.ErrPermission) {
			return nil
		}
		return fmt.Errorf("sync: %w", sErr)
	}
	if cErr := f.Close(); cErr != nil {
		return fmt.Errorf("close: %w", cErr)
	}
	return nil
}

// writeSegmentFile fills f with seg and forces it to stable storage.
func writeSegmentFile(f *os.File, seg []byte) error {
	if err := f.Chmod(fileMode); err != nil {
		return fmt.Errorf("chmod: %w", err)
	}
	if _, err := f.Write(seg); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync: %w", err)
	}
	return nil
}

// GetRange implements [Reader].
func (d *DirSink) GetRange(ctx context.Context, key string, off, length int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("archive: get %q: %w", key, err)
	}
	if err := checkRange(off, length); err != nil {
		return nil, err
	}
	path, err := d.resolve(key)
	if err != nil {
		return nil, err
	}

	//nolint:gosec // G304: resolve rejects any key that escapes the sink root.
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, key)
		}
		return nil, fmt.Errorf("archive: open %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("archive: stat %q: %w", path, err)
	}
	if off > info.Size() {
		return nil, fmt.Errorf("%w: offset %d past the %d-byte segment %s",
			ErrBadRange, off, info.Size(), key)
	}
	if length <= 0 || off+length > info.Size() {
		length = info.Size() - off
	}

	buf := make([]byte, length)
	if _, err := io.ReadFull(io.NewSectionReader(f, off, length), buf); err != nil {
		return nil, fmt.Errorf("archive: read %q: %w", path, err)
	}
	return buf, nil
}

// checkRange rejects a range no object can satisfy, before any I/O and before
// any arithmetic that would misbehave on it. Both sinks call it, so the two
// implementations cannot disagree about which ranges are legal.
//
// The overflow check is not hypothetical. off+length wraps negative for a large
// length, and the wrapped value then passes every "is this range too long"
// comparison written the obvious way: on the filesystem sink that skipped the
// clamp and reached make([]byte, length), which panics with "len out of range";
// on the S3 sink it produced a Range header naming a negative last byte, which
// the store answers with a whole object or a 416 depending on the vendor.
//
// A caller cannot be trusted to have checked. [Reader] is reached from the API
// layer with a [canonical.RawRef] that came out of a database row, and that ref
// is attacker-influenced the moment anything but the gateway can write one —
// the same reasoning that puts the key checks in [DirSink.resolve].
func checkRange(off, length int64) error {
	if off < 0 {
		return fmt.Errorf("%w: negative offset %d", ErrBadRange, off)
	}
	if length > math.MaxInt64-off {
		return fmt.Errorf("%w: length %d from offset %d overflows int64",
			ErrBadRange, length, off)
	}
	return nil
}

// resolve turns a segment key into a path inside the sink's root.
//
// Keys are generated by this package, so in normal operation none of these
// checks fire. They exist because [Reader] is a public interface reached from
// the API layer with a key that ultimately came out of a database row: a
// [canonical.RawRef] is attacker-influenced the moment anything other than the
// gateway can write one, and "read an arbitrary file as an archived frame" is
// not a bug worth leaving open for the sake of three comparisons.
func (d *DirSink) resolve(key string) (string, error) {
	if key == "" {
		return "", fmt.Errorf("%w: empty", ErrBadKey)
	}
	if strings.ContainsAny(key, "\\\x00") || strings.HasPrefix(key, "/") {
		return "", fmt.Errorf("%w: %q", ErrBadKey, key)
	}
	for _, part := range strings.Split(key, "/") {
		if part == "." || part == ".." {
			return "", fmt.Errorf("%w: %q traverses out of the sink root", ErrBadKey, key)
		}
	}
	path := filepath.Join(d.root, filepath.FromSlash(key))
	if !strings.HasPrefix(path, d.root+string(os.PathSeparator)) {
		return "", fmt.Errorf("%w: %q resolves outside the sink root", ErrBadKey, key)
	}
	return path, nil
}
