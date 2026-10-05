package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dashcams/platform/jt-gateway/internal/archive"

	"github.com/dashcams/platform/jt-runtime/objstore"
)

// TestOpenArchive covers the flag combinations an operator can present.
//
// The mutually-exclusive case is the one worth a test rather than a comment:
// a silent precedence rule between -archive-dir and -archive-bucket is how a
// gateway ends up writing device authentication codes to a container's
// ephemeral disk while its configuration names an encrypted bucket.
func TestOpenArchive(t *testing.T) {
	t.Parallel()

	log := slog.New(slog.DiscardHandler)

	t.Run("neither flag disables archiving", func(t *testing.T) {
		t.Parallel()

		a, err := openArchive(t.Context(), log, archiveOptions{node: "gw-1"})
		if err != nil {
			t.Fatalf("openArchive: %v", err)
		}
		if a != nil {
			t.Fatal("openArchive built an archiver with no destination configured")
		}
	})

	t.Run("both flags are refused", func(t *testing.T) {
		t.Parallel()

		_, err := openArchive(t.Context(), log, archiveOptions{
			dir: t.TempDir(), bucket: "capture", node: "gw-1",
		})
		if err == nil {
			t.Fatal("openArchive accepted both -archive-dir and -archive-bucket")
		}
		if !strings.Contains(err.Error(), "mutually exclusive") {
			t.Errorf("error %q does not explain that the flags are mutually exclusive", err)
		}
	})

	t.Run("an unusable directory fails startup", func(t *testing.T) {
		t.Parallel()

		// A regular file cannot become the archive root. Failing here beats
		// starting without an archive an operator explicitly asked for.
		file := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		if _, err := openArchive(t.Context(), log, archiveOptions{dir: file, node: "gw-1"}); err == nil {
			t.Fatal("openArchive accepted a directory that cannot be created")
		}
	})

	t.Run("a directory produces a working archive", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		a, err := openArchive(t.Context(), log, archiveOptions{dir: dir, node: "gw-1"})
		if err != nil {
			t.Fatalf("openArchive: %v", err)
		}
		if a == nil {
			t.Fatal("openArchive returned no archiver for a configured directory")
		}

		ctx := t.Context()
		a.Start(ctx)
		ref := a.Archive(ctx, archive.Frame{DeviceID: "861234567890123", Bytes: []byte{0x7e, 0x02, 0x00, 0x7e}})
		if ref.Zero() {
			t.Fatal("the archiver returned the zero reference for a valid frame")
		}
		// The teardown path is the point: without the final flush every event
		// carrying this reference would point at a segment nobody wrote.
		if closeErr := a.Close(ctx); closeErr != nil {
			t.Fatalf("Close: %v", closeErr)
		}

		sink, sinkErr := objstore.NewDirSink(dir)
		if sinkErr != nil {
			t.Fatalf("NewDirSink: %v", sinkErr)
		}
		got, readErr := archive.ReadFrame(ctx, sink, ref)
		if readErr != nil {
			t.Fatalf("ReadFrame(%+v): %v", ref, readErr)
		}
		if !bytes.Equal(got, []byte{0x7e, 0x02, 0x00, 0x7e}) {
			t.Errorf("frame = % x, want 7e 02 00 7e", got)
		}
		if !strings.HasPrefix(ref.CaptureID, "frames/") {
			t.Errorf("segment key %q does not carry the archive prefix", ref.CaptureID)
		}
	})
}
