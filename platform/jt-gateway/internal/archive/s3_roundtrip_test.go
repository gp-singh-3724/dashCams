package archive

// This test stayed with the archiver when the object-store sinks moved into the
// shared runtime module: it proves the archiver's own contract — a frame in, a
// reference out, the reference resolved back to the same bytes — which belongs
// with the code that owns the segment format.
//
// It runs over the filesystem sink rather than a fake S3. The two sinks are one
// interface and objstore tests the S3 implementation directly (ranged reads,
// server-side encryption, not-found mapping); repeating that here would test
// the sink twice and the archiver no better.

import (
	"bytes"
	"testing"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-runtime/objstore"
)

// TestArchiverRoundTripsThroughASink exercises the archiver end to end: every
// reference it hands out must resolve back to exactly the bytes that produced
// it, across a segment roll.
func TestArchiverRoundTripsThroughASink(t *testing.T) {
	t.Parallel()

	sink, err := objstore.NewDirSink(t.TempDir())
	if err != nil {
		t.Fatalf("NewDirSink: %v", err)
	}
	a := mustArchiver(t, Config{
		Sink:          sink,
		NodeID:        "gw-1",
		SegmentBytes:  tinySegment,
		MaxFrameBytes: tinyMaxFrame,
	})
	ctx := t.Context()
	a.Start(ctx)

	refs := make([]canonical.RawRef, 0, 5)
	for i := range 5 {
		ref := a.Archive(ctx, tinyFrame(i))
		if ref.Zero() {
			t.Fatalf("frame %d got the zero reference", i)
		}
		refs = append(refs, ref)
	}
	if err := a.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	for i, ref := range refs {
		got, err := ReadFrame(ctx, sink, ref)
		if err != nil {
			t.Fatalf("ReadFrame(%+v): %v", ref, err)
		}
		if want := tinyFrame(i).Bytes; !bytes.Equal(got, want) {
			t.Errorf("frame %d = % x, want % x", i, got, want)
		}
	}

}
