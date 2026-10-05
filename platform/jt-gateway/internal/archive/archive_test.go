package archive

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-runtime/clock"

	"github.com/dashcams/platform/jt-runtime/objstore"
)

// Segment geometry used by the roll tests.
//
// tinySegment is the smallest segment that may legally hold a tinyFrame, and
// tinyFrame is sized so that exactly two frames fit. That makes every roll in
// these tests a counted event rather than an approximate one.
const (
	tinyFrameBytes = 8
	tinyMaxFrame   = 64
	tinySegment    = segmentHeaderLen + 2*(recordHeaderLen+tinyFrameBytes)
	framesPerTiny  = 2
)

// tinyFrame returns a distinguishable frame of tinyFrameBytes bytes.
func tinyFrame(n int) Frame {
	return Frame{
		DeviceID: canonical.DeviceID(fmt.Sprintf("86123456789%04d", n)),
		Bytes:    bytes.Repeat([]byte{byte(n)}, tinyFrameBytes),
		Sequence: uint16(n),
	}
}

// TestArchiveRoundTripsThroughDirSink is the end-to-end promise: a reference
// handed to a caller at submit time resolves, after shutdown, to exactly the
// bytes that were submitted.
func TestArchiveRoundTripsThroughDirSink(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		frames int
	}{
		{"one frame, one segment", 1},
		{"exactly one full segment", framesPerTiny},
		{"several segments", 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sink, err := objstore.NewDirSink(t.TempDir())
			if err != nil {
				t.Fatalf("NewDirSink: %v", err)
			}
			a := mustArchiver(t, Config{
				Sink:          sink,
				NodeID:        "gw-test",
				SegmentBytes:  tinySegment,
				MaxFrameBytes: tinyMaxFrame,
			})
			ctx := t.Context()
			a.Start(ctx)

			refs := make([]canonical.RawRef, 0, tc.frames)
			for i := range tc.frames {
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

			if st := a.Stats(); st.Accepted != int64(tc.frames) || st.Dropped != 0 || st.WriteErrors != 0 {
				t.Errorf("Stats = %+v, want %d accepted, no drops and no write errors", st, tc.frames)
			}
		})
	}
}

// TestArchiveRollsOnSize checks that frames are batched rather than written one
// object at a time, which is the whole reason RawRef carries an offset.
func TestArchiveRollsOnSize(t *testing.T) {
	t.Parallel()

	sink := newMemSink()
	a := mustArchiver(t, Config{
		Sink:          sink,
		SegmentBytes:  tinySegment,
		MaxFrameBytes: tinyMaxFrame,
	})
	ctx := t.Context()
	a.Start(ctx)

	const frames = 5 // two full segments plus one still open
	refs := make([]canonical.RawRef, 0, frames)
	for i := range frames {
		refs = append(refs, a.Archive(ctx, tinyFrame(i)))
	}

	// Two rolls have happened, so two uploads are on their way. Waiting on the
	// sink's own notification is what keeps this deterministic without sleeping.
	for range 2 {
		<-sink.puts
	}

	keys := sink.keys()
	if len(keys) != 2 {
		t.Fatalf("uploaded %d segments before shutdown, want 2: %v", len(keys), keys)
	}
	// Every reference in a segment names that segment, which is the batching
	// invariant stated as an assertion.
	if refs[0].CaptureID != refs[1].CaptureID {
		t.Errorf("frames 0 and 1 landed in different segments: %q and %q", refs[0].CaptureID, refs[1].CaptureID)
	}
	if refs[1].CaptureID == refs[2].CaptureID {
		t.Errorf("frame 2 stayed in the full segment %q", refs[2].CaptureID)
	}
	if refs[0].Offset >= refs[1].Offset {
		t.Errorf("offsets do not advance within a segment: %d then %d", refs[0].Offset, refs[1].Offset)
	}

	if err := a.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if got := len(sink.keys()); got != 3 {
		t.Errorf("after Close the sink holds %d segments, want 3", got)
	}
	if st := a.Stats(); st.Sealed != 3 || st.Written != 3 {
		t.Errorf("Stats = %+v, want 3 sealed and 3 written", st)
	}
	// The final segment is the one shutdown exists to save: without it every
	// event decoded from it references bytes that do not exist.
	if _, err := ReadFrame(ctx, sink, refs[frames-1]); err != nil {
		t.Errorf("ReadFrame on the final segment's last frame: %v", err)
	}
}

// TestArchiveRollsOnAge exercises the time trigger by advancing a fake clock,
// which is why the clock is injected at all: a real one would mean a test that
// waits a minute, and a test that waits a minute is a test nobody runs.
func TestArchiveRollsOnAge(t *testing.T) {
	t.Parallel()

	const age = time.Minute
	clk := clock.NewFake(testEpoch)
	sink := newMemSink()
	a := mustArchiver(t, Config{Sink: sink, Clock: clk, SegmentAge: age})
	ctx := t.Context()

	a.Start(ctx)
	<-a.Ready() // the roll ticker is armed; advancing now cannot race it

	ref := a.Archive(ctx, tinyFrame(1))
	if ref.Zero() {
		t.Fatal("the first frame got the zero reference")
	}
	if got := sink.keys(); len(got) != 0 {
		t.Fatalf("a segment was uploaded before it aged out: %v", got)
	}

	clk.Advance(age)
	if got := <-sink.puts; got != ref.CaptureID {
		t.Errorf("uploaded %q, want the aged-out segment %q", got, ref.CaptureID)
	}

	if err := a.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got, err := ReadFrame(ctx, sink, ref)
	if err != nil {
		t.Fatalf("ReadFrame after an age roll: %v", err)
	}
	if want := tinyFrame(1).Bytes; !bytes.Equal(got, want) {
		t.Errorf("frame = % x, want % x", got, want)
	}
}

// TestArchiveDoesNotRollAnEmptyOrFreshSegment checks the two cases where the
// age ticker must do nothing: no open segment at all, and one that is not yet
// old enough.
func TestArchiveDoesNotRollAnEmptyOrFreshSegment(t *testing.T) {
	t.Parallel()

	const age = time.Minute
	clk := clock.NewFake(testEpoch)
	sink := newMemSink()
	a := mustArchiver(t, Config{Sink: sink, Clock: clk, SegmentAge: age})
	ctx := t.Context()

	a.Start(ctx)
	<-a.Ready()

	// Nothing open: the tick must not seal an empty segment.
	clk.Advance(age)

	ref := a.Archive(ctx, tinyFrame(1))
	// Half an interval later the segment is not yet stale. The tick fires
	// because the ticker is periodic, and must decline to roll.
	clk.Advance(age / 2)

	if err := a.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if st := a.Stats(); st.Sealed != 1 {
		t.Errorf("Stats.Sealed = %d, want 1: only shutdown should have sealed a segment", st.Sealed)
	}
	if _, err := ReadFrame(ctx, sink, ref); err != nil {
		t.Errorf("ReadFrame: %v", err)
	}
}

// TestArchiveDropsRatherThanDanglingIsTheCentralInvariant is the requirement
// that a dropped frame never produces an event pointing at bytes that were
// never written.
//
// With the writer parked inside an upload and the queue full, the next roll
// cannot proceed. The archiver must then refuse the frame and return the zero
// reference, leaving the open segment exactly as it was — the alternative,
// appending to a segment that is then discarded, or discarding a segment that
// references already point into, is the bug this design exists to prevent.
func TestArchiveDropsRatherThanDangling(t *testing.T) {
	t.Parallel()

	gate := newGateSink()
	a := mustArchiver(t, Config{
		Sink:          gate,
		SegmentBytes:  tinySegment,
		MaxFrameBytes: tinyMaxFrame,
		QueueDepth:    1,
	})
	ctx := t.Context()
	a.Start(ctx)

	good := make(map[int]canonical.RawRef)
	archive := func(i int) canonical.RawRef {
		ref := a.Archive(ctx, tinyFrame(i))
		if !ref.Zero() {
			good[i] = ref
		}
		return ref
	}

	// Frames 0 and 1 fill the first segment; frame 2 rolls it into the queue.
	for i := range 3 {
		if ref := archive(i); ref.Zero() {
			t.Fatalf("frame %d was dropped while the queue had room", i)
		}
	}
	// The writer has taken the first segment out of the queue and is now
	// blocked uploading it, so the queue is empty and its depth is known.
	if got := <-gate.entered; got == "" {
		t.Fatal("the writer did not enter Put")
	}

	// Frame 3 fills the second segment; frame 4 rolls it into the now-empty
	// queue, which fills it.
	for i := 3; i < 5; i++ {
		if ref := archive(i); ref.Zero() {
			t.Fatalf("frame %d was dropped while the queue had room", i)
		}
	}
	// Frame 5 fills the third segment. Frame 6 needs a roll, the queue is
	// full, and it must be refused.
	if ref := archive(5); ref.Zero() {
		t.Fatal("frame 5 was dropped while the segment had room")
	}
	if ref := archive(6); !ref.Zero() {
		t.Fatalf("frame 6 got reference %+v, want the zero reference: the queue was full", ref)
	}
	if st := a.Stats(); st.Dropped != 1 {
		t.Errorf("Stats.Dropped = %d, want 1", st.Dropped)
	}

	close(gate.release)
	if err := a.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Every reference that was handed out still resolves. That is the whole
	// point: back-pressure costs fidelity, never correctness.
	for i, ref := range good {
		got, err := ReadFrame(ctx, gate, ref)
		if err != nil {
			t.Errorf("ReadFrame(frame %d, %+v): %v", i, ref, err)
			continue
		}
		if want := tinyFrame(i).Bytes; !bytes.Equal(got, want) {
			t.Errorf("frame %d = % x, want % x", i, got, want)
		}
	}
}

// TestArchiveRefusesFramesItCannotStore covers the submit-time rejections,
// each of which must return the zero reference rather than a broken one.
func TestArchiveRefusesFramesItCannotStore(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		frame       Frame
		wantDropped int64
	}{
		{"empty frame", Frame{DeviceID: "861234567890123"}, 0},
		{"oversize frame", Frame{Bytes: bytes.Repeat([]byte{1}, tinyMaxFrame+1)}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			a := mustArchiver(t, Config{
				Sink:          newMemSink(),
				SegmentBytes:  tinySegment,
				MaxFrameBytes: tinyMaxFrame,
			})
			if ref := a.Archive(t.Context(), tc.frame); !ref.Zero() {
				t.Errorf("Archive = %+v, want the zero reference", ref)
			}
			if st := a.Stats(); st.Dropped != tc.wantDropped {
				t.Errorf("Stats.Dropped = %d, want %d", st.Dropped, tc.wantDropped)
			}
		})
	}
}

// TestArchiveAfterCloseReturnsNoReference checks that a connection goroutine
// still running during shutdown cannot obtain a reference into a segment that
// will never be uploaded.
func TestArchiveAfterCloseReturnsNoReference(t *testing.T) {
	t.Parallel()

	sink := newMemSink()
	a := mustArchiver(t, Config{Sink: sink})
	ctx := t.Context()
	a.Start(ctx)

	if ref := a.Archive(ctx, tinyFrame(1)); ref.Zero() {
		t.Fatal("the first frame got the zero reference")
	}
	if err := a.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if ref := a.Archive(ctx, tinyFrame(2)); !ref.Zero() {
		t.Errorf("Archive after Close = %+v, want the zero reference", ref)
	}
	// Close is idempotent, because the teardown in main may run it after a
	// context cancellation has already stopped the writer.
	if err := a.Close(ctx); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

// TestCloseWithoutStartFlushes covers the ordering-forgiving path: frames
// archived before the writer exists must still reach the sink.
func TestCloseWithoutStartFlushes(t *testing.T) {
	t.Parallel()

	sink := newMemSink()
	a := mustArchiver(t, Config{
		Sink:          sink,
		SegmentBytes:  tinySegment,
		MaxFrameBytes: tinyMaxFrame,
	})
	ctx := t.Context()

	refs := make([]canonical.RawRef, 0, 3)
	for i := range 3 {
		refs = append(refs, a.Archive(ctx, tinyFrame(i)))
	}
	if err := a.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if got := len(sink.keys()); got != 2 {
		t.Fatalf("sink holds %d segments, want 2", got)
	}
	for i, ref := range refs {
		if _, err := ReadFrame(ctx, sink, ref); err != nil {
			t.Errorf("ReadFrame(frame %d): %v", i, err)
		}
	}
}

// TestCloseReportsWriteFailures checks that a shutdown which could not write
// its segments says so, rather than reporting a clean exit while losing the
// bytes every published reference points at.
func TestCloseReportsWriteFailures(t *testing.T) {
	t.Parallel()

	sink := newMemSink()
	boom := errors.New("object store unavailable")
	sink.failWith(boom)

	a := mustArchiver(t, Config{Sink: sink})
	ctx := t.Context()
	if ref := a.Archive(ctx, tinyFrame(1)); ref.Zero() {
		t.Fatal("the frame got the zero reference")
	}

	err := a.Close(ctx)
	if !errors.Is(err, boom) {
		t.Fatalf("Close error = %v, want one wrapping %v", err, boom)
	}
	if st := a.Stats(); st.WriteErrors != 1 || st.Written != 0 {
		t.Errorf("Stats = %+v, want one write error and nothing written", st)
	}
}

// TestWriteFailuresOnTheRunningWriterAreCounted covers the same failure on the
// steady-state path, where there is no caller to return an error to.
func TestWriteFailuresOnTheRunningWriterAreCounted(t *testing.T) {
	t.Parallel()

	sink := newMemSink()
	sink.failWith(errors.New("object store unavailable"))

	a := mustArchiver(t, Config{
		Sink:          sink,
		SegmentBytes:  tinySegment,
		MaxFrameBytes: tinyMaxFrame,
	})
	ctx := t.Context()
	a.Start(ctx)

	for i := range framesPerTiny + 1 {
		a.Archive(ctx, tinyFrame(i))
	}
	if err := a.Close(ctx); err == nil {
		t.Fatal("Close reported success while every upload failed")
	}
	if st := a.Stats(); st.WriteErrors != 2 {
		t.Errorf("Stats.WriteErrors = %d, want 2", st.WriteErrors)
	}
}

// TestArchiveIsSafeUnderConcurrency runs the submit path the way the gateway
// does — from many connection goroutines at once — and then checks that every
// reference handed out resolves to the frame it was issued for. Offsets are
// allocated from a shared running counter, so a race here would show up as
// frames reading back as each other rather than as a crash.
func TestArchiveIsSafeUnderConcurrency(t *testing.T) {
	t.Parallel()

	sink, err := objstore.NewDirSink(t.TempDir())
	if err != nil {
		t.Fatalf("NewDirSink: %v", err)
	}
	a := mustArchiver(t, Config{
		Sink:          sink,
		SegmentBytes:  4096,
		MaxFrameBytes: tinyMaxFrame,
		QueueDepth:    64,
	})
	ctx := t.Context()
	a.Start(ctx)

	const (
		writers        = 8
		framesPerWrite = 32
	)
	type issued struct {
		ref  canonical.RawRef
		want []byte
	}
	out := make(chan issued, writers*framesPerWrite)

	var wg sync.WaitGroup
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range framesPerWrite {
				f := Frame{
					DeviceID: canonical.DeviceID(fmt.Sprintf("8612345678%05d", w)),
					Bytes:    bytes.Repeat([]byte{byte(w)}, 1+i%tinyFrameBytes),
					Sequence: uint16(i),
				}
				// Never t.Fatal here: this is not the test goroutine, and a
				// Fatal from one would leave the others running against a
				// finished test.
				if ref := a.Archive(ctx, f); !ref.Zero() {
					out <- issued{ref: ref, want: f.Bytes}
				}
			}
		}()
	}
	wg.Wait()
	close(out)

	if err := a.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	seen := 0
	for it := range out {
		got, err := ReadFrame(ctx, sink, it.ref)
		if err != nil {
			t.Fatalf("ReadFrame(%+v): %v", it.ref, err)
		}
		if !bytes.Equal(got, it.want) {
			t.Fatalf("reference %+v read back % x, want % x", it.ref, got, it.want)
		}
		seen++
	}
	if seen != writers*framesPerWrite {
		t.Errorf("resolved %d references, want %d", seen, writers*framesPerWrite)
	}
}

// TestSegmentsParseAsWrittenChecks that what the archiver produces is exactly
// what the standalone reader expects, with no shared state between the two.
func TestSegmentsParseAsWritten(t *testing.T) {
	t.Parallel()

	sink := newMemSink()
	a := mustArchiver(t, Config{
		Sink:          sink,
		NodeID:        "gw-1",
		SegmentBytes:  tinySegment,
		MaxFrameBytes: tinyMaxFrame,
	})
	ctx := t.Context()

	for i := range framesPerTiny {
		a.Archive(ctx, tinyFrame(i))
	}
	if err := a.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	keys := sink.keys()
	if len(keys) != 1 {
		t.Fatalf("sink holds %d segments, want 1: %v", len(keys), keys)
	}
	seg, err := ReadSegment(ctx, sink, keys[0])
	if err != nil {
		t.Fatalf("ReadSegment: %v", err)
	}
	if len(seg.Records) != framesPerTiny {
		t.Fatalf("segment holds %d records, want %d", len(seg.Records), framesPerTiny)
	}
	for i, rec := range seg.Records {
		want := tinyFrame(i)
		if !bytes.Equal(rec.Payload, want.Bytes) {
			t.Errorf("record %d = % x, want % x", i, rec.Payload, want.Bytes)
		}
		if rec.DeviceID != want.DeviceID {
			t.Errorf("record %d device = %q, want %q", i, rec.DeviceID, want.DeviceID)
		}
	}
}

// TestSegmentKeyShape pins the key layout, because the hour partition is what
// the bucket's lifecycle rules and prefix-scoped IAM are written against, and
// the run token is what stops a restart overwriting a live segment.
func TestSegmentKeyShape(t *testing.T) {
	t.Parallel()

	a := mustArchiver(t, Config{Sink: newMemSink(), NodeID: "gw-1", KeyPrefix: "captures"})

	first := a.segmentKey(testEpoch, 1)
	second := a.segmentKey(testEpoch, 2)

	if !strings.HasPrefix(first, "captures/2026/08/19/10/gw-1-") {
		t.Errorf("key %q does not carry the prefix, hour partition and node", first)
	}
	if !strings.HasSuffix(first, "-000001"+SegmentExt) {
		t.Errorf("key %q does not end in a zero-padded sequence and %s", first, SegmentExt)
	}
	if first == second {
		t.Errorf("two segments share the key %q", first)
	}

	other := mustArchiver(t, Config{Sink: newMemSink(), NodeID: "gw-1", KeyPrefix: "captures"})
	if other.segmentKey(testEpoch, 1) == first {
		t.Error("two runs produced the same key; a restart would overwrite a published segment")
	}
}

// TestNewRejectsUnusableConfigurations covers the misconfigurations that would
// otherwise become runtime failures — most importantly a segment too small to
// hold one frame, which would roll forever without ever storing anything.
func TestNewRejectsUnusableConfigurations(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"no sink", Config{}},
		{"segment smaller than one frame", Config{Sink: newMemSink(), SegmentBytes: 64, MaxFrameBytes: 4096}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := New(tc.cfg); !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("New error = %v, want one wrapping %v", err, ErrInvalidArgument)
			}
		})
	}
}

// TestDefaultsAreApplied checks that a bare configuration is usable, since that
// is what main constructs when only a directory is given.
func TestDefaultsAreApplied(t *testing.T) {
	t.Parallel()

	a := mustArchiver(t, Config{Sink: newMemSink()})
	if a.segBytes != DefaultSegmentBytes || a.maxFrame != DefaultMaxFrameBytes {
		t.Errorf("sizes = %d/%d, want %d/%d", a.segBytes, a.maxFrame, DefaultSegmentBytes, DefaultMaxFrameBytes)
	}
	if a.segAge != DefaultSegmentAge || a.putTO != DefaultPutTimeout || a.shutdown != DefaultShutdownFlush {
		t.Errorf("durations = %v/%v/%v, want %v/%v/%v",
			a.segAge, a.putTO, a.shutdown, DefaultSegmentAge, DefaultPutTimeout, DefaultShutdownFlush)
	}
	if a.prefix != DefaultKeyPrefix || a.node != defaultNodeID {
		t.Errorf("prefix/node = %q/%q, want %q/%q", a.prefix, a.node, DefaultKeyPrefix, defaultNodeID)
	}
	if cap(a.queue) != DefaultQueueDepth {
		t.Errorf("queue depth = %d, want %d", cap(a.queue), DefaultQueueDepth)
	}
}

func TestNormalisePrefix(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ in, want string }{
		{"", DefaultKeyPrefix},
		{"frames", "frames/"},
		{"a/b/", "a/b/"},
	} {
		if got := normalisePrefix(tc.in); got != tc.want {
			t.Errorf("normalisePrefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestNilArchiverIsInert covers the configuration where archiving is off: the
// handler holds a nil archiver and must not have to branch on it.
func TestNilArchiverIsInert(t *testing.T) {
	t.Parallel()

	var a *Archiver
	ctx := t.Context()

	a.Start(ctx)
	if ref := a.Archive(ctx, tinyFrame(1)); !ref.Zero() {
		t.Errorf("Archive on a nil archiver = %+v, want the zero reference", ref)
	}
	if st := (a.Stats()); st != (Stats{}) {
		t.Errorf("Stats on a nil archiver = %+v, want the zero value", st)
	}
	select {
	case <-a.Ready():
	default:
		t.Error("Ready on a nil archiver blocks; a caller waiting on it would hang forever")
	}
	if err := a.Close(ctx); err != nil {
		t.Errorf("Close on a nil archiver: %v", err)
	}
}

// TestCloseHonoursItsDeadline checks that a shutdown does not hang on a writer
// that will not finish, because hanging on exit is worse than losing a segment.
func TestCloseHonoursItsDeadline(t *testing.T) {
	t.Parallel()

	gate := newGateSink()
	a := mustArchiver(t, Config{
		Sink:          gate,
		SegmentBytes:  tinySegment,
		MaxFrameBytes: tinyMaxFrame,
	})
	ctx := t.Context()
	a.Start(ctx)

	for i := range framesPerTiny + 1 {
		a.Archive(ctx, tinyFrame(i))
	}
	<-gate.entered // the writer is parked in an upload that will not return

	deadline, cancel := context.WithCancel(ctx)
	cancel()
	if err := a.Close(deadline); !errors.Is(err, context.Canceled) {
		t.Fatalf("Close error = %v, want one wrapping %v", err, context.Canceled)
	}

	// Release the writer so the goroutine does not outlive the test.
	close(gate.release)
	<-a.done
}

// TestContextCarriesTheReference covers the seam the handler uses: one frame is
// archived at the top of the read loop and every event it produces further down
// picks the reference up from the context.
func TestContextCarriesTheReference(t *testing.T) {
	t.Parallel()

	if got := RefFromContext(t.Context()); !got.Zero() {
		t.Errorf("RefFromContext on a bare context = %+v, want the zero reference", got)
	}

	want := canonical.RawRef{CaptureID: "frames/2026/08/19/10/gw-1-aabbccdd-000001.jtseg", Offset: 80, Length: 42}
	ctx := NewContext(t.Context(), want)
	if got := RefFromContext(ctx); got != want {
		t.Errorf("RefFromContext = %+v, want %+v", got, want)
	}
}
