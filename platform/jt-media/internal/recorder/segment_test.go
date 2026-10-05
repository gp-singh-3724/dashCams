package recorder

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/mediatest"
	"github.com/dashcams/platform/jt-media/internal/mux/fmp4"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
)

// TestSegmentsAreStandalonePlayableFiles is the promise the package exists to
// keep: every object in the store opens in a player on its own.
func TestSegmentsAreStandalonePlayableFiles(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		frames      int
		segmentByte int
		wantMin     int
	}{
		// One byte forces a roll at every opportunity, so each key-frame
		// fragment becomes its own object.
		{"one fragment per segment", 6 * gopFrames, 1, 5},
		// A ceiling nothing can reach keeps every fragment in one object.
		{"many fragments in one segment", 6 * gopFrames, 1 << 20, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d := newDriver(t, Config{SegmentBytes: tc.segmentByte})
			d.push(t, tc.frames)
			d.finish(t)

			keys := d.obj.keys()
			if len(keys) < tc.wantMin {
				t.Fatalf("stored %d segments, want at least %d: %v", len(keys), tc.wantMin, keys)
			}
			for _, k := range keys {
				requirePlayable(t, d.obj.object(k), "avc1")
			}
			if st := d.rec.Stats(); st.Written != uint64(len(keys)) || st.Dropped != 0 || st.WriteErrors != 0 {
				t.Errorf("Stats = %+v, want %d written and no drops or errors", st, len(keys))
			}
		})
	}
}

// TestSegmentRollsOnDuration exercises the wall-clock trigger by advancing the
// injected clock, which is the reason it is injected: a real one would mean a
// test that waits half a minute, and a test that waits half a minute is a test
// nobody runs.
func TestSegmentRollsOnDuration(t *testing.T) {
	t.Parallel()

	const segmentAge = time.Second
	d := newDriver(t, Config{SegmentDuration: segmentAge, SegmentBytes: 1 << 20})

	// The first key frame past a fragment's minimum opens the segment.
	d.push(t, gopFrames+1)
	if got := len(d.obj.keys()); got != 0 {
		t.Fatalf("stored %d segments before the first roll", got)
	}

	// Age the open segment out, then deliver the key frame the roll needs to
	// land on. Nothing else in the sink reads the clock, so this is the only
	// thing that can have caused the cut.
	d.clk.Advance(segmentAge)
	d.push(t, gopFrames)

	if err := d.rec.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	keys := d.obj.keys()
	if len(keys) != 1 {
		t.Fatalf("stored %d segments, want the one that aged out: %v", len(keys), keys)
	}
	requirePlayable(t, d.obj.object(keys[0]), "avc1")

	segs := d.rec.Segments()
	if len(segs) != 1 {
		t.Fatalf("Segments() = %d entries, want 1", len(segs))
	}
	if got := segs[0].EndedAt.Sub(segs[0].StartedAt); got != segmentAge {
		t.Errorf("segment covers %v of wall-clock time, want %v", got, segmentAge)
	}
	if segs[0].Key != keys[0] {
		t.Errorf("Segments()[0].Key = %q, want %q", segs[0].Key, keys[0])
	}
	if segs[0].MediaDuration <= 0 || segs[0].Fragments < 1 {
		t.Errorf("Segments()[0] = %+v, want a positive media duration and at least one fragment", segs[0])
	}
}

// TestSegmentNeverStartsOffAKeyFrame covers the failure that silently produces
// garbage: a stored segment whose first fragment is not a random-access point
// is a file that decodes to noise, and the only correct response is to store
// nothing until the stream offers one.
func TestSegmentNeverStartsOffAKeyFrame(t *testing.T) {
	t.Parallel()

	d := newDriver(t, Config{})
	params := mediatest.H264Params(1280, 720)

	// Non-key frames only. The muxer discards frames before its first key
	// frame, so nothing may reach the store.
	for i := range 3 * gopFrames {
		f := mediatest.VideoFrame(au.CodecH264, time.Duration(i)*frameStep, false, payloadLen)
		if i == 0 {
			f.Params = params
		}
		d.write(t, f)
	}
	d.finish(t)

	if got := d.obj.keys(); len(got) != 0 {
		t.Fatalf("stored %v with no key frame in the stream", got)
	}
	if st := d.rec.Stats(); st.Skipped == 0 {
		t.Errorf("Stats.Skipped = 0, want the pre-key-frame video counted")
	}
}

// TestHardCapSealsAndResynchronises covers a device that stops emitting key
// frames. The open segment may not grow without bound and the next one may not
// start off a key frame, so the only option left is the hub's own bargain:
// seal what is decodable and drop forward to the next random-access point.
func TestHardCapSealsAndResynchronises(t *testing.T) {
	t.Parallel()

	// A tiny size trigger makes every fragment due to roll, and the hard cap
	// is twice it, so the second non-key fragment trips the ceiling.
	d := newDriver(t, Config{SegmentBytes: 1})

	// One key frame, then a long run without another. The muxer cuts on its
	// maximum fragment duration instead, producing fragments that cannot start
	// a segment.
	params := mediatest.H264Params(1280, 720)
	for i := range 40 {
		f := mediatest.VideoFrame(au.CodecH264, time.Duration(i)*frameStep, i == 0, payloadLen)
		if i == 0 {
			f.Params = params
		}
		d.write(t, f)
	}
	d.finish(t)

	keys := d.obj.keys()
	if len(keys) != 1 {
		t.Fatalf("stored %d segments, want exactly the one that started on the key frame: %v", len(keys), keys)
	}
	requirePlayable(t, d.obj.object(keys[0]), "avc1")

	if st := d.rec.Stats(); st.DiscardedFragments == 0 {
		t.Errorf("Stats.DiscardedFragments = 0, want the fragments with no random-access point counted")
	}
	// The one stored segment stops at the hard cap rather than absorbing every
	// later fragment, which is the bound the cap exists to impose.
	if got := len(parseBoxes(t, d.obj.object(keys[0]))); got != 5 {
		t.Errorf("stored segment holds %d boxes, want ftyp, moov, styp and one moof/mdat pair", got)
	}
}

// TestRollDeferredUntilAKeyFrame checks the ordinary version of the same rule:
// a segment that is due but has no key frame to roll onto simply runs long.
func TestRollDeferredUntilAKeyFrame(t *testing.T) {
	t.Parallel()

	// Sized from the initialisation segment so the relationship holds whatever
	// the parameter sets cost: one fragment fits inside the size trigger, and
	// three or four fit under the hard cap that is twice it.
	params := mediatest.H264Params(1280, 720)
	init, err := fmp4.InitSegment(au.CodecH264, params, 0)
	if err != nil {
		t.Fatalf("InitSegment: %v", err)
	}
	d := newDriver(t, Config{
		SegmentBytes: len(init) + 600,
		Fragments:    fmp4.SegmentConfig{MinSegmentDuration: minFragment, MaxSegmentDuration: 200 * time.Millisecond},
	})

	for i := range 30 {
		f := mediatest.VideoFrame(au.CodecH264, time.Duration(i)*frameStep, i == 0, payloadLen)
		if i == 0 {
			f.Params = params
		}
		d.write(t, f)
	}
	d.finish(t)

	if st := d.rec.Stats(); st.RollsDeferred == 0 {
		t.Errorf("Stats.RollsDeferred = 0, want the rolls with no key frame counted")
	}
	for _, k := range d.obj.keys() {
		requirePlayable(t, d.obj.object(k), "avc1")
	}
}

// TestHubDropSealsTheSegment covers what a slow recorder costs.
//
// The hub re-sends a subscriber's parameter sets only after it has dropped that
// subscriber's queue, so unchanged sets arriving twice are the one signal a
// sink gets that frames are missing. Sealing on it puts the gap between two
// files rather than inside one, where a player would stall on it.
func TestHubDropSealsTheSegment(t *testing.T) {
	t.Parallel()

	d := newDriver(t, Config{SegmentBytes: 1 << 20})
	d.push(t, 2*gopFrames)

	// Exactly what hub.subscriber.offer does after an overflow: the next frame
	// carries the parameter sets again, unchanged.
	resync := mediatest.VideoFrame(au.CodecH264, d.pts, true, payloadLen)
	resync.Params = mediatest.H264Params(1280, 720)
	d.write(t, resync)
	d.n, d.pts = 1, d.pts+frameStep

	if st := d.rec.Stats(); st.Resyncs != 1 {
		t.Errorf("Stats.Resyncs = %d, want 1", st.Resyncs)
	}
	if got := d.rec.Stats().Sealed; got != 1 {
		t.Errorf("Stats.Sealed = %d, want the resynchronisation to have cut a segment", got)
	}

	d.push(t, 2*gopFrames)
	d.finish(t)

	keys := d.obj.keys()
	if len(keys) != 2 {
		t.Fatalf("stored %d segments, want one either side of the gap: %v", len(keys), keys)
	}
	for _, k := range keys {
		requirePlayable(t, d.obj.object(k), "avc1")
	}
}

// TestParameterChangeSealsTheSegment covers a device that switches resolution
// mid-stream. The open segment's moov describes the old geometry, so it has to
// end there; carrying on would store frames no moov in the file describes.
func TestParameterChangeSealsTheSegment(t *testing.T) {
	t.Parallel()

	d := newDriver(t, Config{SegmentBytes: 1 << 20})
	d.push(t, 2*gopFrames)

	changed := mediatest.VideoFrame(au.CodecH264, d.pts, true, payloadLen)
	changed.Params = mediatest.H264Params(640, 480)
	d.write(t, changed)
	d.n, d.pts = 1, d.pts+frameStep

	d.push(t, 2*gopFrames)
	d.finish(t)

	keys := d.obj.keys()
	if len(keys) != 2 {
		t.Fatalf("stored %d segments, want one per decoder configuration: %v", len(keys), keys)
	}
	for i, want := range []uint16{720, 480} {
		nodes := parseBoxes(t, d.obj.object(keys[i]))
		requirePlayable(t, d.obj.object(keys[i]), "avc1")
		tkhd := find(t, nodes, "moov", "trak", "tkhd")
		// tkhd height is the last four bytes, in 16.16 fixed point.
		got := uint16(tkhd.payload[len(tkhd.payload)-4])<<8 | uint16(tkhd.payload[len(tkhd.payload)-3])
		if got != want {
			t.Errorf("segment %d describes a height of %d, want %d", i, got, want)
		}
	}
	if st := d.rec.Stats(); st.Resyncs != 0 {
		t.Errorf("Stats.Resyncs = %d, want 0: a real change is not a dropped queue", st.Resyncs)
	}
}

// TestSinkDeclinesWhatItCannotStore covers the frames that must be counted
// rather than muxed, each of which would otherwise produce a file no player
// will open.
func TestSinkDeclinesWhatItCannotStore(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		frame *hub.Frame
		want  func(Stats) uint64
	}{
		{"nil frame", nil, func(s Stats) uint64 { return s.Frames }},
		{"audio", mediatest.AudioFrame(0, 32), func(s Stats) uint64 { return s.AudioDropped }},
		{"no kind", &hub.Frame{Data: []byte{1, 2, 3}}, func(s Stats) uint64 { return s.Skipped }},
		{"video before parameter sets", mediatest.VideoFrame(au.CodecH264, 0, true, payloadLen),
			func(s Stats) uint64 { return s.Skipped }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d := newDriver(t, Config{})
			d.write(t, tc.frame)
			d.finish(t)

			if got := d.obj.keys(); len(got) != 0 {
				t.Fatalf("stored %v", got)
			}
			if tc.frame != nil && tc.want(d.rec.Stats()) == 0 {
				t.Errorf("Stats = %+v, want the frame counted", d.rec.Stats())
			}
		})
	}
}

// TestSinkRejectsUnusableDecoderConfiguration checks that a stream that can
// never be muxed ends its own subscription rather than counting frames forever.
func TestSinkRejectsUnusableDecoderConfiguration(t *testing.T) {
	t.Parallel()

	d := newDriver(t, Config{})
	f := mediatest.VideoFrame(au.CodecH264, 0, true, payloadLen)
	f.Params = &au.ParamSets{SPS: []byte{0x67}} // no PPS: no decoder can start

	err := d.sink.WriteFrame(t.Context(), f)
	if !errors.Is(err, fmp4.ErrIncompleteParams) {
		t.Fatalf("WriteFrame = %v, want %v", err, fmp4.ErrIncompleteParams)
	}
	if !strings.Contains(err.Error(), d.sink.key.String()) {
		t.Errorf("error %q does not name the stream", err)
	}
}

// TestSinkStopsOnContextAndAfterClose covers the two ways a subscription ends
// from the sink's own point of view.
func TestSinkStopsOnContextAndAfterClose(t *testing.T) {
	t.Parallel()

	d := newDriver(t, Config{})
	f := mediatest.VideoFrame(au.CodecH264, 0, true, payloadLen)
	f.Params = mediatest.H264Params(1280, 720)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := d.sink.WriteFrame(ctx, f); !errors.Is(err, context.Canceled) {
		t.Errorf("WriteFrame with a cancelled context = %v, want %v", err, context.Canceled)
	}

	if err := d.sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Close is idempotent: the hub promises one call, but shutdown paths in
	// main are not always as tidy as the hub.
	if err := d.sink.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := d.sink.WriteFrame(t.Context(), f); !errors.Is(err, ErrClosed) {
		t.Errorf("WriteFrame after Close = %v, want %v", err, ErrClosed)
	}
}

// TestRecordingInfoTracksTheOpenSegment checks the operator-facing view of a
// running recording, which is what answers "is it actually recording".
func TestRecordingInfoTracksTheOpenSegment(t *testing.T) {
	t.Parallel()

	d := newDriver(t, Config{SegmentBytes: 1 << 20})
	if got := d.sink.Info(); got.Frames != 0 || got.OpenSegment != "" {
		t.Fatalf("Info before any frame = %+v, want an idle recording", got)
	}

	// Two GOPs in, exactly one has been cut into a fragment and put in the open
	// segment; the second is still buffered in the muxer. Frames counts the
	// first, because a frame the muxer merely accepted is not yet footage
	// anybody could retrieve — the fragment it lands in can still be discarded.
	d.push(t, 2*gopFrames)
	got := d.sink.Info()
	if got.Frames != uint64(gopFrames) {
		t.Errorf("Info().Frames = %d, want %d: only the fragment already in the segment counts",
			got.Frames, gopFrames)
	}
	if got.OpenSegment == "" || got.OpenBytes == 0 {
		t.Errorf("Info() = %+v, want an open segment with bytes in it", got)
	}
	if got.LastFrameAt != testEpoch {
		t.Errorf("Info().LastFrameAt = %v, want the injected clock's instant %v", got.LastFrameAt, testEpoch)
	}

	// Closing flushes the buffered GOP into the segment, so now everything
	// pushed is accounted for.
	d.finish(t)
	if got := d.sink.Info(); got.Segments != 1 || got.Bytes == 0 || got.OpenSegment != "" {
		t.Errorf("Info after Close = %+v, want one sealed segment and nothing open", got)
	}
	if got := d.sink.Info().Frames; got != uint64(2*gopFrames) {
		t.Errorf("Info().Frames after Close = %d, want %d", got, 2*gopFrames)
	}
}

// TestFrameStatCountsOnlyWhatWasStored is the counter's whole contract.
//
// A device that stops emitting key frames makes the muxer produce fragments no
// segment may legally start with, and they are discarded. Counting a frame when
// the muxer accepted it reported those discards as recorded footage: a run that
// stored a single 5-sample fragment claimed 323 frames. After an incident that
// number is what an operator uses to decide whether the video exists, so it has
// to mean what its name says.
func TestFrameStatCountsOnlyWhatWasStored(t *testing.T) {
	t.Parallel()

	// One key frame, then a long run without another, with a size trigger tiny
	// enough that the hard cap seals the segment almost immediately.
	d := newDriver(t, Config{SegmentBytes: 1})
	params := mediatest.H264Params(1280, 720)
	const pushed = 40
	for i := range pushed {
		f := mediatest.VideoFrame(au.CodecH264, time.Duration(i)*frameStep, i == 0, payloadLen)
		if i == 0 {
			f.Params = params
		}
		d.write(t, f)
	}
	d.finish(t)

	keys := d.obj.keys()
	if len(keys) != 1 {
		t.Fatalf("stored %d segments, want exactly one: %v", len(keys), keys)
	}
	stored := storedSamples(t, d.obj.object(keys[0]))
	if stored == 0 || stored >= pushed {
		t.Fatalf("the stored segment holds %d of %d samples; the test needs most of them discarded",
			stored, pushed)
	}

	if st := d.rec.Stats(); st.Frames != uint64(stored) {
		t.Errorf("Stats.Frames = %d, want %d: the frames actually in the stored segment", st.Frames, stored)
	}
	if got := d.sink.Info().Frames; got != uint64(stored) {
		t.Errorf("Info().Frames = %d, want %d", got, stored)
	}
	// Nothing is lost from the books: what was not stored is counted as
	// skipped, so the two together still account for every frame pushed.
	if st := d.rec.Stats(); st.Frames+st.Skipped != pushed {
		t.Errorf("Frames+Skipped = %d, want %d: every frame must be accounted for",
			st.Frames+st.Skipped, pushed)
	}
}
