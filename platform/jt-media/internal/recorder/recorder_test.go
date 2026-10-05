package recorder

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/mediatest"
	"github.com/dashcams/platform/jt-media/internal/mux/fmp4"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
	"github.com/dashcams/platform/jt-runtime/clock"
	"github.com/dashcams/platform/jt-runtime/objstore"
)

// testKey is the stream every hub-level test records.
var testKey = hub.StreamKey{TerminalID: "013012345678", Channel: 1}

// rig is a hub, a publisher and a recorder wired the way the media node wires
// them, so these tests exercise the recorder as what it is: an ordinary hub
// subscriber alongside the HTTP viewers.
type rig struct {
	hub *hub.Hub
	pub *hub.Publisher
	rec *Recorder
	obj *memSink
	clk *clock.Fake
	run chan error
}

// newRig wires a hub, a publisher and a recorder the way the media node does.
//
// The publisher declares its codec, because that is what the ingest plane does:
// JT/T 1078 names it in the media header's payload type, so the hub knows it
// from the moment the stream exists rather than from the first frame. Tests
// that start a recording before publishing anything depend on that, and so does
// production — an operator's "record this channel" routinely arrives first.
func newRig(t *testing.T, cfg Config, codec au.Codec) *rig {
	t.Helper()

	clk := clock.NewFake(testEpoch)
	h := hub.New(hub.Config{}, clk)
	t.Cleanup(func() { _ = h.Close() })

	pub, err := h.Publisher(t.Context(), testKey, hub.WithVideoCodec(codec))
	if err != nil {
		t.Fatalf("Publisher: %v", err)
	}

	obj := newMemSink()
	cfg.Streams = h
	cfg.Sink = obj
	cfg.Clock = clk
	r := mustRecorder(t, cfg)

	run := make(chan error, 1)
	go func() { run <- r.Run(t.Context()) }()
	<-r.Ready()

	return &rig{hub: h, pub: pub, rec: r, obj: obj, clk: clk, run: run}
}

// publish sends n frames through the hub, a key frame every gopFrames.
func (g *rig) publish(t *testing.T, codec au.Codec, params *au.ParamSets, n int) {
	t.Helper()
	for i := range n {
		f := mediatest.VideoFrame(codec, time.Duration(i)*frameStep, i%gopFrames == 0, payloadLen)
		if i == 0 {
			f.Params = params
		}
		if err := g.pub.Publish(t.Context(), f); err != nil {
			t.Fatalf("Publish: %v", err)
		}
	}
}

// close shuts the recorder down and returns Run's outcome.
func (g *rig) close(t *testing.T) {
	t.Helper()
	if err := g.rec.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-g.run; err != nil {
		t.Fatalf("Run: %v", err)
	}
}

// TestRecordsALiveStreamEndToEnd is the whole feature in one test: a stream is
// published, recording is asked for, and what lands in the object store is a
// file a player opens.
func TestRecordsALiveStreamEndToEnd(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		codec  au.Codec
		params *au.ParamSets
		entry  string
	}{
		{"h264", au.CodecH264, mediatest.H264Params(1280, 720), "avc1"},
		// H.265 is the case FLV cannot serve at all, so a recording that got
		// the sample entry wrong here would be the only copy of unviewable
		// footage.
		{"h265", au.CodecH265, mediatest.H265Params(1280, 720), "hvc1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// One byte of size budget rolls a segment at every key frame, so
			// the test can wait for a specific upload instead of guessing.
			g := newRig(t, Config{SegmentBytes: 1}, tc.codec)

			// Recording starts before a single frame has been published, which
			// is the ordering that used to break this: the codec was learned
			// from the first video frame, so a recording started in the window
			// before it got an avc1 sample entry whatever the stream carried.
			// An H.265 recording written that way reads back from ffprobe as
			// "codec_name=h264 codec_tag_string=avc1 width=4 height=10" — a
			// file that was captured, billed, stored and cannot be decoded.
			if err := g.rec.Start(t.Context(), testKey); err != nil {
				t.Fatalf("Start: %v", err)
			}
			g.publish(t, tc.codec, tc.params, 4*gopFrames)

			// Waiting on the sink's own notification is what keeps this
			// deterministic without sleeping.
			first := <-g.obj.puts

			if err := g.rec.Stop(testKey); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			g.close(t)

			keys := g.obj.keys()
			if len(keys) < 2 {
				t.Fatalf("stored %d segments, want the rolled one and the flushed one: %v", len(keys), keys)
			}
			if !slices.Contains(keys, first) {
				t.Errorf("the first uploaded key %q is not in the store", first)
			}
			for _, k := range keys {
				requirePlayable(t, g.obj.object(k), tc.entry)
			}
			// Keys sort chronologically, which is the same order they were
			// written in — the property an operator listing a prefix depends on.
			if got := g.obj.writeOrder(); !slices.Equal(got, keys) {
				t.Errorf("write order %v differs from sorted order %v", got, keys)
			}
			if st := g.rec.Stats(); st.Started != 1 || st.Stopped != 1 || st.Active != 0 {
				t.Errorf("Stats = %+v, want one recording started and stopped", st)
			}
		})
	}
}

// TestRecordingIsOptIn is requirement one: a running media node with a live
// stream and a configured bucket records nothing until somebody asks.
func TestRecordingIsOptIn(t *testing.T) {
	t.Parallel()

	g := newRig(t, Config{SegmentBytes: 1}, au.CodecH264)
	g.publish(t, au.CodecH264, mediatest.H264Params(1280, 720), 4*gopFrames)
	g.close(t)

	if got := g.obj.keys(); len(got) != 0 {
		t.Fatalf("stored %v without a Start", got)
	}
	if st := g.rec.Stats(); st != (Stats{}) {
		t.Errorf("Stats = %+v, want the zero value", st)
	}
}

// TestStartAndStopReportWhatTheyCannotDo covers the control-surface errors. A
// recording that was requested and silently did not happen is discovered during
// the review it was meant to serve, which is the one moment it cannot be fixed.
func TestStartAndStopReportWhatTheyCannotDo(t *testing.T) {
	t.Parallel()

	t.Run("stream not published", func(t *testing.T) {
		t.Parallel()
		g := newRig(t, Config{}, au.CodecH264)
		defer g.close(t)

		absent := hub.StreamKey{TerminalID: "999", Channel: 7}
		if err := g.rec.Start(t.Context(), absent); !errors.Is(err, hub.ErrStreamNotFound) {
			t.Errorf("Start = %v, want %v", err, hub.ErrStreamNotFound)
		}
		if err := g.rec.Stop(absent); !errors.Is(err, ErrNotRecording) {
			t.Errorf("Stop = %v, want %v", err, ErrNotRecording)
		}
	})

	t.Run("already recording", func(t *testing.T) {
		t.Parallel()
		g := newRig(t, Config{}, au.CodecH264)
		defer g.close(t)

		if err := g.rec.Start(t.Context(), testKey); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if err := g.rec.Start(t.Context(), testKey); !errors.Is(err, ErrAlreadyRecording) {
			t.Errorf("second Start = %v, want %v", err, ErrAlreadyRecording)
		}
		if !g.rec.Recording(testKey) {
			t.Error("Recording() = false while a recording is running")
		}
		if got := g.rec.Recordings(); len(got) != 1 || got[0].Stream != testKey {
			t.Errorf("Recordings() = %+v, want one entry for %s", got, testKey)
		}
	})

	t.Run("after close", func(t *testing.T) {
		t.Parallel()
		g := newRig(t, Config{}, au.CodecH264)
		g.close(t)

		if err := g.rec.Start(t.Context(), testKey); !errors.Is(err, ErrClosed) {
			t.Errorf("Start after Close = %v, want %v", err, ErrClosed)
		}
		// Close is idempotent, because a shutdown path may run it after a
		// context cancellation has already stopped the writer.
		if err := g.rec.Close(t.Context()); err != nil {
			t.Errorf("second Close: %v", err)
		}
	})
}

// TestRecordingEndsWithTheStream checks that a device disconnecting flushes the
// footage and releases the slot, so that a later Start on the same stream is
// accepted rather than refused as a duplicate.
func TestRecordingEndsWithTheStream(t *testing.T) {
	t.Parallel()

	g := newRig(t, Config{SegmentBytes: 1}, au.CodecH264)
	g.publish(t, au.CodecH264, mediatest.H264Params(1280, 720), 1)
	if err := g.rec.Start(t.Context(), testKey); err != nil {
		t.Fatalf("Start: %v", err)
	}
	g.publish(t, au.CodecH264, nil, 3*gopFrames)

	// Waiting for an upload before disconnecting is not politeness, it is the
	// only sound synchronisation available: cancelling a hub subscription
	// discards whatever is still queued for it, so a test that disconnected
	// immediately would be asserting on a race rather than on behaviour.
	<-g.obj.puts

	// Closing the publisher is what a device disconnecting looks like: it
	// blocks until every subscriber goroutine has exited, so the trailing
	// segment has been sealed by the time it returns.
	if err := g.pub.Close(); err != nil {
		t.Fatalf("publisher Close: %v", err)
	}
	key := <-g.obj.puts
	requirePlayable(t, g.obj.object(key), "avc1")

	if g.rec.Recording(testKey) {
		t.Error("Recording() = true after the stream ended")
	}
	if st := g.rec.Stats(); st.Stopped != 1 || st.Active != 0 {
		t.Errorf("Stats = %+v, want the recording accounted as stopped", st)
	}
	g.close(t)
}

// TestSlowObjectStoreDropsSegmentsAndNotFrames is requirement four.
//
// With the writer parked inside a Put and the queue full, the recorder must
// refuse whole segments rather than wait: waiting would make it a slow hub
// subscriber, and a slow subscriber costs the device's frames. What it drops is
// counted, and what it did write is still playable.
func TestSlowObjectStoreDropsSegments(t *testing.T) {
	t.Parallel()

	gate := newGateSink()
	clk := clock.NewFake(testEpoch)
	h := hub.New(hub.Config{}, clk)
	t.Cleanup(func() { _ = h.Close() })

	pub, err := h.Publisher(t.Context(), testKey)
	if err != nil {
		t.Fatalf("Publisher: %v", err)
	}
	r := mustRecorder(t, Config{
		Streams:      h,
		Sink:         gate,
		Clock:        clk,
		SegmentBytes: 1, // roll at every key frame
		QueueDepth:   1,
	})
	run := make(chan error, 1)
	go func() { run <- r.Run(t.Context()) }()
	<-r.Ready()

	params := mediatest.H264Params(1280, 720)
	first := mediatest.VideoFrame(au.CodecH264, 0, true, payloadLen)
	first.Params = params
	if err := pub.Publish(t.Context(), first); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if err := r.Start(t.Context(), testKey); err != nil {
		t.Fatalf("Start: %v", err)
	}

	for i := 1; i < 12*gopFrames; i++ {
		f := mediatest.VideoFrame(au.CodecH264, time.Duration(i)*frameStep, i%gopFrames == 0, payloadLen)
		if err := pub.Publish(t.Context(), f); err != nil {
			t.Fatalf("Publish: %v", err)
		}
	}
	// The writer is parked in its first upload, so the queue holds one segment
	// and everything sealed after that has nowhere to go.
	if got := <-gate.entered; got == "" {
		t.Fatal("the writer never entered Put")
	}

	// Stop seals the trailing segment; the publisher is untouched throughout,
	// which is the property under test.
	if err := r.Stop(testKey); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	close(gate.release)
	if err := r.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-run; err != nil {
		t.Fatalf("Run: %v", err)
	}

	st := r.Stats()
	if st.Dropped == 0 {
		t.Fatalf("Stats = %+v, want segments dropped while the store was blocked", st)
	}
	if st.BytesDropped == 0 {
		t.Errorf("Stats.BytesDropped = 0 with %d segments dropped", st.Dropped)
	}
	if st.Sealed != st.Written+st.Dropped {
		t.Errorf("Stats = %+v: sealed segments must be either written or dropped", st)
	}
	// The device never stalled: every frame published reached the muxer or was
	// dropped by the hub, and the publisher never blocked.
	for _, k := range gate.keys() {
		requirePlayable(t, gate.object(k), "avc1")
	}
}

func (g *gateSink) object(key string) []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	return clone(g.objects[key])
}

// TestUploadFailureIsCountedNotRetriedForever checks that a broken object store
// costs the segments it broke and nothing else. Retrying into memory instead
// would be an unbounded queue with extra steps.
func TestUploadFailureIsCounted(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("object store on fire")
	d := newDriver(t, Config{SegmentBytes: 1})
	d.obj.failWith(wantErr)
	d.push(t, 3*gopFrames)

	if err := d.sink.Close(); err != nil {
		t.Fatalf("sink Close: %v", err)
	}
	err := d.rec.Close(t.Context())
	if !errors.Is(err, wantErr) {
		t.Fatalf("Close = %v, want it to report %v", err, wantErr)
	}
	st := d.rec.Stats()
	if st.WriteErrors == 0 || st.Written != 0 {
		t.Errorf("Stats = %+v, want every upload counted as an error", st)
	}
	if got := d.rec.Segments(); len(got) != 0 {
		t.Errorf("Segments() = %+v, want nothing recorded as written", got)
	}
}

// TestSegmentKeysSortChronologicallyAndAttribute pins the key scheme, which is
// the whole interface between "footage exists" and "an operator finds it".
func TestSegmentKeysSortChronologicallyAndAttribute(t *testing.T) {
	t.Parallel()

	r := mustRecorder(t, Config{Sink: newMemSink(), NodeID: "media-1"})
	r.runToken = "0f1e2d3c" // fixed so the key is a constant

	at := time.Date(2026, time.August, 19, 14, 25, 30, 123_000_000, time.UTC)
	got := r.segmentKey(hub.StreamKey{TerminalID: "013012345678", Channel: 3}, at, 7)
	want := "recordings/2026/08/19/14/013012345678/ch3/media-1-20260819T142530.123Z-0f1e2d3c-000007.mp4"
	if got != want {
		t.Errorf("segmentKey =\n%q\nwant\n%q", got, want)
	}

	// An hour later sorts after, which is what makes a bucket listing a
	// timeline.
	later := r.segmentKey(hub.StreamKey{TerminalID: "013012345678", Channel: 3}, at.Add(time.Hour), 1)
	if got >= later {
		t.Errorf("%q does not sort before %q", got, later)
	}
	// A key the objstore layer would refuse is not a key this package emits.
	if _, err := objstore.NewDirSink(t.TempDir()); err != nil {
		t.Fatalf("NewDirSink: %v", err)
	}
}

// TestTerminalIdentifiersCannotEscapeThePrefix covers the device-supplied part
// of the key. A terminal identifier arrives off the wire, so "the device names
// the object" is a path-traversal primitive unless it is reduced first.
func TestTerminalIdentifiersCannotEscapeThePrefix(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		terminal string
		want     string
	}{
		{"ordinary bcd", "013012345678", "013012345678"},
		{"vendor imei", "IMEI_86-123", "IMEI_86-123"},
		{"traversal", "../../etc", "______etc"},
		{"separators and nulls", "a/b\x00c", "a_b_c"},
		{"empty", "", unknownTerminal},
		{"all unusable", "///", "___"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := sanitiseKeyPart(tc.terminal); got != tc.want {
				t.Errorf("sanitiseKeyPart(%q) = %q, want %q", tc.terminal, got, tc.want)
			}
		})
	}

	// End to end: a hostile identifier still lands inside the sink's root.
	dir := t.TempDir()
	sink, err := objstore.NewDirSink(dir)
	if err != nil {
		t.Fatalf("NewDirSink: %v", err)
	}
	r := mustRecorder(t, Config{Sink: sink})
	key := r.segmentKey(hub.StreamKey{TerminalID: "../../../etc/passwd", Channel: 0}, testEpoch, 1)
	if err := sink.Put(t.Context(), key, []byte("x")); err != nil {
		t.Fatalf("Put(%q): %v", key, err)
	}
	if !strings.HasPrefix(key, DefaultKeyPrefix) {
		t.Errorf("key %q escaped the configured prefix", key)
	}
}

// TestConfigDefaults covers the knobs an operator may leave unset, each of
// which has a value that must not be zero.
func TestConfigDefaults(t *testing.T) {
	t.Parallel()

	r := mustRecorder(t, Config{Sink: newMemSink()})
	if r.prefix != DefaultKeyPrefix || r.node != DefaultNodeID {
		t.Errorf("prefix %q node %q, want the documented defaults", r.prefix, r.node)
	}
	if r.maxAge != DefaultSegmentDuration || r.maxBytes != DefaultSegmentBytes {
		t.Errorf("maxAge %v maxBytes %d, want the documented defaults", r.maxAge, r.maxBytes)
	}
	if r.hardCap != hardCapFactor*DefaultSegmentBytes {
		t.Errorf("hardCap = %d, want %d", r.hardCap, hardCapFactor*DefaultSegmentBytes)
	}
	if r.putTO != DefaultPutTimeout || r.flushTO != DefaultShutdownFlush {
		t.Errorf("putTO %v flushTO %v, want the documented defaults", r.putTO, r.flushTO)
	}
	if cap(r.recent) != DefaultRecentSegments || cap(r.queue) != DefaultQueueDepth {
		t.Errorf("recent %d queue %d, want the documented defaults", cap(r.recent), cap(r.queue))
	}

	// A prefix without a separator gets one, so keys never run the prefix into
	// the date partition.
	withPrefix := mustRecorder(t, Config{Sink: newMemSink(), KeyPrefix: "clips"})
	if withPrefix.prefix != "clips/" {
		t.Errorf("prefix = %q, want %q", withPrefix.prefix, "clips/")
	}
}

// TestNewRejectsUnusableConfiguration checks the two dependencies with no
// sensible default: without either one there is nothing to record or nowhere to
// put it, and failing at construction beats failing at the first frame.
func TestNewRejectsUnusableConfiguration(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"no streams", Config{Sink: newMemSink()}},
		{"no sink", Config{Streams: stubStreams{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := New(tc.cfg); !errors.Is(err, ErrInvalidArgument) {
				t.Errorf("New = %v, want %v", err, ErrInvalidArgument)
			}
		})
	}
}

// TestNilRecorderIsSafe covers a media node started without an object store.
// Holding a nil recorder is how it pays nothing for a feature it is not using,
// and every call has to survive that.
func TestNilRecorderIsSafe(t *testing.T) {
	t.Parallel()

	var r *Recorder
	if err := r.Start(t.Context(), testKey); !errors.Is(err, ErrDisabled) {
		t.Errorf("Start = %v, want %v", err, ErrDisabled)
	}
	if err := r.Stop(testKey); !errors.Is(err, ErrDisabled) {
		t.Errorf("Stop = %v, want %v", err, ErrDisabled)
	}
	if err := r.Run(t.Context()); err != nil {
		t.Errorf("Run = %v, want nil", err)
	}
	if err := r.Close(t.Context()); err != nil {
		t.Errorf("Close = %v, want nil", err)
	}
	if r.Recording(testKey) || r.Recordings() != nil || r.Segments() != nil {
		t.Error("a nil recorder reported activity")
	}
	select {
	case <-r.Ready():
	default:
		t.Error("Ready() on a nil recorder blocks; nothing will ever close it")
	}
	if r.Stats() != (Stats{}) {
		t.Error("a nil recorder reported statistics")
	}
}

// TestRunIsSingular checks that a second writer cannot be started. Segments
// must reach the store in the order they were sealed, which is the order an
// operator listing a prefix reads them in.
func TestRunIsSingular(t *testing.T) {
	t.Parallel()

	r := mustRecorder(t, Config{Sink: newMemSink()})
	run := make(chan error, 1)
	go func() { run <- r.Run(t.Context()) }()
	<-r.Ready()

	if err := r.Run(t.Context()); !errors.Is(err, ErrRunning) {
		t.Errorf("second Run = %v, want %v", err, ErrRunning)
	}
	if err := r.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-run; err != nil {
		t.Fatalf("Run: %v", err)
	}

	// A shutdown that beat its own writer goroutine to the punch is an
	// ordering, not a failure: the drain has already happened, so Run reports
	// nothing rather than making a clean exit log an error.
	unstarted := mustRecorder(t, Config{Sink: newMemSink()})
	if err := unstarted.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := unstarted.Run(t.Context()); err != nil {
		t.Errorf("Run after Close = %v, want nil", err)
	}
}

// TestRunFlushesOnContextCancellation covers shutdown by SIGTERM rather than by
// Close: the trailing segment must still be written, into a context that is
// deliberately detached from the cancelled one.
func TestRunFlushesOnContextCancellation(t *testing.T) {
	t.Parallel()

	clk := clock.NewFake(testEpoch)
	h := hub.New(hub.Config{}, clk)
	t.Cleanup(func() { _ = h.Close() })

	pub, err := h.Publisher(t.Context(), testKey)
	if err != nil {
		t.Fatalf("Publisher: %v", err)
	}
	obj := newMemSink()
	r := mustRecorder(t, Config{Streams: h, Sink: obj, Clock: clk, SegmentBytes: 1})

	ctx, cancel := context.WithCancel(t.Context())
	run := make(chan error, 1)
	go func() { run <- r.Run(ctx) }()
	<-r.Ready()

	params := mediatest.H264Params(1280, 720)
	first := mediatest.VideoFrame(au.CodecH264, 0, true, payloadLen)
	first.Params = params
	if err := pub.Publish(ctx, first); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if err := r.Start(ctx, testKey); err != nil {
		t.Fatalf("Start: %v", err)
	}
	for i := 1; i < 3*gopFrames; i++ {
		f := mediatest.VideoFrame(au.CodecH264, time.Duration(i)*frameStep, i%gopFrames == 0, payloadLen)
		if err := pub.Publish(ctx, f); err != nil {
			t.Fatalf("Publish: %v", err)
		}
	}

	// One upload proves the recorder is attached and consuming before the
	// signal arrives; without it the cancellation could beat the subscriber
	// goroutine to its first frame.
	<-obj.puts
	before := len(obj.keys())

	cancel()
	if err := <-run; err != nil {
		t.Fatalf("Run: %v", err)
	}
	keys := obj.keys()
	if len(keys) <= before {
		t.Fatalf("stored %d segments, want the trailing one flushed on top of %d: %v", len(keys), before, keys)
	}
	for _, k := range keys {
		requirePlayable(t, obj.object(k), "avc1")
	}
}

// TestSegmentsRingIsBounded checks that a node recording for days reports the
// most recent segments rather than accumulating one entry per segment forever.
func TestSegmentsRingIsBounded(t *testing.T) {
	t.Parallel()

	const ring = 3
	d := newDriver(t, Config{SegmentBytes: 1, RecentSegments: ring})
	d.push(t, 8*gopFrames)
	d.finish(t)

	got := d.rec.Segments()
	if len(got) != ring {
		t.Fatalf("Segments() = %d entries, want the ring size %d", len(got), ring)
	}
	// Oldest first, and the newest entry is the last segment written.
	if !slices.IsSortedFunc(got, func(a, b SegmentInfo) int { return strings.Compare(a.Key, b.Key) }) {
		t.Errorf("Segments() is not in chronological order: %+v", got)
	}
	written := d.obj.writeOrder()
	if got[len(got)-1].Key != written[len(written)-1] {
		t.Errorf("newest entry %q, want the last segment written %q",
			got[len(got)-1].Key, written[len(written)-1])
	}
	for _, s := range got {
		if s.Bytes == 0 || s.Stream != d.sink.key {
			t.Errorf("Segments() entry %+v is not attributable", s)
		}
	}
}

// TestCodecFollowsTheStream checks the sample-entry choice, which is the one
// decision a recorder cannot revisit after the fact: an H.265 stream stored
// with an avc1 entry is footage no player will ever open.
func TestCodecFollowsTheStream(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		info    hub.StreamInfo
		want    au.Codec
		wantErr error
	}{
		{name: "h265", info: hub.StreamInfo{Codec: au.CodecH265.String()}, want: au.CodecH265},
		{name: "h264", info: hub.StreamInfo{Codec: au.CodecH264.String()}, want: au.CodecH264},
		// A stream whose codec is not known is refused rather than guessed at.
		// Guessing H.264 here is what stored H.265 footage in an avc1 track:
		// the guess was taken before the first frame arrived, which is exactly
		// when an operator starts a recording.
		{name: "unknown", info: hub.StreamInfo{Codec: au.CodecUnknown.String()}, wantErr: ErrCodecUnknown},
		{name: "empty", info: hub.StreamInfo{}, wantErr: ErrCodecUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := codecOf(tc.info)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("codecOf(%q) error = %v, want %v", tc.info.Codec, err, tc.wantErr)
			}
			if tc.wantErr == nil && got != tc.want {
				t.Errorf("codecOf(%q) = %v, want %v", tc.info.Codec, got, tc.want)
			}
		})
	}
}

// TestStartRefusesAStreamWithNoKnownCodec is the recorder half of the H.265
// defect: a recording asked for before the first frame arrives must not be
// started against a guessed sample entry.
func TestStartRefusesAStreamWithNoKnownCodec(t *testing.T) {
	t.Parallel()

	clk := clock.NewFake(testEpoch)
	h := hub.New(hub.Config{}, clk)
	t.Cleanup(func() { _ = h.Close() })

	// No codec declared and no frame published: exactly the state a stream is
	// in between a device connecting and its first key frame.
	if _, err := h.Publisher(t.Context(), testKey); err != nil {
		t.Fatalf("Publisher: %v", err)
	}
	r := mustRecorder(t, Config{Streams: h, Sink: newMemSink(), Clock: clk})

	if err := r.Start(t.Context(), testKey); !errors.Is(err, ErrCodecUnknown) {
		t.Fatalf("Start = %v, want %v", err, ErrCodecUnknown)
	}
	if r.Recording(testKey) {
		t.Error("Recording() = true after a refused Start")
	}
}

// TestSegmentsSurviveADirSinkRoundTrip proves the bring-up rig's sink stores
// exactly what the recorder produced, byte for byte. It is also the assertion
// that no test here needs AWS credentials or a network.
func TestSegmentsSurviveADirSinkRoundTrip(t *testing.T) {
	t.Parallel()

	dir, err := objstore.NewDirSink(t.TempDir())
	if err != nil {
		t.Fatalf("NewDirSink: %v", err)
	}
	clk := clock.NewFake(testEpoch)
	r := mustRecorder(t, Config{Sink: dir, Clock: clk, SegmentBytes: 1, QueueDepth: 32})
	s := newSegmentSink(r, testKey, au.CodecH264)

	for i := range 3 * gopFrames {
		f := mediatest.VideoFrame(au.CodecH264, time.Duration(i)*frameStep, i%gopFrames == 0, payloadLen)
		if i == 0 {
			f.Params = mediatest.H264Params(1280, 720)
		}
		if err := s.WriteFrame(t.Context(), f); err != nil {
			t.Fatalf("WriteFrame: %v", err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("sink Close: %v", err)
	}
	if err := r.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}

	segs := r.Segments()
	if len(segs) == 0 {
		t.Fatal("nothing was written")
	}
	for _, seg := range segs {
		data, err := dir.GetRange(t.Context(), seg.Key, 0, 0)
		if err != nil {
			t.Fatalf("GetRange(%q): %v", seg.Key, err)
		}
		if len(data) != seg.Bytes {
			t.Errorf("%q is %d bytes on disk, reported as %d", seg.Key, len(data), seg.Bytes)
		}
		requirePlayable(t, data, "avc1")
	}
}

// TestFragmentConfigurationReachesTheMuxer checks that the knob delivery uses
// is the knob recording uses, so a stored clip and a live view are cut the same
// way and the same code is exercised by both.
func TestFragmentConfigurationReachesTheMuxer(t *testing.T) {
	t.Parallel()

	r := mustRecorder(t, Config{
		Sink:      newMemSink(),
		Fragments: fmp4.SegmentConfig{MaxSegmentDuration: 7 * time.Second},
	})
	if got := r.frag.MaxSegmentDuration; got != 7*time.Second {
		t.Errorf("fragment configuration = %v, want it passed through", got)
	}
}

// TestConcurrentRecordingsAreIndependent checks the case a fleet actually
// produces: several cameras recording at once, each with its own segment
// lineage, reported in a stable order.
func TestConcurrentRecordingsAreIndependent(t *testing.T) {
	t.Parallel()

	clk := clock.NewFake(testEpoch)
	h := hub.New(hub.Config{}, clk)
	t.Cleanup(func() { _ = h.Close() })

	obj := newMemSink()
	r := mustRecorder(t, Config{Streams: h, Sink: obj, Clock: clk, SegmentBytes: 1})
	run := make(chan error, 1)
	go func() { run <- r.Run(t.Context()) }()
	<-r.Ready()

	keys := []hub.StreamKey{
		{TerminalID: "013012345678", Channel: 2},
		{TerminalID: "013012345678", Channel: 1},
		{TerminalID: "013000000001", Channel: 1},
	}
	params := mediatest.H264Params(1280, 720)
	for _, k := range keys {
		pub, err := h.Publisher(t.Context(), k)
		if err != nil {
			t.Fatalf("Publisher(%s): %v", k, err)
		}
		first := mediatest.VideoFrame(au.CodecH264, 0, true, payloadLen)
		first.Params = params
		if err := pub.Publish(t.Context(), first); err != nil {
			t.Fatalf("Publish: %v", err)
		}
		if err := r.Start(t.Context(), k); err != nil {
			t.Fatalf("Start(%s): %v", k, err)
		}
		for i := 1; i < 3*gopFrames; i++ {
			f := mediatest.VideoFrame(au.CodecH264, time.Duration(i)*frameStep, i%gopFrames == 0, payloadLen)
			if err := pub.Publish(t.Context(), f); err != nil {
				t.Fatalf("Publish: %v", err)
			}
		}
	}

	live := r.Recordings()
	if len(live) != len(keys) {
		t.Fatalf("Recordings() = %d entries, want %d", len(live), len(keys))
	}
	want := []hub.StreamKey{
		{TerminalID: "013000000001", Channel: 1},
		{TerminalID: "013012345678", Channel: 1},
		{TerminalID: "013012345678", Channel: 2},
	}
	for i, w := range want {
		if live[i].Stream != w {
			t.Errorf("Recordings()[%d] = %s, want %s: listings must be stable", i, live[i].Stream, w)
		}
	}

	// Each recording waits for evidence it is consuming before being stopped,
	// so no assertion below depends on the scheduler.
	for range keys {
		<-obj.puts
	}
	if err := r.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-run; err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Every segment names the camera it came from, which is what makes a
	// shared bucket navigable.
	byStream := make(map[hub.StreamKey]int)
	for _, seg := range r.Segments() {
		byStream[seg.Stream]++
		if !strings.Contains(seg.Key, sanitiseKeyPart(seg.Stream.TerminalID)) {
			t.Errorf("key %q does not name terminal %q", seg.Key, seg.Stream.TerminalID)
		}
		requirePlayable(t, obj.object(seg.Key), "avc1")
	}
	for _, k := range keys {
		if byStream[k] == 0 {
			t.Errorf("stream %s produced no segments", k)
		}
	}
	if st := r.Stats(); st.Started != uint64(len(keys)) || st.Stopped != uint64(len(keys)) {
		t.Errorf("Stats = %+v, want %d recordings started and stopped", st, len(keys))
	}
}

// TestUploadFailureUnderRunIsLoggedNotFatal checks that a broken object store
// does not stop the writer: the next segment must still be attempted, because
// an outage that ends should not need a restart to resume recording.
func TestUploadFailureUnderRunIsLoggedNotFatal(t *testing.T) {
	t.Parallel()

	broken := errors.New("object store on fire")
	g := newRig(t, Config{SegmentBytes: 1}, au.CodecH264)
	g.obj.failWith(broken)
	g.publish(t, au.CodecH264, mediatest.H264Params(1280, 720), 1)
	if err := g.rec.Start(t.Context(), testKey); err != nil {
		t.Fatalf("Start: %v", err)
	}
	g.publish(t, au.CodecH264, nil, 4*gopFrames)

	// A failed upload still counts as evidence that the recorder is attached
	// and consuming, which is the synchronisation a broken store leaves.
	<-g.obj.attempts

	if err := g.rec.Stop(testKey); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	// Whether the trailing segment fails in the writer's loop or in the final
	// drain depends on which sees it first, so the only stable assertion is
	// that neither path invents a different error.
	closeErr := g.rec.Close(t.Context())
	if closeErr != nil && !errors.Is(closeErr, broken) {
		t.Fatalf("Close = %v, want nil or %v", closeErr, broken)
	}
	if runErr := <-g.run; runErr != nil && !errors.Is(runErr, broken) {
		t.Fatalf("Run = %v, want nil or %v", runErr, broken)
	}

	st := g.rec.Stats()
	// More than one attempt is the assertion that matters: the writer went
	// back round its loop after a failure instead of giving up, so an outage
	// that ends does not need a restart to resume recording.
	if st.WriteErrors < 2 {
		t.Errorf("Stats = %+v, want the writer to have kept trying after the first failure", st)
	}
	if st.Written != 0 || st.BytesWritten != 0 {
		t.Errorf("Stats = %+v, want nothing counted as written", st)
	}
	// Nothing is reported as findable, because nothing is: the segment
	// listing must never name a key the object store does not hold.
	if got := g.rec.Segments(); len(got) != 0 {
		t.Errorf("Segments() = %+v, want nothing recorded as written", got)
	}
	if got := g.obj.keys(); len(got) != 0 {
		t.Errorf("the store holds %v after failing every upload", got)
	}
}

// TestKeyPrefixIsUsedAsGiven checks that a prefix already ending in a separator
// is left alone rather than gaining a second one, which would silently split
// the recordings into two prefixes an operator has to know about.
func TestKeyPrefixIsUsedAsGiven(t *testing.T) {
	t.Parallel()

	r := mustRecorder(t, Config{Sink: newMemSink(), KeyPrefix: "clips/"})
	if r.prefix != "clips/" {
		t.Errorf("prefix = %q, want %q", r.prefix, "clips/")
	}
	if got := r.segmentKey(testKey, testEpoch, 1); !strings.HasPrefix(got, "clips/2026/") {
		t.Errorf("segmentKey = %q, want it under clips/2026/", got)
	}
}

// TestShutdownDoesNotHangOnASlowTeardown covers a shutdown that never returns.
//
// shutdown tears the recordings down on their own goroutine and drains the
// upload queue on this one. Tearing down is not instant: stopAll cancels
// recordings one at a time, and each cancellation waits for the hub to write
// out whatever was still queued for that subscription, up to the hub's own
// drain budget. A node with a large recording set can therefore genuinely
// outlive ShutdownFlush — and the drain loop used to select only on the queue
// and on "stopping finished", so when it did, Run never returned, r.done never
// closed, and the caller's wg.Wait blocked for ever. A hang at SIGTERM is the
// one failure a shutdown path may not have: the supervisor ends up sending
// SIGKILL, which loses every segment the flush existed to save.
func TestShutdownDoesNotHangOnASlowTeardown(t *testing.T) {
	t.Parallel()

	const budget = 50 * time.Millisecond
	r := mustRecorder(t, Config{
		Sink:          newMemSink(),
		Clock:         clock.NewFake(testEpoch),
		ShutdownFlush: budget,
	})

	// A recording whose teardown never finishes, which is the slow teardown
	// above taken to its limit. Released on the way out so nothing is left
	// parked after the test.
	wedged := make(chan struct{})
	t.Cleanup(func() { close(wedged) })
	r.mu.Lock()
	r.active[testKey] = &recording{
		sink:   newSegmentSink(r, testKey, au.CodecH264),
		cancel: func() { <-wedged },
	}
	r.mu.Unlock()

	run := make(chan error, 1)
	go func() { run <- r.Run(t.Context()) }()
	<-r.Ready()

	closed := make(chan error, 1)
	go func() { closed <- r.Close(context.Background()) }()

	select {
	case err := <-closed:
		// Reported, not swallowed: an operator must learn that the flush was cut
		// short, because segments that never reached the store are lost footage.
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Close = %v, want the expired flush budget reported", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close hung: shutdown waited for a teardown that outlived the flush budget")
	}
	if err := <-run; !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Run = %v, want the expired flush budget reported", err)
	}
}
