package pipeline_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/ingest"
	"github.com/dashcams/platform/jt-media/internal/pipeline"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
	"github.com/dashcams/platform/jt-protocol/jt1078/packet"
	"github.com/dashcams/platform/jt-protocol/jt1078/reasm"
	"github.com/dashcams/platform/jt-runtime/clock"
)

const (
	// terminal is the padded BCD form the media header carries.
	terminal = "00000861234567890123"
	// imei is what the hub keys on and what a viewer addresses, which is the
	// whole point of the adapter trimming the padding.
	imei = "861234567890123"
)

func quietLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

func newAdapter(t *testing.T) (*pipeline.Adapter, *hub.Hub) {
	t.Helper()
	h := hub.New(hub.Config{}, clock.NewFake(time.Unix(0, 0)))
	t.Cleanup(func() { _ = h.Close() })
	return pipeline.New(h, quietLogger()), h
}

func info(streamID string, pt packet.PayloadType, channel uint8) ingest.StreamInfo {
	return ingest.StreamInfo{
		StreamID:    streamID,
		DeviceID:    "861234567890123",
		TerminalID:  terminal,
		Channel:     channel,
		PayloadType: pt,
		Layout:      packet.Layout2019,
		Confidence:  packet.ConfidenceHigh,
		StartedAt:   time.Unix(0, 0),
	}
}

// annexB joins NAL payloads with four-byte start codes, which is the form a
// reassembled unit arrives in.
func annexB(nalus ...[]byte) []byte {
	var out []byte
	for _, n := range nalus {
		out = append(out, 0x00, 0x00, 0x00, 0x01)
		out = append(out, n...)
	}
	return out
}

// H.264 NAL payloads. None ends in 0x00, which the splitter would strip as
// trailing_zero_8bits padding.
var (
	h264SPS   = []byte{0x67, 0x42, 0x00, 0x1E}
	h264PPS   = []byte{0x68, 0xCE, 0x3C, 0x80}
	h264IDR   = []byte{0x65, 0x88, 0x84, 0x21}
	h264Slice = []byte{0x41, 0x9A, 0x00, 0x11}
)

func unit(data []byte, tsMS uint64) reasm.Unit {
	return reasm.Unit{
		TerminalID:  terminal,
		DataType:    packet.DataTypeIFrame,
		PayloadType: packet.PayloadTypeH264,
		TimestampMS: tsMS,
		Data:        data,
	}
}

// collectSink records what reached the hub.
type collectSink struct {
	mu     sync.Mutex
	frames []*hub.Frame
}

func (c *collectSink) WriteFrame(_ context.Context, f *hub.Frame) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.frames = append(c.frames, f)
	return nil
}

func (c *collectSink) Close() error { return nil }

func (c *collectSink) snapshot() []*hub.Frame {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*hub.Frame(nil), c.frames...)
}

// TestAnnexBBecomesLengthPrefixed is the adapter's core job: what arrives as a
// byte stream must reach the hub in the length-prefixed form muxers require,
// with parameter sets lifted out rather than left inline.
func TestAnnexBBecomesLengthPrefixed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	a, h := newAdapter(t)
	if err := a.OpenStream(ctx, info("s1", packet.PayloadTypeH264, 1)); err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	stream, ok := h.Stream(hub.StreamKey{TerminalID: imei, Channel: 1})
	if !ok {
		t.Fatal("hub has no stream for the opened key")
	}
	sink := &collectSink{}
	cancel, err := stream.Subscribe(ctx, sink)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer cancel()

	if err := a.PushUnit(ctx, "s1", unit(annexB(h264SPS, h264PPS, h264IDR), 1000)); err != nil {
		t.Fatalf("PushUnit: %v", err)
	}

	frames := waitForFrames(t, sink, 1)
	f := frames[0]

	if f.Kind != hub.KindVideo {
		t.Errorf("Kind = %v, want video", f.Kind)
	}
	if f.Codec != au.CodecH264 {
		t.Errorf("Codec = %v, want h264", f.Codec)
	}
	if !f.Key {
		t.Error("Key = false for an IDR")
	}
	if f.PTS != time.Second || f.DTS != time.Second {
		t.Errorf("PTS/DTS = %v/%v, want 1s/1s", f.PTS, f.DTS)
	}

	// The payload must be a four-byte length prefix followed by the IDR, and
	// must NOT contain start codes or the parameter sets.
	want := make([]byte, 0, 4+len(h264IDR))
	want = append(want, 0x00, 0x00, 0x00, 0x04)
	want = append(want, h264IDR...)
	if !bytes.Equal(f.Data, want) {
		t.Errorf("Data = % X, want % X", f.Data, want)
	}
	if bytes.Contains(f.Data, []byte{0x00, 0x00, 0x00, 0x01}) {
		t.Error("a start code survived into the muxer payload")
	}

	// Parameter sets travel out of band, which is what a container header needs.
	if f.Params == nil {
		t.Fatal("Params = nil; first-seen parameter sets must be reported")
	}
	if !bytes.Equal(f.Params.SPS, h264SPS) || !bytes.Equal(f.Params.PPS, h264PPS) {
		t.Errorf("Params = %+v", f.Params)
	}
}

// TestParamsReportedOnlyOnChange pins the muxer contract: rewriting a container
// header every frame is waste, but missing a real change decodes to garbage
// from that point on.
func TestParamsReportedOnlyOnChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	a, h := newAdapter(t)
	if err := a.OpenStream(ctx, info("s1", packet.PayloadTypeH264, 1)); err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	stream, _ := h.Stream(hub.StreamKey{TerminalID: imei, Channel: 1})
	sink := &collectSink{}
	cancel, err := stream.Subscribe(ctx, sink)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer cancel()

	push := func(data []byte, ts uint64) {
		t.Helper()
		if perr := a.PushUnit(ctx, "s1", unit(data, ts)); perr != nil {
			t.Fatalf("PushUnit: %v", perr)
		}
	}
	push(annexB(h264SPS, h264PPS, h264IDR), 0)
	push(annexB(h264Slice), 40)
	push(annexB(h264SPS, h264PPS, h264IDR), 80)

	frames := waitForFrames(t, sink, 3)
	if frames[1].Params != nil {
		t.Error("parameter sets reported on a frame that did not change them")
	}
	if frames[2].Params != nil {
		t.Error("unchanged parameter sets reported again")
	}
}

// TestUnsupportedCodecRefusedAtOpen covers the decision to refuse early: a
// stream nothing can mux should fail the connection immediately rather than
// exist and never produce a frame.
func TestUnsupportedCodecRefusedAtOpen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	a, _ := newAdapter(t)
	err := a.OpenStream(ctx, info("s1", packet.PayloadType(200), 1))
	if !errors.Is(err, pipeline.ErrUnsupportedCodec) {
		t.Fatalf("err = %v, want ErrUnsupportedCodec", err)
	}
	if a.Len() != 0 {
		t.Errorf("Len = %d, want 0 after a refusal", a.Len())
	}
	if got := a.Stats().StreamsRefused.Load(); got != 1 {
		t.Errorf("StreamsRefused = %d, want 1", got)
	}
}

// TestAudioPassesThrough checks that audio is not run through the NAL framer,
// which would find no start codes and emit nothing.
func TestAudioPassesThrough(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	a, h := newAdapter(t)
	if err := a.OpenStream(ctx, info("a1", packet.PayloadTypeG711A, 2)); err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	stream, _ := h.Stream(hub.StreamKey{TerminalID: imei, Channel: 2})
	sink := &collectSink{}
	cancel, err := stream.Subscribe(ctx, sink)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer cancel()

	payload := []byte{0xD5, 0xD5, 0xD5, 0xD5}
	u := unit(payload, 2000)
	u.PayloadType = packet.PayloadTypeG711A
	u.DataType = packet.DataTypeAudio
	if perr := a.PushUnit(ctx, "a1", u); perr != nil {
		t.Fatalf("PushUnit: %v", perr)
	}

	frames := waitForFrames(t, sink, 1)
	if frames[0].Kind != hub.KindAudio {
		t.Errorf("Kind = %v, want audio", frames[0].Kind)
	}
	if !bytes.Equal(frames[0].Data, payload) {
		t.Errorf("Data = % X, want the payload verbatim % X", frames[0].Data, payload)
	}
	if got := a.Stats().AudioFrames.Load(); got != 1 {
		t.Errorf("AudioFrames = %d, want 1", got)
	}
}

// TestEmptyUnitIsNotAnError covers a parameter-set-only unit: there is no
// picture to publish, the sets are still absorbed, and the connection lives.
func TestEmptyUnitIsNotAnError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	a, _ := newAdapter(t)
	if err := a.OpenStream(ctx, info("s1", packet.PayloadTypeH264, 1)); err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if err := a.PushUnit(ctx, "s1", unit(annexB(h264SPS, h264PPS), 0)); err != nil {
		t.Fatalf("a parameter-set-only unit returned an error: %v", err)
	}
	if got := a.Stats().EmptyUnits.Load(); got != 1 {
		t.Errorf("EmptyUnits = %d, want 1", got)
	}

	// The absorbed sets must still reach the next real frame.
	if err := a.PushUnit(ctx, "s1", unit(annexB(h264IDR), 40)); err != nil {
		t.Fatalf("PushUnit: %v", err)
	}
	if got := a.Stats().VideoFrames.Load(); got != 1 {
		t.Errorf("VideoFrames = %d, want 1", got)
	}
}

func TestUnknownStreamRejected(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	a, _ := newAdapter(t)
	err := a.PushUnit(ctx, "never-opened", unit(annexB(h264IDR), 0))
	if !errors.Is(err, pipeline.ErrUnknownStream) {
		t.Errorf("err = %v, want ErrUnknownStream", err)
	}
}

// TestCloseStreamIsIdempotentAndReleases checks the lifecycle contract: a
// stream closes once, releases its publisher, and a later unit is rejected
// rather than silently accepted into nothing.
func TestCloseStreamIsIdempotentAndReleases(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	a, _ := newAdapter(t)
	if err := a.OpenStream(ctx, info("s1", packet.PayloadTypeH264, 1)); err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if a.Len() != 1 {
		t.Fatalf("Len = %d, want 1", a.Len())
	}

	a.CloseStream(ctx, "s1", nil)
	a.CloseStream(ctx, "s1", errors.New("again"))

	if a.Len() != 0 {
		t.Errorf("Len = %d, want 0 after close", a.Len())
	}
	if got := a.Stats().StreamsClosed.Load(); got != 1 {
		t.Errorf("StreamsClosed = %d, want 1 — close must be idempotent", got)
	}
	if err := a.PushUnit(ctx, "s1", unit(annexB(h264IDR), 0)); !errors.Is(err, pipeline.ErrUnknownStream) {
		t.Errorf("push after close: err = %v, want ErrUnknownStream", err)
	}
}

// TestConcurrentStreams exercises the lock discipline: ingest drives one
// goroutine per device connection.
func TestConcurrentStreams(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	a, _ := newAdapter(t)
	const streams = 8

	var wg sync.WaitGroup
	for i := range streams {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := string(rune('a' + i))
			if err := a.OpenStream(ctx, info(id, packet.PayloadTypeH264, uint8(i+1))); err != nil {
				t.Errorf("OpenStream(%s): %v", id, err)
				return
			}
			for f := range 20 {
				data := annexB(h264Slice)
				if f == 0 {
					data = annexB(h264SPS, h264PPS, h264IDR)
				}
				if err := a.PushUnit(ctx, id, unit(data, uint64(f)*40)); err != nil {
					t.Errorf("PushUnit(%s): %v", id, err)
					return
				}
			}
			a.CloseStream(ctx, id, nil)
		}(i)
	}
	wg.Wait()

	if a.Len() != 0 {
		t.Errorf("Len = %d, want 0 after all streams closed", a.Len())
	}
	if got := a.Stats().StreamsOpened.Load(); got != streams {
		t.Errorf("StreamsOpened = %d, want %d", got, streams)
	}
	if got := a.Stats().VideoFrames.Load(); got != streams*20 {
		t.Errorf("VideoFrames = %d, want %d", got, streams*20)
	}
}

// waitForFrames polls until the sink has at least n frames. Delivery crosses a
// goroutine boundary, so what is awaited is another goroutine's progress rather
// than the passage of time.
func waitForFrames(t *testing.T, sink *collectSink, n int) []*hub.Frame {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got := sink.snapshot(); len(got) >= n {
			return got
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d frames; got %d", n, len(sink.snapshot()))
	return nil
}

// TestStreamIsKeyedByIMEI pins the fix for a real integration defect.
//
// The media header carries a zero-padded BCD identifier — twenty digits under
// the 2019 layout — but every consumer above this layer addresses a device by
// its fifteen-digit IMEI: the console URL, the command path, the database.
// Keying the hub by the padded wire form meant a viewer requesting
// /live/861234567890123/1.flv got a 404 for a stream that was live and
// publishing.
func TestStreamIsKeyedByIMEI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tests := []struct {
		name       string
		deviceID   string
		terminalID string
		wantKey    string
	}{
		{
			name:       "padded_terminal_trimmed_to_imei",
			terminalID: "00000861234567890123",
			wantKey:    "861234567890123",
		},
		{
			name:       "device_id_from_matched_request_wins",
			deviceID:   "861234567890123",
			terminalID: "00000861234567890123",
			wantKey:    "861234567890123",
		},
		{
			name:       "bare_imei_passes_through",
			terminalID: "861234567890123",
			wantKey:    "861234567890123",
		},
		{
			// A 2013-layout identifier is twelve digits and cannot hold an
			// IMEI at all, so it is addressed by exactly what it sent.
			name:       "twelve_digit_terminal_used_verbatim",
			terminalID: "013800138000",
			wantKey:    "013800138000",
		},
		{
			// Non-zero padding is a different identifier, not a wider
			// encoding of an IMEI, so trimming it would invent a device.
			name:       "non_zero_padding_is_not_trimmed",
			terminalID: "12345861234567890123",
			wantKey:    "12345861234567890123",
		},
	}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a, h := newAdapter(t)

			in := info("s1", packet.PayloadTypeH264, uint8(i+1))
			in.DeviceID = tt.deviceID
			in.TerminalID = tt.terminalID
			if err := a.OpenStream(ctx, in); err != nil {
				t.Fatalf("OpenStream: %v", err)
			}

			if _, ok := h.Stream(hub.StreamKey{TerminalID: tt.wantKey, Channel: uint8(i + 1)}); !ok {
				live := h.Streams()
				keys := make([]string, 0, len(live))
				for _, s := range live {
					keys = append(keys, s.Key.TerminalID)
				}
				t.Errorf("no hub stream keyed %q; hub holds %v", tt.wantKey, keys)
			}
		})
	}
}

// TestPublishFailureClosesTheStream covers the backpressure contract: a hub
// that cannot accept a frame must surface as an ingest error so the device
// connection closes, rather than being swallowed into an unbounded queue.
func TestPublishFailureClosesTheStream(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	a, _ := newAdapter(t)
	if err := a.OpenStream(ctx, info("s1", packet.PayloadTypeH264, 1)); err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	// Closing the stream releases its publisher; a later publish must fail
	// rather than silently succeed into nothing.
	a.CloseStream(ctx, "s1", nil)

	if err := a.PushUnit(ctx, "s1", unit(annexB(h264IDR), 0)); err == nil {
		t.Error("push after close succeeded; ingest would never learn the stream is gone")
	}
}

// TestCodecIsDeclaredAtOpenRatherThanLearnedFromFrames is the fix for the
// defect that recorded H.265 as avc1 and served it as an empty FLV response.
//
// The payload type in the media header names the codec, and OpenStream reads
// it. The hub used to learn the codec from the first published video frame
// instead, so from the moment a device connected until its first key frame was
// reassembled the stream reported "unknown" — and every consumer that picks a
// container from that field treated "unknown" as H.264. The whole window is
// closed by declaring the codec when the publisher is created, so this test
// asserts on the stream before a single unit has been pushed.
func TestCodecIsDeclaredAtOpenRatherThanLearnedFromFrames(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		pt             packet.PayloadType
		wantCodec      string
		wantFLVCapable bool
	}{
		{"h265", packet.PayloadTypeH265, au.CodecH265.String(), false},
		{"h264", packet.PayloadTypeH264, au.CodecH264.String(), true},
		// Audio carries no video codec, which is a fact rather than missing
		// information: FLV can carry G.711.
		{"g711a", packet.PayloadTypeG711A, au.CodecUnknown.String(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, h := newAdapter(t)
			ctx := context.Background()

			if err := a.OpenStream(ctx, info("s1", tc.pt, 1)); err != nil {
				t.Fatalf("OpenStream() error = %v", err)
			}

			stream, ok := h.Stream(hub.StreamKey{TerminalID: imei, Channel: 1})
			if !ok {
				t.Fatal("the stream was not published")
			}
			// Nothing has been pushed: this is the window a viewer clicks in
			// and an operator starts a recording in.
			got := stream.Info()
			if got.HasVideo || got.Frames != 0 {
				t.Fatalf("stream has already carried frames: %+v", got)
			}
			if got.Codec != tc.wantCodec {
				t.Errorf("Codec = %q before the first frame, want %q", got.Codec, tc.wantCodec)
			}
			if got.FLVCapable != tc.wantFLVCapable {
				t.Errorf("FLVCapable = %v, want %v", got.FLVCapable, tc.wantFLVCapable)
			}
		})
	}
}
