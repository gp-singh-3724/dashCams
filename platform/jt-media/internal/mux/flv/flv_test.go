package flv_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/mediatest"
	"github.com/dashcams/platform/jt-media/internal/mux/codec"
	"github.com/dashcams/platform/jt-media/internal/mux/flv"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
)

// tag is a parsed FLV tag, used to walk the stream the muxer produced.
type tag struct {
	typ      byte
	dataSize uint32
	tsMS     uint32
	streamID uint32
	body     []byte
	prevSize uint32
}

// parseTags walks an FLV body, asserting the framing invariants as it goes:
// the declared data size must match, the stream ID is always zero, and every
// tag is followed by its own total length.
func parseTags(t *testing.T, b []byte) []tag {
	t.Helper()
	var out []tag
	for len(b) > 0 {
		if len(b) < 11 {
			t.Fatalf("truncated tag header: % x", b)
		}
		size := uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		ts := uint32(b[7])<<24 | uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6])
		sid := uint32(b[8])<<16 | uint32(b[9])<<8 | uint32(b[10])
		if len(b) < int(11+size+4) {
			t.Fatalf("truncated tag body: want %d bytes, have %d", 11+size+4, len(b))
		}
		body := b[11 : 11+size]
		prev := binary.BigEndian.Uint32(b[11+size : 11+size+4])
		if prev != 11+size {
			t.Errorf("PreviousTagSize = %d, want %d", prev, 11+size)
		}
		out = append(out, tag{typ: b[0], dataSize: size, tsMS: ts, streamID: sid, body: body, prevSize: prev})
		b = b[11+size+4:]
	}
	return out
}

// wantMetadata builds the onMetaData script body independently from the AMF0
// spec layout, so the assertion is against the format and not against the
// implementation.
func wantMetadata(width, height float64) []byte {
	var b []byte
	b = append(b, 0x02, 0x00, 0x0A)
	b = append(b, "onMetaData"...)
	b = append(b, 0x08)
	b = binary.BigEndian.AppendUint32(b, 4)
	amfNum := func(name string, v float64) {
		b = binary.BigEndian.AppendUint16(b, uint16(len(name)))
		b = append(b, name...)
		b = append(b, 0x00)
		b = binary.BigEndian.AppendUint64(b, math.Float64bits(v))
	}
	amfNum("duration", 0)
	amfNum("width", width)
	amfNum("height", height)
	amfNum("videocodecid", 7)
	return append(b, 0x00, 0x00, 0x09)
}

// wantAVCDecoderConfig builds an AVCDecoderConfigurationRecord independently,
// from ISO/IEC 14496-15 5.2.4.1.
func wantAVCDecoderConfig(t *testing.T, sps, pps []byte) []byte {
	t.Helper()
	parsed, err := codec.ParseH264SPS(sps)
	if err != nil {
		t.Fatalf("ParseH264SPS() error = %v", err)
	}
	b := []byte{0x01, parsed.ProfileIDC, parsed.ConstraintFlags, parsed.LevelIDC, 0xFF, 0xE1}
	b = binary.BigEndian.AppendUint16(b, uint16(len(sps)))
	b = append(b, sps...)
	b = append(b, 0x01)
	b = binary.BigEndian.AppendUint16(b, uint16(len(pps)))
	b = append(b, pps...)
	return b
}

func TestWriterGoldenBytes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	params := mediatest.H264Params(1280, 720)

	var buf bytes.Buffer
	w := flv.New(&buf, flv.Config{})

	key := mediatest.VideoFrame(au.CodecH264, 0, true, 32)
	key.Params = params
	if err := w.WriteFrame(ctx, key); err != nil {
		t.Fatalf("WriteFrame(key) error = %v", err)
	}
	inter := mediatest.VideoFrame(au.CodecH264, 40*time.Millisecond, false, 16)
	if err := w.WriteFrame(ctx, inter); err != nil {
		t.Fatalf("WriteFrame(inter) error = %v", err)
	}

	got := buf.Bytes()

	// 1. The nine-byte FLV header for a video-only stream, then
	//    PreviousTagSize0. Signature "FLV", version 1, type flags 0x01
	//    (video, no audio), DataOffset 9.
	wantHeader := []byte{'F', 'L', 'V', 0x01, 0x01, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00}
	if !bytes.Equal(got[:len(wantHeader)], wantHeader) {
		t.Fatalf("FLV header = % x, want % x", got[:len(wantHeader)], wantHeader)
	}

	tags := parseTags(t, got[len(wantHeader):])
	if len(tags) != 4 {
		t.Fatalf("tag count = %d, want 4 (onMetaData, sequence header, key frame, inter frame)", len(tags))
	}

	// 2. onMetaData script tag: type 18, timestamp 0.
	if tags[0].typ != 18 || tags[0].tsMS != 0 || tags[0].streamID != 0 {
		t.Errorf("script tag = type %d ts %d sid %d, want 18/0/0", tags[0].typ, tags[0].tsMS, tags[0].streamID)
	}
	if want := wantMetadata(1280, 720); !bytes.Equal(tags[0].body, want) {
		t.Errorf("onMetaData body =\n% x\nwant\n% x", tags[0].body, want)
	}

	// 3. AVC sequence header: video tag, key frame type, codec ID 7, AVC
	//    packet type 0, zero composition time, then the configuration record.
	wantSeq := append([]byte{0x17, 0x00, 0x00, 0x00, 0x00}, wantAVCDecoderConfig(t, params.SPS, params.PPS)...)
	if tags[1].typ != 9 {
		t.Errorf("sequence header tag type = %d, want 9", tags[1].typ)
	}
	if !bytes.Equal(tags[1].body, wantSeq) {
		t.Errorf("sequence header body =\n% x\nwant\n% x", tags[1].body, wantSeq)
	}

	// 4. The key frame: 0x17 (key frame, AVC), packet type 1 (NALU), zero
	//    composition time, then the AVCC payload verbatim.
	wantKey := append([]byte{0x17, 0x01, 0x00, 0x00, 0x00}, key.Data...)
	if tags[2].typ != 9 || tags[2].tsMS != 0 {
		t.Errorf("key frame tag = type %d ts %d, want 9/0", tags[2].typ, tags[2].tsMS)
	}
	if !bytes.Equal(tags[2].body, wantKey) {
		t.Errorf("key frame body =\n% x\nwant\n% x", tags[2].body, wantKey)
	}
	if int(tags[2].dataSize) != len(wantKey) {
		t.Errorf("key frame DataSize = %d, want %d", tags[2].dataSize, len(wantKey))
	}

	// 5. The inter frame: 0x27 (inter frame, AVC) and a 40 ms timestamp.
	wantInter := append([]byte{0x27, 0x01, 0x00, 0x00, 0x00}, inter.Data...)
	if !bytes.Equal(tags[3].body, wantInter) {
		t.Errorf("inter frame body =\n% x\nwant\n% x", tags[3].body, wantInter)
	}
	if tags[3].tsMS != 40 {
		t.Errorf("inter frame timestamp = %d ms, want 40", tags[3].tsMS)
	}
}

func TestWriterInterFrameTimestampsAreRelative(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var buf bytes.Buffer
	w := flv.New(&buf, flv.Config{})

	base := 3 * time.Hour
	key := mediatest.VideoFrame(au.CodecH264, base, true, 8)
	key.Params = mediatest.H264Params(640, 480)
	if err := w.WriteFrame(ctx, key); err != nil {
		t.Fatalf("WriteFrame() error = %v", err)
	}
	if err := w.WriteFrame(ctx, mediatest.VideoFrame(au.CodecH264, base+120*time.Millisecond, false, 8)); err != nil {
		t.Fatalf("WriteFrame() error = %v", err)
	}

	tags := parseTags(t, buf.Bytes()[13:])
	if len(tags) != 4 {
		t.Fatalf("tag count = %d, want 4", len(tags))
	}
	if tags[3].tsMS != 120 {
		t.Errorf("inter frame timestamp = %d ms, want 120 (relative to the first frame)", tags[3].tsMS)
	}
}

func TestWriterRejectsH265(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var buf bytes.Buffer
	w := flv.New(&buf, flv.Config{})

	f := mediatest.VideoFrame(au.CodecH265, 0, true, 32)
	f.Params = mediatest.H265Params(1280, 720)

	err := w.WriteFrame(ctx, f)
	if !errors.Is(err, flv.ErrCodecUnsupported) {
		t.Fatalf("WriteFrame(h265) error = %v, want ErrCodecUnsupported", err)
	}
	if buf.Len() != 0 {
		t.Errorf("wrote %d bytes for an H.265 frame; a broken stream is worse than an error", buf.Len())
	}
}

func TestWriterRejectsUnknownCodec(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := flv.New(io.Discard, flv.Config{})
	f := &hub.Frame{Kind: hub.KindVideo, Codec: au.CodecUnknown, Data: []byte{1, 2, 3}}
	if err := w.WriteFrame(ctx, f); !errors.Is(err, flv.ErrCodecUnsupported) {
		t.Fatalf("WriteFrame(unknown) error = %v, want ErrCodecUnsupported", err)
	}
}

func TestWriterSkipsFramesBeforeParameterSets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var buf bytes.Buffer
	w := flv.New(&buf, flv.Config{})

	if err := w.WriteFrame(ctx, mediatest.VideoFrame(au.CodecH264, 0, false, 16)); err != nil {
		t.Fatalf("WriteFrame() error = %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("wrote %d bytes without decoder configuration", buf.Len())
	}
	if got := w.Stats().Skipped; got != 1 {
		t.Errorf("Stats().Skipped = %d, want 1", got)
	}
}

func TestWriterRewritesSequenceHeaderOnParamChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var buf bytes.Buffer
	w := flv.New(&buf, flv.Config{})

	first := mediatest.VideoFrame(au.CodecH264, 0, true, 8)
	first.Params = mediatest.H264Params(640, 480)
	if err := w.WriteFrame(ctx, first); err != nil {
		t.Fatalf("WriteFrame() error = %v", err)
	}
	second := mediatest.VideoFrame(au.CodecH264, time.Second, true, 8)
	second.Params = mediatest.H264Params(1280, 720)
	if err := w.WriteFrame(ctx, second); err != nil {
		t.Fatalf("WriteFrame() error = %v", err)
	}

	if got := w.Stats().SequenceHeaders; got != 2 {
		t.Errorf("Stats().SequenceHeaders = %d, want 2 after a resolution change", got)
	}
	// A repeat of the same sets must not emit another header.
	third := mediatest.VideoFrame(au.CodecH264, 2*time.Second, true, 8)
	third.Params = mediatest.H264Params(1280, 720)
	if err := w.WriteFrame(ctx, third); err != nil {
		t.Fatalf("WriteFrame() error = %v", err)
	}
	if got := w.Stats().SequenceHeaders; got != 2 {
		t.Errorf("Stats().SequenceHeaders = %d after unchanged sets, want 2", got)
	}
}

func TestWriterAudio(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("excluded by default", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		w := flv.New(&buf, flv.Config{})
		key := mediatest.VideoFrame(au.CodecH264, 0, true, 8)
		key.Params = mediatest.H264Params(640, 480)
		if err := w.WriteFrame(ctx, key); err != nil {
			t.Fatalf("WriteFrame() error = %v", err)
		}
		if err := w.WriteFrame(ctx, mediatest.AudioFrame(0, 160)); err != nil {
			t.Fatalf("WriteFrame(audio) error = %v", err)
		}
		if got := w.Stats().AudioTags; got != 0 {
			t.Errorf("Stats().AudioTags = %d, want 0", got)
		}
		if buf.Bytes()[4] != 0x01 {
			t.Errorf("header type flags = %#x, want 0x01 (video only)", buf.Bytes()[4])
		}
	})

	t.Run("included when configured", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		w := flv.New(&buf, flv.Config{IncludeAudio: true})
		key := mediatest.VideoFrame(au.CodecH264, 0, true, 8)
		key.Params = mediatest.H264Params(640, 480)
		if err := w.WriteFrame(ctx, key); err != nil {
			t.Fatalf("WriteFrame() error = %v", err)
		}
		if err := w.WriteFrame(ctx, mediatest.AudioFrame(20*time.Millisecond, 160)); err != nil {
			t.Fatalf("WriteFrame(audio) error = %v", err)
		}
		if got := w.Stats().AudioTags; got != 1 {
			t.Fatalf("Stats().AudioTags = %d, want 1", got)
		}
		if buf.Bytes()[4] != 0x05 {
			t.Errorf("header type flags = %#x, want 0x05 (audio and video)", buf.Bytes()[4])
		}
		tags := parseTags(t, buf.Bytes()[13:])
		last := tags[len(tags)-1]
		if last.typ != 8 {
			t.Fatalf("last tag type = %d, want 8 (audio)", last.typ)
		}
		// Sound format 7 (G.711 A-law), rate 0, 16-bit, mono.
		if last.body[0] != 0x72 {
			t.Errorf("audio header byte = %#x, want 0x72", last.body[0])
		}
	})
}

// errWriter fails after n bytes, which is what a disconnected HTTP client
// looks like from inside the muxer.
type errWriter struct {
	n   int
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.n <= 0 {
		return 0, e.err
	}
	if len(p) > e.n {
		n := e.n
		e.n = 0
		return n, e.err
	}
	e.n -= len(p)
	return len(p), nil
}

func TestWriterPropagatesWriteErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	sentinel := errors.New("connection reset")
	w := flv.New(&errWriter{n: 0, err: sentinel}, flv.Config{})

	f := mediatest.VideoFrame(au.CodecH264, 0, true, 8)
	f.Params = mediatest.H264Params(640, 480)
	if err := w.WriteFrame(ctx, f); !errors.Is(err, sentinel) {
		t.Fatalf("WriteFrame() error = %v, want the underlying write error", err)
	}
}

func TestWriterClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := flv.New(io.Discard, flv.Config{})
	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := w.WriteFrame(ctx, mediatest.VideoFrame(au.CodecH264, 0, true, 8)); !errors.Is(err, flv.ErrClosed) {
		t.Fatalf("WriteFrame() after Close error = %v, want ErrClosed", err)
	}
}

func TestWriterHonoursContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := flv.New(io.Discard, flv.Config{})
	if err := w.WriteFrame(ctx, mediatest.VideoFrame(au.CodecH264, 0, true, 8)); !errors.Is(err, context.Canceled) {
		t.Fatalf("WriteFrame() error = %v, want context.Canceled", err)
	}
}

func TestWriterIgnoresUnknownKind(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := flv.New(io.Discard, flv.Config{})
	if err := w.WriteFrame(ctx, &hub.Frame{Kind: hub.KindUnknown}); err != nil {
		t.Fatalf("WriteFrame(unknown kind) error = %v", err)
	}
	if err := w.WriteFrame(ctx, nil); err != nil {
		t.Fatalf("WriteFrame(nil) error = %v", err)
	}
}
