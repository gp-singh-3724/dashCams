// Package pipeline joins the JT/T 1078 ingest plane to the delivery hub.
//
// The two sides were built to different seams on purpose. Ingest speaks in
// reassembled access units still in Annex-B byte-stream form, because that is
// what comes off the wire. The hub speaks in muxer-ready frames with
// length-prefixed NAL units and out-of-band parameter sets, because that is
// what FLV and fMP4 want. Neither should know about the other: the ingest plane
// must be testable without a muxer, and the hub must be testable without a
// socket.
//
// This package is the only place that knows both, and it is deliberately thin.
// Everything it does falls into three jobs:
//
//   - Convert Annex-B to AVCC/HVCC and lift parameter sets out of the stream,
//     which is what [au.Framer] does.
//   - Map a device's payload type to a codec, and drop what nothing downstream
//     can carry rather than pushing a frame that would corrupt a container.
//   - Turn a hub publish failure into an ingest error, so that a consumer which
//     cannot keep up closes the device connection instead of being buffered
//     without bound. Dropping the stream at its source is honest; growing a
//     queue until the node dies is not.
package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/ingest"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
	"github.com/dashcams/platform/jt-protocol/jt1078/packet"
	"github.com/dashcams/platform/jt-protocol/jt1078/reasm"
)

// Errors returned by the adapter.
var (
	// ErrUnknownStream indicates a unit for a stream that was never opened, or
	// has already closed.
	ErrUnknownStream = errors.New("pipeline: unknown stream")
	// ErrUnsupportedCodec indicates a payload type nothing downstream can mux.
	ErrUnsupportedCodec = errors.New("pipeline: unsupported payload type")
)

// Stats is cumulative adapter activity.
type Stats struct {
	StreamsOpened  atomic.Int64
	StreamsClosed  atomic.Int64
	StreamsRefused atomic.Int64
	VideoFrames    atomic.Int64
	AudioFrames    atomic.Int64
	// EmptyUnits counts reassembled units that framed to no coded picture — a
	// parameter-set update between frames, or a unit of delimiters and filler.
	// Not an error, but a stream that is all empty units is not producing
	// video and that is worth seeing.
	EmptyUnits atomic.Int64
	// DroppedUnsupported counts units whose codec nothing downstream carries.
	DroppedUnsupported atomic.Int64
	PublishErrors      atomic.Int64
	// BFrameStreams counts streams that turned out to contain B-frames, which
	// invalidates the DTS = PTS assumption the whole timestamp path rests on.
	// It should stay zero; a non-zero value is a design assumption failing in
	// the field rather than in a document.
	BFrameStreams atomic.Int64
}

// Adapter implements [ingest.Sink] by publishing into a [hub.Hub].
//
// It is safe for concurrent use: ingest calls it from one goroutine per device
// connection.
type Adapter struct {
	h     *hub.Hub
	log   *slog.Logger
	stats Stats

	mu      sync.RWMutex
	streams map[string]*streamState
}

// streamState is the per-stream conversion state.
type streamState struct {
	pub *hub.Publisher
	// framer is stateful: it remembers parameter sets so a change can be
	// reported, and records whether B-frames appeared.
	framer *au.Framer
	codec  au.Codec
	// audio reports that this stream carries audio rather than video.
	audio bool
	// bFrameReported ensures the B-frame counter increments once per stream
	// rather than once per frame.
	bFrameReported bool
}

// New returns an adapter publishing into h.
func New(h *hub.Hub, log *slog.Logger) *Adapter {
	if log == nil {
		log = slog.Default()
	}
	return &Adapter{h: h, log: log, streams: make(map[string]*streamState)}
}

// Stats returns live counters.
func (a *Adapter) Stats() *Stats { return &a.stats }

// Sink returns the adapter as an [ingest.Sink].
func (a *Adapter) Sink() ingest.Sink { return a }

// OpenStream implements [ingest.Sink].
//
// A payload type nothing downstream can mux is refused here rather than
// accepted and dropped later: the device is told immediately by the connection
// closing, and the operator sees a refusal instead of a stream that exists but
// never produces a frame.
func (a *Adapter) OpenStream(ctx context.Context, info ingest.StreamInfo) error {
	codec, audio, ok := codecFor(info.PayloadType)
	if !ok {
		a.stats.StreamsRefused.Add(1)
		return fmt.Errorf("%w: payload type %d from %s channel %d",
			ErrUnsupportedCodec, info.PayloadType, info.TerminalID, info.Channel)
	}

	// The codec is declared here rather than discovered from the first frame.
	//
	// It is known: codecFor read it out of the media header's payload type a
	// few lines above, before a single access unit has been reassembled. The
	// hub used to learn it from the first video frame instead, which left every
	// consumer that picks a container — the .flv and .mp4 endpoints, the
	// console's player choice, the recorder's MP4 sample entry — reading
	// "unknown" for the whole window between a device connecting and its first
	// key frame arriving, and every one of them treated "unknown" as H.264. An
	// H.265 channel recorded in that window was stored in an avc1 track that no
	// decoder can open, and served as an FLV response with a 200 status and an
	// empty body. All three failures come from this one missing line.
	decl := hub.WithVideoCodec(codec)
	if audio {
		decl = hub.WithAudioOnly()
	}
	pub, err := a.h.Publisher(ctx, hub.StreamKey{
		TerminalID: streamIdentity(info),
		Channel:    info.Channel,
	}, decl)
	if err != nil {
		a.stats.StreamsRefused.Add(1)
		return fmt.Errorf("pipeline: open publisher for %s channel %d: %w",
			info.TerminalID, info.Channel, err)
	}

	st := &streamState{pub: pub, codec: codec, audio: audio}
	if !audio {
		st.framer = au.NewFramer(codec)
	}

	a.mu.Lock()
	a.streams[info.StreamID] = st
	a.mu.Unlock()
	a.stats.StreamsOpened.Add(1)

	a.log.InfoContext(ctx, "media stream opened",
		slog.String("stream_id", info.StreamID),
		slog.String("device_id", info.DeviceID),
		slog.String("terminal_id", info.TerminalID),
		slog.Int("channel", int(info.Channel)),
		slog.String("codec", codec.String()),
		slog.Bool("orphan", info.Orphan),
		// The resolved terminal-identifier width is the binding most likely to
		// be wrong, so it is logged on every stream for profile promotion.
		slog.Int("terminal_id_width", info.Layout.TerminalIDWidth),
		slog.String("layout_confidence", info.Confidence.String()),
		slog.Bool("layout_pinned", info.Pinned))
	return nil
}

// PushUnit implements [ingest.Sink].
func (a *Adapter) PushUnit(ctx context.Context, streamID string, unit reasm.Unit) error {
	a.mu.RLock()
	st, ok := a.streams[streamID]
	a.mu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownStream, streamID)
	}

	f := a.frameFor(st, unit)
	if f == nil {
		a.stats.EmptyUnits.Add(1)
		return nil
	}

	if perr := st.pub.Publish(ctx, f); perr != nil {
		a.stats.PublishErrors.Add(1)
		// Returned rather than swallowed: ingest closes the connection, which
		// is the backpressure signal. A device that cannot be served is better
		// disconnected than buffered.
		return fmt.Errorf("pipeline: publish to %s: %w", streamID, perr)
	}

	if st.audio {
		a.stats.AudioFrames.Add(1)
	} else {
		a.stats.VideoFrames.Add(1)
	}
	return nil
}

// frameFor converts one reassembled unit into a hub frame, or nil when the
// unit contained no coded picture.
func (a *Adapter) frameFor(st *streamState, unit reasm.Unit) *hub.Frame {
	pts := ptsOf(unit)

	if st.audio {
		// Audio is passed through: it is already codec bytes, not a NAL
		// stream, so there is nothing to frame.
		return &hub.Frame{
			Kind: hub.KindAudio,
			PTS:  pts,
			DTS:  pts,
			Data: unit.Data,
		}
	}

	acc := st.framer.Frame(unit.Data, unit.TimestampMS)
	if acc == nil {
		return nil
	}

	// Check the assumption rather than trusting it. JT/T 1078 carries no DTS,
	// so DTS = PTS is only sound while no B-frames appear. If one does, the
	// decode order cannot be recovered from the protocol alone.
	if st.framer.SawBFrame() && !st.bFrameReported {
		st.bFrameReported = true
		a.stats.BFrameStreams.Add(1)
		a.log.Warn("stream contains B-frames; the DTS = PTS assumption no longer holds",
			slog.String("codec", st.codec.String()))
	}

	return &hub.Frame{
		Kind:   hub.KindVideo,
		Codec:  acc.Codec,
		PTS:    acc.PTS,
		DTS:    acc.DTS,
		Key:    acc.Key,
		Data:   au.AppendLengthPrefixed(nil, acc.NALUs),
		Params: acc.Params,
	}
}

// CloseStream implements [ingest.Sink].
func (a *Adapter) CloseStream(ctx context.Context, streamID string, reason error) {
	a.mu.Lock()
	st, ok := a.streams[streamID]
	delete(a.streams, streamID)
	a.mu.Unlock()
	if !ok {
		return
	}

	if err := st.pub.Close(); err != nil {
		a.log.WarnContext(ctx, "closing publisher",
			slog.String("stream_id", streamID),
			slog.String("error", err.Error()))
	}
	a.stats.StreamsClosed.Add(1)

	attrs := []any{slog.String("stream_id", streamID)}
	if reason != nil {
		attrs = append(attrs, slog.String("reason", reason.Error()))
	}
	a.log.InfoContext(ctx, "media stream closed", attrs...)
}

// Len reports how many streams are open.
func (a *Adapter) Len() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.streams)
}

// maxTimestampMS is the largest device timestamp a [time.Duration] can hold.
//
// The wire field is an unsigned 64-bit millisecond count the device chooses,
// and a Duration is a signed nanosecond count. Converting without this bound
// lets a garbled or hostile timestamp wrap to a negative presentation time,
// which the muxers turn into negative sample durations and a player turns into
// a stream that never advances.
const maxTimestampMS = uint64(math.MaxInt64) / uint64(time.Millisecond)

// ptsOf converts a device's millisecond timestamp to a presentation time.
//
// A timestamp past what a Duration can represent is clamped rather than
// refused: it is roughly 292 million years of uptime, so it is corruption, and
// the frame itself is still worth delivering.
func ptsOf(unit reasm.Unit) time.Duration {
	ms := unit.TimestampMS
	if ms > maxTimestampMS {
		ms = maxTimestampMS
	}
	return time.Duration(ms) * time.Millisecond
}

// imeiLen is the identifier length the requirement documents mandate as "the
// sole identifier in the ecosystem".
const imeiLen = 15

// streamIdentity chooses the identity a stream is addressed by.
//
// The media header carries a zero-padded BCD field — twenty digits under the
// 2019 layout — but every consumer above this layer knows a device by its
// fifteen-digit IMEI: the operator, the console URL, the command path, the
// database. Keying the hub by the padded wire form would mean a viewer
// requesting /live/861234567890123/1.flv never finds the stream that device is
// actually publishing.
//
// The matched request's device identifier wins when there is one. Otherwise
// the padded terminal identifier is trimmed to an IMEI when it plausibly holds
// one, and used verbatim when it does not — an orphan from a device whose
// identifier is not an IMEI is still addressable, just by what it sent.
func streamIdentity(info ingest.StreamInfo) string {
	if id := trimIMEI(info.DeviceID); id != "" {
		return id
	}
	if id := trimIMEI(info.TerminalID); id != "" {
		return id
	}
	if info.DeviceID != "" {
		return info.DeviceID
	}
	return info.TerminalID
}

// trimIMEI returns the fifteen-digit IMEI a padded identifier holds, or empty
// when it does not hold one.
func trimIMEI(s string) string {
	if len(s) == imeiLen && allDigits(s) {
		return s
	}
	if len(s) <= imeiLen || !allDigits(s) {
		return ""
	}
	// Only zero padding may be trimmed; anything else is a different
	// identifier rather than a wider encoding of an IMEI.
	pad := s[:len(s)-imeiLen]
	for i := range len(pad) {
		if pad[i] != '0' {
			return ""
		}
	}
	return s[len(s)-imeiLen:]
}

func allDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// codecFor maps a JT/T 1078 payload type onto a codec.
//
// The video codecs are the two the requirement documents make mandatory. The
// audio types are recognised so an audio stream is carried rather than
// refused, even though only FLV can currently deliver it.
//
//nolint:exhaustive // only the payload types something downstream can carry are named; the rest are refused by the default
func codecFor(pt packet.PayloadType) (c au.Codec, audio, ok bool) {
	switch pt {
	case packet.PayloadTypeH264:
		return au.CodecH264, false, true
	case packet.PayloadTypeH265:
		return au.CodecH265, false, true
	case packet.PayloadTypeG711A, packet.PayloadTypeG711U, packet.PayloadTypeG726:
		return au.CodecUnknown, true, true
	default:
		return au.CodecUnknown, false, false
	}
}

// Compile-time proof the adapter satisfies the ingest contract, which is what
// makes this package the single joining point rather than one of several.
var _ ingest.Sink = (*Adapter)(nil)
