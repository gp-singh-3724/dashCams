// Package hub is the fan-out core of the media plane.
//
// One device channel produces one stream of frames. Zero or more consumers —
// an HTTP-FLV viewer, an fMP4 viewer, a recorder, and later a WebRTC peer —
// each want their own copy, and each consumes at its own pace. The hub owns
// that one-to-many relationship, and it owns exactly two hard problems.
//
// # The Sink seam
//
// [Sink] is the single most important design decision in the media plane. It
// is the whole contract between "a frame exists" and "somebody encodes it into
// a container": one method that takes a frame, one that tears down. The FLV
// muxer, the fMP4 muxer, the recorder and a future WebRTC track are all just
// implementations of it. That is what makes adding WebRTC later an additive
// change — a new package implementing two methods — rather than a rewrite of
// ingest, of buffering, of the GOP cache, and of the subscriber lifecycle. If
// the delivery format leaked into the hub, every new transport would mean
// surgery on the fan-out core, and the fan-out core is the part that must not
// break, because every viewer of every device runs through it.
//
// For the same reason [Frame] is deliberately container-agnostic: video data
// is length-prefixed (AVCC/HVCC), which is what both FLV and fMP4 want and
// what a WebRTC packetiser can convert to Annex-B trivially, and parameter
// sets ride out of band because every container carries them in its header.
//
// # Nobody stalls anybody
//
// Ingest is a network read loop serving a fleet. A single browser tab that
// stops reading its socket must not be able to stop a device's frames from
// being read, and a fleet of them must not be able to exhaust memory. So:
//
//   - Every subscriber has a bounded queue, and [Publisher.Publish] never
//     blocks on it. On overflow the subscriber's queue is dropped and the
//     subscriber is resynchronised at the next key frame, because a decoder
//     handed the middle of a GOP produces smeared garbage — dropping forward
//     to a clean join point is the only recovery that looks like video.
//   - Every drop is counted and attributed, because "the video is choppy" is
//     an unactionable report and "subscriber 3 dropped 412 frames across 9
//     overflows" points straight at a slow client.
//   - Stream count and per-stream memory are bounded. Devices share a private
//     APN; an unbounded map keyed by device-supplied identifiers is a
//     memory-exhaustion vector reachable by anything on the fleet.
//
// # The GOP cache
//
// A viewer that joins mid-GOP has nothing to decode until the next key frame.
// At a two-second key-frame interval that is a black player for up to two
// seconds on every single click, which reads as "the system is broken". So
// each stream retains the frames since its most recent key frame plus the
// current parameter sets, and a joining subscriber is primed with them before
// it sees a live frame. Video appears immediately.
//
// Time is injected via internal/clock, so stats and expiry are deterministic
// under test.
package hub

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt1078/au"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// Errors reported by the hub.
var (
	// ErrClosed indicates the hub, stream or publisher has been shut down.
	ErrClosed = errors.New("hub: closed")
	// ErrTooManyStreams indicates [Config.MaxStreams] would be exceeded.
	ErrTooManyStreams = errors.New("hub: stream limit reached")
	// ErrStreamExists indicates a publisher already holds the stream key. A
	// device reconnecting must close the old publisher first; two publishers
	// interleaving frames on one key would produce an undecodable stream.
	ErrStreamExists = errors.New("hub: stream already published")
	// ErrStreamNotFound indicates no live stream holds the key.
	ErrStreamNotFound = errors.New("hub: stream not found")
	// ErrTooManySubscribers indicates [Config.MaxSubscribers] would be
	// exceeded on a stream.
	ErrTooManySubscribers = errors.New("hub: subscriber limit reached")
	// ErrNilFrame indicates a nil frame was published.
	ErrNilFrame = errors.New("hub: nil frame")
	// ErrNilSink indicates a nil sink was passed to Subscribe.
	ErrNilSink = errors.New("hub: nil sink")
)

// Kind classifies a frame's media type.
type Kind uint8

// Frame kinds.
const (
	// KindUnknown is the zero value and is never published.
	KindUnknown Kind = iota
	// KindVideo is a coded picture.
	KindVideo
	// KindAudio is a coded audio frame.
	KindAudio
)

// String implements [fmt.Stringer].
func (k Kind) String() string {
	switch k {
	case KindVideo:
		return "video"
	case KindAudio:
		return "audio"
	case KindUnknown:
		return "unknown"
	default:
		return "Kind(" + strconv.Itoa(int(k)) + ")"
	}
}

// Frame is one unit of media on its way to a container.
//
// It is container-agnostic on purpose: see the package documentation on the
// [Sink] seam. A frame handed to [Publisher.Publish] is owned by the hub from
// that moment — it is retained in the GOP cache and shared, unlocked, with
// every subscriber, so neither Data nor Params may be mutated afterwards.
type Frame struct {
	// Kind is video or audio.
	Kind Kind
	// Codec is the video codec; it is [au.CodecUnknown] for audio.
	Codec au.Codec
	// PTS is the presentation timestamp, derived from the device's
	// millisecond timestamp.
	PTS time.Duration
	// DTS is the decode timestamp. JT/T 1078 carries no DTS, so it equals PTS
	// for the B-frame-free streams these devices produce.
	DTS time.Duration
	// Key reports a key frame — an IDR (H.264) or IRAP (H.265) picture. It is
	// the only point at which a viewer may join.
	Key bool
	// Data is the frame payload: four-byte length-prefixed NAL units for
	// video (AVCC for H.264, HVCC for H.265), raw codec bytes for audio.
	Data []byte
	// Params carries the decoder configuration and is non-nil only when it
	// changed at this frame, or on the first frame delivered to a subscriber.
	// A muxer rewrites its header when it sees one.
	Params *au.ParamSets
}

// Size returns the frame's payload length in bytes.
func (f *Frame) Size() int {
	if f == nil {
		return 0
	}
	return len(f.Data)
}

// withParams returns a shallow copy of f carrying p. The payload is shared,
// which is safe because published frames are immutable.
func (f *Frame) withParams(p *au.ParamSets) *Frame {
	cp := *f
	cp.Params = p
	return &cp
}

// Sink receives frames from a stream.
//
// This interface is the single most important design decision in the media
// plane. Everything that turns frames into bytes a client can play — the
// HTTP-FLV muxer, the fMP4/CMAF muxer, the recorder, and a future WebRTC
// track — is nothing more than an implementation of these two methods. That
// is what keeps adding a new delivery transport additive: WebRTC becomes a
// new package that implements Sink, with no change to ingest, to the GOP
// cache, to the bounded queues or to the subscriber lifecycle. Had delivery
// details leaked into the hub instead, every transport would require surgery
// on the one component that every viewer of every device depends on.
//
// A sink is driven by exactly one goroutine per subscription, so
// implementations need no internal locking. WriteFrame must not retain the
// frame after it returns, and must not mutate it. Returning an error — which
// is what a disconnected HTTP client looks like — ends the subscription; the
// hub then calls Close exactly once.
type Sink interface {
	// WriteFrame encodes and emits one frame. A non-nil error terminates the
	// subscription.
	WriteFrame(ctx context.Context, f *Frame) error
	// Close releases the sink. It is called exactly once, after the last
	// WriteFrame.
	Close() error
}

// Source is the narrow seam through which media is fed into the hub.
//
// It is deliberately minimal so that the ingest plane and the hub can be
// developed and tested independently: anything that produces frames — the
// JT/T 1078 ingest listener, a file replayer, a test generator — satisfies it,
// and the hub never needs to know which.
type Source interface {
	// Publish hands one frame to the stream. It never blocks on a consumer.
	Publish(ctx context.Context, f *Frame) error
	// Close ends the stream and disconnects its subscribers.
	Close() error
}

// StreamKey identifies one media stream: a device and one of its channels.
type StreamKey struct {
	// TerminalID is the device identity (IMEI or BCD terminal phone number).
	TerminalID string `json:"terminal_id"`
	// Channel is the JT/T 1078 logical channel number.
	Channel uint8 `json:"channel"`
}

// String implements [fmt.Stringer], rendering "terminal/channel".
func (k StreamKey) String() string {
	return k.TerminalID + "/" + strconv.Itoa(int(k.Channel))
}

// StreamInfo is a point-in-time snapshot of a stream, for /streams and for
// periodic stats logging.
type StreamInfo struct {
	// Key identifies the stream.
	Key StreamKey `json:"key"`
	// TerminalID is the device identity.
	TerminalID string `json:"terminal_id"`
	// Channel is the logical channel number.
	Channel uint8 `json:"channel"`
	// Codec is the video codec seen on the stream.
	Codec string `json:"codec"`
	// HasVideo reports whether any video frame has been published.
	HasVideo bool `json:"has_video"`
	// HasAudio reports whether any audio frame has been published.
	HasAudio bool `json:"has_audio"`
	// FLVCapable reports whether the stream can be delivered as HTTP-FLV.
	// Only H.264 can: FLV has no codec identifier for HEVC (see the mux/flv
	// package documentation), and a stream whose video codec is not yet known
	// might be either, so it is reported as not capable rather than assumed to
	// be H.264. An audio-only stream is capable, because "no video codec" is a
	// fact about it rather than missing information.
	FLVCapable bool `json:"flv_capable"`
	// StartedAt is when the stream was created.
	StartedAt time.Time `json:"started_at"`
	// LastFrameAt is when the most recent frame was published.
	LastFrameAt time.Time `json:"last_frame_at"`
	// Frames, KeyFrames and Bytes are cumulative ingest counters.
	Frames    uint64 `json:"frames"`
	KeyFrames uint64 `json:"key_frames"`
	Bytes     uint64 `json:"bytes"`
	// Subscribers is the number of live subscriptions.
	Subscribers int `json:"subscribers"`
	// DroppedFrames counts frames discarded across all subscribers because
	// they could not keep up. Non-zero means slow clients, not lossy devices.
	DroppedFrames uint64 `json:"dropped_frames"`
	// GOPFrames is the number of frames currently primed for a joiner.
	GOPFrames int `json:"gop_frames"`
	// GOPBytes is the memory the GOP cache currently holds.
	GOPBytes int `json:"gop_bytes"`
}

// VideoCodec returns the stream's video codec as a value rather than as the
// string the JSON carries.
//
// It exists so that every consumer choosing a container — the .flv and .mp4
// endpoints, the recorder's sample entry — decodes the field in one place and,
// more importantly, has to handle [au.CodecUnknown] explicitly. Comparing the
// string against "h265" and treating everything else as H.264 is what recorded
// an H.265 channel into an avc1 track and served it as an empty FLV response,
// both with a success status.
func (i StreamInfo) VideoCodec() au.Codec {
	switch i.Codec {
	case au.CodecH264.String():
		return au.CodecH264
	case au.CodecH265.String():
		return au.CodecH265
	default:
		return au.CodecUnknown
	}
}

// Stream is a live media stream that consumers subscribe to.
type Stream interface {
	// Info returns a snapshot of the stream's state.
	Info() StreamInfo
	// Subscribe attaches s to the stream and returns a function that detaches
	// it. The subscription also ends when ctx is cancelled, when the stream
	// closes, or when the sink returns an error.
	//
	// The returned cancel function is idempotent and blocks until the
	// subscription's goroutine has exited and the sink has been closed, so a
	// caller that defers it cannot leak a goroutine.
	Subscribe(ctx context.Context, s Sink) (cancel func(), err error)
}

// Defaults for [Config]. They are sized for a media node serving a fleet over
// 4G, where memory is the binding constraint: a stream's GOP cache plus its
// subscribers' queues multiply across every live channel.
const (
	// DefaultMaxStreams caps concurrently published streams.
	DefaultMaxStreams = 512
	// DefaultMaxSubscribers caps subscriptions per stream.
	DefaultMaxSubscribers = 64
	// DefaultQueueFrames is the per-subscriber queue depth. Roughly two
	// seconds of 25 fps video, which absorbs a scheduling hiccup without
	// letting a genuinely stalled client hoard memory.
	DefaultQueueFrames = 64
	// DefaultGOPMaxFrames caps the frames retained for a joining viewer.
	DefaultGOPMaxFrames = 300
	// DefaultGOPMaxBytes caps the memory one stream's GOP cache may hold.
	DefaultGOPMaxBytes = 4 << 20
)

// Config bounds a [Hub]. A zero value means all defaults.
type Config struct {
	// MaxStreams caps concurrently published streams.
	MaxStreams int
	// MaxSubscribers caps subscriptions per stream.
	MaxSubscribers int
	// QueueFrames is the per-subscriber queue depth.
	QueueFrames int
	// GOPMaxFrames caps frames retained in a stream's GOP cache.
	GOPMaxFrames int
	// GOPMaxBytes caps bytes retained in a stream's GOP cache.
	GOPMaxBytes int
}

func (c Config) withDefaults() Config {
	if c.MaxStreams <= 0 {
		c.MaxStreams = DefaultMaxStreams
	}
	if c.MaxSubscribers <= 0 {
		c.MaxSubscribers = DefaultMaxSubscribers
	}
	if c.QueueFrames <= 0 {
		c.QueueFrames = DefaultQueueFrames
	}
	if c.GOPMaxFrames <= 0 {
		c.GOPMaxFrames = DefaultGOPMaxFrames
	}
	if c.GOPMaxBytes <= 0 {
		c.GOPMaxBytes = DefaultGOPMaxBytes
	}
	return c
}

// Hub owns every live stream on the node.
//
// It is safe for concurrent use: ingest goroutines publish, HTTP handlers
// subscribe, and a stats goroutine reads snapshots, all at once.
type Hub struct {
	cfg Config
	clk clock.Clock

	mu      sync.RWMutex
	closed  bool
	streams map[StreamKey]*stream
}

// New returns a Hub bounded by cfg, reading time from clk.
func New(cfg Config, clk clock.Clock) *Hub {
	if clk == nil {
		clk = clock.System{}
	}
	return &Hub{
		cfg:     cfg.withDefaults(),
		clk:     clk,
		streams: make(map[StreamKey]*stream),
	}
}

// A PublisherOption declares something about a stream that its owner knows when
// the publisher is created, rather than something the hub infers from the
// frames that follow.
//
// The distinction is not cosmetic. Everything that picks a container asks the
// stream what it carries — the .flv and .mp4 endpoints, the console's player
// choice, the recorder's MP4 sample entry — and all of them can run before the
// first frame arrives, because a subscription is attached the moment a viewer
// clicks or an operator starts a recording. A codec inferred from frames is
// therefore "unknown" during exactly the window in which those decisions are
// taken. JT/T 1078 names the codec in the media header's payload type, before
// a single access unit has been reassembled, so the honest place to state it is
// here, once, at stream setup.
type PublisherOption func(*streamDecl)

// streamDecl is what a publisher's owner declares about a stream up front.
type streamDecl struct {
	codec     au.Codec
	audioOnly bool
}

// WithVideoCodec declares the video codec the stream carries.
//
// A declared codec is authoritative for the stream's whole life: frames never
// overwrite it, because the container decisions above have already been taken
// from it and a mid-stream flip would leave a recording's moov describing a
// codec its samples are not.
func WithVideoCodec(c au.Codec) PublisherOption {
	return func(d *streamDecl) { d.codec = c }
}

// WithAudioOnly declares that the stream carries audio and never video.
//
// It is not the same as an undeclared stream. "This stream has no video codec"
// is a fact — FLV can carry its G.711 and fMP4 cannot — whereas "the video
// codec is not known yet" is missing information, and the two must not produce
// the same answer from [StreamInfo.FLVCapable].
func WithAudioOnly() PublisherOption {
	return func(d *streamDecl) {
		d.audioOnly = true
		d.codec = au.CodecUnknown
	}
}

// Publisher creates a stream for key and returns its publisher.
//
// It fails with [ErrStreamExists] if the key is already published, so a
// reconnecting device cannot interleave two encoder outputs into one
// undecodable stream, and with [ErrTooManyStreams] at the configured bound.
//
// Pass [WithVideoCodec] or [WithAudioOnly] whenever the caller knows what the
// stream carries; the ingest plane always does. Without one the codec is
// learned from the first video frame, which leaves every subscription attached
// before that frame choosing a container from "unknown".
func (h *Hub) Publisher(ctx context.Context, key StreamKey, opts ...PublisherOption) (*Publisher, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("hub: publisher %s: %w", key, err)
	}
	var decl streamDecl
	for _, opt := range opts {
		if opt != nil {
			opt(&decl)
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, ErrClosed
	}
	if _, ok := h.streams[key]; ok {
		return nil, fmt.Errorf("hub: publisher %s: %w", key, ErrStreamExists)
	}
	if len(h.streams) >= h.cfg.MaxStreams {
		return nil, fmt.Errorf("hub: publisher %s: %w", key, ErrTooManyStreams)
	}
	st := newStream(key, h.cfg, h.clk, decl, func() { h.remove(key) })
	h.streams[key] = st
	return &Publisher{st: st}, nil
}

// Stream returns the live stream for key.
func (h *Hub) Stream(key StreamKey) (Stream, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	st, ok := h.streams[key]
	if !ok {
		return nil, false
	}
	return st, true
}

// Streams returns a snapshot of every live stream, ordered by key so that
// listings and logs are stable.
func (h *Hub) Streams() []StreamInfo {
	h.mu.RLock()
	sts := make([]*stream, 0, len(h.streams))
	for _, st := range h.streams {
		sts = append(sts, st)
	}
	h.mu.RUnlock()

	out := make([]StreamInfo, 0, len(sts))
	for _, st := range sts {
		out = append(out, st.Info())
	}
	sortInfos(out)
	return out
}

// Len returns the number of live streams.
func (h *Hub) Len() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.streams)
}

// Close shuts the hub down, ending every stream and disconnecting every
// subscriber. It blocks until all subscriber goroutines have exited, so a
// caller can assert on goroutine counts after shutdown.
func (h *Hub) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	sts := make([]*stream, 0, len(h.streams))
	for _, st := range h.streams {
		sts = append(sts, st)
	}
	h.streams = make(map[StreamKey]*stream)
	h.mu.Unlock()

	for _, st := range sts {
		st.close()
	}
	return nil
}

func (h *Hub) remove(key StreamKey) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.streams, key)
}

// Publisher writes frames into one stream. It implements [Source].
//
// Publish never blocks on a consumer, which is the property that keeps one
// stalled browser from stalling a device's read loop.
type Publisher struct {
	st *stream
}

var _ Source = (*Publisher)(nil)

// Key returns the stream key.
func (p *Publisher) Key() StreamKey { return p.st.key }

// Info returns a snapshot of the stream.
func (p *Publisher) Info() StreamInfo { return p.st.Info() }

// Stream returns the published stream, so a publisher's owner can subscribe
// a recorder without a hub lookup.
func (p *Publisher) Stream() Stream { return p.st }

// Publish fans one frame out to every subscriber and updates the GOP cache.
//
// It never blocks: a subscriber that cannot keep up loses its queue and is
// resynchronised at the next key frame. The hub takes ownership of f.
func (p *Publisher) Publish(ctx context.Context, f *Frame) error {
	return p.st.publish(ctx, f)
}

// Close ends the stream, disconnects its subscribers and removes it from the
// hub. It blocks until every subscriber goroutine has exited.
func (p *Publisher) Close() error {
	p.st.close()
	return nil
}
