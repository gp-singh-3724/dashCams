package busfeed

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-runtime/bus"
)

// StreamEventKind is the discriminator on a [StreamEnvelope].
//
// It is a name rather than a number for the same reason every enumeration on
// this bus is: the payload is read by the console, by the gateway's command
// path, and eventually by a human being asked why a stream vanished, and
// "kind": 2 is not something that conversation can be had with.
type StreamEventKind string

// Stream lifecycle kinds.
const (
	// KindStreamStarted announces a stream that is live on this node and was
	// not live at the previous observation.
	KindStreamStarted StreamEventKind = "stream_started"
	// KindStreamUpdated announces a change to a live stream's shape — its
	// codec, its tracks, its FLV capability or its viewer count. It is not
	// emitted for the ingest counters, which change on every frame; see
	// [Feed] for why that distinction is what keeps this feed quiet.
	KindStreamUpdated StreamEventKind = "stream_updated"
	// KindStreamEnded announces a stream that is no longer live on this node.
	// Every started stream is guaranteed one, including on a clean shutdown,
	// because a consumer that never sees the end believes the stream is still
	// playable and will keep sending viewers to a node that has no frames.
	KindStreamEnded StreamEventKind = "stream_ended"
)

// EndReason explains why a stream ended.
//
// The distinction is load-bearing for a consumer deciding what to do next. A
// stream that ended because the node is shutting down will very likely reappear
// on another node within seconds, so a viewer should be told to wait; a stream
// that ended because the device stopped publishing will not, and the viewer
// should be told the vehicle is gone.
type EndReason string

// End reasons.
const (
	// ReasonGone means the stream disappeared from the hub: the device
	// stopped publishing, or its media connection dropped.
	ReasonGone EndReason = "gone"
	// ReasonRestarted means the same device and channel is publishing again
	// under a new stream. A reconnecting device produces this, and without it
	// a consumer would carry the old stream's counters and start time forward
	// across a reconnect and never notice.
	ReasonRestarted EndReason = "restarted"
	// ReasonNodeShutdown means this media node is going away while the stream
	// was still live.
	ReasonNodeShutdown EndReason = "node_shutdown"
)

// NodeWire identifies and locates the media node holding a stream.
//
// The identifier alone answers "which node", which is what the bus's routing
// model is built on; the addresses answer "what do I dial", which is what the
// two consumers actually need. The gateway must put a host and port inside a
// 0x9101 live-video command for the device to dial, and the console must build
// a playback URL. Neither can derive those from a node name, and making them
// look the node up in some other registry would reintroduce exactly the
// node-to-node topology the bus exists to remove.
type NodeWire struct {
	// ID is the node's subject token, as produced by [NodeToken].
	ID string `json:"id"`
	// IngestHost is the address devices are told to dial for media, and is
	// the value that goes into a 0x9101 command. It is what the node
	// advertises rather than what it binds, because a node behind NAT binds
	// 0.0.0.0 and no device can dial that.
	IngestHost string `json:"ingest_host,omitempty"`
	// IngestTCPPort and IngestUDPPort are the advertised media ports. Zero
	// means the node does not accept that transport.
	IngestTCPPort uint16 `json:"ingest_tcp_port,omitempty"`
	IngestUDPPort uint16 `json:"ingest_udp_port,omitempty"`
	// DeliveryBaseURL is the origin a player fetches from, without a trailing
	// slash, e.g. "https://media-3.example.net". Empty when the node is not
	// reachable by viewers directly.
	DeliveryBaseURL string `json:"delivery_base_url,omitempty"`
}

// StreamWire is a stream's state at the moment the envelope was built.
//
// It is the hub's snapshot, flattened and named. Counters are carried even
// though they never trigger a message, because a consumer reading the latest
// envelope for a stream should not have to poll the node to find out whether
// frames are actually flowing.
type StreamWire struct {
	// TerminalID is the identifier the hub keys the stream by, verbatim. It
	// is repeated separately from the envelope's DeviceID because DeviceID is
	// the validated subject token, and the difference between the two is the
	// evidence that a device is sending something unexpected.
	TerminalID string `json:"terminal_id"`
	// Channel is the JT/T 1078 logical channel number.
	Channel uint8 `json:"channel"`
	// Codec is the video codec seen on the stream, empty until a frame
	// establishes it.
	Codec string `json:"codec,omitempty"`
	// HasVideo and HasAudio report which tracks have carried a frame.
	HasVideo bool `json:"has_video"`
	HasAudio bool `json:"has_audio"`
	// FLVCapable reports whether the stream can be delivered as HTTP-FLV.
	// H.265 cannot, so a consumer must check this before offering an FLV URL
	// rather than discovering it from a player that shows a black rectangle.
	FLVCapable bool `json:"flv_capable"`
	// StartedAt is when the hub created the stream, in UTC. It is also the
	// generation marker: a new value on a key the consumer already knows means
	// the device reconnected.
	StartedAt time.Time `json:"started_at"`
	// LastFrameAt is when the most recent frame arrived, in UTC. It is the
	// zero time until the first frame.
	LastFrameAt time.Time `json:"last_frame_at"`
	// Frames, KeyFrames and Bytes are cumulative ingest counters.
	Frames    uint64 `json:"frames"`
	KeyFrames uint64 `json:"key_frames"`
	Bytes     uint64 `json:"bytes"`
	// Subscribers is the number of live viewers on this node.
	Subscribers int `json:"subscribers"`
	// DroppedFrames counts frames discarded across all viewers of this stream
	// because they could not keep up. Non-zero means slow clients, never a
	// lossy device, and it is the number that turns "the video is choppy" into
	// something actionable.
	DroppedFrames uint64 `json:"dropped_frames"`
}

// StreamEnvelope is the JSON wire form of one stream lifecycle transition.
//
// The shape follows the bus's existing envelopes exactly: a version at "v"
// first, snake_case keys, enumerations as names, timestamps as RFC 3339 in UTC.
// It is a published contract — the console and the gateway both read it — not
// an implementation detail of the media node.
type StreamEnvelope struct {
	// Version is [bus.WireVersion]. The media plane shares the platform's
	// wire version rather than keeping its own, because a consumer that has to
	// track two independently moving version numbers will eventually get the
	// pairing wrong.
	Version int `json:"v"`
	// Kind selects the transition.
	Kind StreamEventKind `json:"kind"`
	// TenantID scopes the stream. Also in the subject; duplicated so a stored
	// payload is self-describing without its routing key.
	TenantID string `json:"tenant_id"`
	// DeviceID is the validated device token from the subject.
	DeviceID string `json:"device_id"`
	// ObservedAt is when the media node noticed the transition, in UTC. It is
	// not when the transition happened: this feed observes the hub on a tick,
	// so it lags by up to one interval. Anything needing the true instant a
	// stream began must use Stream.StartedAt.
	ObservedAt time.Time `json:"observed_at"`
	// Reason is set only on [KindStreamEnded].
	Reason EndReason `json:"reason,omitempty"`
	// Node locates the media node holding the stream.
	Node NodeWire `json:"node"`
	// Stream is the hub's snapshot at ObservedAt. On an end it is the last
	// snapshot the node held, so a consumer still learns the final counters.
	Stream StreamWire `json:"stream"`
}

// newStreamWire flattens a hub snapshot onto the wire.
func newStreamWire(info hub.StreamInfo) StreamWire {
	return StreamWire{
		TerminalID:    info.TerminalID,
		Channel:       info.Channel,
		Codec:         info.Codec,
		HasVideo:      info.HasVideo,
		HasAudio:      info.HasAudio,
		FLVCapable:    info.FLVCapable,
		StartedAt:     info.StartedAt.UTC(),
		LastFrameAt:   info.LastFrameAt.UTC(),
		Frames:        info.Frames,
		KeyFrames:     info.KeyFrames,
		Bytes:         info.Bytes,
		Subscribers:   info.Subscribers,
		DroppedFrames: info.DroppedFrames,
	}
}

// EncodeStreamEvent renders an envelope as JSON.
func EncodeStreamEvent(env StreamEnvelope) ([]byte, error) {
	b, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("%w: media stream event: %w", bus.ErrEncode, err)
	}
	return b, nil
}

// DecodeStreamEvent parses a payload into an envelope.
//
// It is strict in the same way bus.DecodeEvent is: a version mismatch and an
// unrecognised kind are both errors rather than silent zero values. A consumer
// that quietly reads an unknown kind as "" is a consumer that will treat a
// future transition as no transition at all, and for this feed that means
// believing a dead stream is still live.
func DecodeStreamEvent(payload []byte) (StreamEnvelope, error) {
	var env StreamEnvelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return StreamEnvelope{}, fmt.Errorf("%w: media stream event: %w", bus.ErrDecode, err)
	}
	if env.Version != bus.WireVersion {
		return StreamEnvelope{}, fmt.Errorf("%w: media stream event wire version %d, want %d",
			bus.ErrDecode, env.Version, bus.WireVersion)
	}
	if err := env.Kind.validate(); err != nil {
		return StreamEnvelope{}, err
	}
	if err := env.Reason.validate(env.Kind); err != nil {
		return StreamEnvelope{}, err
	}
	return env, nil
}

// validate rejects a kind this build does not know.
func (k StreamEventKind) validate() error {
	switch k {
	case KindStreamStarted, KindStreamUpdated, KindStreamEnded:
		return nil
	default:
		return fmt.Errorf("%w: unknown media stream kind %q", bus.ErrDecode, string(k))
	}
}

// validate rejects a reason this build does not know, and a reason on a
// transition that has none. The second half matters: a reason on a start would
// mean the producer and the consumer disagree about what the message means.
func (r EndReason) validate(k StreamEventKind) error {
	if k != KindStreamEnded {
		if r != "" {
			return fmt.Errorf("%w: media stream %q carries reason %q", bus.ErrDecode, string(k), string(r))
		}
		return nil
	}
	switch r {
	case ReasonGone, ReasonRestarted, ReasonNodeShutdown:
		return nil
	default:
		return fmt.Errorf("%w: unknown media stream end reason %q", bus.ErrDecode, string(r))
	}
}
