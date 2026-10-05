package ingest

import (
	"context"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt1078/packet"
	"github.com/dashcams/platform/jt-protocol/jt1078/reasm"
)

// StreamInfo describes a stream at the moment its first media packet has been
// parsed, which is the first moment anything about an inbound connection is
// known.
//
// It carries the resolved header layout deliberately. A downstream consumer
// that sees units arriving from a connection whose width was resolved with
// [packet.ConfidenceLow] should treat the stream as provisional, and an
// operator should promote the measured width into the device profile so the
// next connection from that model does not have to guess.
type StreamInfo struct {
	// StreamID is the registry identifier for this stream. Every later call
	// about the stream uses it.
	StreamID string
	// DeviceID is the identifier from the matched 0x9101 request, or the raw
	// terminal identifier when the connection is an orphan.
	DeviceID string
	// TerminalID is the identifier exactly as the media header carried it.
	TerminalID string
	// Channel is the logical channel number from the first packet.
	Channel uint8
	// Role is the camera the channel maps to under the device profile, or
	// [canonical.ChannelRoleUnspecified] when the profile does not describe it.
	Role canonical.ChannelRole
	// Stream is the encoding the request asked for, unspecified for an orphan.
	Stream canonical.StreamKind
	// PayloadType is the codec of the first packet, which is the device's own
	// statement of what it is sending rather than what was requested.
	PayloadType packet.PayloadType
	// Orphan reports that no 0x9101 request matched this connection.
	Orphan bool
	// RemoteAddr is the carrier NAT address the device dialled from.
	RemoteAddr string
	// Layout is the resolved terminal identifier width and Confidence is how
	// firmly it was resolved. Pinned reports that it came from the device
	// profile rather than from probing.
	Layout     packet.Layout
	Confidence packet.Confidence
	Pinned     bool
	// StartedAt is when the connection was accepted.
	StartedAt time.Time
}

// Sink consumes the media this server produces.
//
// It is deliberately narrow: three calls, one stream identifier, no
// registration, no callbacks in the other direction. The consumer — the hub
// that fans units out to muxers — is developed independently, and a wide
// interface between them would couple two moving parts that have no reason to
// move together.
//
// Every method receives a context that is cancelled when the connection ends,
// so an implementation that blocks must select on it. Implementations must be
// safe for concurrent use: one goroutine per media connection calls them, and
// a node carries many connections at once.
type Sink interface {
	// OpenStream announces a new stream. Returning an error closes the
	// connection, so it must be reserved for conditions that genuinely make
	// the stream unservable — no capacity, or a codec nothing downstream can
	// mux — rather than for anything the device merely did oddly.
	OpenStream(ctx context.Context, info StreamInfo) error

	// PushUnit delivers one fully reassembled access unit. The unit owns its
	// data, so the sink may retain it.
	//
	// Returning an error closes the connection. That is the intended
	// backpressure signal for a consumer that cannot keep up: dropping the
	// stream at the source is honest, whereas buffering without bound turns
	// one slow consumer into a node-wide memory failure.
	PushUnit(ctx context.Context, streamID string, unit reasm.Unit) error

	// CloseStream announces that the stream has ended. reason is nil for a
	// clean disconnect and otherwise carries why. It is called exactly once
	// for every stream that OpenStream accepted, including when the server is
	// shutting down.
	CloseStream(ctx context.Context, streamID string, reason error)
}

// DiscardSink accepts and drops everything. It is the default when no sink is
// configured, so that the listener can be run on its own to observe what
// devices actually do without a consumer attached.
type DiscardSink struct{}

// OpenStream implements [Sink].
func (DiscardSink) OpenStream(context.Context, StreamInfo) error { return nil }

// PushUnit implements [Sink].
func (DiscardSink) PushUnit(context.Context, string, reasm.Unit) error { return nil }

// CloseStream implements [Sink].
func (DiscardSink) CloseStream(context.Context, string, error) {}

var _ Sink = DiscardSink{}
