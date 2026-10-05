// Package protocol defines the abstraction seam between a wire protocol and
// the rest of the platform.
//
// The program plan requires "a protocol abstraction layer so AIS-140 devices
// can join later without a platform rewrite". This package is that layer, and
// it is deliberately small: one [Adapter], one [Codec], one [Result]. A larger
// abstraction here would be speculation about a protocol nobody has read yet.
//
// When AIS-140 is added it implements [Codec] with its own framing (AIS-140 is
// ASCII, comma-delimited, `$`-prefixed rather than binary) and produces the same
// [canonical.Event] values. Nothing in the ingest pipeline, the API, the alarm
// path or the console changes.
//
// The governing rule for any implementation: a malformed device frame is data,
// not an error. Implementations record a [Finding] and continue. Returning an
// error from Decode is reserved for a failure of the platform itself.
package protocol

import (
	"context"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// Adapter is a wire protocol implementation.
type Adapter interface {
	// Name is the stable protocol identifier, for example "jt808" or "ais140".
	// It is persisted on every event, so it must never change for a given
	// protocol.
	Name() string

	// Transport describes how the protocol expects to be listened for.
	Transport() TransportSpec

	// Codec returns a codec bound to a compiled device profile. Callers obtain
	// one per session, after profile resolution.
	Codec(p *profile.Compiled) Codec
}

// TransportSpec describes a protocol's listener requirements.
type TransportSpec struct {
	// Network is "tcp" or "udp".
	Network string
	// DefaultPort is used when configuration does not override it.
	DefaultPort uint16
	// MaxFrameLen bounds a single frame. A listener must refuse to buffer
	// beyond this without a delimiter, otherwise a device sending garbage can
	// exhaust gateway memory.
	MaxFrameLen int
	// IdleTimeout closes a session that has produced no frames. It must exceed
	// the profile's heartbeat interval with margin for cellular jitter.
	IdleTimeout time.Duration
}

// Codec translates between wire frames and the canonical model for one session.
//
// Implementations must be safe for use by a single session goroutine. They are
// not required to be safe for concurrent use across sessions; the gateway
// constructs one per connection.
type Codec interface {
	// Split is a bufio.SplitFunc that delimits one protocol frame from a byte
	// stream. It must be bounded: never request unbounded buffering.
	Split(data []byte, atEOF bool) (advance int, token []byte, err error)

	// Decode turns one framed unit into canonical output.
	//
	// It returns an error only when the platform itself has failed. Malformed,
	// unknown or ambiguous device input produces a Result carrying Findings,
	// so that the frame is recorded rather than dropped and the deviation
	// becomes visible.
	Decode(ctx context.Context, s SessionView, frame []byte) (Result, error)

	// Encode turns a canonical command into zero or more outbound frames. A
	// command the profile declares unsupported returns ErrUnsupportedCommand.
	Encode(ctx context.Context, s SessionView, cmd canonical.Command) ([]OutFrame, error)
}

// Result is everything a decoder learned from one frame.
type Result struct {
	// Events are the canonical observations decoded from the frame. May be
	// empty: a heartbeat produces none.
	Events []canonical.Event

	// Replies are protocol-mandated acknowledgements the gateway must send.
	// The codec decides these, because acknowledgement is protocol semantics,
	// not transport policy.
	Replies []OutFrame

	// Mutation is a requested change to session state, such as a successful
	// registration or authentication. The gateway applies it; the codec never
	// mutates session state directly.
	Mutation SessionMutation

	// Trace is the byte-offset-annotated decode tree. It is what the console's
	// packet inspector renders, which means protocol knowledge exists once, in
	// Go, and is never reimplemented in the frontend.
	Trace Trace

	// Findings record anything the codec could not fully explain: an unknown
	// message id, an unmapped TLV, an ambiguous header dialect, a checksum
	// mismatch. Never empty when the frame was not understood in full.
	Findings []Finding
}

// OutFrame is an encoded frame ready for transmission.
type OutFrame struct {
	// Payload is the complete on-wire bytes, framing and checksum included.
	Payload []byte
	// SerialNo is the protocol serial number, for acknowledgement correlation.
	SerialNo uint16
	// ExpectReplyMsgIDs lists the message identifiers that would answer this
	// frame. The dispatcher correlates on these. The list comes from the
	// device profile, never from a constant in code.
	ExpectReplyMsgIDs []uint16
	// Description is a short human label for the audit log and the inspector.
	Description string
}

// SessionMutation is a codec-requested change to session state.
type SessionMutation uint8

// Session mutations.
const (
	// MutationNone leaves session state unchanged. The common case.
	MutationNone SessionMutation = iota
	// MutationRegistered indicates the device completed registration and an
	// authentication credential was issued.
	MutationRegistered
	// MutationAuthenticated indicates the device presented a valid credential.
	// Only after this is the claimed device identity trusted.
	MutationAuthenticated
	// MutationAuthRejected indicates the credential was refused.
	MutationAuthRejected
	// MutationLoggedOut indicates the device deregistered deliberately, which
	// invalidates its stored credential.
	MutationLoggedOut
)

// SessionView is the read-only view of session state a codec is given.
//
// A codec can observe session state but never mutate it; mutations are
// requested via [Result.Mutation] and applied by the gateway. This keeps
// session ownership in one place and makes codecs testable without a gateway.
type SessionView interface {
	// DeviceID is the authenticated device identity, empty before
	// authentication completes.
	DeviceID() canonical.DeviceID

	// ClaimedID is the identifier the device asserts in its frame headers. It
	// is available before authentication and must be treated as untrusted:
	// an IMEI is public and trivially spoofable.
	ClaimedID() string

	// Profile is the compiled device profile bound to this session.
	Profile() *profile.Compiled

	// Authenticated reports whether the session has completed authentication.
	Authenticated() bool
}

// Finding is an observation the codec could not fully resolve.
//
// Findings are the mechanism that turns unknown vendor behaviour into managed
// work rather than silent data loss. They are persisted, counted, and surfaced
// for promotion into a device profile. Their aggregate is also, in effect, the
// gap report for the vendor's undocumented protocol bindings.
type Finding struct {
	Kind FindingKind
	// Key groups identical findings for counting, for example "msgid:0x8F01"
	// or "tlv:0xE7".
	Key string
	// Detail is a human-readable explanation.
	Detail string
	// Offset is the byte offset within the frame where the finding arose, or
	// -1 when it does not apply to a specific byte.
	Offset int
}

// FindingKind classifies a [Finding].
type FindingKind uint8

// Finding kinds.
const (
	FindingKindUnspecified FindingKind = iota
	// FindingKindUnknownMessage is a message identifier absent from the
	// registry. The body is preserved raw.
	FindingKindUnknownMessage
	// FindingKindUnknownTLV is a TLV identifier the profile does not map.
	FindingKindUnknownTLV
	// FindingKindUnmappedAlarm is an asserted alarm bit with no canonical
	// mapping in the profile.
	FindingKindUnmappedAlarm
	// FindingKindAmbiguousDialect indicates the header parsed under neither
	// the 2013 nor the 2019 layout, or under both.
	FindingKindAmbiguousDialect
	// FindingKindChecksumMismatch indicates a frame whose checksum failed.
	FindingKindChecksumMismatch
	// FindingKindMalformedBody indicates a body that did not match its
	// declared length or its expected structure.
	FindingKindMalformedBody
	// FindingKindQuirkObserved indicates a known vendor deviation was
	// exercised, recorded so that profile assumptions can be validated against
	// real traffic.
	FindingKindQuirkObserved
)

// Trace is a byte-offset-annotated decode tree for one frame.
type Trace struct {
	// Fields are in decode order.
	Fields []TraceField
}

// TraceField is one decoded field, located in the frame.
type TraceField struct {
	// Name is the field's protocol name, for example "alarm" or "latitude".
	Name string
	// Offset is the byte offset within the unescaped frame.
	Offset int
	// Length is the field width in bytes.
	Length int
	// Raw is the field's bytes, hex-encoded.
	Raw string
	// Value is the interpreted value, rendered for display.
	Value string
	// Children nest for composite fields such as bitfields and TLV lists.
	Children []TraceField
}
