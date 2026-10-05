// Package message defines the JT/T 808 message registry and the interface
// every message body implements.
//
// A message body is a plain struct with two methods, written against the
// sticky-error reader and writer in the codec package. Decoding is therefore
// straight-line field reads with no per-field error handling, and encoding is
// its mirror image, which is what makes the round-trip property test
// meaningful and what lets the roughly forty message types be written
// independently of one another.
//
// The registry never returns an error for an unrecognised identifier. An
// unknown message decodes to [Raw] and the caller records a finding. Dropping a
// frame because it was not recognised is how a vendor deviation stays invisible
// for a quarter; every byte a device sends is evidence.
package message

import (
	"fmt"
	"sync"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// Direction reports which way a message travels.
type Direction uint8

// Message directions.
const (
	DirectionUnspecified Direction = iota
	// Uplink is device to platform. Identifiers below 0x8000 by convention.
	Uplink
	// Downlink is platform to device. Identifiers at or above 0x8000 by
	// convention, though JT/T 1078 breaks it with 0x1003 and 0x1205.
	Downlink
)

// Body is a decoded JT/T 808 message body.
type Body interface {
	// MsgID returns the message identifier this body represents.
	MsgID() uint16
	// Direction reports which way the message travels.
	Direction() Direction
}

// Decodable is a body that can be read from the wire.
type Decodable interface {
	Body
	// DecodeBody populates the receiver from r.
	//
	// Implementations must not check errors between field reads: the reader is
	// sticky, so the first failure short-circuits every later read and the
	// caller checks r.Err() once. Implementations must never panic, whatever
	// bytes arrive.
	DecodeBody(r *codec.Reader, ctx Context)
}

// Encodable is a body that can be written to the wire.
type Encodable interface {
	Body
	// EncodeBody appends the receiver's fields to w, exactly mirroring
	// DecodeBody so that decode-then-encode reproduces the original bytes.
	EncodeBody(w *codec.Writer, ctx Context)
}

// Context carries the per-session decode settings a body may need.
//
// Everything here is profile-derived. No body may reach for a package-level
// constant to decide how to interpret a field: the vendor bindings are data.
type Context struct {
	// Profile is the compiled device profile bound to the session.
	Profile *profile.Compiled
	// Version is the header dialect the frame was parsed under.
	Version Version
}

// Version is a JT/T 808 protocol edition.
type Version uint8

// Protocol editions.
const (
	VersionUnspecified Version = iota
	// V2013 carries a six-byte BCD terminal identifier, too narrow for a
	// fifteen-digit IMEI.
	V2013
	// V2019 carries a ten-byte BCD terminal identifier and an explicit
	// protocol version byte.
	V2019
)

// String implements [fmt.Stringer].
func (v Version) String() string {
	switch v {
	case V2013:
		return "2013"
	case V2019:
		return "2019"
	case VersionUnspecified:
		return "unspecified"
	default:
		return fmt.Sprintf("Version(%d)", uint8(v))
	}
}

// Raw is the body of a message whose identifier the registry does not know.
//
// It preserves the bytes verbatim so that the frame can be archived, replayed
// under a corrected profile later, and counted as a protocol finding.
type Raw struct {
	ID      uint16
	Dir     Direction
	Payload []byte
}

// MsgID implements [Body].
func (r *Raw) MsgID() uint16 { return r.ID }

// Direction implements [Body].
func (r *Raw) Direction() Direction { return r.Dir }

// DecodeBody implements [Decodable] by copying the remaining bytes.
func (r *Raw) DecodeBody(rd *codec.Reader, _ Context) {
	r.Payload = rd.Field("raw").BytesCopy(rd.Remaining())
}

// EncodeBody implements [Encodable] by appending the preserved bytes.
func (r *Raw) EncodeBody(w *codec.Writer, _ Context) {
	w.Field("raw").Raw(r.Payload)
}

// Factory constructs an empty body ready to be decoded into.
type Factory func() Body

// Registry maps message identifiers to body constructors.
//
// A Registry is safe for concurrent use after construction. Register is
// intended for package initialisation; Lookup is on the decode hot path.
type Registry struct {
	mu      sync.RWMutex
	factory map[uint16]Factory
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{factory: make(map[uint16]Factory)}
}

// Register associates a message identifier with a constructor. It panics on a
// duplicate identifier, which is a programming error discoverable at start-up
// rather than a runtime condition.
func (r *Registry) Register(id uint16, f Factory) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.factory[id]; dup {
		// A duplicate registration is a programmer error in package init, not
		// device input. Failing at start-up is correct: the alternative is a
		// silently shadowed decoder discovered in production.
		//nolint:forbidigo // start-up programmer error, not protocol input
		panic(fmt.Sprintf("message: duplicate registration for 0x%04X", id))
	}
	r.factory[id] = f
}

// New returns an empty body for id.
//
// The second result reports whether the identifier was known. When false the
// returned body is a [Raw] holding the identifier, so that callers always have
// something to decode into and never need a nil check.
func (r *Registry) New(id uint16, dir Direction) (Body, bool) {
	r.mu.RLock()
	f, ok := r.factory[id]
	r.mu.RUnlock()
	if !ok {
		return &Raw{ID: id, Dir: dir}, false
	}
	return f(), true
}

// Known reports whether id has a registered body.
func (r *Registry) Known(id uint16) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.factory[id]
	return ok
}

// IDs returns every registered identifier, for diagnostics and for generating
// the coverage report against the specification.
func (r *Registry) IDs() []uint16 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]uint16, 0, len(r.factory))
	for id := range r.factory {
		out = append(out, id)
	}
	return out
}

// Default is the registry every message body registers into via its package
// init. Tests that need isolation construct their own with [NewRegistry].
var Default = NewRegistry()
