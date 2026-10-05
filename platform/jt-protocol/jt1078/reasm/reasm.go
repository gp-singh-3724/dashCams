// Package reasm reassembles JT/T 1078 media fragments into whole frames.
//
// A media packet carries at most 950 bytes. A 1080p key frame is tens of
// kilobytes, so it arrives as dozens of packets marked first, middle and last.
// Nothing downstream — no muxer, no decoder — can do anything with a partial
// one.
//
// Two rules govern everything here:
//
//   - A partial unit is never emitted. A truncated access unit is worse than a
//     dropped one: the muxer accepts it, the browser plays two seconds and
//     then stalls forever on a frame it cannot finish. Losing a frame is
//     recoverable at the next key frame; emitting a broken one is not.
//   - Every buffer is bounded. Devices share a private APN and a misbehaving
//     one can open unlimited partial units, each arbitrarily long. Unbounded
//     reassembly state is a memory-exhaustion vector reachable by any device
//     on the fleet.
//
// Time is supplied by the caller rather than read from the clock, so expiry is
// deterministic under test and the package stays free of ambient dependencies.
package reasm

import (
	"errors"
	"fmt"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt1078/packet"
)

// Defaults for [Config]. They are deliberately small: reassembly state is
// per-channel and per-device, so it multiplies fast across a fleet.
const (
	// DefaultMaxUnits is the number of partial units held per channel. More
	// than a couple in flight means fragments are interleaving badly, which is
	// itself worth surfacing.
	DefaultMaxUnits = 4
	// DefaultMaxUnitBytes caps one reassembled unit. A 4 MB key frame would
	// already be extraordinary at 1080p.
	DefaultMaxUnitBytes = 4 << 20
	// DefaultTTL bounds how long a partial unit waits for its remaining
	// fragments before being abandoned.
	DefaultTTL = 2 * time.Second
	// DefaultMaxChannels caps distinct channels tracked per device.
	DefaultMaxChannels = 32
)

// Errors reported by [Reassembler.Push].
var (
	// ErrUnitTooLarge indicates a unit exceeded [Config.MaxUnitBytes] before
	// its last fragment arrived.
	ErrUnitTooLarge = errors.New("reasm: unit exceeds maximum size")
	// ErrTooManyUnits indicates a channel already holds [Config.MaxUnits]
	// partial units.
	ErrTooManyUnits = errors.New("reasm: too many partial units")
	// ErrTooManyChannels indicates the device exceeded [Config.MaxChannels].
	ErrTooManyChannels = errors.New("reasm: too many channels")
	// ErrInvalidFragment indicates a fragment position JT/T 1078 does not
	// define. The packet names no place in a frame, so its bytes are discarded
	// — and that has to be said out loud rather than absorbed.
	ErrInvalidFragment = errors.New("reasm: undefined fragment position")
)

// DropReason explains why a partial unit was abandoned.
//
// Every drop is attributed. "Video is choppy" is a useless report; "37% of
// units dropped for sequence gaps on channel 2" points at a lossy link, while
// the same number under DropExpired points at a stalled sender.
type DropReason uint8

// Drop reasons.
const (
	DropNone DropReason = iota
	// DropSequenceGap means a packet was missing mid-unit. The unit cannot be
	// completed, so it is abandoned rather than emitted with a hole.
	DropSequenceGap
	// DropExpired means the unit's remaining fragments never arrived.
	DropExpired
	// DropTooLarge means the unit exceeded the size bound.
	DropTooLarge
	// DropEvicted means the unit was displaced to make room, oldest first.
	DropEvicted
	// DropOutOfOrder means a middle or last fragment arrived with no first
	// fragment to attach it to, which happens on every reconnect mid-frame.
	DropOutOfOrder
	// DropRestarted means a second first-fragment arrived under the same key,
	// so the sender restarted the frame and everything accumulated for the
	// previous attempt was discarded. It is distinct from DropSequenceGap
	// because it points at the sender giving up on a frame rather than at a
	// lossy link, and the two call for different remedies.
	DropRestarted
)

var dropReasonNames = [...]string{
	DropNone:        "none",
	DropSequenceGap: "sequence_gap",
	DropExpired:     "expired",
	DropTooLarge:    "too_large",
	DropEvicted:     "evicted",
	DropOutOfOrder:  "out_of_order",
	DropRestarted:   "restarted",
}

// String implements [fmt.Stringer].
func (d DropReason) String() string {
	if int(d) >= len(dropReasonNames) {
		return fmt.Sprintf("DropReason(%d)", uint8(d))
	}
	return dropReasonNames[d]
}

// Config bounds a [Reassembler]. A zero value means all defaults.
type Config struct {
	MaxUnits     int
	MaxUnitBytes int
	MaxChannels  int
	TTL          time.Duration
}

func (c Config) withDefaults() Config {
	if c.MaxUnits <= 0 {
		c.MaxUnits = DefaultMaxUnits
	}
	if c.MaxUnitBytes <= 0 {
		c.MaxUnitBytes = DefaultMaxUnitBytes
	}
	if c.MaxChannels <= 0 {
		c.MaxChannels = DefaultMaxChannels
	}
	if c.TTL <= 0 {
		c.TTL = DefaultTTL
	}
	return c
}

// Unit is a fully reassembled frame.
type Unit struct {
	TerminalID     string
	LogicalChannel uint8
	DataType       packet.DataType
	PayloadType    packet.PayloadType
	// TimestampMS is the device's millisecond timestamp, which is also the
	// key fragments were grouped by.
	TimestampMS uint64
	// LastIFrameInterval and LastFrameInterval are carried from the unit's
	// first fragment; video only.
	LastIFrameInterval uint16
	LastFrameInterval  uint16
	// Data is the concatenated payload. It is freshly allocated and owned by
	// the caller.
	Data []byte
	// Fragments counts the packets that composed the unit, which is one for an
	// atomic frame.
	Fragments int
}

// Drop records an abandoned partial unit.
type Drop struct {
	TerminalID     string
	LogicalChannel uint8
	TimestampMS    uint64
	Reason         DropReason
	// BytesLost is what had accumulated before the unit was abandoned.
	BytesLost int
}

// Stats is cumulative reassembler activity.
type Stats struct {
	PacketsIn uint64
	// PacketsRejected counts packets the reassembler refused outright, as
	// opposed to units it abandoned. A packet carrying a fragment position
	// JT/T 1078 does not define is the only case: it names neither a start, a
	// middle nor an end, so there is no correct place to put its bytes.
	// Counted separately from UnitsDropped so that a device emitting a bad
	// nibble does not read as a lossy link.
	PacketsRejected uint64
	UnitsCompleted  uint64
	// UnitsDropped counts abandoned UNITS, not abandoned packets. One lost
	// packet mid-frame is one dropped unit however many further fragments of
	// that frame arrive afterwards; counting each of those would inflate the
	// rate by the frame's fragment count and turn a 2% loss into a 98% one.
	UnitsDropped   uint64
	BytesCompleted uint64
	// DropsByReason is indexed by [DropReason].
	DropsByReason [len(dropReasonNames)]uint64
}

// key identifies a partial unit.
type key struct {
	terminal  string
	channel   uint8
	timestamp uint64
}

// partial is a unit under construction.
type partial struct {
	dataType    packet.DataType
	payloadType packet.PayloadType
	iFrameGap   uint16
	frameGap    uint16
	data        []byte
	fragments   int
	// nextSeq is the sequence number the next fragment must carry. Detecting a
	// gap is what lets a broken unit be dropped rather than silently joined
	// across a hole.
	nextSeq  uint16
	started  time.Time
	lastSeen time.Time
}

// Reassembler joins fragments into whole units for one device.
//
// It is not safe for concurrent use: construct one per media connection, which
// is also the only scope in which sequence numbers are meaningful.
type Reassembler struct {
	cfg   Config
	units map[key]*partial
	// order preserves insertion order for oldest-first eviction.
	order []key
	// channels tracks distinct channels seen, to bound the key space.
	channels map[uint8]struct{}
	// abandoned remembers keys whose unit has already been given up on and
	// counted, so the fragments still in flight for that frame are absorbed
	// instead of each being counted as another dropped unit.
	//
	// Without it, one lost packet in a 51-fragment key frame reported 49 units
	// dropped: the gap killed the unit, and every remaining fragment then
	// arrived with nothing to attach to and was counted again. That inflates
	// the drop rate by roughly the fragment count and makes the number useless
	// for the thing it exists for — telling a lossy link apart from a stalled
	// sender.
	//
	// It is a bounded FIFO rather than a map, for the same reason every other
	// buffer here is bounded: a device on the shared APN must not be able to
	// grow reassembler state without limit. Fragments of one frame arrive
	// contiguously on a single connection, so a handful of slots collapses a
	// run; the cost of a forgotten key is one extra attributed drop, never a
	// lost byte.
	abandoned []key
	stats     Stats
}

// maxAbandonedKeys bounds the abandoned set. It is deliberately small: it only
// has to span the fragments of the frames currently in flight, which is what
// [Config.MaxUnits] already bounds.
const maxAbandonedKeys = 2 * DefaultMaxUnits

// New returns a Reassembler bounded by cfg.
func New(cfg Config) *Reassembler {
	return &Reassembler{
		cfg:      cfg.withDefaults(),
		units:    make(map[key]*partial),
		channels: make(map[uint8]struct{}),
	}
}

// Stats returns cumulative activity.
func (r *Reassembler) Stats() Stats { return r.stats }

// Pending reports how many partial units are held.
func (r *Reassembler) Pending() int { return len(r.units) }

// Push feeds one parsed packet.
//
// It returns the unit that packet completed, if any, along with any units
// abandoned as a result. Both results may be empty; neither is an error
// condition. An error is returned only when the packet itself cannot be
// accepted, and even then any drops it caused are still reported.
func (r *Reassembler) Push(p packet.Packet, now time.Time) (*Unit, []Drop, error) {
	r.stats.PacketsIn++

	// Pass-through data is not media and is never fragmented into units.
	if p.DataType == packet.DataTypePassThrough {
		return nil, nil, nil
	}

	k := key{terminal: p.TerminalID, channel: p.LogicalChannel, timestamp: p.Timestamp}

	if _, seen := r.channels[p.LogicalChannel]; !seen {
		if len(r.channels) >= r.cfg.MaxChannels {
			return nil, nil, fmt.Errorf("%w: %d", ErrTooManyChannels, len(r.channels))
		}
		r.channels[p.LogicalChannel] = struct{}{}
	}

	switch p.Fragment {
	case packet.FragmentAtomic:
		return r.completeAtomic(p), nil, nil

	case packet.FragmentFirst:
		drops := r.evictFor(k, now)
		if d, restarted := r.begin(k, p, now); restarted {
			drops = append(drops, d)
		}
		return nil, drops, nil

	case packet.FragmentMiddle, packet.FragmentLast:
		return r.continueUnit(k, p, now)

	default:
		// An undefined fragment position names neither a start, a middle nor
		// an end, so there is no correct place to put the bytes. It used to be
		// swallowed silently, which broke the rule that every discarded byte is
		// attributed: the packet vanished with no error, no drop and no stat.
		// [packet.Parse] now rejects the nibble outright, so reaching here means
		// a hand-built packet; it is still counted and still reported.
		r.stats.PacketsRejected++
		return nil, nil, fmt.Errorf("%w: %d", ErrInvalidFragment, p.Fragment)
	}
}

func (r *Reassembler) completeAtomic(p packet.Packet) *Unit {
	data := make([]byte, len(p.Body))
	copy(data, p.Body)

	r.stats.UnitsCompleted++
	r.stats.BytesCompleted += uint64(len(data))
	return &Unit{
		TerminalID:         p.TerminalID,
		LogicalChannel:     p.LogicalChannel,
		DataType:           p.DataType,
		PayloadType:        p.PayloadType,
		TimestampMS:        p.Timestamp,
		LastIFrameInterval: p.LastIFrameInterval,
		LastFrameInterval:  p.LastFrameInterval,
		Data:               data,
		Fragments:          1,
	}
}

// begin opens a partial unit, replacing any existing one under the same key.
//
// A repeated first fragment means the sender restarted the frame, and the bytes
// accumulated for the previous attempt are lost. That is a drop like any other
// and it is reported like any other: replacing the unit silently discarded
// whatever had accumulated with no Drop, no UnitsDropped and no DropsByReason
// entry, which contradicts this package's rule that every drop is attributed.
// It hid real loss in the direction that matters — 1800 bytes could vanish
// while the statistics reported a perfectly healthy channel.
//
// The returned Drop is meaningful only when restarted is true.
func (r *Reassembler) begin(k key, p packet.Packet, now time.Time) (d Drop, restarted bool) {
	if prev, exists := r.units[k]; exists {
		d = Drop{
			TerminalID: k.terminal, LogicalChannel: k.channel,
			TimestampMS: k.timestamp, Reason: DropRestarted, BytesLost: len(prev.data),
		}
		restarted = true
		r.recordDrop(d)
	} else {
		r.order = append(r.order, k)
	}
	// A fresh attempt at this frame supersedes any earlier abandonment of it,
	// so the key stops being one whose stray fragments are absorbed.
	r.forget(k)

	data := make([]byte, 0, len(p.Body)*4)
	r.units[k] = &partial{
		dataType:    p.DataType,
		payloadType: p.PayloadType,
		iFrameGap:   p.LastIFrameInterval,
		frameGap:    p.LastFrameInterval,
		data:        append(data, p.Body...),
		fragments:   1,
		nextSeq:     p.Sequence + 1,
		started:     now,
		lastSeen:    now,
	}
	return d, restarted
}

func (r *Reassembler) continueUnit(k key, p packet.Packet, now time.Time) (*Unit, []Drop, error) {
	u, ok := r.units[k]
	if !ok {
		// This frame has already been given up on and already counted, so the
		// fragments still arriving for it are absorbed. Counting each of them
		// is what turned one lost packet in a 51-fragment key frame into
		// UnitsDropped=49 and inflated the rate by roughly the fragment count.
		if r.isAbandoned(k) {
			return nil, nil, nil
		}
		// No opening fragment at all. Normal after a mid-frame reconnect, so it
		// is counted rather than treated as an error — once for the frame, not
		// once per fragment of it.
		d := Drop{
			TerminalID: p.TerminalID, LogicalChannel: p.LogicalChannel,
			TimestampMS: p.Timestamp, Reason: DropOutOfOrder,
		}
		r.abandon(k)
		r.recordDrop(d)
		return nil, []Drop{d}, nil
	}

	// A sequence gap means at least one fragment is gone for good. The unit
	// can never be completed correctly, so it is abandoned here rather than
	// joined across the hole and emitted as a corrupt frame.
	if p.Sequence != u.nextSeq {
		d := Drop{
			TerminalID: p.TerminalID, LogicalChannel: p.LogicalChannel,
			TimestampMS: p.Timestamp, Reason: DropSequenceGap, BytesLost: len(u.data),
		}
		r.remove(k)
		// The rest of this frame is still in flight and will keep arriving with
		// nothing to attach to. It belongs to a unit already counted, so it is
		// absorbed rather than counted again.
		r.abandon(k)
		r.recordDrop(d)
		return nil, []Drop{d}, nil
	}

	if len(u.data)+len(p.Body) > r.cfg.MaxUnitBytes {
		d := Drop{
			TerminalID: p.TerminalID, LogicalChannel: p.LogicalChannel,
			TimestampMS: p.Timestamp, Reason: DropTooLarge, BytesLost: len(u.data),
		}
		r.remove(k)
		r.abandon(k)
		r.recordDrop(d)
		return nil, []Drop{d}, fmt.Errorf("%w: %d bytes", ErrUnitTooLarge, len(u.data)+len(p.Body))
	}

	u.data = append(u.data, p.Body...)
	u.fragments++
	u.nextSeq = p.Sequence + 1
	u.lastSeen = now

	if p.Fragment != packet.FragmentLast {
		return nil, nil, nil
	}

	unit := &Unit{
		TerminalID:         p.TerminalID,
		LogicalChannel:     p.LogicalChannel,
		DataType:           u.dataType,
		PayloadType:        u.payloadType,
		TimestampMS:        p.Timestamp,
		LastIFrameInterval: u.iFrameGap,
		LastFrameInterval:  u.frameGap,
		Data:               u.data,
		Fragments:          u.fragments,
	}
	r.remove(k)
	r.stats.UnitsCompleted++
	r.stats.BytesCompleted += uint64(len(unit.Data))
	return unit, nil, nil
}

// evictFor makes room for a new unit, dropping the oldest first.
func (r *Reassembler) evictFor(k key, now time.Time) []Drop {
	drops := r.Expire(now)
	if _, exists := r.units[k]; exists {
		return drops
	}

	for len(r.units) >= r.cfg.MaxUnits && len(r.order) > 0 {
		oldest := r.order[0]
		u, ok := r.units[oldest]
		if !ok {
			r.order = r.order[1:]
			continue
		}
		d := Drop{
			TerminalID: oldest.terminal, LogicalChannel: oldest.channel,
			TimestampMS: oldest.timestamp, Reason: DropEvicted, BytesLost: len(u.data),
		}
		r.remove(oldest)
		r.recordDrop(d)
		drops = append(drops, d)
	}
	return drops
}

// Expire abandons partial units whose remaining fragments never arrived.
//
// The caller drives this rather than a background timer: an injected clock
// keeps expiry deterministic under test, and a media connection already has a
// natural tick in its read loop.
func (r *Reassembler) Expire(now time.Time) []Drop {
	if len(r.units) == 0 {
		return nil
	}
	var drops []Drop
	for _, k := range append([]key(nil), r.order...) {
		u, ok := r.units[k]
		if !ok {
			continue
		}
		if now.Sub(u.lastSeen) < r.cfg.TTL {
			continue
		}
		d := Drop{
			TerminalID: k.terminal, LogicalChannel: k.channel,
			TimestampMS: k.timestamp, Reason: DropExpired, BytesLost: len(u.data),
		}
		r.remove(k)
		r.recordDrop(d)
		drops = append(drops, d)
	}
	return drops
}

// Reset abandons all state, as when a media connection is torn down.
func (r *Reassembler) Reset() {
	r.units = make(map[key]*partial)
	r.order = r.order[:0]
	r.channels = make(map[uint8]struct{})
	r.abandoned = r.abandoned[:0]
}

// abandon records that the unit under k has been given up on and counted, so
// that the fragments of it still in flight are absorbed instead of each being
// counted as a further dropped unit.
//
// The set is a bounded FIFO. Forgetting a key early costs one extra attributed
// drop; letting it grow without bound would be a memory-exhaustion vector
// reachable by any device on the shared APN, which is the failure this package
// bounds every other buffer against.
func (r *Reassembler) abandon(k key) {
	if r.isAbandoned(k) {
		return
	}
	if len(r.abandoned) >= maxAbandonedKeys {
		r.abandoned = append(r.abandoned[:0], r.abandoned[1:]...)
	}
	r.abandoned = append(r.abandoned, k)
}

// isAbandoned reports whether k names a unit already given up on and counted.
func (r *Reassembler) isAbandoned(k key) bool {
	for _, a := range r.abandoned {
		if a == k {
			return true
		}
	}
	return false
}

// forget drops k from the abandoned set, which a fresh first fragment for that
// key does: the sender has started the frame again, so its fragments are no
// longer strays of something already counted.
func (r *Reassembler) forget(k key) {
	for i, a := range r.abandoned {
		if a == k {
			r.abandoned = append(r.abandoned[:i], r.abandoned[i+1:]...)
			return
		}
	}
}

func (r *Reassembler) remove(k key) {
	delete(r.units, k)
	for i, o := range r.order {
		if o == k {
			r.order = append(r.order[:i], r.order[i+1:]...)
			return
		}
	}
}

func (r *Reassembler) recordDrop(d Drop) {
	r.stats.UnitsDropped++
	if int(d.Reason) < len(r.stats.DropsByReason) {
		r.stats.DropsByReason[d.Reason]++
	}
}
