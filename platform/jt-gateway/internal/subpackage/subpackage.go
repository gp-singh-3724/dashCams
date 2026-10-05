// Package subpackage reassembles JT/T 808 messages split across several frames.
//
// The protocol's body-length field is ten bits wide, so no single frame can
// carry more than 1023 bytes of body. Anything larger — a firmware upgrade
// package, a batch of buffered locations replayed after a coverage gap, a
// photograph — is split, and each frame carries a package total and a one-based
// index in its header.
//
// Three rules govern this package, and each exists because of a specific way
// this goes wrong in the field:
//
//   - A partial message is never delivered. Handing a decoder a body with a
//     hole in it produces a plausible-looking wrong result, which is far worse
//     than a message that never arrives: the gap becomes silently wrong data
//     rather than a visible absence.
//   - Every buffer is bounded. Devices share a private APN and a misbehaving
//     one can open unlimited groups, each declaring a large total. Unbounded
//     reassembly state is a memory-exhaustion vector reachable by any device on
//     the fleet.
//   - The grouping key is profile-driven. Vendors disagree about whether a
//     group is identified by (message id, total) or by the serial number of its
//     first frame, and picking the wrong one silently merges unrelated messages.
//
// Time is supplied by the caller rather than read from the clock, so expiry is
// deterministic under test.
package subpackage

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// Defaults for [Config]. They are deliberately small: reassembly state is
// per-device, so it multiplies across the fleet.
const (
	// DefaultMaxGroups is the number of incomplete messages held per device.
	DefaultMaxGroups = 4
	// DefaultMaxBytes caps one reassembled message. A firmware package is the
	// largest legitimate case.
	DefaultMaxBytes = 8 << 20
	// DefaultTTL bounds how long an incomplete group waits for its missing
	// parts before being abandoned.
	DefaultTTL = 60 * time.Second
	// DefaultMaxParts caps the declared package total a device may claim.
	DefaultMaxParts = 4096
)

// Errors reported by [Reassembler.Push].
var (
	// ErrTooManyGroups indicates the device already holds the maximum number
	// of incomplete messages.
	ErrTooManyGroups = errors.New("subpackage: too many incomplete groups")
	// ErrTooLarge indicates a group exceeded the byte bound.
	ErrTooLarge = errors.New("subpackage: message exceeds maximum size")
	// ErrBadIndex indicates a package index outside the declared total, or a
	// total of zero. Indices are one-based in this protocol.
	ErrBadIndex = errors.New("subpackage: package index out of range")
	// ErrTooManyParts indicates a declared total beyond the configured cap.
	ErrTooManyParts = errors.New("subpackage: declared part count too large")
)

// DropReason explains why an incomplete group was abandoned.
//
// Every drop is attributed, because "a firmware upload failed" is not
// actionable while "37 groups expired waiting on part 3 of 5" points straight
// at a lossy link.
type DropReason uint8

// Drop reasons.
const (
	DropNone DropReason = iota
	// DropExpired means the missing parts never arrived.
	DropExpired
	// DropEvicted means the group was displaced to make room, oldest first.
	DropEvicted
	// DropTooLarge means the group exceeded the byte bound.
	DropTooLarge
	// DropReplaced means the device restarted the same group, which some
	// firmware does after its own internal retry.
	DropReplaced
)

var dropReasonNames = [...]string{
	DropNone:     "none",
	DropExpired:  "expired",
	DropEvicted:  "evicted",
	DropTooLarge: "too_large",
	DropReplaced: "replaced",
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
	// Key selects the grouping strategy. Empty means
	// [profile.SubpackageKeyMsgIDTotal].
	Key       profile.SubpackageKey
	MaxGroups int
	MaxBytes  int
	MaxParts  int
	TTL       time.Duration
	// RequestRetransmit reports whether the device honours a 0x8003
	// retransmission request. When false, a group with missing parts is
	// abandoned at TTL rather than chased.
	RequestRetransmit bool
}

func (c Config) withDefaults() Config {
	if c.Key == "" {
		c.Key = profile.SubpackageKeyMsgIDTotal
	}
	if c.MaxGroups <= 0 {
		c.MaxGroups = DefaultMaxGroups
	}
	if c.MaxBytes <= 0 {
		c.MaxBytes = DefaultMaxBytes
	}
	if c.MaxParts <= 0 {
		c.MaxParts = DefaultMaxParts
	}
	if c.TTL <= 0 {
		c.TTL = DefaultTTL
	}
	return c
}

// FromProfile builds a Config from a compiled device profile.
func FromProfile(p *profile.Compiled) Config {
	if p == nil {
		return Config{}.withDefaults()
	}
	sp := p.Transport.Subpackage
	return Config{
		Key:               sp.Key,
		MaxGroups:         sp.MaxGroups,
		MaxBytes:          sp.MaxBytes,
		TTL:               sp.TTL,
		RequestRetransmit: sp.Retransmit,
	}.withDefaults()
}

// Complete is a fully reassembled message.
type Complete struct {
	TerminalID string
	MsgID      uint16
	// FirstSerial is the serial number of the group's first frame, retained so
	// a reply can reference the message the device thinks it sent.
	FirstSerial uint16
	// Body is the concatenated body. It is freshly allocated and owned by the
	// caller.
	Body []byte
	// Parts is how many frames composed it.
	Parts int
	// StartedAt and CompletedAt bracket the reassembly, which is the only
	// direct measure of how long a large transfer actually took over 4G.
	StartedAt   time.Time
	CompletedAt time.Time
}

// Drop records an abandoned group.
type Drop struct {
	TerminalID string
	MsgID      uint16
	Reason     DropReason
	// Missing lists the one-based indices never received, which is exactly the
	// list a 0x8003 retransmission request carries.
	Missing   []uint16
	BytesLost int
}

// Stats is cumulative reassembler activity.
type Stats struct {
	FramesIn        uint64
	GroupsStarted   uint64
	GroupsCompleted uint64
	GroupsDropped   uint64
	DuplicateParts  uint64
	BytesCompleted  uint64
	DropsByReason   [len(dropReasonNames)]uint64
}

// key identifies a group.
type key struct {
	terminal string
	msgID    uint16
	// disc is the discriminator: the declared total under the msgid_total
	// strategy, or the first frame's serial number under first_serial.
	disc uint16
}

// group is a message under construction.
type group struct {
	total       uint16
	firstSerial uint16
	parts       map[uint16][]byte
	bytes       int
	startedAt   time.Time
	lastSeen    time.Time
}

// missing returns the one-based indices not yet received, in order.
func (g *group) missing() []uint16 {
	out := make([]uint16, 0, int(g.total)-len(g.parts))
	for i := uint16(1); i <= g.total; i++ {
		if _, ok := g.parts[i]; !ok {
			out = append(out, i)
		}
	}
	return out
}

// Reassembler joins subpackaged frames into whole messages.
//
// It is safe for concurrent use: a device's frames arrive on one connection
// goroutine, but expiry is driven from another.
type Reassembler struct {
	cfg Config

	mu     sync.Mutex
	groups map[key]*group
	order  []key
	stats  Stats
}

// New returns a Reassembler bounded by cfg.
func New(cfg Config) *Reassembler {
	return &Reassembler{cfg: cfg.withDefaults(), groups: make(map[key]*group)}
}

// Stats returns a snapshot of cumulative activity.
func (r *Reassembler) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

// Pending reports how many incomplete groups are held.
func (r *Reassembler) Pending() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.groups)
}

// Push feeds one frame's header and body.
//
// A frame without the subpackage flag is not this package's business: Push
// returns it immediately as a single-part [Complete], so a caller can route
// every frame through the reassembler without branching first.
//
// It returns the message the frame completed, if any, plus any groups
// abandoned as a result. An error means the frame itself could not be
// accepted; any drops it caused are still reported.
func (r *Reassembler) Push(h header.Header, body []byte, now time.Time) (*Complete, []Drop, error) {
	pkg, ok := h.Package()
	if !ok {
		// Not subpackaged: pass straight through.
		return &Complete{
			TerminalID:  h.TerminalID,
			MsgID:       h.MsgID,
			FirstSerial: h.SerialNo,
			Body:        cloneBytes(body),
			Parts:       1,
			StartedAt:   now,
			CompletedAt: now,
		}, nil, nil
	}

	if pkg.Total == 0 || pkg.Index == 0 || pkg.Index > pkg.Total {
		return nil, nil, fmt.Errorf("%w: index %d of %d", ErrBadIndex, pkg.Index, pkg.Total)
	}
	if int(pkg.Total) > r.cfg.MaxParts {
		return nil, nil, fmt.Errorf("%w: %d declared, limit %d", ErrTooManyParts, pkg.Total, r.cfg.MaxParts)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.stats.FramesIn++
	k := r.keyFor(h, pkg)
	drops := r.expireLocked(now)

	g, exists := r.groups[k]
	if exists && g.total != pkg.Total {
		// Same key, different total: the device restarted the message. Keeping
		// the old parts would splice two different messages together.
		drops = append(drops, r.dropLocked(k, g, DropReplaced))
		exists = false
	}

	if !exists {
		if d := r.evictLocked(now); len(d) > 0 {
			drops = append(drops, d...)
		}
		if len(r.groups) >= r.cfg.MaxGroups {
			return nil, drops, fmt.Errorf("%w: %d held", ErrTooManyGroups, len(r.groups))
		}
		g = &group{
			total:       pkg.Total,
			firstSerial: h.SerialNo,
			parts:       make(map[uint16][]byte, pkg.Total),
			startedAt:   now,
		}
		r.groups[k] = g
		r.order = append(r.order, k)
		r.stats.GroupsStarted++
	}

	if _, dup := g.parts[pkg.Index]; dup {
		// Retransmissions are routine over a lossy link; the first copy wins.
		r.stats.DuplicateParts++
		g.lastSeen = now
		return nil, drops, nil
	}

	if g.bytes+len(body) > r.cfg.MaxBytes {
		d := r.dropLocked(k, g, DropTooLarge)
		return nil, append(drops, d), fmt.Errorf("%w: %d bytes", ErrTooLarge, g.bytes+len(body))
	}

	g.parts[pkg.Index] = cloneBytes(body)
	g.bytes += len(body)
	g.lastSeen = now
	if pkg.Index == 1 {
		g.firstSerial = h.SerialNo
	}

	if len(g.parts) < int(g.total) {
		return nil, drops, nil
	}

	// Complete: concatenate in index order.
	out := make([]byte, 0, g.bytes)
	for i := uint16(1); i <= g.total; i++ {
		out = append(out, g.parts[i]...)
	}
	c := &Complete{
		TerminalID:  h.TerminalID,
		MsgID:       h.MsgID,
		FirstSerial: g.firstSerial,
		Body:        out,
		Parts:       int(g.total),
		StartedAt:   g.startedAt,
		CompletedAt: now,
	}
	r.removeLocked(k)
	r.stats.GroupsCompleted++
	r.stats.BytesCompleted += uint64(len(out))
	return c, drops, nil
}

// keyFor builds the grouping key under the configured strategy.
func (r *Reassembler) keyFor(h header.Header, pkg header.PackageInfo) key {
	k := key{terminal: h.TerminalID, msgID: h.MsgID}
	switch r.cfg.Key {
	case profile.SubpackageKeyFirstSerialNo:
		// The first frame's serial identifies the group; every later frame in
		// the same message carries a serial that counts up from it, so the
		// discriminator is derived by subtracting the index offset.
		k.disc = h.SerialNo - (pkg.Index - 1)
	case profile.SubpackageKeyMsgIDTotal:
		k.disc = pkg.Total
	default:
		k.disc = pkg.Total
	}
	return k
}

// Expire abandons groups whose missing parts never arrived, and returns them.
//
// Callers drive this rather than a background timer: an injected clock keeps
// expiry deterministic under test, and a gateway already has a reap loop.
func (r *Reassembler) Expire(now time.Time) []Drop {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.expireLocked(now)
}

func (r *Reassembler) expireLocked(now time.Time) []Drop {
	if len(r.groups) == 0 {
		return nil
	}
	var drops []Drop
	for _, k := range append([]key(nil), r.order...) {
		g, ok := r.groups[k]
		if !ok || now.Sub(g.lastSeen) < r.cfg.TTL {
			continue
		}
		drops = append(drops, r.dropLocked(k, g, DropExpired))
	}
	return drops
}

// evictLocked makes room for a new group, oldest first.
func (r *Reassembler) evictLocked(_ time.Time) []Drop {
	var drops []Drop
	for len(r.groups) >= r.cfg.MaxGroups && len(r.order) > 0 {
		oldest := r.order[0]
		g, ok := r.groups[oldest]
		if !ok {
			r.order = r.order[1:]
			continue
		}
		drops = append(drops, r.dropLocked(oldest, g, DropEvicted))
	}
	return drops
}

// dropLocked abandons a group and returns its record.
func (r *Reassembler) dropLocked(k key, g *group, reason DropReason) Drop {
	d := Drop{
		TerminalID: k.terminal,
		MsgID:      k.msgID,
		Reason:     reason,
		Missing:    g.missing(),
		BytesLost:  g.bytes,
	}
	r.removeLocked(k)
	r.stats.GroupsDropped++
	if int(reason) < len(r.stats.DropsByReason) {
		r.stats.DropsByReason[reason]++
	}
	return d
}

func (r *Reassembler) removeLocked(k key) {
	delete(r.groups, k)
	for i, o := range r.order {
		if o == k {
			r.order = append(r.order[:i], r.order[i+1:]...)
			return
		}
	}
}

// RetransmitRequest describes the 0x8003 message that asks a device to resend
// specific parts.
//
// It is only worth sending when the device profile says the firmware honours
// it. Asking firmware that does not understand 0x8003 wastes a round trip and,
// on some vendors, provokes a reset — which is why [Config.RequestRetransmit]
// gates it rather than the gateway always trying.
type RetransmitRequest struct {
	TerminalID     string
	OriginalSerial uint16
	Missing        []uint16
}

// PendingRetransmits returns retransmission requests for groups that have been
// waiting longer than after but are not yet expired.
//
// It returns nothing when the profile says the device does not honour 0x8003.
func (r *Reassembler) PendingRetransmits(now time.Time, after time.Duration) []RetransmitRequest {
	if !r.cfg.RequestRetransmit {
		return nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	var out []RetransmitRequest
	for _, k := range r.order {
		g, ok := r.groups[k]
		if !ok {
			continue
		}
		age := now.Sub(g.lastSeen)
		if age < after || age >= r.cfg.TTL {
			continue
		}
		missing := g.missing()
		if len(missing) == 0 {
			continue
		}
		sort.Slice(missing, func(i, j int) bool { return missing[i] < missing[j] })
		out = append(out, RetransmitRequest{
			TerminalID:     k.terminal,
			OriginalSerial: g.firstSerial,
			Missing:        missing,
		})
	}
	return out
}

// Reset abandons all state, as when a connection is torn down.
func (r *Reassembler) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.groups = make(map[key]*group)
	r.order = r.order[:0]
}

func cloneBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
