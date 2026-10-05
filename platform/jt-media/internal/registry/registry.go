// Package registry correlates JT/T 1078 media requests with the anonymous
// connections that devices dial out, and tracks the streams that result.
//
// # Why correlation is needed at all
//
// The platform never dials a camera. A device on a mobile network sits behind
// carrier-grade NAT: it has no reachable address, and nothing outside the
// carrier can open a socket to it. Live video is therefore started backwards
// from how it is usually drawn. The JT/T 808 gateway sends a 0x9101 real-time
// request down the control link the device is already holding open, and that
// request names an address — this media server's. The DEVICE then dials out to
// it on a brand new TCP connection.
//
// That connection arrives with no request identifier, no session token and no
// correlation of any kind. Its only identity is what the first media packet
// header happens to carry: a BCD terminal identifier and a logical channel
// number, and even those cannot be read until the header's terminal identifier
// width has been resolved. Everything else about the request — which operator
// asked, which stream kind was requested, which camera role the channel maps
// to, when the request was made — lives here, keyed by the one thing the two
// sides share.
//
// [Registry.Expect] records a request the gateway has just sent, with a TTL.
// [Registry.Claim] is what an inbound connection calls once it can name itself.
// A claim that matches becomes an attributed stream; a claim that does not is
// an orphan.
//
// # Orphans are recorded, never refused
//
// Some firmware dials the media port on boot, or after a power cycle, with no
// outstanding request at all. Refusing those connections would hide a real
// vendor behaviour behind a connection-reset counter, which is exactly the
// class of deviation this platform exists to surface. An unmatched connection
// is accepted as an orphan stream, recorded with everything known about it,
// and given a grace period by the caller. A late 0x9101 can still adopt it
// through [StreamHandle.Adopt], which is a genuine race: the device sometimes
// completes its dial-out before the gateway's Expect call returns.
//
// # Identifier matching is fuzzy on purpose
//
// The identifier in a media header is BCD, fixed width, and zero padded. A
// twenty digit identifier written into a BCD[6] field is truncated by the
// firmware; a twelve digit one written into BCD[10] gains eight leading
// zeroes. Comparing the two by string equality would fail to match a device
// against its own request. Matching here normalises leading zeroes and accepts
// a suffix match, and every match records which form it took so a human can
// see when the fuzzy path was needed.
//
// Everything in this package is safe for concurrent use, bounded in size, and
// takes its time from an injected clock.
package registry

import (
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// Defaults for [Config].
const (
	// DefaultTTL is how long a 0x9101 request waits for its connection. A
	// device on a congested cellular link needs several seconds to open a new
	// socket; beyond thirty the operator has given up and re-requested.
	DefaultTTL = 30 * time.Second
	// DefaultMaxPending bounds the pending request table. Every entry is an
	// operator action, so the table is small in normal operation; the bound
	// exists so that a stuck API caller cannot exhaust memory.
	DefaultMaxPending = 1024
	// DefaultMaxStreams bounds concurrently tracked live streams.
	DefaultMaxStreams = 512
	// minSuffixDigits is the shortest identifier suffix considered a match.
	// Below this a suffix match is coincidence rather than truncation.
	minSuffixDigits = 6
)

// Sentinel errors. Every error this package returns wraps one of these.
var (
	// ErrNoPendingRequest indicates no live 0x9101 request matches an inbound
	// connection. It is not a failure: the caller records the connection as an
	// orphan and keeps it, because a device that dials in unbidden is a
	// finding worth seeing.
	ErrNoPendingRequest = errors.New("registry: no pending request")

	// ErrTooManyPending indicates the pending request table is full.
	ErrTooManyPending = errors.New("registry: too many pending requests")

	// ErrTooManyStreams indicates the live stream table is full.
	ErrTooManyStreams = errors.New("registry: too many live streams")

	// ErrInvalidRequest indicates a request with no device identifier, or one
	// that is not decimal digits. The media header carries BCD, so a
	// non-numeric identifier can never match anything.
	ErrInvalidRequest = errors.New("registry: invalid request")

	// ErrExpired indicates a pending request whose TTL elapsed before any
	// connection claimed it. In practice it means the device never dialled
	// back, which is the single most useful signal the media plane produces.
	ErrExpired = errors.New("registry: pending request expired")

	// ErrCancelled indicates a pending request withdrawn by its requester.
	ErrCancelled = errors.New("registry: pending request cancelled")

	// ErrUnknownStream indicates a stream identifier that is not live.
	ErrUnknownStream = errors.New("registry: unknown stream")
)

// Config bounds a [Registry]. A zero value takes every default.
type Config struct {
	// TTL is the default lifetime of a pending request. [Request.TTL]
	// overrides it per request.
	TTL time.Duration
	// MaxPending bounds the pending request table.
	MaxPending int
	// MaxStreams bounds the live stream table.
	MaxStreams int
	// Clock supplies time. Leave it nil for the real one; tests inject a fake
	// so TTL expiry is exercised deterministically rather than by waiting.
	Clock clock.Clock
}

func (c Config) withDefaults() Config {
	if c.TTL <= 0 {
		c.TTL = DefaultTTL
	}
	if c.MaxPending <= 0 {
		c.MaxPending = DefaultMaxPending
	}
	if c.MaxStreams <= 0 {
		c.MaxStreams = DefaultMaxStreams
	}
	if c.Clock == nil {
		c.Clock = clock.System{}
	}
	return c
}

// Stats is cumulative registry activity, snapshotted by [Registry.Stats].
type Stats struct {
	// Expected counts 0x9101 requests registered.
	Expected uint64
	// Claimed counts requests matched to an inbound connection.
	Claimed uint64
	// ClaimedFuzzy counts matches that needed the suffix rule rather than
	// exact equality. A non-zero value means a vendor truncates or pads its
	// identifier, which belongs in the device profile.
	ClaimedFuzzy uint64
	// Expired counts requests whose TTL elapsed unclaimed: the device never
	// dialled back.
	Expired uint64
	// Cancelled counts requests withdrawn by their requester.
	Cancelled uint64
	// Orphans counts inbound connections that matched no request.
	Orphans uint64
	// Adopted counts orphan streams later matched to a late request.
	Adopted uint64
	// Opened and Closed count stream lifecycles.
	Opened uint64
	Closed uint64
	// Rejected counts streams refused because the table was full.
	Rejected uint64
}

// Registry correlates requests with connections and tracks live streams.
//
// The zero value is not usable; call [New].
type Registry struct {
	cfg Config

	mu sync.Mutex
	// pending holds live requests in registration order, which makes claim
	// matching first-in-first-out and therefore deterministic.
	pending []*Pending
	streams map[string]*StreamHandle
	stats   Stats

	nextID atomic.Uint64
}

// New returns a Registry bounded by cfg.
func New(cfg Config) *Registry {
	return &Registry{
		cfg:     cfg.withDefaults(),
		streams: make(map[string]*StreamHandle),
	}
}

// Request describes a 0x9101 real-time media request the gateway has sent.
type Request struct {
	// DeviceID is the terminal identifier as the control plane knows it,
	// decimal digits only. Leading zeroes are insignificant for matching.
	DeviceID string
	// Channel is the logical channel number carried in the 0x9101 body. It is
	// the wire number, not the camera role, because that is what comes back in
	// the media header.
	Channel uint8
	// Role is the camera the channel maps to under the device profile, carried
	// so that everything above the media plane can speak in roles.
	Role canonical.ChannelRole
	// Stream selects the main or sub encoding.
	Stream canonical.StreamKind
	// Media selects which tracks were requested.
	Media canonical.MediaSelection
	// Requester identifies who asked, for attribution in the stream list.
	Requester string
	// TTL overrides [Config.TTL] for this request.
	TTL time.Duration
}

// validate reports whether the request can ever be matched.
func (r Request) validate() error {
	if r.DeviceID == "" {
		return ErrInvalidRequest
	}
	for i := range len(r.DeviceID) {
		if c := r.DeviceID[i]; c < '0' || c > '9' {
			return ErrInvalidRequest
		}
	}
	return nil
}

// Expect registers a 0x9101 request and returns a handle to it.
//
// The handle is how the requester learns what happened: [Pending.Wait] blocks
// until the device dials back, the TTL elapses, or the request is cancelled.
// The registry does not send anything; it only remembers that the gateway did.
func (r *Registry) Expect(req Request) (*Pending, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = r.cfg.TTL
	}
	now := r.cfg.Clock.Now()

	r.mu.Lock()
	defer r.mu.Unlock()
	r.expireLocked(now)

	if len(r.pending) >= r.cfg.MaxPending {
		return nil, ErrTooManyPending
	}

	p := &Pending{
		id:          "req" + strconv.FormatUint(r.nextID.Add(1), 10),
		req:         req,
		norm:        normalizeID(req.DeviceID),
		requestedAt: now,
		expiresAt:   now.Add(ttl),
		done:        make(chan struct{}),
	}
	r.pending = append(r.pending, p)
	r.stats.Expected++
	return p, nil
}

// Claim matches an inbound connection to a pending request.
//
// terminalID is the identifier decoded from the connection's first media
// packet and channel is that packet's logical channel. The oldest matching
// request wins, so a re-request that overlaps an earlier one resolves in the
// order the operator made them.
//
// A connection that matches nothing returns [ErrNoPendingRequest] with a nil
// handle. That is an orphan, and the caller must accept it: see the package
// documentation.
func (r *Registry) Claim(terminalID string, channel uint8) (*Pending, error) {
	now := r.cfg.Clock.Now()

	r.mu.Lock()
	defer r.mu.Unlock()
	r.expireLocked(now)

	norm := normalizeID(terminalID)
	for i, p := range r.pending {
		if p.req.Channel != channel {
			continue
		}
		exact := p.norm == norm
		if !exact && !suffixMatch(p.norm, norm) {
			continue
		}
		r.pending = append(r.pending[:i], r.pending[i+1:]...)
		r.stats.Claimed++
		if !exact {
			r.stats.ClaimedFuzzy++
		}
		p.settle(OutcomeClaimed, "")
		return p, nil
	}
	r.stats.Orphans++
	return nil, ErrNoPendingRequest
}

// Cancel withdraws a pending request, as when the operator closes the player
// before the device answers.
func (r *Registry) Cancel(p *Pending) {
	if p == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, q := range r.pending {
		if q != p {
			continue
		}
		r.pending = append(r.pending[:i], r.pending[i+1:]...)
		r.stats.Cancelled++
		p.settle(OutcomeCancelled, "")
		return
	}
}

// Expire abandons pending requests whose TTL has elapsed and reports how many
// were abandoned.
//
// Expiry is also driven lazily by [Registry.Expect] and [Registry.Claim], so a
// caller that never invokes this still cannot accumulate stale entries. It is
// exported so a supervisor can sweep on a tick and so tests can advance the
// injected clock and observe the sweep directly.
func (r *Registry) Expire() int {
	now := r.cfg.Clock.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.expireLocked(now)
}

func (r *Registry) expireLocked(now time.Time) int {
	if len(r.pending) == 0 {
		return 0
	}
	kept := r.pending[:0]
	n := 0
	for _, p := range r.pending {
		if p.expiresAt.After(now) {
			kept = append(kept, p)
			continue
		}
		r.stats.Expired++
		n++
		p.settle(OutcomeExpired, "")
	}
	// Clear the tail so expired handles are not kept alive by the backing
	// array.
	for i := len(kept); i < len(r.pending); i++ {
		r.pending[i] = nil
	}
	r.pending = kept
	return n
}

// PendingRequests returns a snapshot of the live pending requests, oldest
// first. Expired entries are swept before the snapshot is taken.
func (r *Registry) PendingRequests() []PendingSnapshot {
	now := r.cfg.Clock.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expireLocked(now)

	out := make([]PendingSnapshot, 0, len(r.pending))
	for _, p := range r.pending {
		out = append(out, p.snapshot())
	}
	return out
}

// Stats returns cumulative activity.
func (r *Registry) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

// normalizeID strips insignificant leading zeroes from a BCD identifier. A
// device whose twelve digit identifier is written into a BCD[10] field gains
// eight of them, and they carry no meaning.
func normalizeID(id string) string {
	trimmed := strings.TrimLeft(id, "0")
	if trimmed == "" {
		return "0"
	}
	return trimmed
}

// suffixMatch reports whether one normalised identifier is a truncation of the
// other. Firmware that keeps the JT/T 1078-2016 BCD[6] width while the control
// plane speaks JT/T 808-2019 has to drop the leading digits of a long
// identifier to make it fit, so the media header carries a suffix of the real
// one.
func suffixMatch(a, b string) bool {
	if len(a) == len(b) {
		return false
	}
	long, short := a, b
	if len(a) < len(b) {
		long, short = b, a
	}
	if len(short) < minSuffixDigits {
		return false
	}
	return strings.HasSuffix(long, short)
}

// sortStreams orders a snapshot slice oldest first, then by identifier, so
// that a stream listing is stable between calls.
func sortStreams(s []Stream) {
	sort.Slice(s, func(i, j int) bool {
		if !s[i].StartedAt.Equal(s[j].StartedAt) {
			return s[i].StartedAt.Before(s[j].StartedAt)
		}
		return s[i].ID < s[j].ID
	})
}
