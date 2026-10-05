// Package session owns device session state for the JT/T 808 gateway.
//
// A session is a single device's TCP connection and everything the gateway
// knows about it. Two properties drive the design:
//
//   - A device asserts its own identity. The terminal identifier in a frame
//     header is public, spoofable, and available before authentication, so it
//     is held separately from the authenticated device identity and never used
//     as a key until authentication succeeds.
//   - Sessions are long-lived and mostly idle. A fleet is tens of thousands of
//     sockets carrying a few hundred bytes a minute each, so per-session state
//     is kept small and the registry is sharded rather than globally locked.
//
// Registration happens once in a device's life: the platform issues an
// authentication code that the device stores in flash and replays on every
// later reconnect. That makes the credential store the one piece of state the
// platform must never lose — without it, every device in the field becomes
// unauthenticatable.
package session

import (
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// Registry errors.
var (
	// ErrNotAuthenticated indicates an operation that requires an
	// authenticated identity was attempted before authentication.
	ErrNotAuthenticated = errors.New("session: not authenticated")
	// ErrNoSession indicates no live session exists for a device.
	ErrNoSession = errors.New("session: no live session for device")
	// ErrOutboundFull indicates the session's send queue is saturated.
	ErrOutboundFull = errors.New("session: outbound queue full")
	// ErrClosed indicates the session has been closed.
	ErrClosed = errors.New("session: closed")
)

// State is a session's position in its lifecycle.
type State int32

// Session states.
const (
	// StateConnected is a socket with no identity yet.
	StateConnected State = iota
	// StateRegistered means registration succeeded and a credential was issued.
	StateRegistered
	// StateAuthenticated means the device presented a valid credential. Only
	// from here is the claimed identity trusted.
	StateAuthenticated
	// StateDraining means the session is shutting down but may still flush.
	StateDraining
	// StateClosed is terminal.
	StateClosed
)

var stateNames = [...]string{
	StateConnected:     "connected",
	StateRegistered:    "registered",
	StateAuthenticated: "authenticated",
	StateDraining:      "draining",
	StateClosed:        "closed",
}

// String implements [fmt.Stringer].
func (s State) String() string {
	if int(s) >= len(stateNames) || s < 0 {
		return fmt.Sprintf("State(%d)", int32(s))
	}
	return stateNames[s]
}

// Outbound is a frame queued for transmission.
type Outbound struct {
	// Payload is the complete on-wire frame, framing and checksum included.
	Payload []byte
	// SerialNo is the protocol serial number, for acknowledgement correlation.
	SerialNo uint16
	// Description labels the frame for the audit log and the packet inspector.
	Description string
}

// Session is one device connection.
//
// Fields written by the connection goroutine and read by others are atomic;
// everything else is set at construction and immutable. A Session is safe for
// concurrent use.
type Session struct {
	// ID is unique per connection, not per device: a device that reconnects
	// gets a new one, which is what makes session history traceable.
	ID string
	// Remote is the device's address as the gateway sees it. It is retained
	// because the program plan requires being able to show that devices only
	// ever talk to the platform over the private APN.
	Remote netip.AddrPort
	// OpenedAt is when the socket was accepted.
	OpenedAt time.Time

	state atomic.Int32
	// reasm holds the session's subpackage reassembler. See [Session.Reassembler].
	reasm atomic.Pointer[any]
	// claimedID is the identifier the device asserts in frame headers. It is
	// available immediately and must be treated as untrusted.
	claimedID atomic.Pointer[string]
	// deviceID is the authenticated identity, set only on successful
	// authentication.
	deviceID atomic.Pointer[canonical.DeviceID]
	// prof is the compiled device profile bound to this session.
	prof atomic.Pointer[profile.Compiled]

	lastRX atomic.Int64 // unix nanos
	lastTX atomic.Int64

	// serial is the gateway's outbound message serial counter.
	serial atomic.Uint32

	out    chan Outbound
	closed chan struct{}
	once   sync.Once
}

// Config bounds a session.
type Config struct {
	// OutboundQueue is how many frames may be queued for a device before sends
	// fail. It is deliberately small: a device that cannot keep up with a
	// handful of queued commands is not going to catch up, and buffering more
	// only delays discovering that while consuming memory across the fleet.
	OutboundQueue int
}

// DefaultOutboundQueue is used when [Config.OutboundQueue] is unset.
const DefaultOutboundQueue = 32

// New returns a session for an accepted connection.
func New(id string, remote netip.AddrPort, now time.Time, cfg Config) *Session {
	q := cfg.OutboundQueue
	if q <= 0 {
		q = DefaultOutboundQueue
	}
	s := &Session{
		ID:       id,
		Remote:   remote,
		OpenedAt: now,
		out:      make(chan Outbound, q),
		closed:   make(chan struct{}),
	}
	s.state.Store(int32(StateConnected))
	s.lastRX.Store(now.UnixNano())
	return s
}

// State returns the current lifecycle state.
func (s *Session) State() State { return State(s.state.Load()) }

// setState moves the session to st.
func (s *Session) setState(st State) { s.state.Store(int32(st)) }

// ClaimedID returns the identifier the device asserts, which is available
// before authentication and must not be trusted.
func (s *Session) ClaimedID() string {
	if p := s.claimedID.Load(); p != nil {
		return *p
	}
	return ""
}

// SetClaimedID records the identifier from a frame header.
func (s *Session) SetClaimedID(id string) { s.claimedID.Store(&id) }

// DeviceID returns the authenticated identity, empty before authentication.
func (s *Session) DeviceID() canonical.DeviceID {
	if p := s.deviceID.Load(); p != nil {
		return *p
	}
	return ""
}

// Authenticated reports whether authentication has completed.
func (s *Session) Authenticated() bool { return s.State() == StateAuthenticated }

// Profile returns the compiled device profile bound to this session.
func (s *Session) Profile() *profile.Compiled { return s.prof.Load() }

// BindProfile attaches a compiled profile, replacing the bootstrap one.
func (s *Session) BindProfile(p *profile.Compiled) { s.prof.Store(p) }

// Reassembler returns the session's subpackage reassembler, or nil before one
// is set.
//
// It is held on the session, and typed as any, because a group of fragments
// belongs to one device's connection: two devices can have a message of the
// same id and total in flight simultaneously, and a reconnect must start empty
// rather than inherit a half-assembled body from the session it replaced. The
// any avoids a dependency from session onto the reassembly package, which
// would be a cycle in the other direction.
func (s *Session) Reassembler() any {
	if p := s.reasm.Load(); p != nil {
		return *p
	}
	return nil
}

// SetReassembler attaches the reassembler for this session.
func (s *Session) SetReassembler(r any) { s.reasm.Store(&r) }

// MarkRegistered records a completed registration.
func (s *Session) MarkRegistered() { s.setState(StateRegistered) }

// MarkAuthenticated promotes the session to a trusted identity.
//
// This is the only place a device identity becomes authoritative, which is why
// it takes a [canonical.DeviceID] rather than a string: the value has already
// been validated as a fifteen-digit IMEI by the time it reaches here.
func (s *Session) MarkAuthenticated(id canonical.DeviceID) {
	s.deviceID.Store(&id)
	s.setState(StateAuthenticated)
}

// Touch records inbound activity, which is what liveness is judged on.
func (s *Session) Touch(now time.Time) { s.lastRX.Store(now.UnixNano()) }

// LastRX returns the time of the last inbound frame.
func (s *Session) LastRX() time.Time { return time.Unix(0, s.lastRX.Load()) }

// LastTX returns the time of the last outbound frame.
func (s *Session) LastTX() time.Time { return time.Unix(0, s.lastTX.Load()) }

// Idle reports how long the session has been silent.
func (s *Session) Idle(now time.Time) time.Duration { return now.Sub(s.LastRX()) }

// NextSerial returns the next outbound message serial number.
func (s *Session) NextSerial() uint16 {
	// The mask is the point, not a conversion accident: the protocol's serial
	// number is a sixteen-bit field that is meant to wrap, and the counter
	// behind it is wider only so the increment is atomic.
	return uint16((s.serial.Add(1) - 1) & 0xFFFF)
}

// Send queues a frame for transmission.
//
// It never blocks. A full queue returns [ErrOutboundFull] rather than stalling
// the caller, because the caller is usually an API request or a bus consumer
// and blocking it on one unresponsive device would spread that device's problem
// across the platform.
func (s *Session) Send(o Outbound) error {
	select {
	case <-s.closed:
		return ErrClosed
	default:
	}
	select {
	case s.out <- o:
		return nil
	case <-s.closed:
		return ErrClosed
	default:
		return fmt.Errorf("%w: %d queued", ErrOutboundFull, len(s.out))
	}
}

// Outbound returns the channel the connection goroutine writes from.
func (s *Session) Outbound() <-chan Outbound { return s.out }

// NoteTX records that a frame was written.
func (s *Session) NoteTX(now time.Time) { s.lastTX.Store(now.UnixNano()) }

// Done returns a channel closed when the session closes.
func (s *Session) Done() <-chan struct{} { return s.closed }

// Close terminates the session. It is idempotent.
func (s *Session) Close() {
	s.once.Do(func() {
		s.setState(StateClosed)
		close(s.closed)
	})
}

// shardCount is the number of registry shards. Sessions are overwhelmingly
// idle, so contention comes from connect and disconnect storms rather than
// steady traffic; this is enough to spread those across cores.
const shardCount = 64

type shard struct {
	mu sync.RWMutex
	m  map[canonical.DeviceID]*Session
}

// Registry maps authenticated device identities to live sessions.
//
// It is authoritative only for connections on this node. In a multi-node
// deployment a shared directory maps a device to the node holding its socket,
// and commands are routed there; this registry is the node-local half.
type Registry struct {
	shards [shardCount]shard
	seed   maphash.Seed
	count  atomic.Int64
	// evictions counts takeovers, which is a signal worth watching: a spike
	// means either a reconnect storm or two devices sharing an identity.
	evictions atomic.Int64
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	r := &Registry{seed: maphash.MakeSeed()}
	for i := range r.shards {
		r.shards[i].m = make(map[canonical.DeviceID]*Session)
	}
	return r
}

func (r *Registry) shardFor(id canonical.DeviceID) *shard {
	h := maphash.String(r.seed, string(id))
	return &r.shards[h%shardCount]
}

// Bind associates an authenticated device with its session.
//
// An existing session for the same device is evicted and returned. Takeover is
// the right default: devices reconnect after carrier NAT churn far more often
// than two devices legitimately share an identity, and refusing the new
// connection would strand a device that has no way to know it is duplicated.
// The eviction is counted so the pathological case stays visible.
func (r *Registry) Bind(s *Session) (*Session, error) {
	id := s.DeviceID()
	if id == "" {
		return nil, ErrNotAuthenticated
	}

	sh := r.shardFor(id)
	sh.mu.Lock()
	prev := sh.m[id]
	sh.m[id] = s
	sh.mu.Unlock()

	if prev == nil {
		r.count.Add(1)
		return nil, nil
	}
	r.evictions.Add(1)
	return prev, nil
}

// Lookup returns the live session for a device.
func (r *Registry) Lookup(id canonical.DeviceID) (*Session, bool) {
	sh := r.shardFor(id)
	sh.mu.RLock()
	s, ok := sh.m[id]
	sh.mu.RUnlock()
	return s, ok
}

// Release removes a session, but only if it is still the bound one. The
// identity check matters: after a takeover the evicted session also closes, and
// without it that close would unbind the connection that replaced it.
func (r *Registry) Release(s *Session) {
	id := s.DeviceID()
	if id == "" {
		return
	}
	sh := r.shardFor(id)
	sh.mu.Lock()
	if cur, ok := sh.m[id]; ok && cur == s {
		delete(sh.m, id)
		r.count.Add(-1)
	}
	sh.mu.Unlock()
}

// Count returns the number of bound devices.
//
// This, not CPU, is the metric a gateway scales on: the workload is tens of
// thousands of idle sockets, so CPU sits near zero while file descriptors and
// per-connection memory are the real ceiling.
func (r *Registry) Count() int64 { return r.count.Load() }

// Evictions returns the cumulative takeover count.
func (r *Registry) Evictions() int64 { return r.evictions.Load() }

// Walk calls fn for every bound session until fn returns false.
func (r *Registry) Walk(fn func(*Session) bool) {
	for i := range r.shards {
		sh := &r.shards[i]
		sh.mu.RLock()
		sessions := make([]*Session, 0, len(sh.m))
		for _, s := range sh.m {
			sessions = append(sessions, s)
		}
		sh.mu.RUnlock()

		for _, s := range sessions {
			if !fn(s) {
				return
			}
		}
	}
}

// ReapIdle closes sessions silent for longer than timeout and returns how many
// were closed.
//
// Idle detection is the gateway's only defence against half-open sockets, which
// carrier NAT produces constantly: the device is gone but the socket looks fine
// until something is written to it.
func (r *Registry) ReapIdle(ctx context.Context, now time.Time, timeout time.Duration) int {
	var closed int
	r.Walk(func(s *Session) bool {
		if ctx.Err() != nil {
			return false
		}
		if s.Idle(now) > timeout {
			s.Close()
			r.Release(s)
			closed++
		}
		return true
	})
	return closed
}
