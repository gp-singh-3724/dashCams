package session_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/profile"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// epoch anchors the fake clock. A fixed instant makes every idle and liveness
// assertion exact arithmetic rather than an approximation.
var epoch = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

const (
	deviceA canonical.DeviceID = "860000000000001"
	deviceB canonical.DeviceID = "860000000000002"
)

func remote(port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), port)
}

// newSession builds a session on the fake clock's epoch.
func newSession(t *testing.T, id string, cfg session.Config) *session.Session {
	t.Helper()
	return session.New(id, remote(6000), epoch, cfg)
}

// authenticated builds a session already promoted to a trusted identity, which
// is the only state the registry accepts.
func authenticated(t *testing.T, id string, dev canonical.DeviceID) *session.Session {
	t.Helper()
	s := newSession(t, id, session.Config{})
	s.MarkAuthenticated(dev)
	return s
}

// mustBeClosed asserts a session's Done channel has closed. Everything that
// watches a session — the socket-closing watcher, the write loop, the read
// loop — hangs on this channel, so a session that is logically dead but whose
// Done never closes leaks a connection and its goroutines.
func mustBeClosed(t *testing.T, s *session.Session, what string) {
	t.Helper()
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: Done() did not close", what)
	}
}

func mustBeOpen(t *testing.T, s *session.Session, what string) {
	t.Helper()
	select {
	case <-s.Done():
		t.Fatalf("%s: Done() closed unexpectedly", what)
	default:
	}
}

func TestStateString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		state session.State
		want  string
	}{
		{session.StateConnected, "connected"},
		{session.StateRegistered, "registered"},
		{session.StateAuthenticated, "authenticated"},
		{session.StateDraining, "draining"},
		{session.StateClosed, "closed"},
		// Out-of-range values must render rather than panic: the state is
		// logged on every disconnect, and a panic in the logging path would
		// cost the connection it is describing.
		{session.State(99), "State(99)"},
		{session.State(-1), "State(-1)"},
	}

	for _, tc := range tests {
		t.Run(tc.want, func(t *testing.T) {
			t.Parallel()
			if got := tc.state.String(); got != tc.want {
				t.Errorf("State(%d).String() = %q, want %q", int(tc.state), got, tc.want)
			}
		})
	}
}

// TestLifecycleTransitions pins the property the package comment calls out: a
// device asserts its own identity in every frame header, and that claim must
// not become the authenticated identity until authentication succeeds. If
// DeviceID were populated early, an unauthenticated device could bind itself
// into the registry and receive another device's commands.
func TestLifecycleTransitions(t *testing.T) {
	t.Parallel()

	s := newSession(t, "s1", session.Config{})

	if got := s.State(); got != session.StateConnected {
		t.Errorf("initial State() = %v, want connected", got)
	}
	if got := s.DeviceID(); got != "" {
		t.Errorf("DeviceID() before authentication = %q, want empty", got)
	}
	if got := s.ClaimedID(); got != "" {
		t.Errorf("ClaimedID() before any frame = %q, want empty", got)
	}
	if s.Authenticated() {
		t.Error("Authenticated() true on a fresh connection")
	}

	// The header identifier arrives before authentication and stays untrusted.
	s.SetClaimedID("860000000000009")
	if got, want := s.ClaimedID(), "860000000000009"; got != want {
		t.Errorf("ClaimedID() = %q, want %q", got, want)
	}
	if got := s.DeviceID(); got != "" {
		t.Errorf("DeviceID() after a claim = %q, want empty", got)
	}

	s.MarkRegistered()
	if got := s.State(); got != session.StateRegistered {
		t.Errorf("State() after MarkRegistered = %v, want registered", got)
	}
	if s.Authenticated() {
		t.Error("Authenticated() true after registration alone")
	}
	if got := s.DeviceID(); got != "" {
		t.Errorf("DeviceID() after registration = %q, want empty", got)
	}

	s.MarkAuthenticated(deviceA)
	if got := s.State(); got != session.StateAuthenticated {
		t.Errorf("State() after MarkAuthenticated = %v, want authenticated", got)
	}
	if !s.Authenticated() {
		t.Error("Authenticated() false after MarkAuthenticated")
	}
	if got := s.DeviceID(); got != deviceA {
		t.Errorf("DeviceID() = %q, want %q", got, deviceA)
	}

	s.Close()
	if got := s.State(); got != session.StateClosed {
		t.Errorf("State() after Close = %v, want closed", got)
	}
	mustBeClosed(t, s, "closed session")
}

func TestBindProfile(t *testing.T) {
	t.Parallel()

	s := newSession(t, "s1", session.Config{})
	if got := s.Profile(); got != nil {
		t.Errorf("Profile() on a fresh session = %v, want nil", got)
	}

	p := &profile.Compiled{ID: "test/profile", Version: 3}
	s.BindProfile(p)
	if got := s.Profile(); got != p {
		t.Errorf("Profile() = %v, want the bound profile", got)
	}
}

// TestCloseIsIdempotent matters because Close is reached from several
// directions at once — the read loop ending, a takeover eviction, the idle
// reaper and Shutdown — and a second close of the channel would panic the
// whole process rather than the one connection.
func TestCloseIsIdempotent(t *testing.T) {
	t.Parallel()

	s := newSession(t, "s1", session.Config{})

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.Close()
		}()
	}
	wg.Wait()

	mustBeClosed(t, s, "session closed concurrently")
	if got := s.State(); got != session.StateClosed {
		t.Errorf("State() = %v, want closed", got)
	}
}

func TestSendQueueBounds(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		cfg      session.Config
		wantCapa int
	}{
		{"explicit queue", session.Config{OutboundQueue: 3}, 3},
		{"zero takes the default", session.Config{}, session.DefaultOutboundQueue},
		{"negative takes the default", session.Config{OutboundQueue: -5}, session.DefaultOutboundQueue},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newSession(t, "s1", tc.cfg)

			for i := range tc.wantCapa {
				if err := s.Send(session.Outbound{SerialNo: uint16(i)}); err != nil {
					t.Fatalf("Send %d of %d: %v", i, tc.wantCapa, err)
				}
			}

			// The queue is deliberately small: a device that cannot drain a
			// handful of commands is not going to catch up, and the caller is
			// usually an API request that must not block on it.
			err := s.Send(session.Outbound{Description: "one too many"})
			if !errors.Is(err, session.ErrOutboundFull) {
				t.Fatalf("Send over capacity: err = %v, want ErrOutboundFull", err)
			}
			if want := strconv.Itoa(tc.wantCapa); !strings.Contains(err.Error(), want) {
				t.Errorf("ErrOutboundFull message = %q, want it to report %s queued", err, want)
			}

			// Draining one slot must make room again.
			<-s.Outbound()
			if err := s.Send(session.Outbound{Description: "after drain"}); err != nil {
				t.Errorf("Send after draining a slot: %v", err)
			}
		})
	}
}

// TestSendOnClosedSession covers the race every command path runs into: the
// API accepts a command for a device whose socket died a microsecond earlier.
// Send must report that rather than queue into a channel nobody will ever
// read, which would silently swallow the command.
func TestSendOnClosedSession(t *testing.T) {
	t.Parallel()

	s := newSession(t, "s1", session.Config{OutboundQueue: 2})
	s.Close()

	if err := s.Send(session.Outbound{Description: "after close"}); !errors.Is(err, session.ErrClosed) {
		t.Errorf("Send on a closed session: err = %v, want ErrClosed", err)
	}
}

func TestSendConcurrentWithClose(t *testing.T) {
	t.Parallel()

	s := newSession(t, "s1", session.Config{OutboundQueue: 4})

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Only the two documented failures are acceptable; anything else
			// means a send raced with close into undefined behaviour.
			err := s.Send(session.Outbound{SerialNo: uint16(i)})
			if err != nil && !errors.Is(err, session.ErrClosed) && !errors.Is(err, session.ErrOutboundFull) {
				t.Errorf("Send: unexpected err = %v", err)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.Close()
	}()
	wg.Wait()

	if err := s.Send(session.Outbound{}); !errors.Is(err, session.ErrClosed) {
		t.Errorf("Send after everything settled: err = %v, want ErrClosed", err)
	}
}

// TestNextSerialWrapsAround guards the protocol's serial number, which is
// sixteen bits. Correlating a device's reply to the command it answers is done
// by this value, so it must wrap cleanly rather than saturate or skip.
func TestNextSerialWrapsAround(t *testing.T) {
	t.Parallel()

	s := newSession(t, "s1", session.Config{})

	// The first serial is zero: a gateway that started at one would be off by
	// one against every capture taken from the reference implementation.
	const cycles = 1 << 16
	for i := range cycles + 8 {
		if got, want := s.NextSerial(), uint16(i); got != want {
			t.Fatalf("NextSerial call %d = %d, want %d", i, got, want)
		}
	}
}

// TestNextSerialConcurrent matters because commands are issued from API
// handlers, bus consumers and the dispatcher at once. A duplicated serial
// number cross-wires two acknowledgements: one command is reported complete
// when the device answered a different one.
func TestNextSerialConcurrent(t *testing.T) {
	t.Parallel()

	const (
		goroutines = 16
		per        = 512
	)

	s := newSession(t, "s1", session.Config{})
	results := make(chan []uint16, goroutines)

	var wg sync.WaitGroup
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := make([]uint16, per)
			for i := range got {
				got[i] = s.NextSerial()
			}
			results <- got
		}()
	}
	wg.Wait()
	close(results)

	seen := make(map[uint16]bool, goroutines*per)
	for batch := range results {
		for _, v := range batch {
			if seen[v] {
				t.Fatalf("serial %d issued twice", v)
			}
			seen[v] = true
		}
	}
	if len(seen) != goroutines*per {
		t.Errorf("distinct serials = %d, want %d", len(seen), goroutines*per)
	}
}

// TestLivenessAgainstFakeClock exercises the timestamps the idle reaper judges
// half-open sockets on. Carrier NAT silently drops sessions constantly, and
// this is the gateway's only way to notice: if Touch did not move LastRX, live
// devices would be reaped; if Idle were measured from the wrong field, dead
// ones would never be.
func TestLivenessAgainstFakeClock(t *testing.T) {
	t.Parallel()

	f := clock.NewFake(epoch)
	s := session.New("s1", remote(6001), f.Now(), session.Config{})

	if got := s.LastRX(); !got.Equal(epoch) {
		t.Errorf("LastRX() at open = %v, want %v", got, epoch)
	}
	if got := s.Idle(f.Now()); got != 0 {
		t.Errorf("Idle() at open = %v, want 0", got)
	}
	// A session that has never transmitted reports the zero-value instant, not
	// its open time.
	if got := s.LastTX(); !got.Equal(time.Unix(0, 0)) {
		t.Errorf("LastTX() before any write = %v, want the unix epoch", got)
	}

	f.Advance(90 * time.Second)
	if got := s.Idle(f.Now()); got != 90*time.Second {
		t.Errorf("Idle() after 90s of silence = %v, want 90s", got)
	}

	// An outbound write is not liveness: the device may be gone and the socket
	// still accept bytes, which is exactly the half-open case.
	s.NoteTX(f.Now())
	if got := s.LastTX(); !got.Equal(epoch.Add(90 * time.Second)) {
		t.Errorf("LastTX() = %v, want %v", got, epoch.Add(90*time.Second))
	}
	if got := s.Idle(f.Now()); got != 90*time.Second {
		t.Errorf("Idle() after a write = %v, want it unchanged at 90s", got)
	}

	// An inbound frame is.
	s.Touch(f.Now())
	if got := s.Idle(f.Now()); got != 0 {
		t.Errorf("Idle() after Touch = %v, want 0", got)
	}
	if got := s.LastRX(); !got.Equal(epoch.Add(90 * time.Second)) {
		t.Errorf("LastRX() after Touch = %v, want %v", got, epoch.Add(90*time.Second))
	}
}

func TestRegistryBindRequiresAuthentication(t *testing.T) {
	t.Parallel()

	reg := session.NewRegistry()
	s := newSession(t, "s1", session.Config{})

	prev, err := reg.Bind(s)
	if !errors.Is(err, session.ErrNotAuthenticated) {
		t.Errorf("Bind of an unauthenticated session: err = %v, want ErrNotAuthenticated", err)
	}
	if prev != nil {
		t.Errorf("Bind returned an evicted session %v, want nil", prev)
	}
	if got := reg.Count(); got != 0 {
		t.Errorf("Count() = %d, want 0", got)
	}

	// Release must be equally tolerant: the connection goroutine releases
	// unconditionally on the way out, including for devices that never got
	// past the handshake.
	reg.Release(s)
	if got := reg.Count(); got != 0 {
		t.Errorf("Count() after releasing an unbound session = %d, want 0", got)
	}
}

func TestRegistryBindLookupRelease(t *testing.T) {
	t.Parallel()

	reg := session.NewRegistry()
	a := authenticated(t, "s1", deviceA)
	b := authenticated(t, "s2", deviceB)

	if _, err := reg.Bind(a); err != nil {
		t.Fatalf("Bind(a): %v", err)
	}
	if _, err := reg.Bind(b); err != nil {
		t.Fatalf("Bind(b): %v", err)
	}
	if got := reg.Count(); got != 2 {
		t.Errorf("Count() = %d, want 2", got)
	}

	got, ok := reg.Lookup(deviceA)
	if !ok || got != a {
		t.Errorf("Lookup(deviceA) = %v, %v, want the bound session", got, ok)
	}
	if _, ok := reg.Lookup("860000000000999"); ok {
		t.Error("Lookup of an unknown device reported a session")
	}

	reg.Release(a)
	if _, ok := reg.Lookup(deviceA); ok {
		t.Error("Lookup after Release still reported a session")
	}
	if got := reg.Count(); got != 1 {
		t.Errorf("Count() after one Release = %d, want 1", got)
	}

	// Releasing twice must not double-decrement; the count is the metric the
	// fleet is sized on.
	reg.Release(a)
	if got := reg.Count(); got != 1 {
		t.Errorf("Count() after a repeated Release = %d, want 1", got)
	}

	if got := reg.Evictions(); got != 0 {
		t.Errorf("Evictions() with no takeover = %d, want 0", got)
	}
}

// TestRegistryTakeover is the reconnect path, which is the common case in the
// field rather than an edge case: a device whose carrier NAT mapping expired
// reconnects while the gateway still holds the dead socket. The new connection
// must win, the old one must die, and the count must not drift upward with
// every reconnect — a leak there is what turns a reconnect storm into an
// out-of-memory kill.
func TestRegistryTakeover(t *testing.T) {
	t.Parallel()

	reg := session.NewRegistry()
	old := authenticated(t, "s1", deviceA)
	fresh := authenticated(t, "s2", deviceA)

	if _, err := reg.Bind(old); err != nil {
		t.Fatalf("Bind(old): %v", err)
	}

	evicted, err := reg.Bind(fresh)
	if err != nil {
		t.Fatalf("Bind(fresh): %v", err)
	}
	if evicted != old {
		t.Fatalf("Bind returned %v, want the previously bound session", evicted)
	}
	if got := reg.Evictions(); got != 1 {
		t.Errorf("Evictions() = %d, want 1", got)
	}
	if got := reg.Count(); got != 1 {
		t.Errorf("Count() after a takeover = %d, want 1", got)
	}
	if got, ok := reg.Lookup(deviceA); !ok || got != fresh {
		t.Errorf("Lookup(deviceA) = %v, %v, want the new session", got, ok)
	}

	// The registry hands the evicted session back; closing it is the caller's
	// job and is what tears the stale socket down.
	mustBeOpen(t, old, "evicted session before the caller closes it")
	old.Close()
	mustBeClosed(t, old, "evicted session")
	mustBeOpen(t, fresh, "session that won the takeover")

	// The identity check in Release is the point of this assertion: the
	// evicted connection's goroutine unwinds and releases itself, and without
	// that check it would unbind the connection that replaced it, leaving a
	// live device unreachable for commands.
	reg.Release(old)
	if got, ok := reg.Lookup(deviceA); !ok || got != fresh {
		t.Fatalf("Lookup(deviceA) after the evicted session released itself = %v, %v, want the new session", got, ok)
	}
	if got := reg.Count(); got != 1 {
		t.Errorf("Count() after the evicted session released itself = %d, want 1", got)
	}
}

func TestRegistryRebindSameSession(t *testing.T) {
	t.Parallel()

	reg := session.NewRegistry()
	s := authenticated(t, "s1", deviceA)

	if _, err := reg.Bind(s); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	// Re-authentication on a live session happens: some firmware re-sends the
	// auth message after a network blip without reconnecting. It must not
	// inflate the device count.
	evicted, err := reg.Bind(s)
	if err != nil {
		t.Fatalf("re-Bind: %v", err)
	}
	if evicted != s {
		t.Errorf("re-Bind returned %v, want the same session", evicted)
	}
	if got := reg.Count(); got != 1 {
		t.Errorf("Count() after re-binding the same session = %d, want 1", got)
	}
}

func TestRegistryWalk(t *testing.T) {
	t.Parallel()

	reg := session.NewRegistry()
	const devices = 20
	want := make(map[canonical.DeviceID]bool, devices)
	for i := range devices {
		id := canonical.DeviceID(fmt.Sprintf("86000000000%04d", i))
		s := authenticated(t, "s"+strconv.Itoa(i), id)
		if _, err := reg.Bind(s); err != nil {
			t.Fatalf("Bind %d: %v", i, err)
		}
		want[id] = true
	}

	seen := make(map[canonical.DeviceID]bool, devices)
	reg.Walk(func(s *session.Session) bool {
		if seen[s.DeviceID()] {
			t.Errorf("Walk visited %q twice", s.DeviceID())
		}
		seen[s.DeviceID()] = true
		return true
	})
	if len(seen) != devices {
		t.Errorf("Walk visited %d sessions, want %d", len(seen), devices)
	}
	for id := range want {
		if !seen[id] {
			t.Errorf("Walk missed device %q", id)
		}
	}

	// Returning false stops the sweep. Shutdown and the stats reporter both
	// rely on being able to bail out early over tens of thousands of sessions.
	visits := 0
	reg.Walk(func(*session.Session) bool {
		visits++
		return false
	})
	if visits != 1 {
		t.Errorf("Walk with an immediate stop visited %d sessions, want 1", visits)
	}
}

// TestRegistryWalkToleratesMutation covers the reason Walk snapshots each
// shard before calling fn: ReapIdle closes and releases sessions from inside
// the callback, and a callback that mutated the map it was iterating would
// deadlock on the shard lock.
func TestRegistryWalkToleratesMutation(t *testing.T) {
	t.Parallel()

	reg := session.NewRegistry()
	for i := range 10 {
		s := authenticated(t, "s"+strconv.Itoa(i), canonical.DeviceID(fmt.Sprintf("86000000000%04d", i)))
		if _, err := reg.Bind(s); err != nil {
			t.Fatalf("Bind %d: %v", i, err)
		}
	}

	reg.Walk(func(s *session.Session) bool {
		reg.Release(s)
		return true
	})
	if got := reg.Count(); got != 0 {
		t.Errorf("Count() after releasing from inside Walk = %d, want 0", got)
	}
}

func TestReapIdle(t *testing.T) {
	t.Parallel()

	const timeout = 60 * time.Second

	f := clock.NewFake(epoch)
	reg := session.NewRegistry()

	live := authenticated(t, "live", deviceA)
	dead := authenticated(t, "dead", deviceB)
	for _, s := range []*session.Session{live, dead} {
		if _, err := reg.Bind(s); err != nil {
			t.Fatalf("Bind(%s): %v", s.ID, err)
		}
	}

	f.Advance(timeout + time.Second)
	live.Touch(f.Now()) // a heartbeat arrived just before the sweep

	// Exactly at the timeout nothing is reaped: the bound is exclusive, so a
	// device heartbeating precisely on the limit is not killed for it.
	if n := reg.ReapIdle(t.Context(), epoch.Add(timeout), timeout); n != 0 {
		t.Fatalf("ReapIdle at exactly the timeout closed %d sessions, want 0", n)
	}

	if n := reg.ReapIdle(t.Context(), f.Now(), timeout); n != 1 {
		t.Fatalf("ReapIdle closed %d sessions, want 1", n)
	}
	mustBeClosed(t, dead, "session silent past the idle timeout")
	mustBeOpen(t, live, "session that heartbeated")

	if _, ok := reg.Lookup(deviceB); ok {
		t.Error("a reaped session is still bound; its device could not reconnect cleanly")
	}
	if got := reg.Count(); got != 1 {
		t.Errorf("Count() after reaping = %d, want 1", got)
	}
}

// TestReapIdleStopsOnContextCancel matters at shutdown: the sweep runs over
// every session on the node, and it must abandon the pass rather than finish
// tearing down tens of thousands of sockets after the deadline has passed.
func TestReapIdleStopsOnContextCancel(t *testing.T) {
	t.Parallel()

	reg := session.NewRegistry()
	for i := range 8 {
		s := authenticated(t, "s"+strconv.Itoa(i), canonical.DeviceID(fmt.Sprintf("86000000000%04d", i)))
		if _, err := reg.Bind(s); err != nil {
			t.Fatalf("Bind %d: %v", i, err)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if n := reg.ReapIdle(ctx, epoch.Add(time.Hour), time.Second); n != 0 {
		t.Errorf("ReapIdle on a cancelled context closed %d sessions, want 0", n)
	}
	if got := reg.Count(); got != 8 {
		t.Errorf("Count() = %d, want 8", got)
	}
}

// TestRegistryConcurrentAccess is the -race guard for the registry. Connect
// and disconnect storms — a cell tower recovering, a fleet powering on in the
// morning — hit every shard from thousands of goroutines at once, and this is
// the only structure they all share.
func TestRegistryConcurrentAccess(t *testing.T) {
	t.Parallel()

	const (
		workers = 32
		rounds  = 40
	)

	// One shared identity forces takeovers through a single shard while the
	// per-worker identities spread across the rest.
	const hot canonical.DeviceID = "860000000000000"

	reg := session.NewRegistry()
	var wg sync.WaitGroup

	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			own := canonical.DeviceID(fmt.Sprintf("86100000000%04d", w))
			for r := range rounds {
				mine := authenticated(t, fmt.Sprintf("s%d-%d", w, r), own)
				if _, err := reg.Bind(mine); err != nil {
					t.Errorf("worker %d round %d: Bind: %v", w, r, err)
					return
				}
				if got, ok := reg.Lookup(own); !ok || got != mine {
					t.Errorf("worker %d round %d: Lookup(own) = %v, %v, want its own session", w, r, got, ok)
					return
				}
				reg.Release(mine)
				mine.Close()
			}
		}()
	}

	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range rounds {
				s := authenticated(t, fmt.Sprintf("hot%d-%d", w, r), hot)
				evicted, err := reg.Bind(s)
				if err != nil {
					t.Errorf("worker %d round %d: Bind(hot): %v", w, r, err)
					return
				}
				if evicted != nil {
					evicted.Close()
				}
				reg.Release(s)
				s.Close()
			}
		}()
	}

	// Readers run throughout, so the sweep paths are exercised against a map
	// that is being rewritten underneath them.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range rounds * workers {
			reg.Walk(func(*session.Session) bool { return true })
			reg.ReapIdle(t.Context(), epoch, time.Hour)
			_ = reg.Count()
			_ = reg.Evictions()
			_, _ = reg.Lookup(hot)
		}
	}()

	wg.Wait()

	// Every session bound was also released, so the count must land back on
	// zero. A non-zero result means Bind and Release disagree about which
	// session owns an identity, which in production is a session that can
	// never be reached by a command again.
	if got := reg.Count(); got != 0 {
		t.Errorf("Count() after every worker released = %d, want 0", got)
	}
	if got := reg.Evictions(); got <= 0 {
		t.Errorf("Evictions() = %d, want the contended identity to have produced takeovers", got)
	}
	reg.Walk(func(s *session.Session) bool {
		t.Errorf("session %q is still bound after every worker released", s.ID)
		return false
	})
}
