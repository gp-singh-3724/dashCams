package transport

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-runtime/clock"
)

const testDevice canonical.DeviceID = "860000000000001"

func TestConfigDefaults(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   Config
		want Config
	}{
		{
			name: "zero values take the documented defaults",
			in:   Config{},
			want: Config{
				MaxFrameLen:  DefaultMaxFrameLen,
				ReadBuffer:   DefaultReadBuffer,
				IdleTimeout:  DefaultIdleTimeout,
				WriteTimeout: DefaultWriteTimeout,
				ReapInterval: DefaultReapInterval,
			},
		},
		{
			// A negative value is a misconfiguration, and falling back beats
			// binding a listener whose reads time out immediately.
			name: "negative values take the defaults too",
			in: Config{
				MaxFrameLen: -1, ReadBuffer: -1,
				IdleTimeout: -time.Second, WriteTimeout: -time.Second,
				ReapInterval: -time.Second,
			},
			want: Config{
				MaxFrameLen:  DefaultMaxFrameLen,
				ReadBuffer:   DefaultReadBuffer,
				IdleTimeout:  DefaultIdleTimeout,
				WriteTimeout: DefaultWriteTimeout,
				ReapInterval: DefaultReapInterval,
			},
		},
		{
			name: "explicit values are preserved",
			in: Config{
				MaxFrameLen: 64, ReadBuffer: 128,
				IdleTimeout: time.Minute, WriteTimeout: 2 * time.Second,
				ReapInterval: 5 * time.Second,
			},
			want: Config{
				MaxFrameLen: 64, ReadBuffer: 128,
				IdleTimeout: time.Minute, WriteTimeout: 2 * time.Second,
				ReapInterval: 5 * time.Second,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := tc.in.withDefaults()
			if got.MaxFrameLen != tc.want.MaxFrameLen {
				t.Errorf("MaxFrameLen = %d, want %d", got.MaxFrameLen, tc.want.MaxFrameLen)
			}
			if got.ReadBuffer != tc.want.ReadBuffer {
				t.Errorf("ReadBuffer = %d, want %d", got.ReadBuffer, tc.want.ReadBuffer)
			}
			if got.IdleTimeout != tc.want.IdleTimeout {
				t.Errorf("IdleTimeout = %v, want %v", got.IdleTimeout, tc.want.IdleTimeout)
			}
			if got.WriteTimeout != tc.want.WriteTimeout {
				t.Errorf("WriteTimeout = %v, want %v", got.WriteTimeout, tc.want.WriteTimeout)
			}
			if got.ReapInterval != tc.want.ReapInterval {
				t.Errorf("ReapInterval = %v, want %v", got.ReapInterval, tc.want.ReapInterval)
			}
			// A nil clock must become the real one, or a production server
			// would panic on its first read.
			if _, ok := got.Clock.(clock.System); !ok {
				t.Errorf("Clock = %T, want clock.System", got.Clock)
			}
		})
	}
}

func TestNewServerDefaultsLogger(t *testing.T) {
	t.Parallel()

	srv := NewServer(Config{}, newHandlerStub(), session.NewRegistry(), nil)
	if srv.log == nil {
		t.Error("a nil logger was not replaced; every connection path logs")
	}
	if srv.Stats() == nil {
		t.Error("Stats() returned nil")
	}
}

// TestAcceptFrameRespond is the whole point of the package in one test: a
// device connects, sends a frame, and gets an answer back on the same socket.
// Everything else here is a failure mode of this path.
func TestAcceptFrameRespond(t *testing.T) {
	t.Parallel()

	h := newHandlerStub()
	h.onFrame = func(_ context.Context, s *session.Session, raw []byte) error {
		return s.Send(session.Outbound{
			Payload:     wireFrame("pong" + string(raw[len(raw)-1:])),
			SerialNo:    s.NextSerial(),
			Description: "test reply",
		})
	}

	hn := startServer(t, Config{SessionConfig: session.Config{OutboundQueue: 4}}, h)
	c := hn.dial(t)

	sess := recv(t, h.connects, "OnConnect")
	if sess.State() != session.StateConnected {
		t.Errorf("session state at connect = %v, want connected", sess.State())
	}
	if got := hn.srv.Stats().Accepted.Load(); got != 1 {
		t.Errorf("Accepted = %d, want 1", got)
	}
	if got := hn.srv.Stats().Active.Load(); got != 1 {
		t.Errorf("Active = %d, want 1", got)
	}

	sc := frameReader(c)
	for i, payload := range []string{"ping1", "ping2"} {
		writeAll(t, c, wireFrame(payload))

		got := string(recv(t, h.frames, "OnFrame"))
		if got != payload {
			t.Errorf("frame %d: handler saw %q, want %q", i, got, payload)
		}
		if reply, want := readFrame(t, sc), "pong"+payload[len(payload)-1:]; reply != want {
			t.Errorf("frame %d: reply = %q, want %q", i, reply, want)
		}
	}

	if err := c.Close(); err != nil {
		t.Fatalf("close client: %v", err)
	}
	// A device hanging up cleanly is not an error; anything else here would
	// show up as a fleet-wide error rate every time a device reboots.
	if reason := recv(t, h.disconnects, "OnDisconnect"); reason != nil {
		t.Errorf("disconnect reason = %v, want nil for a clean hangup", reason)
	}

	if err := hn.shutdown(t); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	// Counters are asserted after Shutdown because it waits for every
	// connection goroutine; before that, a counter update can legitimately
	// still be in flight.
	st := hn.srv.Stats()
	wants := []struct {
		name string
		got  int64
		want int64
	}{
		{"Accepted", st.Accepted.Load(), 1},
		{"Rejected", st.Rejected.Load(), 0},
		{"Active", st.Active.Load(), 0},
		{"FramesIn", st.FramesIn.Load(), 2},
		// BytesIn counts frame payloads, not wire bytes: the delimiters are
		// consumed by the split function.
		{"BytesIn", st.BytesIn.Load(), 10},
		{"FramesOut", st.FramesOut.Load(), 2},
		{"BytesOut", st.BytesOut.Load(), 14},
		{"ReadErrors", st.ReadErrors.Load(), 0},
		{"WriteErrors", st.WriteErrors.Load(), 0},
		{"OversizeDrop", st.OversizeDrop.Load(), 0},
		{"Panics", st.Panics.Load(), 0},
	}
	for _, w := range wants {
		if w.got != w.want {
			t.Errorf("%s = %d, want %d", w.name, w.got, w.want)
		}
	}
}

// TestPanicInHandlerKillsOnlyItsConnection is the most important test in the
// package. Frame decoding runs vendor-specific code paths over attacker-shaped
// bytes; a panic there is a question of when, not if. If it escaped the
// connection goroutine it would take the process down and disconnect every
// device on the node — turning one malformed frame from one device into a
// fleet-wide outage.
func TestPanicInHandlerKillsOnlyItsConnection(t *testing.T) {
	t.Parallel()

	h := newHandlerStub()
	h.onFrame = func(_ context.Context, s *session.Session, raw []byte) error {
		if string(raw) == "boom" {
			panic("decoder exploded on vendor input")
		}
		return s.Send(session.Outbound{Payload: wireFrame("pong")})
	}

	hn := startServer(t, Config{SessionConfig: session.Config{OutboundQueue: 4}}, h)

	victim := hn.dial(t)
	recv(t, h.connects, "OnConnect for the victim")
	bystander := hn.dial(t)
	recv(t, h.connects, "OnConnect for the bystander")
	bystanderFrames := frameReader(bystander)

	// Prove the bystander is live before the panic, so a later success cannot
	// be confused with a connection that was never working.
	writeAll(t, bystander, wireFrame("ping"))
	if got := readFrame(t, bystanderFrames); got != "pong" {
		t.Fatalf("bystander reply before the panic = %q, want %q", got, "pong")
	}

	writeAll(t, victim, wireFrame("boom"))
	mustCloseSoon(t, victim, "the connection whose handler panicked")
	if reason := recv(t, h.disconnects, "OnDisconnect for the victim"); reason != nil {
		t.Errorf("victim disconnect reason = %v, want nil", reason)
	}

	// The bystander's session must be untouched: same socket, same session.
	writeAll(t, bystander, wireFrame("ping"))
	if got := readFrame(t, bystanderFrames); got != "pong" {
		t.Errorf("bystander reply after the panic = %q, want %q", got, "pong")
	}

	// And the listener must still be accepting, which is what separates "one
	// connection died" from "the gateway is gone".
	late := hn.dial(t)
	recv(t, h.connects, "OnConnect for a connection made after the panic")
	lateFrames := frameReader(late)
	writeAll(t, late, wireFrame("ping"))
	if got := readFrame(t, lateFrames); got != "pong" {
		t.Errorf("reply on a connection accepted after the panic = %q, want %q", got, "pong")
	}

	if err := hn.shutdown(t); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	st := hn.srv.Stats()
	if got := st.Panics.Load(); got != 1 {
		t.Errorf("Panics = %d, want exactly 1", got)
	}
	if got := st.Accepted.Load(); got != 3 {
		t.Errorf("Accepted = %d, want 3", got)
	}
	// The panicking connection must still be accounted for on the way out, or
	// the active count drifts upward until it trips the connection cap.
	if got := st.Active.Load(); got != 0 {
		t.Errorf("Active = %d, want 0", got)
	}
}

// TestShutdownUnblocksInFlightRead is the reason serveConn runs a watcher
// goroutine whose only job is to close the socket. A read that is already
// blocked in the kernel is not interrupted by anything else: without the
// watcher, a graceful stop would wait out the read deadline on every idle
// session — up to a full idle timeout — and a deploy would look like a hang.
//
// The idle timeout here is an hour, so a shutdown that completes can only have
// completed because the socket was closed underneath the read.
func TestShutdownUnblocksInFlightRead(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// authenticate decides whether the session is in the registry, which
		// is the only set of sessions Shutdown can close directly. A gateway
		// always has some connections that never get that far, and they must
		// not hold the process open either.
		authenticate bool
	}{
		{"registered session", true},
		{"session that never authenticated", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newHandlerStub()
			h.onFrame = func(_ context.Context, s *session.Session, _ []byte) error {
				if !tc.authenticate || s.Authenticated() {
					return nil
				}
				s.MarkAuthenticated(testDevice)
				_, err := h.reg.Bind(s)
				return err
			}

			hn := startServer(t, Config{
				IdleTimeout:  time.Hour,
				ReapInterval: time.Hour,
			}, h)

			c := hn.dial(t)
			recv(t, h.connects, "OnConnect")

			writeAll(t, c, wireFrame("hello"))
			recv(t, h.frames, "OnFrame")
			if _, ok := hn.reg.Lookup(testDevice); ok != tc.authenticate {
				t.Fatalf("session bound = %v, want %v; the test would not exercise the intended path", ok, tc.authenticate)
			}

			// The connection is now parked in a read with an hour-long
			// deadline, which is exactly the state a fleet is in at deploy
			// time. Nothing but closing the socket can unblock it.
			start := time.Now()
			if err := hn.shutdown(t); err != nil {
				t.Fatalf("Shutdown did not complete while a connection sat in a read: %v", err)
			}
			if elapsed := time.Since(start); elapsed > settle {
				t.Errorf("Shutdown took %v; it must not wait out the idle timeout", elapsed)
			}

			mustCloseSoon(t, c, "connection after Shutdown")
			awaitDisconnect(t, h, "OnDisconnect")
		})
	}
}

// TestIdleReaping covers the gateway's only defence against half-open sockets.
// Carrier NAT drops idle mappings constantly: the device is gone, the socket
// still looks healthy, and nothing reveals it until something is written. A
// reaper that does not fire leaks a file descriptor and a session per dead
// device, and the device cannot reconnect cleanly because its identity is
// still bound.
func TestIdleReaping(t *testing.T) {
	t.Parallel()

	const (
		idleTimeout  = 10 * time.Second
		reapInterval = time.Second
	)

	f := clock.NewFake(epoch)
	h := newHandlerStub()
	h.onFrame = func(_ context.Context, s *session.Session, _ []byte) error {
		if s.Authenticated() {
			return nil
		}
		s.MarkAuthenticated(testDevice)
		_, err := h.reg.Bind(s)
		return err
	}

	hn := startServer(t, Config{
		IdleTimeout:  idleTimeout,
		ReapInterval: reapInterval,
		Clock:        f,
	}, h)
	reg := hn.reg

	c := hn.dial(t)
	recv(t, h.connects, "OnConnect")
	writeAll(t, c, wireFrame("hello"))
	recv(t, h.frames, "OnFrame")

	// Short of the timeout the session must survive: reaping a device that is
	// heartbeating on schedule would disconnect the whole fleet every sweep.
	f.Advance(idleTimeout - time.Second)
	if _, ok := reg.Lookup(testDevice); !ok {
		t.Fatal("session was reaped before the idle timeout elapsed")
	}

	f.Advance(2 * time.Second)
	mustCloseSoon(t, c, "session silent past the idle timeout")
	awaitDisconnect(t, h, "OnDisconnect after reaping")

	if err := hn.shutdown(t); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if _, ok := reg.Lookup(testDevice); ok {
		t.Error("a reaped session is still bound; the device could not reconnect cleanly")
	}
	if got := reg.Count(); got != 0 {
		t.Errorf("registry Count() = %d, want 0", got)
	}
}

// TestMaxConnectionsRefusesOverTheCap protects the resource the gateway
// actually runs out of. The workload is file descriptors and per-connection
// memory, not CPU, so the cap is what stops a connect storm from taking the
// node down instead of shedding the connections it cannot serve.
func TestMaxConnectionsRefusesOverTheCap(t *testing.T) {
	t.Parallel()

	h := newHandlerStub()
	hn := startServer(t, Config{MaxConnections: 1}, h)

	first := hn.dial(t)
	recv(t, h.connects, "OnConnect for the first connection")

	over := hn.dial(t)
	mustCloseSoon(t, over, "connection over the cap")

	// The accepted connection must be unaffected: shedding load means
	// refusing the new one, never dropping an established session.
	writeAll(t, first, wireFrame("ping"))
	recv(t, h.frames, "OnFrame on the connection under the cap")

	if err := hn.shutdown(t); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	st := hn.srv.Stats()
	if got := st.Rejected.Load(); got != 1 {
		t.Errorf("Rejected = %d, want 1", got)
	}
	if got := st.Accepted.Load(); got != 1 {
		t.Errorf("Accepted = %d, want 1; a refused connection must not count as accepted", got)
	}
}

// TestOversizeFrameDropsOnlyItsConnection covers the memory-exhaustion vector
// the package comment names: any device on the shared APN can open a socket
// and send a delimiter followed by an endless stream with no closing one. The
// read must be bounded and the connection dropped, not the buffer grown.
func TestOversizeFrameDropsOnlyItsConnection(t *testing.T) {
	t.Parallel()

	const maxFrameLen = 32

	h := newHandlerStub()
	hn := startServer(t, Config{MaxFrameLen: maxFrameLen, ReadBuffer: 64}, h)

	c := hn.dial(t)
	recv(t, h.connects, "OnConnect")

	flood := make([]byte, 0, 512)
	flood = append(flood, frame.Delimiter)
	for range 400 {
		flood = append(flood, 'A')
	}
	writeAll(t, c, flood)

	mustCloseSoon(t, c, "connection sending an unbounded frame")

	reason := recv(t, h.disconnects, "OnDisconnect")
	if !errors.Is(reason, frame.ErrFrameTooLarge) {
		t.Errorf("disconnect reason = %v, want it to wrap ErrFrameTooLarge", reason)
	}
	if len(h.frames) != 0 {
		t.Errorf("handler saw %d frames from an oversize stream, want 0", len(h.frames))
	}

	if err := hn.shutdown(t); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	st := hn.srv.Stats()
	if got := st.OversizeDrop.Load(); got != 1 {
		t.Errorf("OversizeDrop = %d, want 1", got)
	}
	// An oversize frame is a device deviation, not a transport fault, and the
	// two are alerted on differently.
	if got := st.ReadErrors.Load(); got != 0 {
		t.Errorf("ReadErrors = %d, want 0; an oversize frame is not a read error", got)
	}
}

func TestServeListenError(t *testing.T) {
	t.Parallel()

	srv := NewServer(Config{Addr: "127.0.0.1:notaport"}, newHandlerStub(), session.NewRegistry(), discardLogger())
	err := srv.Serve(t.Context())
	if err == nil {
		t.Fatal("Serve on an unbindable address returned nil")
	}
	// A failed bind must not look like a clean stop, or a misconfigured
	// deployment would exit zero and never restart.
	if errors.Is(err, ErrServerClosed) {
		t.Errorf("Serve returned ErrServerClosed for a bind failure: %v", err)
	}
	if got := srv.Addr(); got != nil {
		t.Errorf("Addr() after a failed bind = %v, want nil", got)
	}
}

// TestShutdownBeforeServe covers the startup race: a signal arriving between
// process start and the listener binding must not leave a listening socket
// behind for a process that is on its way out.
func TestShutdownBeforeServe(t *testing.T) {
	t.Parallel()

	srv := NewServer(Config{Addr: "127.0.0.1:0"}, newHandlerStub(), session.NewRegistry(), discardLogger())

	if err := srv.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown before Serve: %v", err)
	}
	if err := srv.Serve(t.Context()); !errors.Is(err, ErrServerClosed) {
		t.Errorf("Serve after Shutdown = %v, want ErrServerClosed", err)
	}
	if got := srv.Addr(); got != nil {
		t.Errorf("Addr() = %v, want nil; the listener must not be left open", got)
	}
}

// TestShutdownIsIdempotent matters because the signal handler and the serve
// error path can both reach it. A second call must be a no-op rather than a
// double close of the done channel, which would panic the process during the
// one operation that is supposed to be graceful.
func TestShutdownIsIdempotent(t *testing.T) {
	t.Parallel()

	hn := startServer(t, Config{}, newHandlerStub())
	if err := hn.shutdown(t); err != nil {
		t.Fatalf("first Shutdown: %v", err)
	}
	if err := hn.srv.Shutdown(t.Context()); err != nil {
		t.Errorf("second Shutdown: %v", err)
	}
}

// TestShutdownReportsContextExpiry is what bounds a deploy. A handler wedged
// on a slow downstream must not hold the process open indefinitely; Shutdown
// reports the timeout so the supervisor can escalate to a hard stop.
func TestShutdownReportsContextExpiry(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	entered := make(chan struct{}, 1)

	h := newHandlerStub()
	h.onFrame = func(_ context.Context, _ *session.Session, _ []byte) error {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return nil
	}

	hn := startServer(t, Config{IdleTimeout: time.Hour}, h)
	c := hn.dial(t)
	recv(t, h.connects, "OnConnect")
	writeAll(t, c, wireFrame("wedge"))
	recv(t, entered, "the handler to wedge")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := hn.srv.Shutdown(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Shutdown with an expired context = %v, want it to wrap context.Canceled", err)
	}

	// Unwedge so the connection goroutine can finish; the harness cleanup
	// still has to see a clean stop.
	close(release)
	awaitDisconnect(t, h, "OnDisconnect once the handler was released")
	hn.stopped = true
	if serr := recv(t, hn.serveErr, "Serve to return"); !errors.Is(serr, ErrServerClosed) {
		t.Errorf("Serve returned %v, want ErrServerClosed", serr)
	}
}

// TestServeStopsOnContextCancellation is the contract Serve documents:
// cancelling the context stops it, with no Shutdown call at all.
//
// Nothing in production guarantees the pairing. main happens to call Shutdown
// straight after cancelling, which masks this entirely; any other caller — a
// test, an embedded gateway, a future supervisor that cancels on a failed
// dependency — gets a Serve still parked in Accept on a bound port. The
// consequence is worse than a leaked descriptor: every connection accepted
// after cancellation inherits a context that is already done, so it is greeted
// and hung up on within microseconds, forever, and the fleet reconnect-storms
// against a socket that will never serve it.
func TestServeStopsOnContextCancellation(t *testing.T) {
	t.Parallel()

	hn := startServer(t, Config{}, newHandlerStub())
	addr := hn.addr

	// Claimed before cancelling: the harness cleanup must not also try to
	// consume serveErr, which this test reads itself.
	hn.stopped = true
	hn.cancel()

	if err := recv(t, hn.serveErr, "Serve to return after cancellation"); !errors.Is(err, ErrServerClosed) {
		t.Errorf("Serve returned %v after cancellation, want ErrServerClosed", err)
	}
	mustRefuseConnections(t, addr)

	// Shutdown after cancellation is the sequence main uses, and it closes the
	// same listener a second time. It must stay a clean no-op: a double close
	// that panicked would take the process down during the one operation that
	// exists to be graceful. A nil return also proves every goroutine Serve
	// started — the listener watcher included — has been joined.
	ctx, cancel := context.WithTimeout(context.Background(), settle)
	defer cancel()
	if err := hn.srv.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown after cancellation: %v", err)
	}
}

// TestCancelAndShutdownAreSafeConcurrently drives both stop paths at once,
// which is exactly what a SIGTERM handler racing a failed-dependency cancel
// does. Both close the listener; under -race this is what catches a fix that
// closed it without coordination.
func TestCancelAndShutdownAreSafeConcurrently(t *testing.T) {
	t.Parallel()

	hn := startServer(t, Config{}, newHandlerStub())
	hn.stopped = true

	ctx, cancel := context.WithTimeout(context.Background(), settle)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)
	shutdownErr := make(chan error, 1)
	go func() { defer wg.Done(); hn.cancel() }()
	go func() { defer wg.Done(); shutdownErr <- hn.srv.Shutdown(ctx) }()
	wg.Wait()

	if err := <-shutdownErr; err != nil {
		t.Errorf("Shutdown racing cancellation: %v", err)
	}
	if err := recv(t, hn.serveErr, "Serve to return"); !errors.Is(err, ErrServerClosed) {
		t.Errorf("Serve returned %v, want ErrServerClosed", err)
	}
}

func TestReasonString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want string
	}{
		// A clean hangup is the common case and must not read as a failure in
		// the logs, or every device reboot looks like an incident.
		{"nil is a clean hangup", nil, "eof"},
		{"an error renders its message", errors.New("read: connection reset"), "read: connection reset"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := reasonString(tc.err); got != tc.want {
				t.Errorf("reasonString(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

// newTestServer builds a server without binding a listener, for the loop-level
// tests that drive a connection directly.
func newTestServer(t *testing.T, cfg Config, h Handler) (*Server, *slog.Logger) {
	t.Helper()
	log := discardLogger()
	return NewServer(cfg, h, session.NewRegistry(), log), log
}
