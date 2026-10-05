package transport

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// epoch anchors the fake clock. It is deliberately in the future: the read loop
// arms a real socket deadline from the injected clock, so a fake epoch in the
// past would expire every deadline the instant it was set.
var epoch = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

// settle is how long a test will wait for another goroutine before declaring a
// deadlock. It is a failure bound, never a synchronisation device: every wait
// below is on a channel that a correct implementation closes immediately.
const settle = 10 * time.Second

func discardLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

// recv takes one value from ch or fails. Nothing in these tests sleeps to wait
// for a goroutine; they wait here instead.
func recv[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(settle):
		var zero T
		t.Fatalf("timed out waiting for %s", what)
		return zero
	}
}

// handlerStub is a programmable [Handler] that also records what it was called
// with. The record channels are buffered and written non-blockingly so that a
// test which ignores an event cannot stall a connection goroutine.
type handlerStub struct {
	onConnect    func(context.Context, *session.Session)
	onFrame      func(context.Context, *session.Session, []byte) error
	onDisconnect func(context.Context, *session.Session, error)

	connects    chan *session.Session
	frames      chan []byte
	disconnects chan error

	// reg is the server's registry, published by startServer before Serve is
	// launched so that a handler closure can bind sessions without racing the
	// connection goroutines that read it.
	reg *session.Registry
}

func newHandlerStub() *handlerStub {
	const record = 64
	return &handlerStub{
		connects:    make(chan *session.Session, record),
		frames:      make(chan []byte, record),
		disconnects: make(chan error, record),
	}
}

// OnConnect implements [Handler].
func (h *handlerStub) OnConnect(ctx context.Context, s *session.Session) {
	if h.onConnect != nil {
		h.onConnect(ctx, s)
	}
	select {
	case h.connects <- s:
	default:
	}
}

// OnFrame implements [Handler].
func (h *handlerStub) OnFrame(ctx context.Context, s *session.Session, raw []byte) error {
	// raw aliases the connection's read buffer and is reused on the next read,
	// so the recorded copy is the only thing safe to assert on later.
	recorded := append([]byte(nil), raw...)
	// Recorded on the way out, and from a defer so that a panicking hook still
	// records: a test that waits on this channel must be able to assume
	// everything the programmed hook did has already happened.
	defer func() {
		select {
		case h.frames <- recorded:
		default:
		}
	}()
	if h.onFrame != nil {
		return h.onFrame(ctx, s, raw)
	}
	return nil
}

// OnDisconnect implements [Handler].
func (h *handlerStub) OnDisconnect(ctx context.Context, s *session.Session, reason error) {
	if h.onDisconnect != nil {
		h.onDisconnect(ctx, s, reason)
	}
	select {
	case h.disconnects <- reason:
	default:
	}
}

// signalClock reports when the reap ticker has been created. Serve creates it
// immediately after binding the listener, so waiting on ready is a precise
// "the server is up" signal — no polling for an address, and no sleep.
type signalClock struct {
	clock.Clock
	once  sync.Once
	ready chan struct{}
}

func newSignalClock(c clock.Clock) *signalClock {
	return &signalClock{Clock: c, ready: make(chan struct{})}
}

// NewTicker implements [clock.Clock].
func (c *signalClock) NewTicker(d time.Duration) clock.Ticker {
	t := c.Clock.NewTicker(d)
	c.once.Do(func() { close(c.ready) })
	return t
}

// harness is a running server on a loopback port with its client helpers.
type harness struct {
	srv  *Server
	reg  *session.Registry
	addr string

	// cancel cancels the context Serve was called with. It is exposed so a
	// test can stop the server through cancellation alone, without Shutdown
	// masking whether cancellation works on its own.
	cancel context.CancelFunc

	serveErr chan error
	stopped  bool
}

// startServer runs a server on 127.0.0.1:0 and stops it when the test ends.
func startServer(t *testing.T, cfg Config, h *handlerStub) *harness {
	t.Helper()

	cfg.Addr = "127.0.0.1:0"
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}
	clk := newSignalClock(cfg.Clock)
	cfg.Clock = clk

	reg := session.NewRegistry()
	h.reg = reg
	srv := NewServer(cfg, h, reg, discardLogger())

	if got := srv.Addr(); got != nil {
		t.Fatalf("Addr() before Serve = %v, want nil", got)
	}

	// The serve context is not t.Context(): that one is cancelled before
	// cleanups run, which would tear connections down through the context and
	// hide whether Shutdown itself works.
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	hn := &harness{
		srv:      srv,
		reg:      reg,
		cancel:   cancel,
		serveErr: make(chan error, 1),
	}
	go func() { hn.serveErr <- srv.Serve(ctx) }()

	// Registered after the cancel above, so it runs before it.
	t.Cleanup(func() {
		if err := hn.shutdown(t); err != nil {
			t.Errorf("cleanup Shutdown: %v", err)
		}
	})

	select {
	case <-clk.ready:
	case err := <-hn.serveErr:
		t.Fatalf("Serve returned before listening: %v", err)
	case <-time.After(settle):
		t.Fatal("server never started listening")
	}

	addr := srv.Addr()
	if addr == nil {
		t.Fatal("Addr() is nil while the server is listening")
	}
	hn.addr = addr.String()
	return hn
}

// shutdown stops the server and asserts Serve unwound cleanly. It is
// idempotent so that a test can stop the server explicitly and the cleanup
// still runs safely.
func (hn *harness) shutdown(t *testing.T) error {
	t.Helper()
	if hn.stopped {
		return nil
	}
	hn.stopped = true

	ctx, cancel := context.WithTimeout(context.Background(), settle)
	defer cancel()
	err := hn.srv.Shutdown(ctx)

	// Shutdown waits on the server's WaitGroup, so a clean return is also the
	// proof that no accept, reap or connection goroutine was left behind.
	select {
	case serr := <-hn.serveErr:
		if !errors.Is(serr, ErrServerClosed) {
			t.Errorf("Serve returned %v, want ErrServerClosed", serr)
		}
	case <-time.After(settle):
		t.Error("Serve did not return after Shutdown")
	}
	return err
}

// awaitDisconnect waits for a connection goroutine to finish unwinding, for
// the tests that care that it happened rather than why.
func awaitDisconnect(t *testing.T, h *handlerStub, what string) {
	t.Helper()
	select {
	case <-h.disconnects:
	case <-time.After(settle):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// dial opens a client connection that is closed when the test ends.
func (hn *harness) dial(t *testing.T) net.Conn {
	t.Helper()
	d := net.Dialer{Timeout: settle}
	c, err := d.DialContext(t.Context(), "tcp", hn.addr)
	if err != nil {
		t.Fatalf("dial %s: %v", hn.addr, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(settle)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	return c
}

// mustRefuseConnections asserts nothing is listening on addr any more.
//
// "Serve returned" is not the same claim as "the port is free": a listener
// that is still bound keeps accepting devices that are then dropped
// immediately, which is indistinguishable from a healthy gateway to everything
// except the devices.
func mustRefuseConnections(t *testing.T, addr string) {
	t.Helper()
	d := net.Dialer{Timeout: settle}
	c, err := d.DialContext(t.Context(), "tcp", addr)
	if err == nil {
		_ = c.Close()
		t.Fatalf("%s still accepts connections after the server stopped", addr)
	}
}

// wireFrame wraps a payload in the JT/T 808 delimiters. The transport layer
// only cuts the stream at delimiters and hands the bytes on, so these tests
// need no checksum: a valid frame would test the decoder, not the socket.
func wireFrame(payload string) []byte {
	b := make([]byte, 0, len(payload)+2)
	b = append(b, frame.Delimiter)
	b = append(b, payload...)
	return append(b, frame.Delimiter)
}

func writeAll(t *testing.T, c net.Conn, b []byte) {
	t.Helper()
	if _, err := c.Write(b); err != nil {
		t.Fatalf("write %d bytes: %v", len(b), err)
	}
}

// frameReader reads frames back off a client connection the same way a device
// would.
func frameReader(c net.Conn) *bufio.Scanner {
	sc := bufio.NewScanner(c)
	sc.Split(frame.SplitFrames(DefaultMaxFrameLen))
	return sc
}

func readFrame(t *testing.T, sc *bufio.Scanner) string {
	t.Helper()
	if !sc.Scan() {
		t.Fatalf("no frame from the server: %v", sc.Err())
	}
	return string(sc.Bytes())
}

// mustCloseSoon asserts the server hung up. A read deadline expiring instead
// means the connection is still open, which is the failure this distinguishes:
// without it a test could not tell "closed promptly" from "closed eventually".
func mustCloseSoon(t *testing.T, c net.Conn, what string) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(settle)); err != nil {
		t.Fatalf("%s: set read deadline: %v", what, err)
	}
	buf := make([]byte, 256)
	for {
		_, err := c.Read(buf)
		if err == nil {
			continue // the server wrote something on its way out
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%s: connection still open after %v", what, settle)
		}
		return
	}
}
