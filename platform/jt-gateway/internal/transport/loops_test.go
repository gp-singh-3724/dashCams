package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// stubConn is a net.Conn whose every operation is programmable. The socket
// error paths — a failing deadline, a write that fails without the peer
// closing — cannot be driven deterministically through a real socket or a
// pipe, and those are exactly the paths that decide whether a dead device is
// noticed or leaks its connection.
type stubConn struct {
	readFn  func([]byte) (int, error)
	writeFn func([]byte) (int, error)
	remote  net.Addr

	readDeadlineErr  error
	writeDeadlineErr error
}

var _ net.Conn = (*stubConn)(nil)

func (c *stubConn) Read(b []byte) (int, error) {
	if c.readFn == nil {
		return 0, io.EOF
	}
	return c.readFn(b)
}

func (c *stubConn) Write(b []byte) (int, error) {
	if c.writeFn == nil {
		return len(b), nil
	}
	return c.writeFn(b)
}

func (c *stubConn) Close() error                     { return nil }
func (c *stubConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *stubConn) RemoteAddr() net.Addr             { return c.remote }
func (c *stubConn) SetDeadline(time.Time) error      { return nil }
func (c *stubConn) SetReadDeadline(time.Time) error  { return c.readDeadlineErr }
func (c *stubConn) SetWriteDeadline(time.Time) error { return c.writeDeadlineErr }

// loopServer builds a server that is never listening, for driving one
// connection's loops directly.
func loopServer(t *testing.T, h Handler) *Server {
	t.Helper()
	srv, _ := newTestServer(t, Config{IdleTimeout: time.Hour, WriteTimeout: time.Hour, Clock: clock.System{}}, h)
	return srv
}

func loopSession(t *testing.T) *session.Session {
	t.Helper()
	return session.New("s1", netip.AddrPort{}, epoch, session.Config{OutboundQueue: 4})
}

// TestReadLoopReassemblesFrameSplitAcrossReads covers the single most common
// shape of real device traffic. A cellular link fragments constantly, and a
// reader that treated one TCP read as one frame would corrupt or drop most of
// a fleet's messages.
//
// net.Pipe is unbuffered, so each Write below blocks until the read loop has
// consumed it. That makes the fragmentation guaranteed rather than hoped for,
// which is not something a loopback socket can promise.
func TestReadLoopReassemblesFrameSplitAcrossReads(t *testing.T) {
	t.Parallel()

	h := newHandlerStub()
	srv := loopServer(t, h)
	sess := loopSession(t)

	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	done := make(chan error, 1)
	go func() { done <- srv.readLoop(t.Context(), server, sess, discardLogger()) }()

	parts := [][]byte{
		{frame.Delimiter, 'A', 'B'},
		{'C', 'D'},
		{'E', frame.Delimiter},
	}
	for i, part := range parts {
		if _, err := client.Write(part); err != nil {
			t.Fatalf("write part %d: %v", i, err)
		}
	}

	if got := string(recv(t, h.frames, "OnFrame")); got != "ABCDE" {
		t.Errorf("reassembled frame = %q, want %q", got, "ABCDE")
	}
	if got := srv.Stats().FramesIn.Load(); got != 1 {
		t.Errorf("FramesIn = %d, want 1; a fragmented frame must count once", got)
	}
	if got := srv.Stats().BytesIn.Load(); got != 5 {
		t.Errorf("BytesIn = %d, want 5", got)
	}

	// The read loop re-arms its deadline after every frame, and net.Pipe
	// refuses a deadline once either end is closed. This lone delimiter is the
	// synchronisation point: the write returns only after the loop has passed
	// that step and is blocked in the read again, so the close below lands
	// where a device hanging up would land.
	if _, err := client.Write([]byte{frame.Delimiter}); err != nil {
		t.Fatalf("write the synchronising delimiter: %v", err)
	}

	// The device hanging up mid-stream leaves a trailing delimiter that is not
	// a frame. Discarding it is correct; reporting it would make every clean
	// disconnect look like a protocol error.
	if err := client.Close(); err != nil {
		t.Fatalf("close client: %v", err)
	}
	if err := recv(t, done, "readLoop to return"); err != nil {
		t.Errorf("readLoop returned %v, want nil for a clean EOF", err)
	}
	if got := srv.Stats().ReadErrors.Load(); got != 0 {
		t.Errorf("ReadErrors = %d, want 0", got)
	}
}

func TestReadLoopStopsOnCancelledContext(t *testing.T) {
	t.Parallel()

	h := newHandlerStub()
	srv := loopServer(t, h)
	sess := loopSession(t)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	conn := &stubConn{remote: &net.TCPAddr{}}
	err := srv.readLoop(ctx, conn, sess, discardLogger())
	if !errors.Is(err, context.Canceled) {
		t.Errorf("readLoop on a cancelled context = %v, want context.Canceled", err)
	}
}

// TestReadLoopStopsOnClosedSession covers eviction: a device that reconnects
// takes over its identity and the old session is closed underneath a read loop
// that is still running. It must unwind quietly rather than report an error
// for a session that was replaced on purpose.
func TestReadLoopStopsOnClosedSession(t *testing.T) {
	t.Parallel()

	h := newHandlerStub()
	srv := loopServer(t, h)
	sess := loopSession(t)
	sess.Close()

	conn := &stubConn{remote: &net.TCPAddr{}}
	if err := srv.readLoop(t.Context(), conn, sess, discardLogger()); err != nil {
		t.Errorf("readLoop on a closed session = %v, want nil", err)
	}
}

// TestReadLoopPropagatesHandlerError pins the contract the Handler docs are
// emphatic about: returning an error kills the connection. It is reserved for
// a session that is genuinely unusable, so it must actually end the loop —
// silently continuing would leave a device talking to a broken handler.
func TestReadLoopPropagatesHandlerError(t *testing.T) {
	t.Parallel()

	fatal := errors.New("session is unusable")
	h := newHandlerStub()
	h.onFrame = func(context.Context, *session.Session, []byte) error { return fatal }

	srv := loopServer(t, h)
	sess := loopSession(t)

	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	done := make(chan error, 1)
	go func() { done <- srv.readLoop(t.Context(), server, sess, discardLogger()) }()

	if _, err := client.Write(wireFrame("boom")); err != nil {
		t.Fatalf("write: %v", err)
	}
	err := recv(t, done, "readLoop to return")
	if !errors.Is(err, fatal) {
		t.Errorf("readLoop = %v, want it to wrap the handler's error", err)
	}
}

func TestReadLoopReportsDeadlineFailure(t *testing.T) {
	t.Parallel()

	deadlineErr := errors.New("socket is gone")
	h := newHandlerStub()
	srv := loopServer(t, h)
	sess := loopSession(t)

	conn := &stubConn{remote: &net.TCPAddr{}, readDeadlineErr: deadlineErr}
	err := srv.readLoop(t.Context(), conn, sess, discardLogger())
	if !errors.Is(err, deadlineErr) {
		t.Errorf("readLoop = %v, want it to wrap the deadline failure", err)
	}
}

// TestReadLoopCountsReadErrors separates transport faults from device
// deviations. They are alerted on differently: a rising read-error rate means
// the network or the node, while an oversize frame means one device's firmware.
func TestReadLoopCountsReadErrors(t *testing.T) {
	t.Parallel()

	readErr := errors.New("connection reset by peer")
	h := newHandlerStub()
	srv := loopServer(t, h)
	sess := loopSession(t)

	conn := &stubConn{
		remote: &net.TCPAddr{},
		readFn: func([]byte) (int, error) { return 0, readErr },
	}
	err := srv.readLoop(t.Context(), conn, sess, discardLogger())
	if !errors.Is(err, readErr) {
		t.Errorf("readLoop = %v, want it to wrap the read failure", err)
	}
	if got := srv.Stats().ReadErrors.Load(); got != 1 {
		t.Errorf("ReadErrors = %d, want 1", got)
	}
	if got := srv.Stats().OversizeDrop.Load(); got != 0 {
		t.Errorf("OversizeDrop = %d, want 0; a reset is not a device deviation", got)
	}
}

func TestWriteLoopDrainsOutboundQueue(t *testing.T) {
	t.Parallel()

	h := newHandlerStub()
	srv := loopServer(t, h)
	sess := loopSession(t)

	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.writeLoop(t.Context(), server, sess, discardLogger())
	}()

	for _, payload := range []string{"one", "two"} {
		if err := sess.Send(session.Outbound{Payload: []byte(payload), Description: payload}); err != nil {
			t.Fatalf("Send %q: %v", payload, err)
		}
	}

	buf := make([]byte, 6)
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("read what the write loop sent: %v", err)
	}
	if got := string(buf); got != "onetwo" {
		t.Errorf("wrote %q, want %q; frames must go out in queue order", got, "onetwo")
	}

	// Closing the session is what stops the writer, and waiting for it is what
	// makes the counters below safe to read.
	sess.Close()
	recv(t, done, "writeLoop to return")

	if got := srv.Stats().FramesOut.Load(); got != 2 {
		t.Errorf("FramesOut = %d, want 2", got)
	}
	if got := srv.Stats().BytesOut.Load(); got != 6 {
		t.Errorf("BytesOut = %d, want 6", got)
	}
	if got := srv.Stats().WriteErrors.Load(); got != 0 {
		t.Errorf("WriteErrors = %d, want 0", got)
	}
	// LastTX is what tells the console when the gateway last reached a device.
	if sess.LastTX().Equal(time.Unix(0, 0)) {
		t.Error("LastTX was not recorded after a successful write")
	}
}

// TestWriteLoopClosesSessionOnWriteError matters because a failed write is the
// only way to discover a half-open socket. The session must be closed so the
// read loop unwinds and the device can reconnect, rather than the writer
// quietly giving up and leaving a session bound to a dead socket.
func TestWriteLoopClosesSessionOnWriteError(t *testing.T) {
	t.Parallel()

	writeErr := errors.New("broken pipe")
	h := newHandlerStub()
	srv := loopServer(t, h)
	sess := loopSession(t)

	conn := &stubConn{
		remote:  &net.TCPAddr{},
		writeFn: func([]byte) (int, error) { return 0, writeErr },
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.writeLoop(t.Context(), conn, sess, discardLogger())
	}()

	if err := sess.Send(session.Outbound{Payload: []byte("cmd"), Description: "a command"}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	recv(t, done, "writeLoop to return")

	select {
	case <-sess.Done():
	default:
		t.Error("the session is still open after a write failure; its socket is dead")
	}
	if got := srv.Stats().WriteErrors.Load(); got != 1 {
		t.Errorf("WriteErrors = %d, want 1", got)
	}
	if got := srv.Stats().FramesOut.Load(); got != 0 {
		t.Errorf("FramesOut = %d, want 0; a failed write is not a frame delivered", got)
	}
}

func TestWriteLoopReportsDeadlineFailure(t *testing.T) {
	t.Parallel()

	h := newHandlerStub()
	srv := loopServer(t, h)
	sess := loopSession(t)

	conn := &stubConn{
		remote:           &net.TCPAddr{},
		writeDeadlineErr: errors.New("socket is gone"),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.writeLoop(t.Context(), conn, sess, discardLogger())
	}()

	if err := sess.Send(session.Outbound{Payload: []byte("cmd")}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	recv(t, done, "writeLoop to return")

	if got := srv.Stats().WriteErrors.Load(); got != 1 {
		t.Errorf("WriteErrors = %d, want 1", got)
	}
	if got := srv.Stats().FramesOut.Load(); got != 0 {
		t.Errorf("FramesOut = %d, want 0", got)
	}
}

func TestWriteLoopExits(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// stop ends the loop the way one of its two owners would.
		stop func(context.CancelFunc, *session.Session)
	}{
		{"context cancelled", func(cancel context.CancelFunc, _ *session.Session) { cancel() }},
		{"session closed", func(_ context.CancelFunc, s *session.Session) { s.Close() }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newHandlerStub()
			srv := loopServer(t, h)
			sess := loopSession(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			conn := &stubConn{remote: &net.TCPAddr{}}
			done := make(chan struct{})
			go func() {
				defer close(done)
				srv.writeLoop(ctx, conn, sess, discardLogger())
			}()

			tc.stop(cancel, sess)
			recv(t, done, "writeLoop to return")
		})
	}
}

// TestRemoteAddrPort exists because the peer address is retained as evidence
// that devices only ever reach the platform over the private APN, and because
// the accept path must not panic on an address shape it did not expect.
func TestRemoteAddrPort(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		addr net.Addr
		want netip.AddrPort
	}{
		{
			name: "ipv4",
			addr: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 7), Port: 6001},
			// The address must be unmapped: an APN allowlist keyed on
			// "::ffff:10.0.0.7" would match nothing.
			want: netip.MustParseAddrPort("10.0.0.7:6001"),
		},
		{
			name: "ipv6",
			addr: &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 6002},
			want: netip.MustParseAddrPort("[2001:db8::1]:6002"),
		},
		{
			name: "tcp address with no ip",
			addr: &net.TCPAddr{Port: 6003},
			want: netip.AddrPort{},
		},
		{
			name: "typed nil tcp address",
			addr: (*net.TCPAddr)(nil),
			want: netip.AddrPort{},
		},
		{
			name: "not a tcp address",
			addr: &net.UnixAddr{Name: "/tmp/gateway.sock", Net: "unix"},
			want: netip.AddrPort{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := remoteAddrPort(&stubConn{remote: tc.addr}); got != tc.want {
				t.Errorf("remoteAddrPort(%v) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}
}
