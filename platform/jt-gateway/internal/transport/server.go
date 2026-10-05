// Package transport is the JT/T 808 TCP listener.
//
// The workload it is built for is unusual and shapes everything here: tens of
// thousands of long-lived sockets, each carrying a few hundred bytes every ten
// to thirty seconds. That is almost no throughput and a great many file
// descriptors, so the design optimises for per-connection memory and for
// surviving connect and disconnect storms, not for bytes per second.
//
// Three rules hold throughout:
//
//   - Reads are bounded. A device that never sends a delimiter must not be able
//     to grow a buffer without limit; that is a memory-exhaustion vector
//     reachable by any device on the shared APN.
//   - A malformed frame is data, not an error. It is counted and reported, and
//     the connection continues. Dropping a device because it sent something
//     unexpected is how a vendor deviation turns into a silent outage.
//   - One connection's failure never touches another. Each connection owns its
//     goroutines and its buffers, and a panic is contained to it.
package transport

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// Defaults for [Config].
const (
	// DefaultMaxFrameLen bounds one frame. The protocol's body-length field is
	// ten bits, so a legitimate frame cannot approach this; the headroom is for
	// escaping and subpackage headers.
	DefaultMaxFrameLen = 4096
	// DefaultReadBuffer is the per-connection read buffer. At tens of thousands
	// of connections this number is multiplied by the fleet, so it is kept
	// close to the largest frame rather than generously sized.
	DefaultReadBuffer = 8192
	// DefaultIdleTimeout closes a session that has gone silent. It must exceed
	// the profile's heartbeat interval with room for cellular jitter, and sit
	// below the carrier's NAT idle timer.
	DefaultIdleTimeout = 180 * time.Second
	// DefaultWriteTimeout bounds a single write. A device whose window has
	// closed must not be able to block the writer indefinitely.
	DefaultWriteTimeout = 15 * time.Second
	// DefaultReapInterval is how often idle sessions are swept.
	DefaultReapInterval = 30 * time.Second
)

// ErrServerClosed is returned by [Server.Serve] after [Server.Shutdown].
var ErrServerClosed = errors.New("transport: server closed")

// Handler processes frames from one device connection.
//
// Implementations must not retain the frame slice: it aliases the connection's
// read buffer and is reused on the next read. Copy anything that outlives the
// call.
type Handler interface {
	// OnConnect is called once, before any frame.
	OnConnect(ctx context.Context, s *session.Session)

	// OnFrame is called for each complete frame, already stripped of its
	// delimiters but still escaped.
	//
	// Returning an error closes the connection, so it must be reserved for
	// conditions that genuinely make the session unusable. Malformed device
	// input is not one: handle it, count it, and return nil.
	OnFrame(ctx context.Context, s *session.Session, raw []byte) error

	// OnDisconnect is called once, after the connection ends.
	OnDisconnect(ctx context.Context, s *session.Session, reason error)
}

// Config configures a [Server]. Zero fields take their defaults.
type Config struct {
	Addr          string
	MaxFrameLen   int
	ReadBuffer    int
	IdleTimeout   time.Duration
	WriteTimeout  time.Duration
	ReapInterval  time.Duration
	SessionConfig session.Config
	// MaxConnections caps concurrent connections. Zero means unlimited, which
	// is appropriate only behind a private APN where the client population is
	// known.
	MaxConnections int
	// Clock supplies time. Leave it nil for the real one; tests inject a fake
	// so that idle reaping and read deadlines are exercised deterministically
	// rather than by waiting.
	Clock clock.Clock
}

func (c Config) withDefaults() Config {
	if c.MaxFrameLen <= 0 {
		c.MaxFrameLen = DefaultMaxFrameLen
	}
	if c.ReadBuffer <= 0 {
		c.ReadBuffer = DefaultReadBuffer
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = DefaultIdleTimeout
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = DefaultWriteTimeout
	}
	if c.ReapInterval <= 0 {
		c.ReapInterval = DefaultReapInterval
	}
	if c.Clock == nil {
		c.Clock = clock.System{}
	}
	return c
}

// Stats is cumulative server activity.
type Stats struct {
	Accepted     atomic.Int64
	Rejected     atomic.Int64
	Active       atomic.Int64
	FramesIn     atomic.Int64
	FramesOut    atomic.Int64
	BytesIn      atomic.Int64
	BytesOut     atomic.Int64
	ReadErrors   atomic.Int64
	WriteErrors  atomic.Int64
	OversizeDrop atomic.Int64
	Panics       atomic.Int64
}

// Server accepts device connections and drives a [Handler].
type Server struct {
	cfg      Config
	handler  Handler
	registry *session.Registry
	log      *slog.Logger

	stats Stats

	mu       sync.Mutex
	listener net.Listener
	closing  bool

	wg   sync.WaitGroup
	done chan struct{}
	// nextID numbers sessions within this process run.
	nextID atomic.Uint64
}

// NewServer returns a server bound to nothing until [Server.Serve] is called.
func NewServer(cfg Config, h Handler, reg *session.Registry, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	return &Server{
		cfg:      cfg.withDefaults(),
		handler:  h,
		registry: reg,
		log:      log,
		done:     make(chan struct{}),
	}
}

// Stats returns live counters.
func (s *Server) Stats() *Stats { return &s.stats }

// Addr returns the bound address, or nil before [Server.Serve].
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// Serve listens and accepts until the context is cancelled or Shutdown is
// called. It returns [ErrServerClosed] on a clean stop.
func (s *Server) Serve(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.cfg.Addr)
	if err != nil {
		return fmt.Errorf("transport: listen %q: %w", s.cfg.Addr, err)
	}

	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		_ = ln.Close()
		return ErrServerClosed
	}
	s.listener = ln
	s.mu.Unlock()

	s.log.InfoContext(ctx, "gateway listening", slog.String("addr", ln.Addr().String()))

	// Cancelling the context has to close the listener, because closing it is
	// the only thing that unblocks an Accept already in flight — the same
	// reason serveConn closes the socket to unblock a read. lc.Listen scopes
	// ctx to the bind alone, so without this watcher a cancelled Serve stays
	// parked in Accept with the port still bound, and every device that
	// connects afterwards is accepted and then torn down instantly, because
	// its connCtx is born cancelled. That is an accept-and-drop loop a fleet
	// would retry against forever.
	//
	// Shutdown closes the same listener. A double Close is safe — net's
	// listeners report an error rather than panicking — so the error here is
	// deliberately discarded, and the goroutine joins the WaitGroup so a
	// Shutdown that follows cancellation still waits for it.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		select {
		case <-ctx.Done():
		case <-s.done:
		}
		_ = ln.Close()
	}()

	s.wg.Add(1)
	go s.reapLoop(ctx)

	for {
		conn, aerr := ln.Accept()
		if aerr != nil {
			select {
			case <-s.done:
				return ErrServerClosed
			case <-ctx.Done():
				return ErrServerClosed
			default:
			}
			// A transient accept failure — a file-descriptor limit, usually —
			// must not kill the listener while thousands of live sessions
			// depend on it.
			var ne net.Error
			if errors.As(aerr, &ne) && ne.Timeout() {
				continue
			}
			s.log.ErrorContext(ctx, "accept failed", slog.String("error", aerr.Error()))
			continue
		}

		if s.cfg.MaxConnections > 0 && s.stats.Active.Load() >= int64(s.cfg.MaxConnections) {
			s.stats.Rejected.Add(1)
			_ = conn.Close()
			continue
		}

		s.stats.Accepted.Add(1)
		s.stats.Active.Add(1)
		s.wg.Add(1)
		go s.serveConn(ctx, conn)
	}
}

// Shutdown stops accepting and closes every live session.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return nil
	}
	s.closing = true
	ln := s.listener
	s.mu.Unlock()

	close(s.done)
	if ln != nil {
		_ = ln.Close()
	}
	s.registry.Walk(func(sess *session.Session) bool {
		sess.Close()
		return true
	})

	finished := make(chan struct{})
	go func() { s.wg.Wait(); close(finished) }()

	select {
	case <-finished:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("transport: shutdown: %w", ctx.Err())
	}
}

// reapLoop closes sessions that have gone silent.
func (s *Server) reapLoop(ctx context.Context) {
	defer s.wg.Done()
	t := s.cfg.Clock.NewTicker(s.cfg.ReapInterval)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.done:
			return
		case now := <-t.C():
			if n := s.registry.ReapIdle(ctx, now, s.cfg.IdleTimeout); n > 0 {
				s.log.InfoContext(ctx, "reaped idle sessions", slog.Int("count", n))
			}
		}
	}
}

// serveConn owns one device connection for its lifetime.
func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	defer s.wg.Done()
	defer s.stats.Active.Add(-1)

	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	remote := remoteAddrPort(conn)
	id := fmt.Sprintf("s%d", s.nextID.Add(1))
	sess := session.New(id, remote, s.cfg.Clock.Now(), s.cfg.SessionConfig)

	log := s.log.With(
		slog.String("session_id", sess.ID),
		slog.String("remote", remote.String()),
	)

	// A panic in a decoder must cost one connection, not the node. Every other
	// device on this gateway keeps its session.
	defer func() {
		if r := recover(); r != nil {
			s.stats.Panics.Add(1)
			log.ErrorContext(connCtx, "panic in connection handler",
				slog.Any("panic", r))
		}
	}()

	var reason error
	defer func() {
		sess.Close()
		s.registry.Release(sess)
		_ = conn.Close()
		s.handler.OnDisconnect(connCtx, sess, reason)
		log.InfoContext(connCtx, "session closed",
			slog.String("device_id", string(sess.DeviceID())),
			slog.String("state", sess.State().String()),
			slog.String("reason", reasonString(reason)))
	}()

	s.handler.OnConnect(connCtx, sess)

	var wg sync.WaitGroup

	// Closing the socket is what unblocks a read that is already in flight.
	// Without this, a shutdown or an eviction would not be noticed until the
	// read deadline expired — up to a full idle timeout later — and a graceful
	// stop would appear to hang while thousands of sessions waited out their
	// deadlines.
	//
	// s.done is watched alongside the session because Shutdown can only close
	// the sessions the registry knows about, and a connection that has not
	// authenticated yet is not one of them. There are always some — devices
	// mid-handshake, devices with a stale credential, anything else that can
	// open a socket on the APN — and without this case a graceful stop waits
	// out the idle timeout on every one of them.
	wg.Add(1)
	go func() {
		defer wg.Done()
		select {
		case <-sess.Done():
		case <-connCtx.Done():
		case <-s.done:
		}
		_ = conn.Close()
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		s.writeLoop(connCtx, conn, sess, log)
	}()

	reason = s.readLoop(connCtx, conn, sess, log)
	cancel()
	wg.Wait()
}

// readLoop consumes frames until the connection ends.
func (s *Server) readLoop(ctx context.Context, conn net.Conn, sess *session.Session, log *slog.Logger) error {
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, s.cfg.ReadBuffer), s.cfg.MaxFrameLen+2)
	sc.Split(frame.SplitFrames(s.cfg.MaxFrameLen))

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-sess.Done():
			return nil
		default:
		}

		if err := conn.SetReadDeadline(s.cfg.Clock.Now().Add(s.cfg.IdleTimeout)); err != nil {
			return fmt.Errorf("transport: set read deadline: %w", err)
		}
		if !sc.Scan() {
			if err := sc.Err(); err != nil {
				// An oversize frame is a device deviation, not a platform
				// fault: count it and close this connection only.
				if errors.Is(err, frame.ErrFrameTooLarge) || errors.Is(err, bufio.ErrTooLong) {
					s.stats.OversizeDrop.Add(1)
					log.WarnContext(ctx, "frame exceeded limit",
						slog.Int("max_frame_len", s.cfg.MaxFrameLen))
					return err
				}
				s.stats.ReadErrors.Add(1)
				return fmt.Errorf("transport: read: %w", err)
			}
			return nil // clean EOF
		}

		raw := sc.Bytes()
		now := s.cfg.Clock.Now()
		sess.Touch(now)
		s.stats.FramesIn.Add(1)
		s.stats.BytesIn.Add(int64(len(raw)))

		if err := s.handler.OnFrame(ctx, sess, raw); err != nil {
			return fmt.Errorf("transport: handler: %w", err)
		}
	}
}

// writeLoop drains the session's outbound queue.
func (s *Server) writeLoop(ctx context.Context, conn net.Conn, sess *session.Session, log *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-sess.Done():
			return
		case o, ok := <-sess.Outbound():
			if !ok {
				return
			}
			if err := conn.SetWriteDeadline(s.cfg.Clock.Now().Add(s.cfg.WriteTimeout)); err != nil {
				s.stats.WriteErrors.Add(1)
				return
			}
			n, err := conn.Write(o.Payload)
			if err != nil {
				s.stats.WriteErrors.Add(1)
				log.WarnContext(ctx, "write failed",
					slog.String("description", o.Description),
					slog.String("error", err.Error()))
				sess.Close()
				return
			}
			sess.NoteTX(s.cfg.Clock.Now())
			s.stats.FramesOut.Add(1)
			s.stats.BytesOut.Add(int64(n))
		}
	}
}

// remoteAddrPort extracts the peer address, tolerating a nil or unusual one.
func remoteAddrPort(conn net.Conn) netip.AddrPort {
	ta, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || ta == nil {
		return netip.AddrPort{}
	}
	addr, ok := netip.AddrFromSlice(ta.IP)
	if !ok {
		return netip.AddrPort{}
	}
	//nolint:gosec // a TCP port is 0-65535 by definition; net gives it to us as an int
	return netip.AddrPortFrom(addr.Unmap(), uint16(ta.Port))
}

func reasonString(err error) string {
	if err == nil {
		return "eof"
	}
	return err.Error()
}
