// Package ingest is the JT/T 1078 media listener: the TCP port devices dial
// out to, and the framing, layout resolution and reassembly that turns what
// arrives there into whole access units.
//
// # The dial-out inversion
//
// Nothing here ever dials a camera. A device on a mobile network sits behind
// carrier-grade NAT and has no address anything outside the carrier can reach.
// Live video therefore starts backwards: the JT/T 808 gateway sends a 0x9101
// real-time request down the control link the device already holds open, that
// request names this server's address and port, and the DEVICE opens a fresh
// TCP connection to it.
//
// So every connection this package accepts is anonymous. It carries no request
// identifier, no token, and no session. Its only identity is what the first
// media packet header happens to contain, and working out which request caused
// it is the job of the registry package. A connection that matches no request
// is accepted as an orphan and recorded rather than refused: some firmware
// dials the media port on boot, and a connection reset would hide that
// behaviour behind a counter instead of showing it to an engineer.
//
// # The BCD width ambiguity
//
// JT/T 1078-2016 was written against JT/T 808-2013, whose terminal identifier
// is BCD[6]. This fleet's devices speak JT/T 808-2019, whose identifier is
// BCD[10], because a fifteen digit IMEI does not fit in twelve digits. Pairing
// a 2016 media specification with a 2019 control specification leaves the
// media header's identifier width genuinely undefined, and vendors resolve it
// both ways.
//
// Nothing in a packet says which was chosen, and choosing wrong shifts every
// field after the identifier by four bytes: the body length is read from the
// wrong offset and the parser desynchronises on the very first packet, then
// produces plausible looking garbage rather than an error. This package
// therefore never assumes. If the device profile pins a width, that width is
// used. Otherwise the first bytes of the connection are sampled and handed to
// [packet.Probe], which scores both candidates and reports how firmly it
// separated them, and the result is latched for the rest of the connection:
// re-probing mid-stream would let one corrupt region silently change how every
// subsequent packet is read. The resolved width and its confidence are
// reported on the stream, in the connection listing and in the log, because
// the outcome of measuring one device is configuration that belongs in that
// model's profile.
//
// # Rules that hold throughout
//
//   - Reads are bounded. A device that never sends valid magic cannot grow a
//     buffer, and one that sends nothing but junk is disconnected after a
//     bounded number of discarded bytes.
//   - Malformed input is data, not an error. A bad packet is counted, the
//     stream is resynchronised by hunting for the next magic, and the
//     connection continues.
//   - One connection's failure never touches another. Each connection owns its
//     buffers, its reassembler and its goroutine, and a panic is contained to
//     it: a panic in a media path must cost that one stream, never the node.
package ingest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/dashcams/platform/jt-media/internal/registry"
	"github.com/dashcams/platform/jt-protocol/jt1078/packet"
	"github.com/dashcams/platform/jt-protocol/jt1078/reasm"
	"github.com/dashcams/platform/jt-protocol/profile"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// Defaults for [Config].
const (
	// DefaultAddr is the port named in a 0x9101 request by default. It must
	// match the port the gateway advertises, which is why it is configuration
	// rather than a constant anywhere else.
	DefaultAddr = ":1078"
	// DefaultMaxConnections caps concurrent media connections. Media is
	// expensive per connection, unlike the control plane, so this is small.
	DefaultMaxConnections = 512
	// DefaultReadChunk is the size of one socket read.
	DefaultReadChunk = 4096
	// DefaultMaxBufferBytes bounds the unparsed bytes held for a connection.
	// It must exceed the largest possible packet with room for a probe sample;
	// beyond that, holding more only delays discovering that the stream is
	// unparsable.
	DefaultMaxBufferBytes = 16384
	// DefaultIdleTimeout closes a connection that has gone silent. Live video
	// is continuous, so silence for this long means the device is gone.
	DefaultIdleTimeout = 30 * time.Second
	// DefaultOrphanGrace is how long a connection that matched no request is
	// kept. It is generous on purpose: the point of keeping an orphan is to
	// see what it does.
	DefaultOrphanGrace = 60 * time.Second
	// NeverReapOrphans is the [Config.OrphanGrace] value that switches orphan
	// reaping off. Any negative duration does; this is the one to write.
	NeverReapOrphans = -1 * time.Nanosecond
	// DefaultProbeBytes is how much of a connection is sampled before the
	// terminal identifier width must be decided. Four packets is normally far
	// more than the probe needs; it settles on two.
	DefaultProbeBytes = 4096
	// DefaultMinProbeBytes is the least evidence worth probing at all. Below
	// one header the two candidates cannot possibly separate.
	DefaultMinProbeBytes = 64
	// DefaultMaxJunkBytes bounds the bytes discarded hunting for magic before
	// a connection is given up as unparsable.
	DefaultMaxJunkBytes = 65536

	// labelProbe is how an unpinned width is reported in logs and listings.
	labelProbe = "probe"

	// maxSeqGap bounds what a sequence discontinuity is allowed to count as
	// loss. A larger jump is a reordered or restarted sender, and counting it
	// would report thousands of phantom lost packets.
	maxSeqGap = 4096
)

// Sentinel errors. Every error this package returns wraps one of these.
var (
	// ErrServerClosed is returned by [Server.Serve] after [Server.Shutdown].
	ErrServerClosed = errors.New("ingest: server closed")

	// ErrBufferFull indicates a connection filled its buffer without ever
	// yielding a parsable packet. It is the bound that stops a device which
	// never sends valid magic from consuming memory.
	ErrBufferFull = errors.New("ingest: connection buffer full without a parsable packet")

	// ErrTooMuchJunk indicates too many bytes were discarded hunting for the
	// packet magic. The stream is not JT/T 1078, or it is so damaged that
	// nothing useful can be recovered.
	ErrTooMuchJunk = errors.New("ingest: too many bytes discarded without valid magic")

	// ErrLayoutUnresolved indicates the terminal identifier width could not be
	// resolved from the sample. The connection is closed rather than parsed
	// under a guess: a wrong width does not fail, it silently produces
	// corrupt video.
	ErrLayoutUnresolved = errors.New("ingest: terminal id width unresolved")

	// ErrOrphanGraceExpired indicates a connection that never matched a 0x9101
	// request outlived its grace period.
	ErrOrphanGraceExpired = errors.New("ingest: orphan connection exceeded its grace period")
)

// Config configures a [Server]. Every zero field takes its default.
type Config struct {
	// Addr is the listen address, host:port.
	Addr string
	// MaxConnections caps concurrent connections. Zero means the default;
	// there is no unlimited setting, because media is expensive per stream.
	MaxConnections int
	// ReadChunk is the size of one socket read.
	ReadChunk int
	// MaxBufferBytes bounds unparsed bytes held per connection.
	MaxBufferBytes int
	// IdleTimeout closes a silent connection.
	IdleTimeout time.Duration
	// OrphanGrace is how long an unmatched connection is kept before it is
	// closed. It is checked when data arrives, so a silent orphan is closed by
	// IdleTimeout instead. Zero takes DefaultOrphanGrace; negative
	// ([NeverReapOrphans]) keeps orphans for as long as they keep sending.
	//
	// Switching it off is a legitimate deployment choice, not a way to disable a
	// safety check. A device dials whichever media node the load balancer picks,
	// while the 0x9101 that asked for the stream was answered by whichever node
	// held the device's command connection — so a stream can arrive, entirely
	// correctly, at a node that was never told to expect it. Reaping it discards
	// video that is demonstrably flowing in order to enforce a bookkeeping
	// expectation that was never guaranteed to be local, and lost footage is the
	// more expensive of the two failures. Nodes that do not share request state
	// should set it negative and rely on IdleTimeout, which closes a connection
	// that has actually stopped delivering.
	OrphanGrace time.Duration
	// ProbeBytes is the most a connection is sampled before its terminal
	// identifier width must be decided, and MinProbeBytes the least.
	ProbeBytes    int
	MinProbeBytes int
	// MaxJunkBytes bounds bytes discarded hunting for magic.
	MaxJunkBytes int

	// TerminalIDWidth pins the media header terminal identifier width. Set it
	// from the device profile's media section: [profile.MediaIDWidth6] or
	// [profile.MediaIDWidth10] skip probing entirely, while
	// [profile.MediaIDWidthProbe] or the zero value measure it per connection.
	TerminalIDWidth profile.MediaIDWidth

	// Profile resolves logical channel numbers to camera roles. It may be nil,
	// in which case streams carry an unspecified role and the mapping is
	// resolved further downstream.
	Profile *profile.Compiled

	// Reasm bounds per-connection fragment reassembly.
	Reasm reasm.Config

	// Clock supplies time. Leave it nil for the real one.
	Clock clock.Clock
}

func (c Config) withDefaults() Config {
	if c.Addr == "" {
		c.Addr = DefaultAddr
	}
	if c.MaxConnections <= 0 {
		c.MaxConnections = DefaultMaxConnections
	}
	if c.ReadChunk <= 0 {
		c.ReadChunk = DefaultReadChunk
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = DefaultIdleTimeout
	}
	// Only zero means "unset". A negative value is a deliberate "never reap",
	// which the old <= 0 test silently turned back into the sixty-second
	// default — leaving no way to switch reaping off at all.
	if c.OrphanGrace == 0 {
		c.OrphanGrace = DefaultOrphanGrace
	}
	if c.ProbeBytes <= 0 {
		c.ProbeBytes = DefaultProbeBytes
	}
	if c.MinProbeBytes <= 0 {
		c.MinProbeBytes = DefaultMinProbeBytes
	}
	if c.MaxJunkBytes <= 0 {
		c.MaxJunkBytes = DefaultMaxJunkBytes
	}
	if c.MaxBufferBytes <= 0 {
		c.MaxBufferBytes = DefaultMaxBufferBytes
	}
	// The buffer must be able to hold a probe sample and a whole packet at
	// once, or a connection could be closed for filling a buffer it was never
	// allowed to drain.
	if floor := c.ProbeBytes + maxWireLen; c.MaxBufferBytes < floor {
		c.MaxBufferBytes = floor
	}
	if c.MinProbeBytes > c.ProbeBytes {
		c.MinProbeBytes = c.ProbeBytes
	}
	if c.Clock == nil {
		c.Clock = clock.System{}
	}
	return c
}

// maxWireLen is the largest a single packet can be on the wire: the widest
// header, which is a video packet under the BCD[10] layout, plus the largest
// body the specification permits.
var maxWireLen = packet.Layout2019.HeaderLen(packet.DataTypeIFrame) + packet.MaxBodyLen

// Server accepts media connections and drives a [Sink].
type Server struct {
	cfg  Config
	reg  *registry.Registry
	sink Sink
	log  *slog.Logger

	counters counters

	mu       sync.Mutex
	listener net.Listener
	conns    map[*conn]struct{}
	closing  bool

	wg     sync.WaitGroup
	done   chan struct{}
	nextID uint64
}

// NewServer returns a server bound to nothing until [Server.Serve] is called.
//
// A nil registry gets a private one, and a nil sink becomes a [DiscardSink],
// so that the listener can be run alone to observe device behaviour before
// anything downstream exists. A nil logger uses the default.
func NewServer(cfg Config, reg *registry.Registry, sink Sink, log *slog.Logger) *Server {
	full := cfg.withDefaults()
	if reg == nil {
		reg = registry.New(registry.Config{Clock: full.Clock})
	}
	if sink == nil {
		sink = DiscardSink{}
	}
	if log == nil {
		log = slog.Default()
	}
	return &Server{
		cfg:   full,
		reg:   reg,
		sink:  sink,
		log:   log,
		conns: make(map[*conn]struct{}),
		done:  make(chan struct{}),
	}
}

// Registry returns the stream registry this server records into.
func (s *Server) Registry() *registry.Registry { return s.reg }

// Stats returns a snapshot of server-wide activity.
func (s *Server) Stats() Stats { return s.counters.snapshot() }

// Addr returns the bound address, or nil before [Server.Serve] binds.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// Connections returns a snapshot of every live connection, oldest first.
func (s *Server) Connections() []ConnStats {
	s.mu.Lock()
	live := make([]*conn, 0, len(s.conns))
	for c := range s.conns {
		live = append(live, c)
	}
	s.mu.Unlock()

	out := make([]ConnStats, 0, len(live))
	for _, c := range live {
		out = append(out, c.snapshot())
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.Before(out[j].StartedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Serve listens and accepts until ctx is cancelled or [Server.Shutdown] is
// called, returning [ErrServerClosed] on a clean stop.
func (s *Server) Serve(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.cfg.Addr)
	if err != nil {
		return fmt.Errorf("ingest: listen %q: %w", s.cfg.Addr, err)
	}

	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		_ = ln.Close()
		return ErrServerClosed
	}
	s.listener = ln
	s.mu.Unlock()

	s.log.InfoContext(ctx, "media listener started",
		slog.String("addr", ln.Addr().String()),
		slog.String("terminal_id_width", widthLabel(s.cfg.TerminalIDWidth)))

	for {
		nc, aerr := ln.Accept()
		if aerr != nil {
			if s.stopping(ctx) {
				return ErrServerClosed
			}
			// A transient accept failure — a file descriptor limit, usually —
			// must not kill the listener while live streams depend on it.
			var ne net.Error
			if errors.As(aerr, &ne) && ne.Timeout() {
				continue
			}
			s.log.ErrorContext(ctx, "media accept failed", slog.String("error", aerr.Error()))
			continue
		}
		s.accept(ctx, nc)
	}
}

// stopping reports whether the server is shutting down, which is what turns an
// accept failure from an error into a clean stop.
func (s *Server) stopping(ctx context.Context) bool {
	select {
	case <-s.done:
		return true
	case <-ctx.Done():
		return true
	default:
		return false
	}
}

// accept takes ownership of one inbound connection.
func (s *Server) accept(ctx context.Context, nc net.Conn) {
	if s.counters.active.Load() >= int64(s.cfg.MaxConnections) {
		s.counters.rejected.Add(1)
		s.log.WarnContext(ctx, "media connection refused at capacity",
			slog.Int("max_connections", s.cfg.MaxConnections))
		_ = nc.Close()
		return
	}

	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		_ = nc.Close()
		return
	}
	s.nextID++
	c := newConn(s, nc, s.nextID)
	s.conns[c] = struct{}{}
	s.mu.Unlock()

	s.counters.accepted.Add(1)
	s.counters.active.Add(1)
	s.wg.Add(1)
	go c.serve(ctx)
}

// release forgets a finished connection.
func (s *Server) release(c *conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
	s.counters.active.Add(-1)
	s.counters.closed.Add(1)
}

// Shutdown stops accepting and closes every live connection, returning when
// they have all finished or ctx is done.
//
// Closing the sockets is not a courtesy: a goroutine blocked in a socket read
// does not observe a cancelled context, and only closing the socket unblocks
// it. Without that, a graceful stop would wait out a full idle timeout for
// every silent device.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return nil
	}
	s.closing = true
	ln := s.listener
	live := make([]*conn, 0, len(s.conns))
	for c := range s.conns {
		live = append(live, c)
	}
	s.mu.Unlock()

	close(s.done)
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range live {
		c.close()
	}

	finished := make(chan struct{})
	go func() { s.wg.Wait(); close(finished) }()

	select {
	case <-finished:
		s.log.InfoContext(ctx, "media listener stopped")
		return nil
	case <-ctx.Done():
		return fmt.Errorf("ingest: shutdown: %w", ctx.Err())
	}
}

// widthLabel renders the configured width for a log line.
func widthLabel(w profile.MediaIDWidth) string {
	switch w {
	case profile.MediaIDWidth6:
		return "bcd6"
	case profile.MediaIDWidth10:
		return "bcd10"
	case profile.MediaIDWidthProbe:
		return labelProbe
	default:
		return labelProbe
	}
}
