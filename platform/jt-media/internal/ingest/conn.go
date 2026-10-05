package ingest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/dashcams/platform/jt-media/internal/registry"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt1078/packet"
	"github.com/dashcams/platform/jt-protocol/jt1078/reasm"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// Resolution records how one connection's terminal identifier width was
// decided. It is reported on the stream and in the connection listing so that
// a measured width can be promoted into the device profile by hand.
type Resolution struct {
	// Layout is the resolved header layout.
	Layout packet.Layout
	// Confidence is how firmly probing separated the two candidates. It is
	// [packet.ConfidenceHigh] for a pinned width, which is not a measurement
	// but a decision already made.
	Confidence packet.Confidence
	// Pinned reports that the width came from the device profile rather than
	// from probing.
	Pinned bool
	// SampleBytes is how much of the connection the probe examined.
	SampleBytes int
}

// conn owns one media connection for its lifetime.
//
// Everything except the counters and the identity block is touched only by the
// connection's own goroutine, which is what makes the framing loop simple. The
// counters are atomic and the identity block is mutex-guarded because an
// operator listing connections reads both from another goroutine entirely.
type conn struct {
	srv       *Server
	nc        net.Conn
	id        string
	remote    string
	startedAt time.Time
	log       *slog.Logger

	// buf holds bytes read but not yet parsed. Its length is bounded by
	// Config.MaxBufferBytes, which is what stops a device that never sends
	// valid magic from consuming memory.
	buf     []byte
	scratch []byte
	// junk counts bytes discarded since the last packet parsed, reset on every
	// success so that an occasional resync never accumulates towards the bound.
	junk int
	// eof records that the socket is finished, which forces the layout
	// decision to be made on whatever sample has arrived rather than waiting
	// for bytes that will never come.
	eof bool

	// layout is the latched header layout, read on the parse path by this
	// connection's goroutine alone. The full [Resolution] is mirrored into the
	// mutex-guarded block below for operator listings.
	layout  packet.Layout
	latched bool

	re      *reasm.Reassembler
	stream  *registry.StreamHandle
	haveSeq bool
	lastSeq uint16

	// closeOnce guards the socket close, which is reachable from the
	// connection itself and from Shutdown at the same time.
	closeOnce sync.Once

	mu         sync.Mutex
	res        Resolution
	buffered   int
	streamID   string
	terminalID string
	channel    uint8
	orphan     bool
	sinkOpen   bool

	counters counters
}

// newConn prepares a connection. It does not read anything.
func newConn(s *Server, nc net.Conn, seq uint64) *conn {
	now := s.cfg.Clock.Now()
	id := "c" + strconv.FormatUint(seq, 10)
	remote := "unknown"
	if a := nc.RemoteAddr(); a != nil {
		remote = a.String()
	}
	return &conn{
		srv:       s,
		nc:        nc,
		id:        id,
		remote:    remote,
		startedAt: now,
		log:       s.log.With(slog.String("conn_id", id), slog.String("remote", remote)),
		buf:       make([]byte, 0, s.cfg.ReadChunk),
		scratch:   make([]byte, s.cfg.ReadChunk),
		re:        reasm.New(s.cfg.Reasm),
	}
}

// close shuts the socket. It is safe to call from any goroutine and any number
// of times: closing is how both a normal teardown and [Server.Shutdown]
// unblock a read that is already in flight.
func (c *conn) close() {
	c.closeOnce.Do(func() { _ = c.nc.Close() })
}

// serve runs the connection to completion.
func (c *conn) serve(ctx context.Context) {
	defer c.srv.wg.Done()
	defer c.srv.release(c)

	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// A panic in the framing or reassembly path must cost this one stream and
	// nothing else. Every other device on this node keeps its video.
	defer func() {
		if r := recover(); r != nil {
			c.counters.panics.Add(1)
			c.srv.counters.panics.Add(1)
			c.log.ErrorContext(connCtx, "panic in media connection", slog.Any("panic", r))
			c.finish(connCtx, errors.New("ingest: panic in media connection"))
		}
	}()

	// Closing the socket is what unblocks an in-flight read when the context
	// is cancelled; a blocked read never notices cancellation on its own.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-connCtx.Done()
		c.close()
	}()

	reason := c.readLoop(connCtx)
	c.finish(connCtx, reason)
	cancel()
	wg.Wait()
}

// finish tears the connection down exactly once.
func (c *conn) finish(ctx context.Context, reason error) {
	c.mu.Lock()
	sinkOpen, streamID := c.sinkOpen, c.streamID
	c.sinkOpen = false
	c.mu.Unlock()

	c.close()
	if c.stream != nil {
		c.stream.Close()
	}
	if sinkOpen {
		c.srv.sink.CloseStream(ctx, streamID, reason)
	}
	c.log.InfoContext(ctx, "media connection closed",
		slog.String("stream_id", streamID),
		slog.Uint64("packets", c.counters.packets.Load()),
		slog.Uint64("units", c.counters.units.Load()),
		slog.Uint64("resyncs", c.counters.resyncs.Load()),
		slog.String("reason", reasonLabel(reason)))
}

// readLoop reads until the connection ends, returning why. A nil result means
// the device hung up cleanly.
func (c *conn) readLoop(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("ingest: connection context: %w", err)
		}

		now := c.srv.cfg.Clock.Now()
		if err := c.tick(ctx, now); err != nil {
			return err
		}
		if err := c.nc.SetReadDeadline(now.Add(c.srv.cfg.IdleTimeout)); err != nil {
			return fmt.Errorf("ingest: set read deadline: %w", err)
		}

		// Read only into the room the buffer bound leaves. No room at all means
		// the connection has filled its buffer without ever yielding a packet,
		// which is the memory-exhaustion case this bound exists for.
		room := c.srv.cfg.MaxBufferBytes - len(c.buf)
		if room <= 0 {
			return fmt.Errorf("ingest: %d bytes buffered, limit %d: %w",
				len(c.buf), c.srv.cfg.MaxBufferBytes, ErrBufferFull)
		}
		if room > len(c.scratch) {
			room = len(c.scratch)
		}

		n, rerr := c.nc.Read(c.scratch[:room])
		if n > 0 {
			c.buf = append(c.buf, c.scratch[:n]...)
			addBoth(&c.counters.bytesIn, &c.srv.counters.bytesIn, uint64(n))

			err := c.process(ctx, c.srv.cfg.Clock.Now())
			c.publishBuffered()
			if err != nil {
				return err
			}
		}
		if rerr != nil {
			// The socket is finished, but the bytes already buffered are still
			// worth resolving and draining: a short stream can carry a whole
			// frame and never send another byte.
			c.eof = true
			err := c.process(ctx, c.srv.cfg.Clock.Now())
			c.publishBuffered()
			if err != nil {
				return err
			}
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return fmt.Errorf("ingest: read: %w", rerr)
		}
	}
}

// publishBuffered exports how many bytes are held awaiting a whole packet, so
// an operator listing can see a connection that is accumulating without
// parsing.
func (c *conn) publishBuffered() {
	c.mu.Lock()
	c.buffered = len(c.buf)
	c.mu.Unlock()
}

// tick performs the per-read housekeeping: expiring stalled reassembly,
// retrying the claim for an orphan, and enforcing the orphan grace period.
func (c *conn) tick(ctx context.Context, now time.Time) error {
	if c.stream == nil {
		return nil
	}
	c.noteDrops(c.re.Expire(now))

	c.mu.Lock()
	orphan, terminalID, channel, streamID := c.orphan, c.terminalID, c.channel, c.streamID
	c.mu.Unlock()
	if !orphan {
		return nil
	}

	// A 0x9101 can still arrive after the device has already dialled in: on a
	// fast link the connection genuinely beats the gateway's own bookkeeping.
	// Retrying the claim is what stops that timing accident from being
	// reported as a rogue device.
	if p, err := c.srv.reg.Claim(terminalID, channel); err == nil {
		c.stream.Adopt(p)
		c.mu.Lock()
		c.orphan = false
		c.mu.Unlock()
		addBoth(&c.counters.adopted, &c.srv.counters.adopted, 1)
		c.log.InfoContext(ctx, "orphan media stream adopted by late request",
			slog.String("stream_id", streamID),
			slog.String("request_id", p.ID()))
		return nil
	}

	// A negative grace means orphans are never reaped; see [Config.OrphanGrace].
	if grace := c.srv.cfg.OrphanGrace; grace > 0 && now.Sub(c.startedAt) > grace {
		return fmt.Errorf("ingest: stream %s from %s after %s: %w",
			streamID, terminalID, now.Sub(c.startedAt), ErrOrphanGraceExpired)
	}
	return nil
}

// process drains the buffer: resolve the layout if it is not yet latched, then
// parse as many whole packets as the buffer holds, resynchronising past
// anything that will not parse.
func (c *conn) process(ctx context.Context, now time.Time) error {
	for {
		if !c.latched {
			ok, err := c.resolveLayout(ctx, now)
			if err != nil {
				return err
			}
			if !ok {
				return nil // more bytes needed, or none left to work with
			}
		}

		p, n, err := packet.Parse(c.buf, c.layout)
		if err != nil {
			// A genuinely short buffer is the ordinary "read more" case. The
			// same error on a buffer already larger than any legal packet is
			// not short at all: it is a length field read from the wrong
			// offset, so the stream is resynchronised instead.
			if errors.Is(err, packet.ErrShortPacket) && len(c.buf) < maxWireLen {
				return nil
			}
			addBoth(&c.counters.parseErrors, &c.srv.counters.parseErrors, 1)
			if rerr := c.resync(ctx, err); rerr != nil {
				return rerr
			}
			continue
		}

		if err := c.onPacket(ctx, p, now); err != nil {
			return err
		}
		c.consume(n)
	}
}

// consume drops n parsed bytes from the front of the buffer, compacting rather
// than resliding so the buffer's capacity stays bounded.
func (c *conn) consume(n int) {
	c.buf = append(c.buf[:0], c.buf[n:]...)
	c.junk = 0
}

// discard throws away the first n bytes of the buffer and counts them against
// the junk bound.
func (c *conn) discard(n int) {
	if n <= 0 {
		return
	}
	if n > len(c.buf) {
		n = len(c.buf)
	}
	c.buf = append(c.buf[:0], c.buf[n:]...)
	c.junk += n
	addBoth(&c.counters.discarded, &c.srv.counters.discarded, uint64(n))
}

// align positions the buffer on the next magic, reporting whether it found
// one. Bytes before it are discarded: they are either a device's preamble or
// the tail of a packet that could not be parsed.
func (c *conn) align() bool {
	if len(c.buf) >= packet.MagicLen && bytes.Equal(c.buf[:packet.MagicLen], packet.Magic[:]) {
		return true
	}
	if idx := bytes.Index(c.buf, packet.Magic[:]); idx >= 0 {
		c.discard(idx)
		return true
	}
	// Keep the last three bytes: they may be the start of a magic split across
	// two reads.
	keep := packet.MagicLen - 1
	if len(c.buf) > keep {
		c.discard(len(c.buf) - keep)
	}
	return false
}

// resync recovers from a packet that would not parse by hunting for the next
// magic. It is the only recovery this framing has, and it works because every
// packet begins with the same four bytes.
func (c *conn) resync(ctx context.Context, cause error) error {
	addBoth(&c.counters.resyncs, &c.srv.counters.resyncs, 1)
	c.log.WarnContext(ctx, "media stream resynchronising",
		slog.String("error", cause.Error()),
		slog.Int("buffered", len(c.buf)))

	// Skip at least one byte, or the same magic would match again forever.
	c.discard(1)
	c.align()
	return c.checkJunk()
}

// checkJunk enforces the bound on bytes discarded without a packet.
func (c *conn) checkJunk() error {
	if c.junk > c.srv.cfg.MaxJunkBytes {
		return fmt.Errorf("ingest: discarded %d bytes: %w", c.junk, ErrTooMuchJunk)
	}
	return nil
}

// resolveLayout decides the terminal identifier width for this connection and
// latches it, reporting whether framing may proceed.
//
// Latching matters as much as resolving. Re-probing mid-connection would let a
// corrupt region change how every subsequent packet is read, turning one lost
// burst into a stream that silently switches interpretation; the width is a
// property of the firmware, and firmware does not change mid-socket.
func (c *conn) resolveLayout(ctx context.Context, now time.Time) (bool, error) {
	if !c.align() {
		return false, c.checkJunk()
	}

	switch c.srv.cfg.TerminalIDWidth {
	case profile.MediaIDWidth6:
		c.latch(ctx, Resolution{Layout: packet.Layout2013, Confidence: packet.ConfidenceHigh, Pinned: true})
		return true, nil
	case profile.MediaIDWidth10:
		c.latch(ctx, Resolution{Layout: packet.Layout2019, Confidence: packet.ConfidenceHigh, Pinned: true})
		return true, nil
	case profile.MediaIDWidthProbe:
		return c.probeLayout(ctx, now)
	default:
		// An unset width is the same question as "probe": nothing has been
		// measured for this model yet.
		return c.probeLayout(ctx, now)
	}
}

// probeLayout measures the width from the sample accumulated so far.
func (c *conn) probeLayout(ctx context.Context, now time.Time) (bool, error) {
	sample := c.buf
	if len(sample) > c.srv.cfg.ProbeBytes {
		sample = sample[:c.srv.cfg.ProbeBytes]
	}
	decisive := len(sample) >= c.srv.cfg.ProbeBytes || c.eof
	if len(sample) < c.srv.cfg.MinProbeBytes && !decisive {
		return false, nil
	}

	layout, confidence := packet.Probe(sample, now)
	switch confidence {
	case packet.ConfidenceHigh:
		c.latch(ctx, Resolution{Layout: layout, Confidence: confidence, SampleBytes: len(sample)})
		return true, nil

	case packet.ConfidenceLow:
		if !decisive {
			return false, nil // more evidence may yet separate the candidates
		}
		c.latch(ctx, Resolution{Layout: layout, Confidence: confidence, SampleBytes: len(sample)})
		return true, nil

	case packet.ConfidenceAmbiguous:
		if !decisive {
			return false, nil
		}
		addBoth(&c.counters.layoutUnresolved, &c.srv.counters.layoutUnresolved, 1)
		_, perr := packet.ResolveLayout(sample, now)
		c.log.ErrorContext(ctx, "terminal id width unresolved",
			slog.Int("sample_bytes", len(sample)))
		return false, fmt.Errorf("ingest: %w: %w", ErrLayoutUnresolved, perr)

	default:
		addBoth(&c.counters.layoutUnresolved, &c.srv.counters.layoutUnresolved, 1)
		return false, fmt.Errorf("ingest: confidence %s: %w", confidence, ErrLayoutUnresolved)
	}
}

// latch commits the layout for the rest of the connection and records how it
// was arrived at, which is the signal an operator uses to promote a measured
// width into the device profile.
func (c *conn) latch(ctx context.Context, r Resolution) {
	c.layout = r.Layout
	c.latched = true
	c.mu.Lock()
	c.res = r
	c.mu.Unlock()

	switch {
	case r.Pinned:
		addBoth(&c.counters.layoutPinned, &c.srv.counters.layoutPinned, 1)
	case r.Confidence == packet.ConfidenceHigh:
		addBoth(&c.counters.layoutHigh, &c.srv.counters.layoutHigh, 1)
	default:
		addBoth(&c.counters.layoutLow, &c.srv.counters.layoutLow, 1)
	}

	if r.Pinned {
		c.log.DebugContext(ctx, "terminal id width taken from profile",
			slog.String("layout", r.Layout.String()))
		return
	}
	if r.Confidence == packet.ConfidenceHigh {
		c.log.InfoContext(ctx, "terminal id width probed",
			slog.String("layout", r.Layout.String()),
			slog.String("confidence", r.Confidence.String()),
			slog.Int("sample_bytes", r.SampleBytes))
		return
	}
	// A low-confidence latch is a provisional guess. Saying so loudly is the
	// whole point: it tells an engineer to take a capture from this model and
	// pin the width in its profile.
	c.log.WarnContext(ctx, "terminal id width probed with weak evidence",
		slog.String("layout", r.Layout.String()),
		slog.String("confidence", r.Confidence.String()),
		slog.Int("sample_bytes", r.SampleBytes))
}

// onPacket handles one parsed packet.
func (c *conn) onPacket(ctx context.Context, p packet.Packet, now time.Time) error {
	addBoth(&c.counters.packets, &c.srv.counters.packets, 1)

	if c.stream == nil {
		if err := c.identify(ctx, p, now); err != nil {
			return err
		}
	} else {
		c.mu.Lock()
		mismatch := p.LogicalChannel != c.channel
		c.mu.Unlock()
		if mismatch {
			// JT/T 1078 gives each channel its own connection. A vendor that
			// multiplexes several down one socket is a finding, not a fault:
			// the units still carry their own channel, so they stay correct.
			addBoth(&c.counters.channelSkew, &c.srv.counters.channelSkew, 1)
		}
	}

	c.noteSequence(p.Sequence)
	c.stream.NotePacket(len(p.Body), now)
	c.stream.NoteCodec(p.PayloadType.String())

	unit, drops, err := c.re.Push(p, now)
	c.noteDrops(drops)
	if err != nil {
		// The reassembler refuses a packet only on its own bounds — too many
		// channels, too large a unit — which is a device exceeding a limit
		// rather than a reason to drop the connection.
		addBoth(&c.counters.reasmErrors, &c.srv.counters.reasmErrors, 1)
		c.log.WarnContext(ctx, "reassembly refused a packet", slog.String("error", err.Error()))
	}
	if unit == nil {
		return nil
	}

	addBoth(&c.counters.units, &c.srv.counters.units, 1)
	addBoth(&c.counters.unitBytes, &c.srv.counters.unitBytes, uint64(len(unit.Data)))
	c.stream.NoteUnit(len(unit.Data), now)

	c.mu.Lock()
	streamID := c.streamID
	c.mu.Unlock()
	if err := c.srv.sink.PushUnit(ctx, streamID, *unit); err != nil {
		return fmt.Errorf("ingest: sink rejected unit on stream %s: %w", streamID, err)
	}
	return nil
}

// noteSequence estimates packet loss from the sequence field.
func (c *conn) noteSequence(seq uint16) {
	if c.haveSeq {
		// Unsigned arithmetic wraps, which is exactly right for a counter that
		// wraps on the wire. A jump larger than maxSeqGap is a reordered or
		// restarted sender rather than loss, and counting it would invent
		// thousands of phantom missing packets.
		if gap := uint32(seq - c.lastSeq - 1); gap > 0 && gap <= maxSeqGap {
			addBoth(&c.counters.lost, &c.srv.counters.lost, uint64(gap))
			c.stream.NoteLost(uint64(gap))
		}
	}
	c.lastSeq = seq
	c.haveSeq = true
}

// noteDrops records abandoned reassembly units, attributed by reason.
func (c *conn) noteDrops(drops []reasm.Drop) {
	if len(drops) == 0 {
		return
	}
	addBoth(&c.counters.drops, &c.srv.counters.drops, uint64(len(drops)))
	for _, d := range drops {
		if int(d.Reason) < dropReasonCount {
			c.counters.dropsByReason[d.Reason].Add(1)
			c.srv.counters.dropsByReason[d.Reason].Add(1)
		}
	}
	if c.stream != nil {
		c.stream.NoteDrops(len(drops))
	}
}

// identify works out which 0x9101 request caused this connection, opens the
// stream and announces it to the sink.
//
// This is the first moment the connection has any identity at all: everything
// known here comes from the first packet header, under a layout that itself
// had to be resolved before the header could be read.
func (c *conn) identify(ctx context.Context, p packet.Packet, now time.Time) error {
	pending, cerr := c.srv.reg.Claim(p.TerminalID, p.LogicalChannel)
	orphan := pending == nil
	if orphan {
		if !errors.Is(cerr, registry.ErrNoPendingRequest) {
			return fmt.Errorf("ingest: claim %s channel %d: %w", p.TerminalID, p.LogicalChannel, cerr)
		}
		addBoth(&c.counters.orphans, &c.srv.counters.orphans, 1)
		// Recorded, not refused. Firmware that dials the media port on boot is
		// a real behaviour, and a connection reset would hide it.
		c.log.WarnContext(ctx, "media connection matched no request, accepted as orphan",
			slog.String("terminal_id", p.TerminalID),
			slog.Int("channel", int(p.LogicalChannel)),
			slog.String("grace", graceLabel(c.srv.cfg.OrphanGrace)))
	}

	c.mu.Lock()
	res := c.res
	c.mu.Unlock()

	role := canonical.ChannelRoleUnspecified
	if c.srv.cfg.Profile != nil {
		role = c.srv.cfg.Profile.RoleForChannel(p.LogicalChannel)
	}

	h, err := c.srv.reg.Open(registry.Opening{
		TerminalID: p.TerminalID,
		Channel:    p.LogicalChannel,
		Role:       role,
		RemoteAddr: c.remote,
		StartedAt:  c.startedAt,
		Pending:    pending,
		Layout:     res.Layout.String(),
		Confidence: confidenceLabel(res),
	})
	if err != nil {
		return fmt.Errorf("ingest: open stream for %s: %w", p.TerminalID, err)
	}
	c.stream = h

	snap := h.Snapshot()
	c.mu.Lock()
	c.streamID = h.ID()
	c.terminalID = p.TerminalID
	c.channel = p.LogicalChannel
	c.orphan = orphan
	c.mu.Unlock()

	info := StreamInfo{
		StreamID:    h.ID(),
		DeviceID:    snap.DeviceID,
		TerminalID:  p.TerminalID,
		Channel:     p.LogicalChannel,
		Role:        role,
		Stream:      snap.Stream,
		PayloadType: p.PayloadType,
		Orphan:      orphan,
		RemoteAddr:  c.remote,
		Layout:      res.Layout,
		Confidence:  res.Confidence,
		Pinned:      res.Pinned,
		StartedAt:   c.startedAt,
	}
	if err := c.srv.sink.OpenStream(ctx, info); err != nil {
		return fmt.Errorf("ingest: sink rejected stream %s: %w", h.ID(), err)
	}
	c.mu.Lock()
	c.sinkOpen = true
	c.mu.Unlock()

	c.log.InfoContext(ctx, "media stream started",
		slog.String("stream_id", h.ID()),
		slog.String("device_id", snap.DeviceID),
		slog.String("terminal_id", p.TerminalID),
		slog.Int("channel", int(p.LogicalChannel)),
		slog.String("role", role.String()),
		slog.String("codec", p.PayloadType.String()),
		slog.Bool("orphan", orphan),
		slog.String("layout", res.Layout.String()),
		slog.String("confidence", confidenceLabel(res)),
		slog.Time("started_at", now))
	return nil
}

// confidenceLabel renders how the layout was decided, distinguishing a width
// taken from the profile from one that was measured.
func confidenceLabel(r Resolution) string {
	if r.Pinned {
		return "pinned"
	}
	return r.Confidence.String()
}

// snapshot renders the connection for an operator listing.
func (c *conn) snapshot() ConnStats {
	c.mu.Lock()
	streamID, terminalID, channel, orphan := c.streamID, c.terminalID, c.channel, c.orphan
	res, buffered := c.res, c.buffered
	c.mu.Unlock()

	return ConnStats{
		ID:          c.id,
		RemoteAddr:  c.remote,
		StreamID:    streamID,
		TerminalID:  terminalID,
		Channel:     channel,
		Orphan:      orphan,
		Layout:      res.Layout.String(),
		Confidence:  confidenceLabel(res),
		Pinned:      res.Pinned,
		SampleBytes: res.SampleBytes,
		StartedAt:   c.startedAt,
		Buffered:    buffered,
		BytesIn:     c.counters.bytesIn.Load(),
		Packets:     c.counters.packets.Load(),
		Units:       c.counters.units.Load(),
		UnitBytes:   c.counters.unitBytes.Load(),
		ParseErrors: c.counters.parseErrors.Load(),
		ReasmErrors: c.counters.reasmErrors.Load(),
		Resyncs:     c.counters.resyncs.Load(),
		Discarded:   c.counters.discarded.Load(),
		Lost:        c.counters.lost.Load(),
		Drops:       c.counters.drops.Load(),
		ChannelSkew: c.counters.channelSkew.Load(),
	}
}

// reasonLabel renders a connection's end for a log line.
func reasonLabel(err error) string {
	if err == nil {
		return "eof"
	}
	return err.Error()
}

// graceLabel renders an orphan grace period for a log line, so that a
// deployment which has switched reaping off says so plainly instead of printing
// a negative duration a reader has to interpret.
func graceLabel(d time.Duration) string {
	if d <= 0 {
		return "never"
	}
	return d.String()
}
