package ingest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-media/internal/registry"
	"github.com/dashcams/platform/jt-protocol/jt1078/packet"
	"github.com/dashcams/platform/jt-protocol/jt1078/reasm"
	"github.com/dashcams/platform/jt-protocol/profile"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

const (
	shortID = "013800138000"         // twelve digits, fits BCD[6]
	longID  = "86123456789012345678" // twenty digits, needs BCD[10]
)

func testLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

// videoPacket builds one video packet.
func videoPacket(id string, ch uint8, seq uint16, frag packet.Fragment, body []byte) packet.Packet {
	return packet.Packet{
		Version:        0x81,
		Marker:         frag == packet.FragmentAtomic || frag == packet.FragmentLast,
		PayloadType:    packet.PayloadTypeH264,
		Sequence:       seq,
		TerminalID:     id,
		LogicalChannel: ch,
		DataType:       packet.DataTypeIFrame,
		Fragment:       frag,
		Timestamp:      uint64(time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC).UnixMilli()) + uint64(seq)*40,
		Body:           body,
	}
}

// fragmentedFrame builds one frame split across several packets. Every
// fragment carries the same timestamp, which is the key fragments are grouped
// by: a frame whose parts disagree about it can never be reassembled.
func fragmentedFrame(id string, ch uint8, startSeq uint16, parts ...[]byte) []packet.Packet {
	out := make([]packet.Packet, 0, len(parts))
	ts := uint64(time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC).UnixMilli())
	for i, body := range parts {
		frag := packet.FragmentMiddle
		switch i {
		case 0:
			frag = packet.FragmentFirst
		case len(parts) - 1:
			frag = packet.FragmentLast
		}
		p := videoPacket(id, ch, startSeq+uint16(i), frag, body)
		p.Timestamp = ts
		out = append(out, p)
	}
	return out
}

// encode appends packets under a layout, failing the test if any will not
// encode.
func encode(t *testing.T, l packet.Layout, ps ...packet.Packet) []byte {
	t.Helper()
	var out []byte
	for _, p := range ps {
		b, err := p.Append(out, l)
		if err != nil {
			t.Fatalf("Append: %v", err)
		}
		out = b
	}
	return out
}

// atomicStream builds n whole-frame packets with distinguishable bodies.
func atomicStream(t *testing.T, l packet.Layout, id string, ch uint8, n int) []byte {
	t.Helper()
	ps := make([]packet.Packet, 0, n)
	for i := range n {
		body := bytes.Repeat([]byte{byte('a' + i)}, 64)
		ps = append(ps, videoPacket(id, ch, uint16(i+1), packet.FragmentAtomic, body))
	}
	return encode(t, l, ps...)
}

// captureSink records everything the server produces.
type captureSink struct {
	mu       sync.Mutex
	opens    []StreamInfo
	units    []reasm.Unit
	closed   []string
	reasons  []error
	openErr  error
	pushErr  error
	unitSeen chan struct{}
}

func newCaptureSink() *captureSink {
	return &captureSink{unitSeen: make(chan struct{}, 256)}
}

func (s *captureSink) OpenStream(_ context.Context, info StreamInfo) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.openErr != nil {
		return s.openErr
	}
	s.opens = append(s.opens, info)
	return nil
}

func (s *captureSink) PushUnit(_ context.Context, _ string, u reasm.Unit) error {
	s.mu.Lock()
	if s.pushErr != nil {
		err := s.pushErr
		s.mu.Unlock()
		return err
	}
	s.units = append(s.units, u)
	s.mu.Unlock()
	select {
	case s.unitSeen <- struct{}{}:
	default:
	}
	return nil
}

func (s *captureSink) CloseStream(_ context.Context, streamID string, reason error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = append(s.closed, streamID)
	s.reasons = append(s.reasons, reason)
}

func (s *captureSink) snapshot() ([]StreamInfo, []reasm.Unit, []string, []error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]StreamInfo(nil), s.opens...),
		append([]reasm.Unit(nil), s.units...),
		append([]string(nil), s.closed...),
		append([]error(nil), s.reasons...)
}

func (s *captureSink) unitCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.units)
}

// harness is a running server on the loopback interface.
type harness struct {
	srv  *Server
	reg  *registry.Registry
	sink *captureSink
	fake *clock.Fake
	addr string
}

func start(t *testing.T, cfg Config) *harness {
	t.Helper()
	// The fake clock starts at the real time because the server sets socket
	// read deadlines from it, and a deadline in 2025 would fire immediately on
	// a real socket.
	fake := clock.NewFake(time.Now())
	cfg.Clock = fake
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:0"
	}
	reg := registry.New(registry.Config{Clock: fake})
	sink := newCaptureSink()
	srv := NewServer(cfg, reg, sink, testLogger())

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for srv.Addr() == nil {
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("server did not bind")
		}
		time.Sleep(time.Millisecond)
	}

	t.Cleanup(func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
		cancel()
		if err := <-served; !errors.Is(err, ErrServerClosed) {
			t.Errorf("Serve = %v, want ErrServerClosed", err)
		}
	})

	return &harness{srv: srv, reg: reg, sink: sink, fake: fake, addr: srv.Addr().String()}
}

func (h *harness) dial(t *testing.T) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", h.addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func write(t *testing.T, c net.Conn, b []byte) {
	t.Helper()
	if _, err := c.Write(b); err != nil {
		t.Fatalf("write: %v", err)
	}
}

// waitClosed waits for a connection to be accepted and then to end, which is
// stronger than waiting for zero active connections: that is also true before
// the connection has been accepted at all.
func waitClosed(t *testing.T, h *harness, n uint64) {
	t.Helper()
	waitFor(t, "the connection to be accepted", func() bool { return h.srv.Stats().Accepted >= n })
	waitFor(t, "the connection to close", func() bool { return h.srv.Stats().Closed >= n })
}

// waitFor polls cond until it holds or the test gives up.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// ---------------------------------------------------------------------------
// layout probing
// ---------------------------------------------------------------------------

// The whole point of probing: the same bytes mean different things under the
// two candidate widths, and only measuring tells them apart.
func TestProbeResolvesEitherTerminalIDWidth(t *testing.T) {
	cases := []struct {
		name   string
		layout packet.Layout
		id     string
	}{
		{"bcd6_2016", packet.Layout2013, shortID},
		{"bcd10_2019", packet.Layout2019, longID},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := start(t, Config{})
			if _, err := h.reg.Expect(registry.Request{DeviceID: tc.id, Channel: 1, Requester: "ops"}); err != nil {
				t.Fatalf("Expect: %v", err)
			}

			c := h.dial(t)
			write(t, c, atomicStream(t, tc.layout, tc.id, 1, 3))

			waitFor(t, "three units", func() bool { return h.sink.unitCount() >= 3 })

			opens, units, _, _ := h.sink.snapshot()
			if len(opens) != 1 {
				t.Fatalf("opens = %d, want 1", len(opens))
			}
			if opens[0].Layout != tc.layout {
				t.Fatalf("latched layout = %v, want %v", opens[0].Layout, tc.layout)
			}
			if opens[0].Confidence != packet.ConfidenceHigh {
				t.Fatalf("confidence = %v, want high", opens[0].Confidence)
			}
			if opens[0].Pinned {
				t.Fatalf("layout reported as pinned when it was probed")
			}
			if opens[0].TerminalID != tc.id || opens[0].DeviceID != tc.id {
				t.Fatalf("identity = %+v", opens[0])
			}
			if opens[0].Orphan {
				t.Fatalf("stream that matched a request reported as orphan")
			}
			if units[0].DataType != packet.DataTypeIFrame || len(units[0].Data) != 64 {
				t.Fatalf("unit = %+v", units[0])
			}

			st := h.srv.Stats()
			if st.LayoutHigh != 1 || st.LayoutPinned != 0 || st.LayoutUnresolved != 0 {
				t.Fatalf("layout stats = %+v", st)
			}

			streams := h.reg.Streams()
			if len(streams) != 1 || streams[0].Layout != tc.layout.String() || streams[0].Confidence != "high" {
				t.Fatalf("registry streams = %+v", streams)
			}
			if streams[0].Requester != "ops" || streams[0].Codec != "H.264" {
				t.Fatalf("attribution = %+v", streams[0])
			}
		})
	}
}

// A profile that pins the width must skip probing entirely: one packet is not
// enough evidence to probe with, but it is enough to parse with.
func TestPinnedWidthSkipsProbing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		width profile.MediaIDWidth
		l     packet.Layout
		id    string
	}{
		{"pinned6", profile.MediaIDWidth6, packet.Layout2013, shortID},
		{"pinned10", profile.MediaIDWidth10, packet.Layout2019, longID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := start(t, Config{TerminalIDWidth: tc.width})
			c := h.dial(t)
			write(t, c, atomicStream(t, tc.l, tc.id, 1, 1))

			waitFor(t, "one unit", func() bool { return h.sink.unitCount() >= 1 })
			opens, _, _, _ := h.sink.snapshot()
			if !opens[0].Pinned || opens[0].Layout != tc.l {
				t.Fatalf("open = %+v", opens[0])
			}
			if st := h.srv.Stats(); st.LayoutPinned != 1 || st.LayoutHigh != 0 {
				t.Fatalf("stats = %+v", st)
			}
			if streams := h.reg.Streams(); len(streams) != 1 || streams[0].Confidence != "pinned" {
				t.Fatalf("streams = %+v", streams)
			}
		})
	}
}

// Evidence that does not separate the two widths must close the connection.
// Guessing here does not fail loudly: it produces plausible looking garbage.
func TestAmbiguousLayoutIsReportedNotGuessed(t *testing.T) {
	h := start(t, Config{})
	c := h.dial(t)
	// A bare magic and nothing else: both candidates score identically.
	write(t, c, packet.Magic[:])
	_ = c.Close()

	waitFor(t, "the layout to be given up on", func() bool {
		return h.srv.Stats().LayoutUnresolved == 1
	})
	waitClosed(t, h, 1)

	if opens, _, _, _ := h.sink.snapshot(); len(opens) != 0 {
		t.Fatalf("a stream was opened without a resolved layout: %+v", opens)
	}
	if got := len(h.reg.Streams()); got != 0 {
		t.Fatalf("registry streams = %d, want 0", got)
	}
}

func TestProbeIsLatchedForTheWholeConnection(t *testing.T) {
	h := start(t, Config{})
	c := h.dial(t)

	// Three packets under BCD[6] resolve the width decisively.
	write(t, c, atomicStream(t, packet.Layout2013, shortID, 1, 3))
	waitFor(t, "the layout to latch", func() bool { return h.srv.Stats().LayoutHigh == 1 })

	// The same connection then sends BCD[10] packets, which the latched layout
	// cannot parse. The stream must resynchronise rather than silently switch
	// interpretation, and the width must still read as the one that was
	// latched.
	write(t, c, atomicStream(t, packet.Layout2019, longID, 1, 3))
	waitFor(t, "a resynchronisation", func() bool { return h.srv.Stats().Resyncs > 0 })

	conns := h.srv.Connections()
	if len(conns) != 1 || conns[0].Layout != packet.Layout2013.String() {
		t.Fatalf("connections = %+v", conns)
	}
	if h.srv.Stats().LayoutHigh != 1 {
		t.Fatalf("the layout was probed more than once")
	}
}

// ---------------------------------------------------------------------------
// framing and reassembly
// ---------------------------------------------------------------------------

func TestMultiFragmentFrameReassemblesOverTCP(t *testing.T) {
	h := start(t, Config{})
	if _, err := h.reg.Expect(registry.Request{DeviceID: shortID, Channel: 1}); err != nil {
		t.Fatalf("Expect: %v", err)
	}
	c := h.dial(t)

	first := bytes.Repeat([]byte{0x01}, 900)
	middle := bytes.Repeat([]byte{0x02}, 900)
	last := bytes.Repeat([]byte{0x03}, 300)

	// A leading whole frame gives the probe a chain to lock onto, exactly as a
	// real stream's first packets do.
	ps := append(
		[]packet.Packet{videoPacket(shortID, 1, 1, packet.FragmentAtomic, bytes.Repeat([]byte{0x09}, 32))},
		fragmentedFrame(shortID, 1, 2, first, middle, last)...)
	stream := encode(t, packet.Layout2013, ps...)
	// Deliver in awkward slices so the framing has to span reads.
	for i := 0; i < len(stream); i += 137 {
		end := min(i+137, len(stream))
		write(t, c, stream[i:end])
	}

	waitFor(t, "two units", func() bool { return h.sink.unitCount() >= 2 })
	_, units, _, _ := h.sink.snapshot()

	frame := units[1]
	if frame.Fragments != 3 {
		t.Fatalf("Fragments = %d, want 3", frame.Fragments)
	}
	want := len(first) + len(middle) + len(last)
	if len(frame.Data) != want {
		t.Fatalf("unit length = %d, want %d", len(frame.Data), want)
	}
	if !bytes.Equal(frame.Data[:len(first)], first) ||
		!bytes.Equal(frame.Data[len(first)+len(middle):], last) {
		t.Fatalf("reassembled payload does not match what was sent")
	}
	if frame.TerminalID != shortID || frame.PayloadType != packet.PayloadTypeH264 {
		t.Fatalf("unit identity = %+v", frame)
	}
}

// A corrupt packet must cost the packets it damaged and nothing more: the
// framer hunts for the next magic and carries on.
func TestResynchronisesAfterCorruptPacket(t *testing.T) {
	h := start(t, Config{})
	c := h.dial(t)

	good := atomicStream(t, packet.Layout2013, shortID, 1, 3)
	corrupt := encode(t, packet.Layout2013,
		videoPacket(shortID, 1, 4, packet.FragmentAtomic, bytes.Repeat([]byte{0x07}, 64)))
	// The data type nibble becomes 7, which no version of the specification
	// defines, so the header can no longer be walked.
	typeOffset := packet.MagicLen + 1 + 1 + 2 + packet.TerminalIDWidth2013 + 1
	corrupt[typeOffset] = 0x70

	more := encode(t, packet.Layout2013,
		videoPacket(shortID, 1, 5, packet.FragmentAtomic, bytes.Repeat([]byte{0x08}, 48)),
		videoPacket(shortID, 1, 6, packet.FragmentAtomic, bytes.Repeat([]byte{0x09}, 48)))

	write(t, c, good)
	waitFor(t, "the good prefix", func() bool { return h.sink.unitCount() >= 3 })
	write(t, c, corrupt)
	write(t, c, more)

	waitFor(t, "units after the corruption", func() bool { return h.sink.unitCount() >= 5 })
	st := h.srv.Stats()
	if st.Resyncs == 0 || st.ParseErrors == 0 {
		t.Fatalf("stats = %+v, want a resync and a parse error", st)
	}
	if st.Discarded == 0 {
		t.Fatalf("no bytes were reported discarded")
	}
	if conns := h.srv.Connections(); len(conns) != 1 || conns[0].Resyncs == 0 {
		t.Fatalf("per-connection stats = %+v", conns)
	}
}

// Bytes that are not JT/T 1078 at all must be discarded under a bound rather
// than buffered while the framer hopes for a magic that never comes.
func TestJunkIsBoundedAndClosesTheConnection(t *testing.T) {
	h := start(t, Config{MaxJunkBytes: 1024})
	c := h.dial(t)

	junk := bytes.Repeat([]byte{0xAA, 0xBB, 0xCC}, 2048)
	if _, err := c.Write(junk); err != nil {
		// The server may hang up part way through, which is the point.
		t.Logf("write ended early: %v", err)
	}

	waitClosed(t, h, 1)
	st := h.srv.Stats()
	if st.Discarded < 1024 {
		t.Fatalf("Discarded = %d, want at least the junk bound", st.Discarded)
	}
	if st.Packets != 0 {
		t.Fatalf("junk produced %d packets", st.Packets)
	}
}

// The buffer bound is the memory-exhaustion guard: a connection that never
// yields a packet must not be able to grow without limit.
func TestBufferBoundClosesAStalledConnection(t *testing.T) {
	fake := clock.NewFake(time.Now())
	srv := &Server{
		cfg: Config{
			MaxBufferBytes:  8,
			ReadChunk:       8,
			IdleTimeout:     2 * time.Second,
			OrphanGrace:     time.Minute,
			ProbeBytes:      8,
			MinProbeBytes:   1,
			MaxJunkBytes:    1 << 20,
			TerminalIDWidth: profile.MediaIDWidth6,
			Clock:           fake,
		},
		reg:   registry.New(registry.Config{Clock: fake}),
		sink:  DiscardSink{},
		log:   testLogger(),
		conns: make(map[*conn]struct{}),
		done:  make(chan struct{}),
	}

	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	c := newConn(srv, server, 1)

	errCh := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { errCh <- c.readLoop(ctx) }()

	// A magic and four more bytes: a packet that can never complete, filling
	// the eight byte buffer.
	if _, err := client.Write(append(append([]byte{}, packet.Magic[:]...), 0x81, 0x62, 0x00, 0x01)); err != nil {
		t.Fatalf("write: %v", err)
	}

	select {
	case err := <-errCh:
		if !errors.Is(err, ErrBufferFull) {
			t.Fatalf("readLoop = %v, want ErrBufferFull", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("readLoop did not stop on a full buffer")
	}
	if got := c.snapshot().Buffered; got != 8 {
		t.Fatalf("Buffered = %d, want 8", got)
	}
}

func TestSequenceGapIsCountedAsLoss(t *testing.T) {
	h := start(t, Config{})
	c := h.dial(t)

	stream := encode(t, packet.Layout2013,
		videoPacket(shortID, 1, 1, packet.FragmentAtomic, []byte{0x01}),
		videoPacket(shortID, 1, 2, packet.FragmentAtomic, []byte{0x02}),
		videoPacket(shortID, 1, 6, packet.FragmentAtomic, []byte{0x03}),
	)
	write(t, c, stream)

	waitFor(t, "three units", func() bool { return h.sink.unitCount() >= 3 })
	waitFor(t, "the loss estimate", func() bool { return h.srv.Stats().Lost == 3 })

	streams := h.reg.Streams()
	if len(streams) != 1 || streams[0].Lost != 3 {
		t.Fatalf("streams = %+v", streams)
	}
	if loss := streams[0].PacketLoss(); loss <= 0 {
		t.Fatalf("PacketLoss = %v", loss)
	}
}

// JT/T 1078 gives each channel its own connection. A vendor that multiplexes
// is a finding, not a fault, so the units still flow.
func TestChannelSkewIsCountedNotRefused(t *testing.T) {
	h := start(t, Config{})
	c := h.dial(t)

	write(t, c, atomicStream(t, packet.Layout2013, shortID, 1, 3))
	waitFor(t, "the first channel", func() bool { return h.sink.unitCount() >= 3 })
	write(t, c, encode(t, packet.Layout2013,
		videoPacket(shortID, 2, 4, packet.FragmentAtomic, []byte{0xFF})))

	waitFor(t, "the skewed packet", func() bool { return h.srv.Stats().ChannelSkew == 1 })
	if h.sink.unitCount() < 4 {
		t.Fatalf("units were dropped for a channel mismatch")
	}
}

func TestReassemblyDropsAreAttributed(t *testing.T) {
	h := start(t, Config{})
	c := h.dial(t)

	// A last fragment with no first fragment: what every mid-frame reconnect
	// produces.
	stream := encode(t, packet.Layout2013,
		videoPacket(shortID, 1, 1, packet.FragmentAtomic, []byte{0x01}),
		videoPacket(shortID, 1, 2, packet.FragmentAtomic, []byte{0x02}),
		videoPacket(shortID, 1, 3, packet.FragmentLast, []byte{0x03}),
	)
	write(t, c, stream)

	waitFor(t, "the drop", func() bool { return h.srv.Stats().Drops >= 1 })
	st := h.srv.Stats()
	if st.DropsByReason[reasm.DropOutOfOrder.String()] == 0 {
		t.Fatalf("drops were not attributed: %+v", st.DropsByReason)
	}
	if streams := h.reg.Streams(); len(streams) != 1 || streams[0].Drops == 0 {
		t.Fatalf("streams = %+v", streams)
	}
}

// ---------------------------------------------------------------------------
// orphans
// ---------------------------------------------------------------------------

// Firmware that dials the media port on boot is a real behaviour. Refusing it
// would hide the behaviour behind a connection-reset counter.
func TestOrphanConnectionIsAcceptedAndRecorded(t *testing.T) {
	h := start(t, Config{})
	c := h.dial(t)
	write(t, c, atomicStream(t, packet.Layout2013, shortID, 4, 3))

	waitFor(t, "three units", func() bool { return h.sink.unitCount() >= 3 })

	opens, _, _, _ := h.sink.snapshot()
	if len(opens) != 1 || !opens[0].Orphan {
		t.Fatalf("opens = %+v, want one orphan", opens)
	}
	if opens[0].DeviceID != shortID || opens[0].Channel != 4 {
		t.Fatalf("orphan identity = %+v", opens[0])
	}
	streams := h.reg.Streams()
	if len(streams) != 1 || !streams[0].Orphan {
		t.Fatalf("registry streams = %+v", streams)
	}
	if st := h.srv.Stats(); st.Orphans != 1 {
		t.Fatalf("Orphans = %d, want 1", st.Orphans)
	}
	if rst := h.reg.Stats(); rst.Orphans == 0 {
		t.Fatalf("registry did not record the orphan: %+v", rst)
	}
}

// A 0x9101 can lose the race with the device's own dial-out.
func TestOrphanIsAdoptedByALateRequest(t *testing.T) {
	h := start(t, Config{})
	c := h.dial(t)
	write(t, c, atomicStream(t, packet.Layout2013, shortID, 1, 3))
	waitFor(t, "the orphan stream", func() bool { return h.srv.Stats().Orphans == 1 })

	if _, err := h.reg.Expect(registry.Request{DeviceID: shortID, Channel: 1, Requester: "late"}); err != nil {
		t.Fatalf("Expect: %v", err)
	}
	// The adoption is retried on the next read, so give the connection one.
	write(t, c, encode(t, packet.Layout2013,
		videoPacket(shortID, 1, 4, packet.FragmentAtomic, []byte{0x04})))

	waitFor(t, "the adoption", func() bool { return h.srv.Stats().Adopted == 1 })
	streams := h.reg.Streams()
	if len(streams) != 1 || streams[0].Orphan || streams[0].Requester != "late" {
		t.Fatalf("streams = %+v", streams)
	}
}

func TestOrphanIsClosedAfterItsGracePeriod(t *testing.T) {
	h := start(t, Config{OrphanGrace: time.Second, IdleTimeout: time.Minute})
	c := h.dial(t)
	write(t, c, atomicStream(t, packet.Layout2013, shortID, 1, 3))
	waitFor(t, "the orphan stream", func() bool { return h.srv.Stats().Orphans == 1 })

	h.fake.Advance(2 * time.Second)
	// The grace period is enforced when the connection next wakes.
	write(t, c, encode(t, packet.Layout2013,
		videoPacket(shortID, 1, 4, packet.FragmentAtomic, []byte{0x04})))

	waitClosed(t, h, 1)
	_, _, closed, reasons := h.sink.snapshot()
	if len(closed) != 1 {
		t.Fatalf("closed = %+v", closed)
	}
	if !errors.Is(reasons[0], ErrOrphanGraceExpired) {
		t.Fatalf("close reason = %v, want ErrOrphanGraceExpired", reasons[0])
	}
	if got := len(h.reg.Streams()); got != 0 {
		t.Fatalf("registry still lists %d streams", got)
	}
}

// TestOrphanGraceCanBeSwitchedOff covers the deployment that cannot use the
// grace period at all.
//
// A device dials whichever media node the load balancer picks, while the 0x9101
// that asked for the stream was answered by whichever node held that device's
// command connection. A stream can therefore arrive, entirely correctly, at a
// node that was never told to expect it. Reaping a connection that is plainly
// delivering video, to enforce a bookkeeping expectation that was never
// guaranteed to be local, throws away real footage — so the grace period has to
// be switchable off, and non-positive used to mean "use the default" instead.
func TestOrphanGraceCanBeSwitchedOff(t *testing.T) {
	h := start(t, Config{OrphanGrace: NeverReapOrphans, IdleTimeout: time.Minute})
	c := h.dial(t)
	write(t, c, atomicStream(t, packet.Layout2013, shortID, 1, 3))
	waitFor(t, "the orphan stream", func() bool { return h.srv.Stats().Orphans == 1 })

	// Far past any grace period a default could have imposed.
	h.fake.Advance(24 * time.Hour)
	write(t, c, encode(t, packet.Layout2013,
		videoPacket(shortID, 1, 4, packet.FragmentAtomic, []byte{0x04})))

	// The unit whose delivery proves the connection survived the wake-up that
	// would have reaped it.
	waitFor(t, "the orphan to keep delivering", func() bool {
		_, units, _, _ := h.sink.snapshot()
		return len(units) >= 4
	})
	if _, _, closed, _ := h.sink.snapshot(); len(closed) != 0 {
		t.Fatalf("closed = %+v, want an orphan kept for as long as it keeps sending", closed)
	}
	if got := len(h.reg.Streams()); got != 1 {
		t.Fatalf("registry lists %d streams, want the orphan still live", got)
	}
}

// TestOrphanGraceZeroTakesTheDefault pins the other half of the rule: zero is
// "unset", not "never", so an operator who configures nothing still gets the
// bounded behaviour.
func TestOrphanGraceZeroTakesTheDefault(t *testing.T) {
	t.Parallel()
	if got := (Config{}).withDefaults().OrphanGrace; got != DefaultOrphanGrace {
		t.Errorf("OrphanGrace = %v for an unset config, want %v", got, DefaultOrphanGrace)
	}
	if got := (Config{OrphanGrace: NeverReapOrphans}).withDefaults().OrphanGrace; got >= 0 {
		t.Errorf("OrphanGrace = %v, want a negative value preserved as never", got)
	}
}

// ---------------------------------------------------------------------------
// server lifecycle
// ---------------------------------------------------------------------------

func TestGracefulShutdownClosesLiveConnections(t *testing.T) {
	fake := clock.NewFake(time.Now())
	reg := registry.New(registry.Config{Clock: fake})
	sink := newCaptureSink()
	srv := NewServer(Config{Addr: "127.0.0.1:0", Clock: fake}, reg, sink, testLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx) }()
	waitFor(t, "the listener", func() bool { return srv.Addr() != nil })

	const clients = 3
	conns := make([]net.Conn, 0, clients)
	for i := range clients {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", srv.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		conns = append(conns, c)
		if _, err := c.Write(atomicStream(t, packet.Layout2013, shortID, uint8(i+1), 3)); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	waitFor(t, "all streams", func() bool { return len(reg.Streams()) == clients })

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := <-served; !errors.Is(err, ErrServerClosed) {
		t.Fatalf("Serve = %v, want ErrServerClosed", err)
	}

	// A shutdown that did not actually close the sockets would leave these
	// reads blocked until the idle timeout.
	for _, c := range conns {
		if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		var b [1]byte
		if _, err := c.Read(b[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("client read after shutdown = %v, want EOF", err)
		}
		_ = c.Close()
	}
	if st := srv.Stats(); st.Active != 0 || st.Closed != clients {
		t.Fatalf("stats = %+v", st)
	}
	if _, _, closed, _ := sink.snapshot(); len(closed) != clients {
		t.Fatalf("sink saw %d closes, want %d", len(closed), clients)
	}
	if got := len(reg.Streams()); got != 0 {
		t.Fatalf("registry still lists %d streams", got)
	}

	// Shutting down twice, and serving after a shutdown, are both no-ops.
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("second Shutdown: %v", err)
	}
	if err := srv.Serve(ctx); !errors.Is(err, ErrServerClosed) {
		t.Fatalf("Serve after Shutdown = %v, want ErrServerClosed", err)
	}
}

func TestConnectionsAreCappedNotQueued(t *testing.T) {
	h := start(t, Config{MaxConnections: 1})

	first := h.dial(t)
	write(t, first, atomicStream(t, packet.Layout2013, shortID, 1, 3))
	waitFor(t, "the first stream", func() bool { return h.srv.Stats().Active == 1 })

	second := h.dial(t)
	waitFor(t, "the refusal", func() bool { return h.srv.Stats().Rejected == 1 })

	if err := second.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	var b [1]byte
	if _, err := second.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("refused client read = %v, want EOF", err)
	}
}

func TestIdleConnectionIsClosed(t *testing.T) {
	h := start(t, Config{IdleTimeout: 50 * time.Millisecond})
	c := h.dial(t)
	write(t, c, atomicStream(t, packet.Layout2013, shortID, 1, 3))
	waitFor(t, "the stream", func() bool { return h.srv.Stats().Active == 1 })

	waitClosed(t, h, 1)
	if got := len(h.reg.Streams()); got != 0 {
		t.Fatalf("registry still lists %d streams", got)
	}
}

func TestCleanDisconnectIsNotAnError(t *testing.T) {
	h := start(t, Config{})
	c := h.dial(t)
	write(t, c, atomicStream(t, packet.Layout2013, shortID, 1, 3))
	waitFor(t, "three units", func() bool { return h.sink.unitCount() >= 3 })
	_ = c.Close()

	waitClosed(t, h, 1)
	_, _, closed, reasons := h.sink.snapshot()
	if len(closed) != 1 || reasons[0] != nil {
		t.Fatalf("close reason = %v, want nil", reasons)
	}
}

func TestSinkRejectionClosesTheStream(t *testing.T) {
	t.Run("open", func(t *testing.T) {
		h := start(t, Config{})
		h.sink.mu.Lock()
		h.sink.openErr = errors.New("no capacity")
		h.sink.mu.Unlock()

		c := h.dial(t)
		write(t, c, atomicStream(t, packet.Layout2013, shortID, 1, 3))
		waitClosed(t, h, 1)
		if _, _, closed, _ := h.sink.snapshot(); len(closed) != 0 {
			t.Fatalf("CloseStream was called for a stream the sink refused")
		}
	})

	t.Run("push", func(t *testing.T) {
		h := start(t, Config{})
		h.sink.mu.Lock()
		h.sink.pushErr = errors.New("consumer gone")
		h.sink.mu.Unlock()

		c := h.dial(t)
		write(t, c, atomicStream(t, packet.Layout2013, shortID, 1, 3))
		waitClosed(t, h, 1)
		_, _, closed, reasons := h.sink.snapshot()
		if len(closed) != 1 {
			t.Fatalf("closed = %+v", closed)
		}
		if reasons[0] == nil || !strings.Contains(reasons[0].Error(), "consumer gone") {
			t.Fatalf("close reason = %v", reasons[0])
		}
	})
}

func TestConcurrentStreams(t *testing.T) {
	h := start(t, Config{MaxConnections: 32})

	const clients = 8
	ids := []string{shortID, longID}
	var wg sync.WaitGroup
	for i := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			layout := packet.Layout2013
			id := ids[0]
			if i%2 == 1 {
				layout, id = packet.Layout2019, ids[1]
			}
			c := h.dial(t)
			for range 4 {
				if _, err := c.Write(atomicStream(t, layout, id, uint8(i+1), 3)); err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()

	waitFor(t, "every stream", func() bool { return len(h.reg.Streams()) == clients })
	waitFor(t, "every unit", func() bool { return h.sink.unitCount() >= clients*12 })

	st := h.srv.Stats()
	if st.Accepted != clients || st.Panics != 0 {
		t.Fatalf("stats = %+v", st)
	}
	if got := len(h.srv.Connections()); got != clients {
		t.Fatalf("connections = %d, want %d", got, clients)
	}
}

func TestServeReportsABadAddress(t *testing.T) {
	srv := NewServer(Config{Addr: "127.0.0.1:notaport"}, nil, nil, testLogger())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Serve(ctx); err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("Serve = %v, want a listen error", err)
	}
	if srv.Addr() != nil {
		t.Fatalf("Addr = %v, want nil before a successful bind", srv.Addr())
	}
}

func TestNewServerSuppliesItsOwnDependencies(t *testing.T) {
	srv := NewServer(Config{}, nil, nil, nil)
	if srv.Registry() == nil {
		t.Fatal("Registry is nil")
	}
	if _, ok := srv.sink.(DiscardSink); !ok {
		t.Fatalf("sink = %T, want DiscardSink", srv.sink)
	}
	// The discard sink is the fallback, so it must accept everything.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var s Sink = DiscardSink{}
	if err := s.OpenStream(ctx, StreamInfo{}); err != nil {
		t.Fatalf("DiscardSink.OpenStream: %v", err)
	}
	if err := s.PushUnit(ctx, "st1", reasm.Unit{}); err != nil {
		t.Fatalf("DiscardSink.PushUnit: %v", err)
	}
	s.CloseStream(ctx, "st1", nil)
}

func TestConfigDefaults(t *testing.T) {
	got := Config{}.withDefaults()
	if got.Addr != DefaultAddr || got.MaxConnections != DefaultMaxConnections {
		t.Fatalf("defaults = %+v", got)
	}
	if got.MaxBufferBytes < got.ProbeBytes+maxWireLen {
		t.Fatalf("buffer bound %d cannot hold a probe sample and a packet", got.MaxBufferBytes)
	}
	if got.Clock == nil {
		t.Fatal("clock was not defaulted")
	}

	// A buffer smaller than a probe sample plus a packet would close healthy
	// connections, so it is raised rather than honoured.
	tight := Config{ProbeBytes: 2048, MaxBufferBytes: 64, MinProbeBytes: 4096}.withDefaults()
	if tight.MaxBufferBytes != 2048+maxWireLen {
		t.Fatalf("MaxBufferBytes = %d", tight.MaxBufferBytes)
	}
	if tight.MinProbeBytes != tight.ProbeBytes {
		t.Fatalf("MinProbeBytes = %d, want it clamped to ProbeBytes", tight.MinProbeBytes)
	}
}

func TestWidthLabel(t *testing.T) {
	cases := []struct {
		in   profile.MediaIDWidth
		want string
	}{
		{profile.MediaIDWidth6, "bcd6"},
		{profile.MediaIDWidth10, "bcd10"},
		{profile.MediaIDWidthProbe, "probe"},
		{profile.MediaIDWidth(""), "probe"},
	}
	for _, tc := range cases {
		if got := widthLabel(tc.in); got != tc.want {
			t.Fatalf("widthLabel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestReasonLabel(t *testing.T) {
	if got := reasonLabel(nil); got != "eof" {
		t.Fatalf("reasonLabel(nil) = %q", got)
	}
	if got := reasonLabel(ErrBufferFull); !strings.Contains(got, "buffer full") {
		t.Fatalf("reasonLabel = %q", got)
	}
}

// Evidence that points one way but not decisively must still be latched, and
// must say so: a low-confidence width is a provisional guess that an engineer
// should confirm and pin in the device profile.
func TestWeakEvidenceIsLatchedAndFlagged(t *testing.T) {
	h := start(t, Config{ProbeBytes: 64, MinProbeBytes: 16})
	c := h.dial(t)
	write(t, c, atomicStream(t, packet.Layout2013, shortID, 1, 2))

	waitFor(t, "a low-confidence latch", func() bool { return h.srv.Stats().LayoutLow == 1 })
	waitFor(t, "units", func() bool { return h.sink.unitCount() >= 1 })

	opens, _, _, _ := h.sink.snapshot()
	if opens[0].Confidence != packet.ConfidenceLow || opens[0].Layout != packet.Layout2013 {
		t.Fatalf("open = %+v", opens[0])
	}
	if streams := h.reg.Streams(); len(streams) != 1 || streams[0].Confidence != "low" {
		t.Fatalf("streams = %+v", streams)
	}
	if st := h.srv.Stats(); st.LayoutHigh != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

// Cancelling the context that Serve was given is a clean stop, not a failure.
func TestServeStopsOnContextCancellation(t *testing.T) {
	fake := clock.NewFake(time.Now())
	srv := NewServer(Config{Addr: "127.0.0.1:0", Clock: fake}, nil, nil, testLogger())

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx) }()
	waitFor(t, "the listener", func() bool { return srv.Addr() != nil })

	cancel()
	// Cancelling does not close the listener on its own, so the accept loop
	// only notices on its next wakeup; Shutdown is what unblocks it.
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case err := <-served:
		if !errors.Is(err, ErrServerClosed) {
			t.Fatalf("Serve = %v, want ErrServerClosed", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return")
	}
}
