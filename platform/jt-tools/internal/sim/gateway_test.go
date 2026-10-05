package sim

import (
	"bufio"
	"context"
	"encoding/hex"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/profile"

	"github.com/dashcams/platform/jt-tools/internal/dump"
)

// waitTimeout bounds every wait in this package. It is deliberately generous:
// the tests synchronise on channels, never on elapsed time, so a large value
// costs nothing on a healthy run and only decides how long a genuinely hung
// test takes to fail.
const waitTimeout = 20 * time.Second

// Message identifiers the harness reacts to, named so a typo cannot silently
// produce a gateway that answers nothing.
const (
	msgRegistration     uint16 = 0x0100
	msgAuthentication   uint16 = 0x0102
	msgHeartbeat        uint16 = 0x0002
	msgLocation         uint16 = 0x0200
	msgGeneralResponse  uint16 = 0x8001
	msgRegistrationResp uint16 = 0x8100
	msgUnknownDeviant   uint16 = 0x0F42
)

// Offsets of the six-byte BCD timestamp inside a location body.
const (
	locationTimeOff = 22
	locationTimeEnd = locationTimeOff + 6
)

// gateway is an in-process stand-in for the JT/T 808 gateway, listening on
// 127.0.0.1:0 so the simulator exercises its real dial, write and read paths
// without a real network.
//
// It records every uplink byte and every complete uplink frame, and answers
// registration and authentication so a device can reach steady state.
type gateway struct {
	ln net.Listener

	mu         sync.Mutex
	raw        []byte
	frames     [][]byte
	serial     uint16
	authCode   string
	regResult  byte
	authResult byte
	closeAfter int
	silent     bool
	preamble   []byte

	// got is pinged after every recorded frame. It is buffered and written
	// without blocking, so a slow waiter coalesces rather than stalling the
	// gateway; waiters re-check the whole snapshot on each wake.
	got chan struct{}

	closeOnce sync.Once
}

// gatewayOption configures a gateway before it starts accepting.
type gatewayOption func(*gateway)

// withRegistrationResult makes registration fail with the given result byte,
// which is how the device's "registration rejected" path is reached.
func withRegistrationResult(v byte) gatewayOption {
	return func(g *gateway) { g.regResult = v }
}

// withAuthResult makes authentication fail with the given result byte.
func withAuthResult(v byte) gatewayOption {
	return func(g *gateway) { g.authResult = v }
}

// withAuthCode sets the token registration issues.
func withAuthCode(code string) gatewayOption {
	return func(g *gateway) { g.authCode = code }
}

// withCloseAfter drops the connection once n uplink frames have arrived, which
// is what a gateway restart or a carrier NAT expiry looks like to a device.
func withCloseAfter(n int) gatewayOption {
	return func(g *gateway) { g.closeAfter = n }
}

// withSilence accepts connections but never answers, so the device's await
// paths can be driven to their timeout or cancellation.
func withSilence() gatewayOption {
	return func(g *gateway) { g.silent = true }
}

// withPreamble writes bytes to the device the moment it connects. It is how the
// device's downlink tolerance is tested: a gateway that emits junk, or a
// middlebox that injects it, must not stop the device working.
func withPreamble(b []byte) gatewayOption {
	return func(g *gateway) { g.preamble = b }
}

// newGateway starts a gateway and stops it when the test ends.
func newGateway(t *testing.T, opts ...gatewayOption) *gateway {
	t.Helper()

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	g := &gateway{ln: ln, authCode: "AUTH12345", got: make(chan struct{}, 1)}
	for _, o := range opts {
		o(g)
	}
	t.Cleanup(g.close)

	go g.accept()
	return g
}

// addr is what a [Config] points at.
func (g *gateway) addr() string { return g.ln.Addr().String() }

func (g *gateway) close() {
	g.closeOnce.Do(func() { _ = g.ln.Close() })
}

func (g *gateway) accept() {
	for {
		conn, err := g.ln.Accept()
		if err != nil {
			return
		}
		go g.handle(conn)
	}
}

// Write implements [io.Writer] so the connection can be teed into the raw
// capture: a personality that emits bytes which are not frames at all is
// invisible in a frame-level record.
func (g *gateway) Write(p []byte) (int, error) {
	g.mu.Lock()
	g.raw = append(g.raw, p...)
	g.mu.Unlock()
	return len(p), nil
}

func (g *gateway) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	g.mu.Lock()
	preamble := g.preamble
	g.mu.Unlock()
	if len(preamble) > 0 {
		writeAll(conn, preamble)
	}

	sc := bufio.NewScanner(io.TeeReader(conn, g))
	sc.Buffer(make([]byte, 0, 4096), 1<<16)
	sc.Split(frame.SplitFrames(4096))

	seen := 0
	for sc.Scan() {
		wire := append([]byte(nil), sc.Bytes()...)
		g.record(wire)
		seen++

		g.mu.Lock()
		limit, silent := g.closeAfter, g.silent
		g.mu.Unlock()

		if !silent {
			g.respond(conn, wire)
		}
		if limit > 0 && seen >= limit {
			return
		}
	}
}

func (g *gateway) record(wire []byte) {
	g.mu.Lock()
	g.frames = append(g.frames, wire)
	g.mu.Unlock()
	select {
	case g.got <- struct{}{}:
	default:
	}
}

// respond answers an uplink frame the way a gateway would. Frames it cannot
// parse — the deviant and hostile ones — get no reply, exactly as a real
// gateway would drop them.
func (g *gateway) respond(conn net.Conn, wire []byte) {
	payload, err := frame.Decode(wire)
	if err != nil {
		return
	}
	h, _, err := header.Parse(payload, profile.DialectAuto)
	if err != nil {
		return
	}

	g.mu.Lock()
	regResult, authResult, code := g.regResult, g.authResult, g.authCode
	g.mu.Unlock()

	switch h.MsgID {
	case msgRegistration:
		w := codec.NewWriter(nil, nil)
		w.Field("replySerialNo").U16(h.SerialNo)
		w.Field("result").U8(regResult)
		if regResult == 0 {
			w.Field("authCode").Text(code, -1)
		}
		g.send(conn, h.TerminalID, msgRegistrationResp, w.Bytes())
	case msgAuthentication:
		g.send(conn, h.TerminalID, msgGeneralResponse, generalResponse(h.SerialNo, h.MsgID, authResult))
	default:
		// Acknowledging routine traffic too keeps the device's reply-drain
		// path under test rather than only its send path.
		g.send(conn, h.TerminalID, msgGeneralResponse, generalResponse(h.SerialNo, h.MsgID, 0))
	}
}

// generalResponse builds an 0x8001 body.
func generalResponse(serial, msgID uint16, result byte) []byte {
	w := codec.NewWriter(nil, nil)
	w.Field("replySerialNo").U16(serial)
	w.Field("replyMsgID").U16(msgID)
	w.Field("result").U8(result)
	return w.Bytes()
}

func (g *gateway) send(conn net.Conn, terminalID string, msgID uint16, body []byte) {
	g.mu.Lock()
	serial := g.serial
	g.serial++
	g.mu.Unlock()

	h := header.Header{
		MsgID:           msgID,
		Props:           header.Properties{BodyLen: uint16(len(body)), VersionFlag: true},
		Version:         message.V2019,
		ProtocolVersion: 1,
		TerminalID:      terminalID,
		SerialNo:        serial,
	}
	payload, err := h.Write(nil, profile.Dialect2019)
	if err != nil {
		return
	}
	writeAll(conn, frame.Encode(nil, append(payload, body...)))
}

// writeAll pushes bytes at the device and shrugs off a peer that has gone
// away, which is routine for a stub whose whole job is to be disconnected from.
func writeAll(conn net.Conn, b []byte) {
	if _, err := conn.Write(b); err != nil {
		return
	}
}

// snapshot copies the frames captured so far.
func (g *gateway) snapshot() [][]byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([][]byte(nil), g.frames...)
}

// rawBytes copies every byte the device has written.
func (g *gateway) rawBytes() []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]byte(nil), g.raw...)
}

// setAuthResult changes the authentication verdict mid-run, which is how a
// platform that lost and then restored its credential store is simulated.
func (g *gateway) setAuthResult(v byte) {
	g.mu.Lock()
	g.authResult = v
	g.mu.Unlock()
}

// waitFor blocks until pred accepts the captured frames, and fails the test
// rather than hanging if that never happens.
func (g *gateway) waitFor(t *testing.T, what string, pred func([][]byte) bool) [][]byte {
	t.Helper()

	deadline := time.NewTimer(waitTimeout)
	defer deadline.Stop()

	for {
		if got := g.snapshot(); pred(got) {
			return got
		}
		select {
		case <-g.got:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s after %d frames", what, len(g.snapshot()))
			return nil
		}
	}
}

// waitForCount blocks until at least n frames have arrived.
func (g *gateway) waitForCount(t *testing.T, n int) [][]byte {
	t.Helper()
	return g.waitFor(t, "at least "+itoa(n)+" frames", func(fs [][]byte) bool { return len(fs) >= n })
}

// waitForStat blocks until a counter reaches want, which is how tests observe
// activity the device does not put on the wire (disconnects, auth failures).
func waitForStat(t *testing.T, what string, read func() int64, want int64) {
	t.Helper()

	deadline := time.NewTimer(waitTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()

	for {
		if got := read(); got >= want {
			return
		}
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s to reach %d, last saw %d", what, want, read())
			return
		}
	}
}

// itoa keeps the wait messages allocation-simple without pulling in strconv at
// every call site.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// decoder returns the production packet decoder, the same one jtdump uses.
//
// Round-tripping the simulator's own output through it is the assertion that
// matters most in this package: a simulator whose "valid" frames the shipped
// decoder rejects would make every conformance run a test of the wrong thing.
func decoder(t *testing.T) *dump.Decoder {
	t.Helper()
	d, err := dump.New(dump.Options{})
	if err != nil {
		t.Fatalf("dump.New: %v", err)
	}
	return d
}

// decodeFrames decodes each captured frame with the production decoder.
func decodeFrames(t *testing.T, wires [][]byte) []dump.Frame {
	t.Helper()
	dec := decoder(t)
	out := make([]dump.Frame, 0, len(wires))
	for i, w := range wires {
		out = append(out, dec.Frame(w, i+1, 0))
	}
	return out
}

// msgIDs lists the identifiers of decoded frames, for sequencing assertions.
func msgIDs(frames []dump.Frame) []uint16 {
	out := make([]uint16, 0, len(frames))
	for i := range frames {
		out = append(out, frames[i].MsgID)
	}
	return out
}

// containsID reports whether the capture holds a frame with the identifier.
func containsID(frames []dump.Frame, id uint16) bool {
	for i := range frames {
		if frames[i].MsgID == id {
			return true
		}
	}
	return false
}

// firstOf returns the first decoded frame with the identifier.
func firstOf(t *testing.T, frames []dump.Frame, id uint16) dump.Frame {
	t.Helper()
	for i := range frames {
		if frames[i].MsgID == id {
			return frames[i]
		}
	}
	t.Fatalf("no frame with message id 0x%04X in %v", id, msgIDs(frames))
	return dump.Frame{}
}

// rejoin rebuilds a byte stream from complete captured frames.
//
// It is used instead of the raw tee where a partially written trailing frame
// would be indistinguishable from a deviation.
func rejoin(wires [][]byte) []byte {
	var out []byte
	for _, w := range wires {
		out = append(out, frame.Delimiter)
		out = append(out, w...)
		out = append(out, frame.Delimiter)
	}
	return out
}

// signature renders a frame so that two runs with the same seed can be
// compared byte for byte.
//
// Two things are deliberately excluded. The location timestamp is wall clock,
// which no two runs share and which the seed does not claim to control; and the
// check byte is a pure function of the payload, so it would only re-introduce
// the masked timestamp. Whether the check byte was *correct* is kept, because
// that is a deviation the seed does control.
func signature(dec *dump.Decoder, wire []byte) string {
	f := dec.Frame(wire, 1, 0)
	if f.Payload == nil {
		return "raw:" + hex.EncodeToString(wire)
	}
	b := append([]byte(nil), f.Payload...)
	if f.Header != nil && f.MsgID == msgLocation && len(b) >= f.HeaderLen+locationTimeEnd {
		for i := f.HeaderLen + locationTimeOff; i < f.HeaderLen+locationTimeEnd; i++ {
			b[i] = 0
		}
	}
	sum := "ok"
	if !f.Checksum.OK {
		sum = "bad"
	}
	return sum + ":" + hex.EncodeToString(b)
}

// signatures renders a whole capture.
func signatures(wires [][]byte) []string {
	dec, err := dump.New(dump.Options{})
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(wires))
	for _, w := range wires {
		out = append(out, signature(dec, w))
	}
	return out
}

// runDevice starts a device and returns a stop function that cancels it and
// waits for Run to return, so a test can assert on a device that has genuinely
// finished rather than one that is merely on its way out.
func runDevice(t *testing.T, cfg Config) (device *Device, stopFn func()) {
	t.Helper()

	d := New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); d.Run(ctx) }()

	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(waitTimeout):
				t.Error("Run did not return within the timeout after cancellation")
			}
		})
	}
	t.Cleanup(stop)
	return d, stop
}
