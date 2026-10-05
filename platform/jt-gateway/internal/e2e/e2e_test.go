// Package e2e drives the gateway end to end over a real TCP socket.
//
// These tests are the ones that would have caught every integration mistake the
// unit tests cannot: a header encoded under the wrong dialect, a response the
// device cannot parse, a session that authenticates but never binds. They speak
// the protocol over a loopback connection exactly as a device would.
package e2e_test

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/handler"
	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-gateway/internal/transport"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/profile"
	"github.com/dashcams/platform/jt-protocol/protocol"
)

const (
	testIMEI     = "861234567890123"
	testTerminal = "00000861234567890123" // the IMEI in a BCD[10] field
)

// collector captures what the gateway emitted.
type collector struct {
	mu       sync.Mutex
	events   []canonical.Event
	findings []protocol.Finding
}

func (c *collector) Publish(_ context.Context, ev canonical.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, ev)
	return nil
}

func (c *collector) Record(_ context.Context, _, _ string, f protocol.Finding) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.findings = append(c.findings, f)
}

func (c *collector) snapshot() ([]canonical.Event, []protocol.Finding) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]canonical.Event(nil), c.events...), append([]protocol.Finding(nil), c.findings...)
}

// kindCount counts events of a kind.
func (c *collector) kindCount(k canonical.EventKind) int {
	evs, _ := c.snapshot()
	n := 0
	for _, e := range evs {
		if e.Kind == k {
			n++
		}
	}
	return n
}

// harness is a running gateway plus the pieces needed to inspect it.
type harness struct {
	addr    string
	col     *collector
	handler *handler.Handler
	reg     *session.Registry
	srv     *transport.Server
}

func newHarness(t *testing.T) *harness {
	t.Helper()

	prof := testProfile(t)
	col := &collector{}
	reg := session.NewRegistry()

	h := handler.New(handler.Config{
		Bootstrap:   prof,
		Credentials: handler.NewMemoryCredentialStore(),
		Events:      col,
		Findings:    col,
		Logger:      slog.New(slog.DiscardHandler),
		TenantID:    "test",
	}, reg)

	srv := transport.NewServer(transport.Config{
		Addr:         "127.0.0.1:0",
		IdleTimeout:  5 * time.Second,
		ReapInterval: time.Hour, // reaping is exercised separately
	}, h, reg, slog.New(slog.DiscardHandler))

	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	go func() {
		close(ready)
		serveErr := srv.Serve(ctx)
		if serveErr != nil && !errors.Is(serveErr, transport.ErrServerClosed) {
			t.Errorf("Serve: %v", serveErr)
		}
	}()
	<-ready

	// Wait for the listener to bind before handing back an address.
	deadline := time.Now().Add(2 * time.Second)
	for srv.Addr() == nil {
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("server did not bind within 2s")
		}
		time.Sleep(time.Millisecond)
	}

	t.Cleanup(func() {
		shutdownCtx, sc := context.WithTimeout(context.Background(), 5*time.Second)
		defer sc()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
		cancel()
	})

	return &harness{addr: srv.Addr().String(), col: col, handler: h, reg: reg, srv: srv}
}

// testProfile compiles a minimal profile sufficient to drive a session.
func testProfile(t *testing.T) *profile.Compiled {
	t.Helper()
	p := profile.Profile{
		ID:      "test/e2e",
		Version: 1,
		Status:  profile.StatusCandidate,
		Transport: profile.Transport{
			HeaderDialect:     profile.DialectAuto,
			TerminalIDWidth:   10,
			Timezone:          "UTC",
			MaxBodyLen:        1023,
			Strings:           profile.EncodingGBK,
			HeartbeatInterval: 30 * time.Second,
		},
		Media: profile.Media{MaxBodyBytes: 950},
		Alarms: profile.Alarms{
			StatusWord: map[int]profile.AlarmBinding{
				0: {Code: canonical.AlarmKindSOS, Severity: canonical.SeverityCritical},
			},
		},
		Extras: map[uint8]profile.Extra{
			0x01: {Name: "mileage", Type: "u32", Scale: 0.1, Unit: "km"},
		},
		SMS: profile.SMS{Commands: unsupportedSMS()},
	}
	c, err := profile.Compile(p)
	if err != nil {
		t.Fatalf("compile test profile: %v", err)
	}
	return c
}

func unsupportedSMS() map[canonical.CommandKind]profile.SMSCommand {
	m := make(map[canonical.CommandKind]profile.SMSCommand)
	for _, k := range profile.SMSCommandSet() {
		m[k] = profile.SMSCommand{Unsupported: true, Reason: "test profile"}
	}
	return m
}

// device is a minimal JT/T 808 client.
type device struct {
	t      *testing.T
	conn   net.Conn
	sc     *bufio.Scanner
	serial uint16
}

func dial(t *testing.T, addr string) *device {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 4096), 8192)
	sc.Split(frame.SplitFrames(4096))
	return &device{t: t, conn: conn, sc: sc}
}

// send frames a body and writes it.
func (d *device) send(msgID uint16, bodyBytes []byte) {
	d.t.Helper()

	h := header.Header{
		MsgID: msgID,
		Props: header.Properties{
			BodyLen:     uint16(len(bodyBytes)),
			VersionFlag: true,
		},
		Version:         message.V2019,
		ProtocolVersion: 1,
		TerminalID:      testTerminal,
		SerialNo:        d.serial,
	}
	d.serial++

	payload, err := h.Write(nil, profile.Dialect2019)
	if err != nil {
		d.t.Fatalf("encode header 0x%04X: %v", msgID, err)
	}
	payload = append(payload, bodyBytes...)

	if err := d.conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		d.t.Fatalf("set write deadline: %v", err)
	}
	if _, err := d.conn.Write(frame.Encode(nil, payload)); err != nil {
		d.t.Fatalf("write 0x%04X: %v", msgID, err)
	}
}

// recv reads one frame and returns its header and body.
func (d *device) recv() (hdr header.Header, body []byte) {
	d.t.Helper()

	if err := d.conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		d.t.Fatalf("set read deadline: %v", err)
	}
	if !d.sc.Scan() {
		if err := d.sc.Err(); err != nil {
			d.t.Fatalf("read: %v", err)
		}
		d.t.Fatal("connection closed while awaiting a reply")
	}

	payload, err := frame.Decode(d.sc.Bytes())
	if err != nil {
		d.t.Fatalf("decode reply frame: %v", err)
	}
	h, n, err := header.Parse(payload, profile.DialectAuto)
	if err != nil {
		d.t.Fatalf("parse reply header: %v", err)
	}
	return h, payload[n:]
}

// register runs the registration exchange and returns the issued credential.
func (d *device) register() string {
	d.t.Helper()

	w := codec.NewWriter(nil, nil)
	w.Field("province_id").U16(0)
	w.Field("city_id").U16(0)
	w.Field("manufacturer_id").Text("ACME1", 11)
	w.Field("terminal_model").Text("DC-FC200", 30)
	w.Field("terminal_id").Text("TID001", 30)
	w.Field("plate_colour").U8(0)
	w.Field("plate").Text("MH12AB1234", -1)
	if w.Err() != nil {
		d.t.Fatalf("encode registration: %v", w.Err())
	}
	d.send(0x0100, w.Bytes())

	h, body := d.recv()
	if h.MsgID != 0x8100 {
		d.t.Fatalf("registration reply msgID = 0x%04X, want 0x8100", h.MsgID)
	}
	if len(body) < 3 {
		d.t.Fatalf("registration reply body is %d bytes", len(body))
	}
	if body[2] != 0 {
		d.t.Fatalf("registration result = %d, want 0", body[2])
	}
	return string(body[3:])
}

// authenticate replays a credential and returns the general-response result.
func (d *device) authenticate(code string) uint8 {
	d.t.Helper()

	w := codec.NewWriter(nil, nil)
	w.Field("auth_code_len").U8(uint8(len(code)))
	w.Field("auth_code").Text(code, -1)
	w.Field("imei").Text(testIMEI, 15)
	w.Field("software_version").Text("1.0.0", 20)
	if w.Err() != nil {
		d.t.Fatalf("encode authentication: %v", w.Err())
	}
	d.send(0x0102, w.Bytes())

	h, body := d.recv()
	if h.MsgID != 0x8001 {
		d.t.Fatalf("auth reply msgID = 0x%04X, want 0x8001", h.MsgID)
	}
	if len(body) < 5 {
		d.t.Fatalf("general response body is %d bytes", len(body))
	}
	return body[4]
}

// locationBody builds a 0x0200 body with one mileage extra.
func locationBody(alarm, status uint32) []byte {
	w := codec.NewWriter(nil, nil)
	w.Field("alarm").U32(alarm)
	w.Field("status").U32(status)
	w.Field("latitude").U32(21145800)  // 21.1458 N
	w.Field("longitude").U32(79088200) // 79.0882 E
	w.Field("altitude").U16(310)
	w.Field("speed").U16(604) // 60.4 km/h
	w.Field("direction").U16(87)
	w.Field("time").BCDTime(time.Date(2026, 8, 19, 14, 30, 0, 0, time.UTC), time.UTC)
	w.Field("tlv_id").U8(0x01)
	w.Field("tlv_len").U8(4)
	w.Field("tlv_value").U32(100000)
	return w.Bytes()
}

// TestFullSessionLifecycle is the milestone test: a device registers,
// authenticates, heartbeats and reports a position, and the gateway produces
// the right canonical events throughout.
func TestFullSessionLifecycle(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	d := dial(t, h.addr)

	code := d.register()
	if code == "" {
		t.Fatal("registration issued an empty credential")
	}

	if result := d.authenticate(code); result != 0 {
		t.Fatalf("authentication result = %d, want 0", result)
	}

	// The device is now bound and addressable by its IMEI.
	id, err := canonical.ParseDeviceID(testIMEI)
	if err != nil {
		t.Fatalf("parse test IMEI: %v", err)
	}
	waitFor(t, time.Second, func() bool { _, ok := h.reg.Lookup(id); return ok })
	if got := h.reg.Count(); got != 1 {
		t.Errorf("bound devices = %d, want 1", got)
	}

	// Heartbeat.
	d.send(0x0002, nil)
	if hdr, _ := d.recv(); hdr.MsgID != 0x8001 {
		t.Errorf("heartbeat reply msgID = 0x%04X, want 0x8001", hdr.MsgID)
	}

	// Location, with the SOS alarm bit and an ACC/fixed status.
	d.send(0x0200, locationBody(0x0000_0001, 0x0000_0003))
	if hdr, _ := d.recv(); hdr.MsgID != 0x8001 {
		t.Errorf("location reply msgID = 0x%04X, want 0x8001", hdr.MsgID)
	}

	waitFor(t, 2*time.Second, func() bool {
		return h.col.kindCount(canonical.EventKindPosition) >= 1
	})

	evs, _ := h.col.snapshot()
	var pos *canonical.Event
	for i := range evs {
		if evs[i].Kind == canonical.EventKindPosition {
			pos = &evs[i]
			break
		}
	}
	if pos == nil {
		t.Fatal("no position event was published")
	}

	if pos.DeviceID != id {
		t.Errorf("event device = %q, want %q", pos.DeviceID, id)
	}
	if pos.TenantID != "test" {
		t.Errorf("event tenant = %q, want %q", pos.TenantID, "test")
	}
	if got := pos.Position.Latitude; got < 21.1457 || got > 21.1459 {
		t.Errorf("latitude = %v, want ~21.1458", got)
	}
	if got := pos.Position.SpeedKPH; got < 60.3 || got > 60.5 {
		t.Errorf("speed = %v, want ~60.4", got)
	}
	if !pos.Position.Fixed {
		t.Error("Fixed = false, want true")
	}

	// The SOS bit is mapped by the profile, not hardcoded.
	if len(pos.Alarms) != 1 || pos.Alarms[0].Kind != canonical.AlarmKindSOS {
		t.Errorf("alarms = %+v, want one sos", pos.Alarms)
	}
	// The known TLV surfaces under its profile name, never its raw id.
	if _, ok := pos.Position.Extras["mileage"]; !ok {
		t.Errorf("extras = %+v, want a mileage entry", pos.Position.Extras)
	}

	if h.handler.Stats().Heartbeats.Load() != 1 {
		t.Errorf("heartbeats = %d, want 1", h.handler.Stats().Heartbeats.Load())
	}
}

// TestUnknownMessageIsAcknowledgedNotDropped pins the rule that keeps vendor
// deviations visible: an unrecognised message is answered as unsupported and
// filed as a finding, and the session survives. A device that gets no reply
// retransmits forever.
func TestUnknownMessageIsAcknowledgedNotDropped(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	d := dial(t, h.addr)
	code := d.register()
	if r := d.authenticate(code); r != 0 {
		t.Fatalf("authentication result = %d", r)
	}

	d.send(0x0F42, []byte{0xDE, 0xAD, 0xBE, 0xEF})
	hdr, body := d.recv()
	if hdr.MsgID != 0x8001 {
		t.Fatalf("reply msgID = 0x%04X, want 0x8001", hdr.MsgID)
	}
	if len(body) < 5 || body[4] != 3 {
		t.Errorf("result = %v, want 3 (unsupported)", body)
	}

	waitFor(t, time.Second, func() bool {
		_, fs := h.col.snapshot()
		for _, f := range fs {
			if f.Kind == protocol.FindingKindUnknownMessage && strings.Contains(f.Key, "0F42") {
				return true
			}
		}
		return false
	})

	// The session must still work afterwards.
	d.send(0x0002, nil)
	if hdr, _ := d.recv(); hdr.MsgID != 0x8001 {
		t.Errorf("session broken after an unknown message: 0x%04X", hdr.MsgID)
	}
}

// TestBadChecksumIsRecordedNotFatal covers the same principle for a corrupt
// frame, which a lossy cellular link produces routinely.
func TestBadChecksumIsRecordedNotFatal(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	d := dial(t, h.addr)
	code := d.register()
	if r := d.authenticate(code); r != 0 {
		t.Fatalf("authentication result = %d", r)
	}

	// Hand-build a frame whose checksum is deliberately wrong.
	hdr := header.Header{
		MsgID:           0x0002,
		Props:           header.Properties{VersionFlag: true},
		Version:         message.V2019,
		ProtocolVersion: 1,
		TerminalID:      testTerminal,
		SerialNo:        99,
	}
	payload, err := hdr.Write(nil, profile.Dialect2019)
	if err != nil {
		t.Fatalf("encode header: %v", err)
	}
	bad := frame.Encode(nil, payload)
	bad[len(bad)-2] ^= 0xFF // corrupt the checksum, before the delimiter

	if _, err := d.conn.Write(bad); err != nil {
		t.Fatalf("write corrupt frame: %v", err)
	}

	waitFor(t, 2*time.Second, func() bool {
		_, fs := h.col.snapshot()
		for _, f := range fs {
			if f.Kind == protocol.FindingKindChecksumMismatch {
				return true
			}
		}
		return false
	})

	// And the session survives it.
	d.send(0x0002, nil)
	if got, _ := d.recv(); got.MsgID != 0x8001 {
		t.Errorf("session broken after a bad checksum: 0x%04X", got.MsgID)
	}
}

// TestAuthenticationRejectsUnknownCredential proves a device cannot bind by
// asserting an identity alone. The IMEI is public; the credential is what
// authorises.
func TestAuthenticationRejectsUnknownCredential(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	d := dial(t, h.addr)

	if result := d.authenticate("not-a-real-code"); result == 0 {
		t.Fatal("authentication succeeded with a credential that was never issued")
	}
	if got := h.reg.Count(); got != 0 {
		t.Errorf("bound devices = %d, want 0 after a failed authentication", got)
	}
	if got := h.handler.Stats().AuthFailures.Load(); got != 1 {
		t.Errorf("auth failures = %d, want 1", got)
	}
}

// TestSessionTakeover covers the reconnect case that carrier NAT churn
// produces constantly: the same device connects again while its old socket is
// still open. The new session must win and the old one must close.
func TestSessionTakeover(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	first := dial(t, h.addr)
	code := first.register()
	if r := first.authenticate(code); r != 0 {
		t.Fatalf("first authentication result = %d", r)
	}

	second := dial(t, h.addr)
	if r := second.authenticate(code); r != 0 {
		t.Fatalf("second authentication result = %d", r)
	}

	waitFor(t, 2*time.Second, func() bool { return h.reg.Evictions() == 1 })
	if got := h.reg.Count(); got != 1 {
		t.Errorf("bound devices = %d, want 1 after takeover", got)
	}

	// The surviving session is the new one.
	second.send(0x0002, nil)
	if hdr, _ := second.recv(); hdr.MsgID != 0x8001 {
		t.Errorf("new session not serving: 0x%04X", hdr.MsgID)
	}
}

// TestServerShutdownClosesSessions checks that a clean stop does not leak
// connections.
func TestServerShutdownClosesSessions(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	d := dial(t, h.addr)
	code := d.register()
	if r := d.authenticate(code); r != 0 {
		t.Fatalf("authentication result = %d", r)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.srv.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if got := h.srv.Stats().Active.Load(); got != 0 {
		t.Errorf("active connections = %d after shutdown, want 0", got)
	}

	// Further reads must end rather than hang.
	if err := d.conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := d.conn.Read(buf); err == nil {
		t.Error("connection still readable after shutdown")
	} else if !strings.Contains(err.Error(), "EOF") && !strings.Contains(err.Error(), "closed") &&
		!strings.Contains(err.Error(), "reset") {
		t.Logf("read after shutdown returned %v", err) // informational
	}
}

// waitFor polls cond until it holds or the budget expires.
func waitFor(t *testing.T, budget time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(budget)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("condition not met within %v", budget)
}
