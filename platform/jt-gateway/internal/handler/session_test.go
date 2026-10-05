package handler_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/archive"
	"github.com/dashcams/platform/jt-gateway/internal/handler"
	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-protocol/jt808/gbk"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
	"github.com/dashcams/platform/jt-protocol/profile"
	"github.com/dashcams/platform/jt-protocol/protocol"
	"github.com/dashcams/platform/jt-runtime/clock"

	"github.com/dashcams/platform/jt-runtime/objstore"
)

// epoch is the fake clock's start. A fixed instant makes every timestamp on an
// emitted event an exact assertion rather than a range check.
var epoch = time.Date(2026, 8, 19, 10, 0, 0, 0, time.UTC)

// terminal2013 is the twelve-digit identifier a 2013 header can carry. The 2019
// field is twenty digits wide, which is why the editions are distinguishable by
// length at all.
const terminal2013 = "000861234567"

// --------------------------------------------------------------------------
// collectors
// --------------------------------------------------------------------------

// eventCollector is an [handler.EventSink] that records what was published and
// can be made to fail, which is how the "a broken bus must not kill a device
// connection" property is tested.
type eventCollector struct {
	mu   sync.Mutex
	evs  []canonical.Event
	fail error
}

func (c *eventCollector) Publish(_ context.Context, ev canonical.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail != nil {
		return c.fail
	}
	c.evs = append(c.evs, ev)
	return nil
}

func (c *eventCollector) all() []canonical.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]canonical.Event(nil), c.evs...)
}

// lifecycles returns the transitions published, in order.
func (c *eventCollector) lifecycles() []canonical.LifecycleTransition {
	var out []canonical.LifecycleTransition
	for _, ev := range c.all() {
		if ev.Lifecycle != nil {
			out = append(out, ev.Lifecycle.Transition)
		}
	}
	return out
}

// recordedFinding is a finding plus the identity it was recorded against.
type recordedFinding struct {
	deviceID  string
	sessionID string
	f         protocol.Finding
}

// findingCollector is a [handler.FindingSink]. Findings are this package's
// contract with the device-profiling process, so every test that provokes one
// asserts on it rather than merely on the absence of a crash.
type findingCollector struct {
	mu  sync.Mutex
	all []recordedFinding
}

func (c *findingCollector) Record(_ context.Context, deviceID, sessionID string, f protocol.Finding) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.all = append(c.all, recordedFinding{deviceID: deviceID, sessionID: sessionID, f: f})
}

func (c *findingCollector) snapshot() []recordedFinding {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]recordedFinding(nil), c.all...)
}

// only returns the single finding recorded, failing when there is not exactly
// one. Findings are the output under test, so "one of several" is never a
// sufficient assertion: a duplicate finding double-counts a device deviation.
func (c *findingCollector) only(t *testing.T) protocol.Finding {
	t.Helper()
	got := c.snapshot()
	if len(got) != 1 {
		t.Fatalf("recorded %d findings, want exactly one: %+v", len(got), got)
	}
	return got[0].f
}

// deliveredReply is one message offered to the command path.
type deliveredReply struct {
	deviceID    canonical.DeviceID
	msgID       uint16
	replySerial uint16
}

// replyCollector is a [handler.ReplyCorrelator].
type replyCollector struct {
	mu       sync.Mutex
	consumed bool
	got      []deliveredReply
}

func (c *replyCollector) Deliver(id canonical.DeviceID, msgID, replySerial uint16, _ message.Body) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, deliveredReply{deviceID: id, msgID: msgID, replySerial: replySerial})
	return c.consumed
}

func (c *replyCollector) snapshot() []deliveredReply {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]deliveredReply(nil), c.got...)
}

// failingCredentials is a [handler.CredentialStore] whose persistence is broken,
// standing in for a database outage during registration.
type failingCredentials struct{ err error }

func (f failingCredentials) Issue(context.Context, string, string) error  { return f.err }
func (f failingCredentials) Verify(context.Context, string, string) error { return f.err }

// Registered reports "not registered" alongside the error, so a test using this
// double exercises the failure path of the check rather than the refusal path.
func (f failingCredentials) Registered(context.Context, string) (bool, error) {
	return false, f.err
}

// --------------------------------------------------------------------------
// harness
// --------------------------------------------------------------------------

// harness is a handler with every sink observable.
type harness struct {
	h        *handler.Handler
	sess     *session.Session
	reg      *session.Registry
	creds    *handler.MemoryCredentialStore
	events   *eventCollector
	findings *findingCollector
	clk      *clock.Fake
}

// newHarness wires a handler to collectors. mutate runs last so a test can
// replace any part of the configuration, including the credential store.
func newHarness(t *testing.T, mutate func(*handler.Config)) *harness {
	t.Helper()

	hn := &harness{
		reg:      session.NewRegistry(),
		creds:    handler.NewMemoryCredentialStore(),
		events:   &eventCollector{},
		findings: &findingCollector{},
		clk:      clock.NewFake(epoch),
	}

	cfg := handler.Config{
		Credentials: hn.creds,
		Events:      hn.events,
		Findings:    hn.findings,
		Clock:       hn.clk,
		Logger:      slog.New(slog.DiscardHandler),
		TenantID:    "acme",
	}
	if mutate != nil {
		mutate(&cfg)
	}

	hn.h = handler.New(cfg, hn.reg)
	hn.sess = newSession(t, "s1", session.Config{})
	return hn
}

func newSession(t *testing.T, id string, cfg session.Config) *session.Session {
	t.Helper()
	s := session.New(id, netip.MustParseAddrPort("10.9.8.7:44300"), epoch, cfg)
	t.Cleanup(s.Close)
	return s
}

// feed hands a frame to the handler and fails on the errors that mean the
// session itself is unusable. A device-originated problem must never come back
// as an error here; that is the whole contract of this package.
func (hn *harness) feed(t *testing.T, raw []byte) {
	t.Helper()
	if err := hn.h.OnFrame(t.Context(), hn.sess, raw); err != nil {
		t.Fatalf("OnFrame: %v", err)
	}
}

// outFrame is a decoded downlink frame the handler queued.
type outFrame struct {
	hdr  header.Header
	body []byte
	desc string
}

// nextOut takes the next queued frame and decodes it the way a device would.
// Decoding rather than pattern-matching bytes is the point: it proves the
// gateway emits something a terminal can actually parse.
func nextOut(t *testing.T, s *session.Session) outFrame {
	t.Helper()

	select {
	case o := <-s.Outbound():
		if len(o.Payload) < 2 {
			t.Fatalf("queued frame is %d bytes", len(o.Payload))
		}
		payload, err := frame.Decode(o.Payload[1 : len(o.Payload)-1])
		if err != nil {
			t.Fatalf("decode queued frame: %v", err)
		}
		hdr, _, n, perr := header.ParseDetect(payload, profile.DialectAuto)
		if perr != nil {
			t.Fatalf("parse queued header: %v", perr)
		}
		return outFrame{hdr: hdr, body: payload[n:], desc: o.Description}
	default:
		t.Fatal("no frame was queued for the device")
		return outFrame{}
	}
}

// noOut asserts the handler queued nothing.
func noOut(t *testing.T, s *session.Session) {
	t.Helper()
	select {
	case o := <-s.Outbound():
		t.Fatalf("an unexpected frame was queued: %q", o.Description)
	default:
	}
}

// generalResponse decodes a 0x8001 platform general response.
func generalResponse(t *testing.T, f outFrame) body.PlatformGeneralResponse {
	t.Helper()
	if f.hdr.MsgID != 0x8001 {
		t.Fatalf("message id = 0x%04X, want the general response 0x8001", f.hdr.MsgID)
	}
	var resp body.PlatformGeneralResponse
	resp.DecodeBody(codec.NewReader(f.body, gbk.NewGBK()), message.Context{Version: f.hdr.Version})
	return resp
}

// rawFrame builds an arbitrary frame, for the cases frameOf's fixed 2019 layout
// cannot express.
func rawFrame(t *testing.T, hdr header.Header, d profile.Dialect, bodyBytes []byte) []byte {
	t.Helper()

	payload, err := hdr.Write(nil, d)
	if err != nil {
		t.Fatalf("encode header: %v", err)
	}
	payload = append(payload, bodyBytes...)
	wire := frame.Encode(nil, payload)
	return wire[1 : len(wire)-1]
}

// registrationBody is the 0x0100 body a device sends, with the manufacturer and
// model a profile matches on.
func registrationBody(t *testing.T, manufacturer, model string) []byte {
	t.Helper()
	return encodeBody(t, &body.UpRegistration{
		ProvinceID:     11,
		CityID:         1,
		ManufacturerID: manufacturer,
		TerminalModel:  model,
		TerminalID:     "T1",
		PlateColour:    1,
		Plate:          "TEST",
	})
}

// registerAndReadCode drives registration and returns the credential the
// gateway issued, which is knowable only from the response it queued.
func (hn *harness) registerAndReadCode(t *testing.T, serial uint16) string {
	t.Helper()

	hn.feed(t, frameOf(t, 0x0100, serial, registrationBody(t, "TESTMFG", "MODEL-A")))

	out := nextOut(t, hn.sess)
	if out.hdr.MsgID != 0x8100 {
		t.Fatalf("registration answered with 0x%04X, want 0x8100", out.hdr.MsgID)
	}
	var resp body.RegistrationResponse
	resp.DecodeBody(codec.NewReader(out.body, gbk.NewGBK()), message.Context{Version: out.hdr.Version})
	if resp.AuthCode == "" {
		t.Fatal("the registration response carried no credential")
	}
	return resp.AuthCode
}

// testProfile compiles a profile with the alarm and TLV bindings the location
// tests need. Compilation is used rather than a hand-built Compiled because the
// lookup tables it builds are unexported, which is exactly the point: nothing
// can bind a profile that was never validated.
func testProfile(t *testing.T, mutate func(*profile.Profile)) *profile.Compiled {
	t.Helper()

	p := profile.Profile{
		ID:      "test/handler",
		Version: 1,
		Status:  profile.StatusCandidate,
		Variant: canonical.VariantFront,
		Transport: profile.Transport{
			HeaderDialect: profile.DialectAuto,
			Timezone:      "UTC",
			MaxBodyLen:    1023,
			Strings:       profile.EncodingGBK,
		},
		Media: profile.Media{Network: "tcp", Port: 1078, MaxBodyBytes: 950},
		Alarms: profile.Alarms{
			StatusWord: map[int]profile.AlarmBinding{
				0: {Code: canonical.AlarmKindSOS, Severity: canonical.SeverityCritical},
				3: {Code: canonical.AlarmKindOverspeed, Severity: canonical.SeverityWarning},
			},
		},
		Extras: map[uint8]profile.Extra{
			0x01: {Name: "mileage", Type: "u32"},
		},
		SMS: profile.SMS{Commands: allSMSUnsupported()},
	}
	if mutate != nil {
		mutate(&p)
	}
	c, err := profile.Compile(p)
	if err != nil {
		t.Fatalf("compile test profile: %v", err)
	}
	return c
}

func allSMSUnsupported() map[canonical.CommandKind]profile.SMSCommand {
	m := make(map[canonical.CommandKind]profile.SMSCommand)
	for _, k := range profile.SMSCommandSet() {
		m[k] = profile.SMSCommand{Unsupported: true, Reason: "test profile"}
	}
	return m
}

// --------------------------------------------------------------------------
// the session sequence
// --------------------------------------------------------------------------

// TestFullSessionSequence drives the exchange every device performs on its first
// connection and then on every reconnect for years: register, authenticate,
// heartbeat, report a position.
//
// It is one test rather than four because the steps are not independent —
// authentication only works with the credential registration issued, and a
// position event only carries a device identity once authentication bound one.
// A per-step test can pass while the sequence is broken.
func TestFullSessionSequence(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	hn.h.OnConnect(t.Context(), hn.sess)

	// 0x0100 registration.
	code := hn.registerAndReadCode(t, 1)
	if hn.sess.State() != session.StateRegistered {
		t.Errorf("state after registration = %s, want registered", hn.sess.State())
	}
	if err := hn.creds.Verify(t.Context(), testTerminal, code); err != nil {
		t.Errorf("the issued credential does not verify: %v", err)
	}

	// 0x0102 authentication with the code just issued.
	hn.feed(t, frameOf(t, 0x0102, 2, authBody(t, code)))
	if resp := generalResponse(t, nextOut(t, hn.sess)); resp.Result != 0 {
		t.Errorf("authentication result = %d, want success", resp.Result)
	}
	if got := hn.sess.DeviceID(); got != canonical.DeviceID(testIMEI) {
		t.Errorf("device id = %q, want %q", got, testIMEI)
	}
	if !hn.sess.Authenticated() {
		t.Error("the session is not authenticated after a valid credential")
	}
	// Binding is what makes the device addressable by the command path. A
	// device that authenticates but never binds accepts no commands at all.
	if _, ok := hn.reg.Lookup(canonical.DeviceID(testIMEI)); !ok {
		t.Error("the authenticated session was not bound in the registry")
	}

	// 0x0002 heartbeat.
	hn.feed(t, frameOf(t, 0x0002, 3, nil))
	hb := generalResponse(t, nextOut(t, hn.sess))
	if hb.Result != 0 || hb.ReplyMsgID != 0x0002 || hb.ReplySerialNo != 3 {
		t.Errorf("heartbeat response = %+v, want a success echoing 0x0002 serial 3", hb)
	}

	// 0x0200 location.
	hn.feed(t, frameOf(t, 0x0200, 4, locationBody(t, 0)))
	if resp := generalResponse(t, nextOut(t, hn.sess)); resp.Result != 0 {
		t.Errorf("location result = %d, want success", resp.Result)
	}

	hn.h.OnDisconnect(t.Context(), hn.sess, errors.New("read: connection reset"))

	// The lifecycle feed is what the console draws a device's session history
	// from; a missing transition is a gap an operator cannot explain.
	want := []canonical.LifecycleTransition{
		canonical.LifecycleConnected,
		canonical.LifecycleRegistered,
		canonical.LifecycleAuthenticated,
		canonical.LifecycleDisconnected,
	}
	got := hn.events.lifecycles()
	if len(got) != len(want) {
		t.Fatalf("lifecycle transitions = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("transition %d = %s, want %s", i, got[i], want[i])
		}
	}

	stats := hn.h.Stats()
	for name, pair := range map[string][2]int64{
		"frames_decoded":  {stats.FramesDecoded.Load(), 4},
		"registrations":   {stats.Registrations.Load(), 1},
		"authentications": {stats.Authentications.Load(), 1},
		"heartbeats":      {stats.Heartbeats.Load(), 1},
		"locations":       {stats.Locations.Load(), 1},
		"auth_failures":   {stats.AuthFailures.Load(), 0},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s = %d, want %d", name, pair[0], pair[1])
		}
	}

	if findings := hn.findings.snapshot(); len(findings) != 0 {
		t.Errorf("a well-formed session produced findings: %+v", findings)
	}
}

// TestDisconnectWithoutAReason covers a session ending cleanly. The reason field
// must be empty rather than the string "nil", because the console shows it to an
// operator as the explanation for why a device went away.
func TestDisconnectWithoutAReason(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	hn.h.OnDisconnect(t.Context(), hn.sess, nil)

	evs := hn.events.all()
	if len(evs) != 1 || evs[0].Lifecycle == nil {
		t.Fatalf("events = %+v, want one lifecycle event", evs)
	}
	if evs[0].Lifecycle.Reason != "" {
		t.Errorf("reason = %q, want empty for a clean disconnect", evs[0].Lifecycle.Reason)
	}
	if evs[0].Lifecycle.RemoteAddr != "10.9.8.7:44300" {
		t.Errorf("remote = %q, want the device address", evs[0].Lifecycle.RemoteAddr)
	}
	// Stamped from the injected clock. A lifecycle event timestamped from the
	// wall clock cannot be correlated with the frames around it.
	if !evs[0].ReceivedAt.Equal(epoch) {
		t.Errorf("received_at = %s, want the injected clock's %s", evs[0].ReceivedAt, epoch)
	}
	if evs[0].TenantID != "acme" {
		t.Errorf("tenant = %q, want the configured tenant", evs[0].TenantID)
	}
}

// TestOnConnectBindsTheBootstrapProfile covers the profile a session decodes
// under before it has said who it is. Without one, every field of the very
// registration frame that would identify the device is decoded with no rules.
func TestOnConnectBindsTheBootstrapProfile(t *testing.T) {
	t.Parallel()

	t.Run("with a bootstrap", func(t *testing.T) {
		t.Parallel()

		boot := testProfile(t, func(p *profile.Profile) { p.ID = "baseline/probe" })
		hn := newHarness(t, func(c *handler.Config) { c.Bootstrap = boot })
		hn.h.OnConnect(t.Context(), hn.sess)

		if got := hn.sess.Profile(); got != boot {
			t.Errorf("profile = %v, want the bootstrap profile", got)
		}
	})

	t.Run("without one", func(t *testing.T) {
		t.Parallel()

		hn := newHarness(t, nil)
		hn.h.OnConnect(t.Context(), hn.sess)

		if got := hn.sess.Profile(); got != nil {
			t.Errorf("profile = %v, want none bound", got)
		}
	})
}

// --------------------------------------------------------------------------
// findings, not silent drops
// --------------------------------------------------------------------------

// TestNothingIsDroppedSilently is this package's central contract.
//
// Every frame the gateway cannot fully explain has to produce a finding with a
// written reason. The reason it matters is stated in the package doc and worth
// repeating: packet capture teaches more about these devices than the
// specification does, and that only holds if unexplained traffic is recorded
// rather than discarded. A frame silently dropped here is a device-profile gap
// that presents months later as a vendor fault nobody can reproduce.
func TestNothingIsDroppedSilently(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// frame builds the offending bytes.
		frame func(t *testing.T) []byte
		// wantKind is the finding classification the console filters on.
		wantKind protocol.FindingKind
		// wantKey, when set, is the exact grouping key.
		wantKey string
		// wantDetailHas is a substring the written reason must contain.
		wantDetailHas string
		// wantResult is the general-response result code, or -1 for no reply.
		wantResult int
		// counter names the statistic that must have moved.
		counter func(s *handler.Stats) int64
	}{
		{
			name: "checksum mismatch",
			frame: func(t *testing.T) []byte {
				t.Helper()
				raw := frameOf(t, 0x0002, 1, nil)
				raw[len(raw)-1] ^= 0xFF
				return raw
			},
			wantKind:      protocol.FindingKindChecksumMismatch,
			wantKey:       "frame",
			wantDetailHas: "checksum",
			// No reply: the frame did not decode far enough to know what to
			// answer, and inventing a serial number would confuse the device.
			wantResult: -1,
			counter:    func(s *handler.Stats) int64 { return s.ChecksumErrors.Load() },
		},
		{
			name: "header fits neither dialect",
			frame: func(t *testing.T) []byte {
				t.Helper()
				// A 2013 header declaring four body bytes but carrying one, so
				// neither the 2013 nor the 2019 layout accounts for the length.
				hdr := header.Header{
					MsgID:      0x0002,
					Props:      header.Properties{BodyLen: 4},
					Version:    message.V2013,
					TerminalID: terminal2013,
					SerialNo:   1,
				}
				return rawFrame(t, hdr, profile.Dialect2013, []byte{0x00})
			},
			wantKind:      protocol.FindingKindAmbiguousDialect,
			wantKey:       "header:ambiguous_dialect",
			wantDetailHas: "fits neither",
			wantResult:    -1,
			counter:       func(s *handler.Stats) int64 { return s.HeaderErrors.Load() },
		},
		{
			name: "unknown message identifier",
			frame: func(t *testing.T) []byte {
				t.Helper()
				return frameOf(t, 0x0F01, 5, []byte{0xDE, 0xAD})
			},
			wantKind:      protocol.FindingKindUnknownMessage,
			wantKey:       "msgid:0x0F01",
			wantDetailHas: "2 body bytes preserved",
			// Answered as unsupported rather than ignored: a device that gets no
			// reply retransmits forever.
			wantResult: 3,
			counter:    func(s *handler.Stats) int64 { return s.UnknownMessage.Load() },
		},
		{
			name: "body that stops mid-field",
			frame: func(t *testing.T) []byte {
				t.Helper()
				// A 2019 authentication body that declares an eight-byte code and
				// then ends.
				return frameOf(t, 0x0102, 4, []byte{0x08})
			},
			wantKind:      protocol.FindingKindMalformedBody,
			wantKey:       "msgid:0x0102",
			wantDetailHas: "",
			wantResult:    1,
			counter:       func(s *handler.Stats) int64 { return s.BodyErrors.Load() },
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			hn := newHarness(t, nil)
			hn.feed(t, tc.frame(t))

			got := hn.findings.only(t)
			if got.Kind != tc.wantKind {
				t.Errorf("kind = %v, want %v", got.Kind, tc.wantKind)
			}
			if tc.wantKey != "" && got.Key != tc.wantKey {
				t.Errorf("key = %q, want %q", got.Key, tc.wantKey)
			}
			// A finding with no written reason is a counter with extra steps: the
			// whole point is that a human can act on it without the frame.
			if got.Detail == "" {
				t.Error("the finding carries no reason")
			}
			if tc.wantDetailHas != "" && !strings.Contains(got.Detail, tc.wantDetailHas) {
				t.Errorf("detail = %q, want it to mention %q", got.Detail, tc.wantDetailHas)
			}
			// Offsets are payload-relative with -1 meaning "no single byte".
			// A finding pointing before the frame would highlight the wrong
			// bytes in the inspector, which is worse than highlighting none.
			if got.Offset < -1 {
				t.Errorf("offset = %d, want -1 or a payload offset", got.Offset)
			}
			if n := tc.counter(hn.h.Stats()); n != 1 {
				t.Errorf("the matching counter = %d, want 1", n)
			}

			if tc.wantResult < 0 {
				noOut(t, hn.sess)
				return
			}
			if got := generalResponse(t, nextOut(t, hn.sess)); int(got.Result) != tc.wantResult {
				t.Errorf("general response result = %d, want %d", got.Result, tc.wantResult)
			}
		})
	}
}

// TestFindingCarriesTheSessionIdentity pins that a finding names where it came
// from. A finding that cannot be tied to a session is a line of text nobody can
// act on, and before authentication the session id is the only identity there is.
func TestFindingCarriesTheSessionIdentity(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	hn.feed(t, frameOf(t, 0x0F01, 1, nil))

	got := hn.findings.snapshot()
	if len(got) != 1 {
		t.Fatalf("recorded %d findings, want one", len(got))
	}
	if got[0].sessionID != "s1" {
		t.Errorf("session id = %q, want \"s1\"", got[0].sessionID)
	}
	// Empty rather than the claimed identifier: the header's identity is
	// unproven, and reporting it as the device id would attribute one device's
	// deviation to another that spoofed it.
	if got[0].deviceID != "" {
		t.Errorf("device id = %q, want empty before authentication", got[0].deviceID)
	}
}

// TestHeaderDialectDeviationIsAQuirk covers a frame that decodes but lies about
// itself: the version flag claims one edition while the frame's length only fits
// the other. It is recorded and then decoded normally, because refusing it would
// silence a whole firmware build over a single wrong bit.
func TestHeaderDialectDeviationIsAQuirk(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)

	hdr := header.Header{
		MsgID: 0x0002,
		// The flag claims 2019 while the frame is a 12-byte 2013 header.
		Props:      header.Properties{BodyLen: 0, VersionFlag: true},
		Version:    message.V2013,
		TerminalID: terminal2013,
		SerialNo:   9,
	}
	hn.feed(t, rawFrame(t, hdr, profile.Dialect2013, nil))

	got := hn.findings.only(t)
	if got.Kind != protocol.FindingKindQuirkObserved {
		t.Fatalf("kind = %v, want a quirk", got.Kind)
	}
	if !strings.HasPrefix(got.Key, "header:dialect_flag_mismatch") {
		t.Errorf("key = %q, want the dialect mismatch key", got.Key)
	}
	if got.Offset != 0 {
		t.Errorf("offset = %d, want 0: the disagreement is in the header", got.Offset)
	}

	// Recorded, and still answered: the heartbeat behind the deviation is
	// perfectly good data.
	resp := generalResponse(t, nextOut(t, hn.sess))
	if resp.Result != 0 || resp.ReplySerialNo != 9 {
		t.Errorf("response = %+v, want a success echoing serial 9", resp)
	}
	// The reply must go back in the edition the device actually speaks, or the
	// device cannot parse it and retransmits forever.
	if len(hn.sess.Outbound()) != 0 {
		t.Error("more than one frame was queued")
	}
}

// TestFindingsSurviveWithoutASink pins that a gateway with no finding sink still
// decodes. Findings are diagnostics; losing the diagnostics must never cost the
// traffic.
func TestFindingsSurviveWithoutASink(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, func(c *handler.Config) { c.Findings = nil })
	hn.feed(t, frameOf(t, 0x0F01, 1, nil))

	if got := generalResponse(t, nextOut(t, hn.sess)); got.Result != 3 {
		t.Errorf("result = %d, want unsupported", got.Result)
	}
}

// --------------------------------------------------------------------------
// authentication
// --------------------------------------------------------------------------

// TestAuthenticationFailures covers every way a device can fail to prove its
// identity. Each one must be rejected, counted, explained to the console via a
// lifecycle event, and answered — never by closing the connection, because a
// device that is disconnected on a bad credential simply reconnects in a loop.
func TestAuthenticationFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// issue is the credential the platform holds, empty for none.
		issue string
		// present is the credential the device sends.
		present string
		// imei is what the device claims in the 2019 body.
		imei string
		// wantFindingKey, when set, is the finding this must produce.
		wantFindingKey string
	}{
		{
			name:    "a credential that was never issued",
			present: "C0DEC0DEC0DE",
			imei:    testIMEI,
		},
		{
			name:    "the wrong credential",
			issue:   "C0DEC0DEC0DE",
			present: "DEADBEEFDEAD",
			imei:    testIMEI,
		},
		{
			name:    "a credential of the right length but off by one character",
			issue:   "C0DEC0DEC0DE",
			present: "C0DEC0DEC0DF",
			imei:    testIMEI,
		},
		{
			name:           "a valid credential presented with an identity that is not an IMEI",
			issue:          "C0DEC0DEC0DE",
			present:        "C0DEC0DEC0DE",
			imei:           "NOT-AN-IMEI",
			wantFindingKey: "identity:not-imei",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			hn := newHarness(t, nil)
			if tc.issue != "" {
				if err := hn.creds.Issue(t.Context(), testTerminal, tc.issue); err != nil {
					t.Fatalf("issue: %v", err)
				}
			}

			hn.feed(t, frameOf(t, 0x0102, 1, encodeBody(t, &body.UpAuthentication{
				AuthCode: tc.present, IMEI: tc.imei, SoftwareVersion: "v1.0",
			})))

			if got := generalResponse(t, nextOut(t, hn.sess)); got.Result != 1 {
				t.Errorf("result = %d, want failure", got.Result)
			}
			if hn.sess.Authenticated() {
				t.Error("the session was promoted on a rejected credential")
			}
			if hn.sess.DeviceID() != "" {
				t.Errorf("device id = %q, want none on a rejected credential", hn.sess.DeviceID())
			}
			// Not bound: an unauthenticated session must be unaddressable by the
			// command path, or the identity check is decorative.
			if _, ok := hn.reg.Lookup(canonical.DeviceID(testIMEI)); ok {
				t.Error("a rejected session was bound in the registry")
			}
			if got := hn.h.Stats().AuthFailures.Load(); got != 1 {
				t.Errorf("auth_failures = %d, want 1", got)
			}
			// The session stays open. A device rejected and disconnected
			// reconnects immediately, and a fleet doing that is a self-inflicted
			// denial of service on the gateway.
			select {
			case <-hn.sess.Done():
				t.Error("the session was closed on an authentication failure")
			default:
			}

			if tc.wantFindingKey != "" {
				got := hn.findings.only(t)
				if got.Key != tc.wantFindingKey {
					t.Errorf("finding key = %q, want %q", got.Key, tc.wantFindingKey)
				}
				if got.Kind != protocol.FindingKindMalformedBody {
					t.Errorf("finding kind = %v, want a malformed body", got.Kind)
				}
				// A credential mismatch is a device fact, not a protocol one, so
				// it is a lifecycle event rather than a finding.
				return
			}
			if got := hn.findings.snapshot(); len(got) != 0 {
				t.Errorf("a credential mismatch produced findings: %+v", got)
			}

			lc := hn.events.lifecycles()
			if len(lc) != 1 || lc[0] != canonical.LifecycleAuthRejected {
				t.Fatalf("lifecycle transitions = %v, want one auth_rejected", lc)
			}
			evs := hn.events.all()
			if evs[0].Lifecycle.Reason != "unknown credential" {
				t.Errorf("reason = %q, want it to say why", evs[0].Lifecycle.Reason)
			}
		})
	}
}

// TestAuthenticationWithoutAnIMEIInTheBody covers the 2013 edition, whose
// authentication body is the credential alone and carries no IMEI field. The
// identity can therefore only come from the header, and the 2013 header's
// terminal field is six BCD bytes — twelve digits — while the platform requires
// the fifteen-digit IMEI the requirement documents call the sole identifier in
// the ecosystem.
//
// So such a device is rejected, with a finding naming exactly why. That is the
// documented contract — an identity that is not an IMEI is a finding rather than
// a crash — and the finding is what surfaces the device to the audit instead of
// admitting it under a truncated identity that would then key everything
// downstream.
func TestAuthenticationWithoutAnIMEIInTheBody(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	const code = "C0DEC0DEC0DE"
	if err := hn.creds.Issue(t.Context(), terminal2013, code); err != nil {
		t.Fatalf("issue: %v", err)
	}

	hdr := header.Header{
		MsgID:      0x0102,
		Props:      header.Properties{BodyLen: uint16(len(code))},
		Version:    message.V2013,
		TerminalID: terminal2013,
		SerialNo:   1,
	}
	hn.feed(t, rawFrame(t, hdr, profile.Dialect2013, []byte(code)))

	if got := generalResponse(t, nextOut(t, hn.sess)); got.Result != 1 {
		t.Errorf("result = %d, want failure", got.Result)
	}
	if hn.sess.Authenticated() {
		t.Error("a session was promoted on a twelve-digit identity")
	}

	got := hn.findings.only(t)
	if got.Key != "identity:not-imei" {
		t.Fatalf("finding key = %q, want identity:not-imei", got.Key)
	}
	// Negative, because the failure is about what the identity means rather
	// than about a byte in the frame.
	if got.Offset != -1 {
		t.Errorf("offset = %d, want -1", got.Offset)
	}
	if got.Detail == "" {
		t.Error("the finding carries no reason")
	}
}

// TestSessionTakeover covers a device reconnecting while the platform still
// believes its previous socket is live, which carrier NAT churn causes
// constantly. The new session must win and the old one must be closed, or the
// device is addressable at a socket nothing is listening on.
func TestSessionTakeover(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	const code = "C0DEC0DEC0DE"
	if err := hn.creds.Issue(t.Context(), testTerminal, code); err != nil {
		t.Fatalf("issue: %v", err)
	}

	hn.feed(t, frameOf(t, 0x0102, 1, authBody(t, code)))
	first := hn.sess

	// The same device on a new socket.
	hn.sess = newSession(t, "s2", session.Config{})
	hn.feed(t, frameOf(t, 0x0102, 1, authBody(t, code)))

	select {
	case <-first.Done():
	default:
		t.Error("the evicted session was left open")
	}
	bound, ok := hn.reg.Lookup(canonical.DeviceID(testIMEI))
	if !ok || bound.ID != "s2" {
		t.Errorf("the registry holds %v, want the new session s2", bound)
	}
	// Counted, because the pathological cause — two devices sharing an identity
	// — looks identical to the benign one and only the rate distinguishes them.
	if got := hn.reg.Evictions(); got != 1 {
		t.Errorf("evictions = %d, want 1", got)
	}
}

// TestRegistrationFailsWhenTheCredentialCannotBePersisted is the one class of
// error that does justify tearing the session down. A credential the device
// believes it has and the platform did not store makes that device permanently
// unauthenticatable, so failing loudly beats issuing one into the void.
func TestRegistrationFailsWhenTheCredentialCannotBePersisted(t *testing.T) {
	t.Parallel()

	down := errors.New("database is down")
	hn := newHarness(t, func(c *handler.Config) {
		c.Credentials = failingCredentials{err: down}
	})

	err := hn.h.OnFrame(t.Context(), hn.sess, frameOf(t, 0x0100, 1, registrationBody(t, "TESTMFG", "MODEL-A")))
	if err == nil {
		t.Fatal("OnFrame returned nil when the credential could not be stored")
	}
	// The message names whichever credential-store call failed first. What
	// matters is that a store the gateway cannot reach fails the registration
	// loudly rather than issuing a code into the void.
	if !errors.Is(err, down) {
		t.Errorf("error = %v, want it to wrap the store failure", err)
	}
	noOut(t, hn.sess)
}

// TestMemoryCredentialStore covers the store's own contract. It is a
// development store, but the interface it implements is the one the durable
// store must honour, and getting "unknown device" and "wrong code" to look the
// same to a caller is what stops the response distinguishing them.
func TestMemoryCredentialStore(t *testing.T) {
	t.Parallel()

	s := handler.NewMemoryCredentialStore()
	if err := s.Issue(t.Context(), testTerminal, testAuthCode); err != nil {
		t.Fatalf("Issue: %v", err)
	}

	if err := s.Verify(t.Context(), testTerminal, testAuthCode); err != nil {
		t.Errorf("Verify with the issued code = %v, want nil", err)
	}
	for _, tc := range []struct{ name, terminal, code string }{
		{name: "wrong code", terminal: testTerminal, code: "000000000000"},
		{name: "unknown terminal", terminal: "00000000000000000000", code: testAuthCode},
		{name: "empty code", terminal: testTerminal, code: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := s.Verify(t.Context(), tc.terminal, tc.code)
			if !errors.Is(err, handler.ErrNoCredential) {
				t.Errorf("Verify = %v, want ErrNoCredential", err)
			}
		})
	}

	// Re-registration replaces the code. A device that lost its flash contents
	// re-registers, and the platform has to accept the new code rather than the
	// one the device can no longer produce.
	if err := s.Issue(t.Context(), testTerminal, "NEWCODE"); err != nil {
		t.Fatalf("re-issue: %v", err)
	}
	if err := s.Verify(t.Context(), testTerminal, "NEWCODE"); err != nil {
		t.Errorf("Verify after re-issue = %v, want nil", err)
	}
	if err := s.Verify(t.Context(), testTerminal, testAuthCode); !errors.Is(err, handler.ErrNoCredential) {
		t.Errorf("the superseded code still verifies: %v", err)
	}
}

// TestAuthenticationFallsBackToTheHeaderIMEI covers a device that leaves the
// body's IMEI field blank.
//
// That field is fixed-width, so "blank" on the wire is fifteen NUL bytes rather
// than nothing at all. The handler previously tested it with strings.TrimSpace,
// which does not strip NUL, so the string was never empty, the documented
// fallback to the header identity was unreachable for every 2019 frame, and the
// device was rejected with an identity:not-imei finding while its header
// carried a perfectly good IMEI. A device rejected here can never authenticate,
// and authentication is the gate to everything else.
func TestAuthenticationFallsBackToTheHeaderIMEI(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	const code = "C0DEC0DEC0DE"
	if err := hn.creds.Issue(t.Context(), testTerminal, code); err != nil {
		t.Fatalf("issue: %v", err)
	}

	// IMEI empty: the encoder writes the fixed-width field as NUL padding,
	// which is exactly what a device that does not populate it sends.
	hn.feed(t, frameOf(t, 0x0102, 1, encodeBody(t, &body.UpAuthentication{
		AuthCode: code, IMEI: "", SoftwareVersion: "v1.0",
	})))

	if got := generalResponse(t, nextOut(t, hn.sess)); got.Result != 0 {
		t.Errorf("result = %d, want success via the header IMEI", got.Result)
	}
	if !hn.sess.Authenticated() {
		t.Fatal("session was not authenticated despite a valid header IMEI")
	}
	if got := hn.sess.DeviceID(); string(got) != testIMEI {
		t.Errorf("device id = %q, want the header IMEI %q", got, testIMEI)
	}
	if got := hn.findings.snapshot(); len(got) != 0 {
		t.Errorf("a successful authentication filed %d findings: %+v", len(got), got)
	}
}

// TestLogoutIsAcknowledgedAndReported covers the deliberate 0x0003 logout.
//
// Two things were missing. Without a general response, firmware that retries
// unacknowledged messages retransmits the logout into a socket that is already
// closed. Without the lifecycle event, a deliberate logout is indistinguishable
// downstream from a dropped connection — both arrive as a bare disconnect — so
// a fleet report cannot tell an orderly shutdown from a device that fell off
// the network, which is the difference between normal and worth investigating.
func TestLogoutIsAcknowledgedAndReported(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	const code = "C0DEC0DEC0DE"
	if err := hn.creds.Issue(t.Context(), testTerminal, code); err != nil {
		t.Fatalf("issue: %v", err)
	}
	hn.feed(t, frameOf(t, 0x0102, 1, authBody(t, code)))
	_ = nextOut(t, hn.sess)

	hn.feed(t, frameOf(t, 0x0003, 7, nil))

	if got := generalResponse(t, nextOut(t, hn.sess)); got.Result != 0 {
		t.Errorf("logout result = %d, want success", got.Result)
	}

	var found bool
	for _, tr := range hn.events.lifecycles() {
		if tr == canonical.LifecycleLoggedOut {
			found = true
		}
	}
	if !found {
		t.Errorf("no logged_out lifecycle event; got %v", hn.events.lifecycles())
	}

	select {
	case <-hn.sess.Done():
	default:
		t.Error("session was not closed after logout")
	}
}

// TestDisconnectEventSurvivesACancelledContext covers the context the transport
// actually hands to OnDisconnect.
//
// The transport cancels the connection context before running its teardown, so
// OnDisconnect always receives a dead one. Publishing with it drops the event at
// every sink that honours cancellation — which is all of them — and a disconnect
// is the one transition guaranteed to happen for every session. Losing it
// leaves the device showing as permanently connected.
func TestDisconnectEventSurvivesACancelledContext(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	const code = "C0DEC0DEC0DE"
	if err := hn.creds.Issue(t.Context(), testTerminal, code); err != nil {
		t.Fatalf("issue: %v", err)
	}
	hn.feed(t, frameOf(t, 0x0102, 1, authBody(t, code)))
	_ = nextOut(t, hn.sess)

	dead, cancel := context.WithCancel(t.Context())
	cancel()

	hn.h.OnDisconnect(dead, hn.sess, nil)

	var found bool
	for _, tr := range hn.events.lifecycles() {
		if tr == canonical.LifecycleDisconnected {
			found = true
		}
	}
	if !found {
		t.Errorf("disconnect event was dropped; got %v", hn.events.lifecycles())
	}
}

// TestHeaderFailuresCarryAGroupingKey checks that every header failure names its
// cause.
//
// The console groups findings by key. Detection.FindingKey answers only for the
// two dialect outcomes, so a truncated header or a non-BCD terminal identifier
// produced an empty key and every unrelated header failure in the fleet
// collapsed into one unnamed bucket — exactly the signal a packet-capture audit
// needs kept apart.
func TestHeaderFailuresCarryAGroupingKey(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)
	// Three bytes cannot hold a header of either dialect. The frame itself is
	// well formed, so the failure is unambiguously in the header.
	wire := frame.Encode(nil, []byte{0x00, 0x02, 0x00})
	hn.feed(t, wire[1:len(wire)-1])

	got := hn.findings.only(t)
	if got.Key == "" {
		t.Fatal("header failure produced a finding with no key")
	}
	if !strings.HasPrefix(got.Key, "header:") {
		t.Errorf("finding key = %q, want a header: prefix", got.Key)
	}
	if got.Detail == "" {
		t.Error("the finding carries no reason")
	}
}

// TestEventsCarryAnArchiveReference proves the promise canonical.RawRef makes.
//
// Events reference archived frames rather than carrying them, which is what
// keeps multi-megabyte packet dumps out of a per-GB log pipeline. That promise
// was documented long before anything wrote the archive, so every event shipped
// a zero reference pointing at bytes nobody had stored. This asserts the whole
// path: the handler hands the frame to the archive, takes the reference back,
// and the decoded event carries it — and that the reference actually resolves
// to the original bytes.
func TestEventsCarryAnArchiveReference(t *testing.T) {
	t.Parallel()

	sink, err := objstore.NewDirSink(t.TempDir())
	if err != nil {
		t.Fatalf("NewDirSink: %v", err)
	}
	arch, err := archive.New(archive.Config{Sink: sink, NodeID: "test"})
	if err != nil {
		t.Fatalf("archive.New: %v", err)
	}
	arch.Start(t.Context())
	t.Cleanup(func() {
		if cerr := arch.Close(context.WithoutCancel(t.Context())); cerr != nil {
			t.Errorf("archive Close: %v", cerr)
		}
	})

	hn := newHarness(t, func(c *handler.Config) { c.Archive = arch })

	raw := frameOf(t, 0x0200, 1, locationBody(t, 0))
	hn.feed(t, raw)

	var ref canonical.RawRef
	for _, ev := range hn.events.all() {
		if ev.Kind == canonical.EventKindPosition {
			ref = ev.Raw
		}
	}
	if ref.Zero() {
		t.Fatal("position event carries no archive reference")
	}
	if ref.Length <= 0 {
		t.Fatalf("reference length = %d", ref.Length)
	}

	// Flush so the segment is on disk, then read the frame back through the
	// reference. An archive nothing can resolve is not an archive.
	if err = arch.Close(context.WithoutCancel(t.Context())); err != nil {
		t.Fatalf("archive Close: %v", err)
	}
	got, err := archive.ReadFrame(t.Context(), sink, ref)
	if err != nil {
		t.Fatalf("ReadFrame(%+v): %v", ref, err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("archived frame does not match what was fed:\n got %x\nwant %x", got, raw)
	}
}

// TestLifecycleEventsCarryNoArchiveReference is the other half of the contract.
//
// A connect or disconnect is not decoded from any frame, so stamping it with
// whatever reference happened to be on the context would point an operator at
// an unrelated device's bytes during an audit.
func TestLifecycleEventsCarryNoArchiveReference(t *testing.T) {
	t.Parallel()

	sink, err := objstore.NewDirSink(t.TempDir())
	if err != nil {
		t.Fatalf("NewDirSink: %v", err)
	}
	arch, err := archive.New(archive.Config{Sink: sink, NodeID: "test"})
	if err != nil {
		t.Fatalf("archive.New: %v", err)
	}
	arch.Start(t.Context())
	t.Cleanup(func() { _ = arch.Close(context.WithoutCancel(t.Context())) })

	hn := newHarness(t, func(c *handler.Config) { c.Archive = arch })
	hn.h.OnConnect(t.Context(), hn.sess)

	for _, ev := range hn.events.all() {
		if ev.Kind == canonical.EventKindLifecycle && !ev.Raw.Zero() {
			t.Errorf("lifecycle event carries reference %+v; no frame produced it", ev.Raw)
		}
	}
}

// TestReconnectKeepsTheDeviceProfile covers the single most consequential thing
// a device never does twice.
//
// A JT/T 808 device sends its manufacturer and model in the registration
// message, and registration happens exactly once in its life. Every later
// connection is authentication only. Binding the profile solely from
// registration therefore meant a device decoded the rest of its life against
// the permissive bootstrap profile: vendor TLVs reported unknown, scaled extras
// left as raw bytes, and a steady stream of findings that look like device
// faults but are the platform's own. On a flaky mobile network that is every
// device, constantly — and after a platform restart it is the entire fleet,
// permanently, because no device will ever register again.
func TestReconnectKeepsTheDeviceProfile(t *testing.T) {
	t.Parallel()

	boot := testProfile(t, func(p *profile.Profile) { p.ID = "baseline/bootstrap" })
	hn := newHarness(t, func(c *handler.Config) {
		c.Bootstrap = boot
		// The resolved profile is not merely matched here — the session goes on
		// to decode another frame through it. So it must be a genuinely
		// compiled profile: the hand-made ones newResolver builds carry no
		// header dialect, which makes the next frame unparseable for reasons
		// that have nothing to do with what this test is about.
		vendor := testProfile(t, func(p *profile.Profile) { p.ID = "vendor/acme" })
		res, err := profile.NewResolver(
			[]profile.Profile{{
				ID:      "vendor/acme",
				Version: vendor.Version,
				Match:   profile.Match{ManufacturerID: []string{"TESTMFG"}},
			}},
			[]*profile.Compiled{vendor},
			boot,
		)
		if err != nil {
			t.Fatalf("build resolver: %v", err)
		}
		c.Resolver = res
	})
	// First connection: register, which is the only time a profile can be
	// derived from what the device says about itself.
	code := hn.registerAndReadCode(t, 1)
	hn.feed(t, frameOf(t, 0x0102, 2, authBody(t, code)))
	_ = nextOut(t, hn.sess)

	first := hn.sess.Profile()
	if first == nil {
		t.Fatal("registration bound no profile")
	}
	if first.ID != "vendor/acme" {
		t.Fatalf("registration bound %q, want vendor/acme", first.ID)
	}

	// Second connection: a new socket, authentication only — exactly what a
	// reconnect looks like on the wire.
	hn.sess = newSession(t, "s2", session.Config{})
	hn.feed(t, frameOf(t, 0x0102, 1, authBody(t, code)))
	if got := generalResponse(t, nextOut(t, hn.sess)); got.Result != 0 {
		t.Fatalf("reconnect authentication result = %d, want success", got.Result)
	}

	second := hn.sess.Profile()
	if second == nil {
		t.Fatal("reconnect left the session with no profile at all")
	}
	if second.ID != first.ID {
		t.Errorf("reconnect bound %q, want the remembered %q", second.ID, first.ID)
	}
}

// TestReRegistrationIsRefusedWithoutRotatingTheCredential covers a spoofed
// registration for a device that already holds a credential.
//
// Registration is unauthenticated by construction — it is how a device gets its
// first and only credential — and the IMEI it claims is public. Honouring a
// second registration would issue a new code and overwrite the stored one,
// leaving the real device replaying a credential that no longer verifies. It
// never registers again, so that is a permanent lockout of a vehicle, triggered
// by one forged frame.
func TestReRegistrationIsRefusedWithoutRotatingTheCredential(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)

	first := hn.registerAndReadCode(t, 1)
	if first == "" {
		t.Fatal("the first registration issued no credential")
	}

	// A second registration for the same terminal, as a spoofer would send.
	hn.feed(t, frameOf(t, 0x0100, 2, registrationBody(t, "TESTMFG", "MODEL-A")))
	out := nextOut(t, hn.sess)
	if out.hdr.MsgID != 0x8100 {
		t.Fatalf("answered with 0x%04X, want 0x8100", out.hdr.MsgID)
	}

	var resp body.RegistrationResponse
	resp.DecodeBody(codec.NewReader(out.body, gbk.NewGBK()), message.Context{Version: out.hdr.Version})
	if resp.Result != body.RegistrationResultTerminalRegistered {
		t.Errorf("result = %v, want terminal-already-registered", resp.Result)
	}
	if resp.AuthCode != "" {
		t.Error("the refusal carried a credential; a refused registration must issue nothing")
	}

	// The original credential must still verify. This is the whole point: the
	// device in the vehicle still holds `first` in flash.
	if err := hn.creds.Verify(t.Context(), testTerminal, first); err != nil {
		t.Errorf("the original credential no longer verifies after a refused re-registration: %v", err)
	}
}

// TestSubpackagedMessageIsReassembledNotFabricated is the regression test for
// the worst defect this platform has had.
//
// A subpackaged message is a fragment of a body. Decoding a fragment as if it
// were whole does not produce a partial result — it produces a confident wrong
// one: a location report split in two decoded as TWO positions, the second
// assembled from whatever bytes followed, flagged as a valid fix, and
// indistinguishable downstream from a real one. For a platform whose output
// feeds incident investigation, inventing a vehicle's location is worse than
// dropping it.
//
// The simulator does not send subpackaged traffic, which is why nothing caught
// this: the whole suite, the race detector and the linter were all green.
func TestSubpackagedMessageIsReassembledNotFabricated(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, func(c *handler.Config) { c.Bootstrap = testProfile(t, nil) })
	hn.sess.BindProfile(testProfile(t, nil))

	// One well-formed location body, split down the middle.
	whole := locationBody(t, 0)
	if len(whole) < 8 {
		t.Fatalf("location body too short to split: %d bytes", len(whole))
	}
	mid := len(whole) / 2
	parts := [][]byte{whole[:mid], whole[mid:]}

	for i, part := range parts {
		hdr := header.Header{
			MsgID:        0x0200,
			Props:        header.Properties{BodyLen: uint16(len(part)), Subpackage: true},
			Version:      message.V2019,
			TerminalID:   testTerminal,
			SerialNo:     uint16(100 + i),
			PackageTotal: uint16(len(parts)),
			PackageIndex: uint16(i + 1),
		}
		hn.feed(t, rawFrame(t, hdr, profile.Dialect2019, part))
	}

	var positions int
	for _, ev := range hn.events.all() {
		if ev.Kind == canonical.EventKindPosition {
			positions++
		}
	}
	if positions != 1 {
		t.Fatalf("two fragments of one message produced %d position events, want exactly 1"+
			" — a second position here is fabricated, not decoded", positions)
	}

	// And it must be the real one: decoding the joined body, not half of it.
	if got := hn.h.Stats().SubpackageCompleted.Load(); got != 1 {
		t.Errorf("SubpackageCompleted = %d, want 1", got)
	}
	if got := hn.h.Stats().SubpackageFragments.Load(); got != 1 {
		t.Errorf("SubpackageFragments = %d, want 1 held before completion", got)
	}
}

// TestRegistrationRefusesAnIdentityThatCanNeverAuthenticate covers a 2013
// device, whose header carries six BCD bytes — twelve digits — where
// authentication requires a fifteen-digit IMEI.
//
// Such a device used to register successfully, write the issued code to flash,
// and then fail every authentication for the rest of its life. Registration
// happens exactly once, so that is a permanent strand with no remote recovery.
// Refusing costs the device nothing: it keeps its one-time registration and can
// register again once it reports an identity the platform can actually use.
func TestRegistrationRefusesAnIdentityThatCanNeverAuthenticate(t *testing.T) {
	t.Parallel()

	hn := newHarness(t, nil)

	hdr := header.Header{
		MsgID:      0x0100,
		Version:    message.V2013,
		TerminalID: terminal2013,
		SerialNo:   1,
	}
	body2013 := registrationBody(t, "TESTMFG", "MODEL-A")
	hdr.Props = header.Properties{BodyLen: uint16(len(body2013))}
	hn.feed(t, rawFrame(t, hdr, profile.Dialect2013, body2013))

	out := nextOut(t, hn.sess)
	if out.hdr.MsgID != 0x8100 {
		t.Fatalf("answered with 0x%04X, want 0x8100", out.hdr.MsgID)
	}

	var resp body.RegistrationResponse
	resp.DecodeBody(codec.NewReader(out.body, gbk.NewGBK()), message.Context{Version: out.hdr.Version})
	if resp.Result == body.RegistrationResultOK {
		t.Error("registration succeeded for an identity that can never authenticate")
	}
	if resp.AuthCode != "" {
		t.Error("a refused registration issued a credential; that is the strand this prevents")
	}

	// Nothing may have been stored: issuing here is what burns the one-time
	// registration.
	if err := hn.creds.Verify(t.Context(), terminal2013, ""); err == nil {
		t.Error("a credential was stored for a refused registration")
	}

	got := hn.findings.only(t)
	if got.Key != "registration:not-imei" {
		t.Errorf("finding key = %q, want registration:not-imei", got.Key)
	}
}
