package sim

import (
	"context"
	"math"
	"math/rand/v2"
	"net"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	jtbody "github.com/dashcams/platform/jt-protocol/jt808/message/body"

	"github.com/dashcams/platform/jt-tools/internal/dump"
)

// testIMEI and testTerminalID are the same identity in the two forms the
// protocol uses: the fifteen-digit IMEI and the twenty-digit BCD field.
const (
	testIMEI       = "861234567890000"
	testTerminalID = "00000861234567890000"
)

// fastConfig is a device paced far faster than a real one, so that scheduling
// behaviour is observable in a test without waiting on wall-clock intervals.
func fastConfig(g *gateway, p Personality) Config {
	return Config{
		IMEI:              testIMEI,
		Variant:           canonical.VariantFrontRear,
		Personality:       p,
		ServerAddr:        g.addr(),
		HeartbeatInterval: 3 * time.Millisecond,
		ReportInterval:    2 * time.Millisecond,
		Rand:              rand.New(rand.NewPCG(1, 2)),
	}
}

// trim strips the zero padding a fixed-width text field carries.
func trim(s string) string { return strings.TrimRight(s, "\x00") }

// TestNominalIsByteForByteValid is the highest-value assertion in this package.
//
// The simulator is the conformance driver: it is what the team points at the
// gateway to decide whether the gateway is correct. If its "well-behaved"
// device emits anything the shipped decoder cannot read, every conformance run
// and every load test is measuring the wrong thing. So the simulator's own
// output is decoded here with the production decoder — the same one jtdump
// uses — and nothing but an unmapped-TLV finding is tolerated.
func TestNominalIsByteForByteValid(t *testing.T) {
	t.Parallel()

	g := newGateway(t, withAuthCode("AUTH12345"))
	cfg := fastConfig(g, Nominal)
	d, stop := runDevice(t, cfg)

	route := DefaultRoute()
	wantLocations := len(route) + 2
	wires := g.waitFor(t, "a full lap of the route", func(fs [][]byte) bool {
		frames := decodeFrames(t, fs)
		locs, hbs := 0, 0
		for i := range frames {
			switch frames[i].MsgID {
			case msgLocation:
				locs++
			case msgHeartbeat:
				hbs++
			}
		}
		return locs >= wantLocations && hbs >= 1
	})
	stop()

	frames := decodeFrames(t, wires)

	// Sequencing. A device that reports before it authenticates is telling the
	// gateway nothing it is allowed to trust.
	ids := msgIDs(frames)
	if ids[0] != msgRegistration || ids[1] != msgAuthentication {
		t.Fatalf("session opened with %v, want registration then authentication", ids[:min(4, len(ids))])
	}
	if n := slices.Index(ids[2:], msgRegistration); n >= 0 {
		t.Errorf("registered again at frame %d; the auth code is meant to be cached", n+2)
	}
	for i, id := range ids[2:] {
		if id != msgHeartbeat && id != msgLocation {
			t.Errorf("frame %d is 0x%04X; steady state is heartbeats and locations only", i+2, id)
		}
	}

	// Serial numbers must advance by one per frame, in order. A gateway
	// deduplicates on them, so a repeated serial silently drops a position.
	for i := range frames {
		if frames[i].Header == nil {
			t.Fatalf("frame %d has no parseable header", i)
		}
		if got := frames[i].Header.SerialNo; got != uint16(i) {
			t.Errorf("frame %d serial = %d, want %d", i, got, i)
		}
	}

	// The whole capture, decoded as a stream by the production decoder.
	rep := decoder(t).Stream("simulator", rejoin(wires))
	if rep.Failed() {
		t.Errorf("the production decoder failed on the simulator's own nominal output: %v", rep.Problems)
	}
	for i := range rep.Frames {
		f := &rep.Frames[i]
		if !f.Checksum.OK {
			t.Errorf("frame %d checksum %#x, computed %#x", i, f.Checksum.Declared, f.Checksum.Computed)
		}
		for _, p := range f.Problems {
			// An unmapped TLV is a property of the permissive profile, not of
			// the frame: the simulator sends a standard extra that no vendor
			// profile is bound here. Anything else is a real defect.
			if p.Stage != dump.StageProfile {
				t.Errorf("frame %d (0x%04X): %v", i, f.MsgID, p)
			}
		}
		if f.Header.Version != message.V2019 {
			t.Errorf("frame %d parsed as %v, want 2019: the 2013 header cannot carry an IMEI", i, f.Header.Version)
		}
		if f.Header.ProtocolVersion != 1 {
			t.Errorf("frame %d protocol version = %d, want 1", i, f.Header.ProtocolVersion)
		}
		if f.Header.TerminalID != testTerminalID {
			t.Errorf("frame %d terminal id = %q, want %q", i, f.Header.TerminalID, testTerminalID)
		}
		if imei, ok := f.Header.IMEI(); !ok || imei != testIMEI {
			t.Errorf("frame %d IMEI() = %q,%v, want %q,true", i, imei, ok, testIMEI)
		}
		if f.Detection.Deviation() {
			t.Errorf("frame %d: the version flag disagrees with the layout (%s)", i, f.Detection.FindingDetail())
		}
	}
	if len(rep.Problems) != 0 {
		t.Errorf("stream-level findings on nominal output: %v", rep.Problems)
	}

	assertRegistration(t, firstOf(t, frames, msgRegistration), cfg)
	assertAuthentication(t, firstOf(t, frames, msgAuthentication), "AUTH12345")
	assertHeartbeat(t, firstOf(t, frames, msgHeartbeat))
	assertRoute(t, frames, route)

	s := d.Stats()
	for _, c := range []struct {
		name string
		got  int64
	}{
		{"Connects", s.Connects.Load()},
		{"Registers", s.Registers.Load()},
		{"Auths", s.Auths.Load()},
		{"Heartbeats", s.Heartbeats.Load()},
		{"Locations", s.Locations.Load()},
		{"RepliesIn", s.RepliesIn.Load()},
	} {
		if c.got < 1 {
			t.Errorf("stat %s = %d, want at least 1", c.name, c.got)
		}
	}
	if got := s.Malformed.Load(); got != 0 {
		t.Errorf("a nominal device emitted %d deviant frames, want 0", got)
	}
	if got := s.WriteErrors.Load(); got != 0 {
		t.Errorf("WriteErrors = %d, want 0", got)
	}
}

func assertRegistration(t *testing.T, f dump.Frame, cfg Config) {
	t.Helper()

	b, ok := f.Body.(*jtbody.UpRegistration)
	if !ok {
		t.Fatalf("registration body is %T, want *body.UpRegistration", f.Body)
	}
	if got := trim(b.ManufacturerID); got != defaultManufacturer {
		t.Errorf("manufacturer = %q, want %q", got, defaultManufacturer)
	}
	// The model is what a profile resolver matches on; a wrong one resolves the
	// wrong profile and mis-decodes every alarm bit that follows.
	if got := trim(b.TerminalModel); got != modelForVariant(cfg.Variant) {
		t.Errorf("model = %q, want %q", got, modelForVariant(cfg.Variant))
	}
	if got, want := trim(b.TerminalID), testIMEI[:registrationTerminalIDLen]; got != want {
		t.Errorf("registration terminal id = %q, want %q", got, want)
	}
	if b.PlateColour != 0 || trim(b.Plate) != "MH12AB1234" {
		t.Errorf("plate = %d/%q, want 0/MH12AB1234", b.PlateColour, trim(b.Plate))
	}
}

func assertAuthentication(t *testing.T, f dump.Frame, wantCode string) {
	t.Helper()

	b, ok := f.Body.(*jtbody.UpAuthentication)
	if !ok {
		t.Fatalf("authentication body is %T, want *body.UpAuthentication", f.Body)
	}
	// The code must be replayed exactly. It is an unrotatable bearer token: a
	// device that mangles it is unauthenticatable until someone re-registers it
	// by hand.
	if b.AuthCode != wantCode {
		t.Errorf("auth code = %q, want %q", b.AuthCode, wantCode)
	}
	if got := trim(b.IMEI); got != testIMEI {
		t.Errorf("authentication IMEI = %q, want %q", got, testIMEI)
	}
	if got := trim(b.SoftwareVersion); got != "1.0.0" {
		t.Errorf("software version = %q, want 1.0.0", got)
	}
}

func assertHeartbeat(t *testing.T, f dump.Frame) {
	t.Helper()

	if len(f.BodyBytes) != 0 {
		t.Errorf("heartbeat body = % X, want empty", f.BodyBytes)
	}
	if f.BodyDeclaredLen != 0 {
		t.Errorf("heartbeat declared body length = %d, want 0", f.BodyDeclaredLen)
	}
}

// assertRoute checks every location report against the point it should carry,
// which is what proves the route actually advances and wraps rather than
// pinning every device to one coordinate.
func assertRoute(t *testing.T, frames []dump.Frame, route []Point) {
	t.Helper()

	seen := 0
	for i := range frames {
		if frames[i].MsgID != msgLocation {
			continue
		}
		seen++
		b, ok := frames[i].Body.(*jtbody.UpLocation)
		if !ok {
			t.Fatalf("location body is %T, want *body.UpLocation", frames[i].Body)
		}
		p := route[(seen-1)%len(route)]

		if math.Abs(b.Latitude()-p.Lat) > 1e-6 || math.Abs(b.Longitude()-p.Lon) > 1e-6 {
			t.Errorf("location %d at %.6f,%.6f, want %.6f,%.6f", seen, b.Latitude(), b.Longitude(), p.Lat, p.Lon)
		}
		if math.Abs(b.SpeedKPH()-p.SpeedKPH) > 0.05 {
			t.Errorf("location %d speed = %.1f, want %.1f", seen, b.SpeedKPH(), p.SpeedKPH)
		}
		if b.HeadingDeg != p.Heading {
			t.Errorf("location %d heading = %d, want %d", seen, b.HeadingDeg, p.Heading)
		}
		if !b.Fixed() || !b.ACCOn() {
			t.Errorf("location %d fixed=%v acc=%v, want both set", seen, b.Fixed(), b.ACCOn())
		}
		if b.Alarm != 0 {
			t.Errorf("location %d raised alarm %#x, want none", seen, b.Alarm)
		}
		if len(b.Extras) != 1 || b.Extras[0].ID != 0x01 || len(b.Extras[0].Value) != 4 {
			t.Fatalf("location %d extras = %+v, want one four-byte TLV 0x01", seen, b.Extras)
		}
		v := b.Extras[0].Value
		got := uint32(v[0])<<24 | uint32(v[1])<<16 | uint32(v[2])<<8 | uint32(v[3])
		if want := uint32(seen) * 100; got != want {
			t.Errorf("location %d mileage TLV = %d, want %d", seen, got, want)
		}
	}
	if seen <= len(route) {
		t.Fatalf("saw %d locations, want more than one lap of %d points", seen, len(route))
	}
}

// TestClockSkewedReportsSkewedTime asserts the clock-skewed personality does
// what it is named for.
//
// A device left on the vendor's Beijing default in an Indian truck is the exact
// fault the profile timezone exists to catch. If this personality quietly
// reported real time, the gateway's skew detection would be tested against
// nothing and would ship broken.
func TestClockSkewedReportsSkewedTime(t *testing.T) {
	t.Parallel()

	const offset = 2*time.Hour + 30*time.Minute

	skewed := firstLocationTime(t, ClockSkewed, offset)
	nominal := firstLocationTime(t, Nominal, 0)

	if delta := skewed.Sub(nominal); absDuration(delta-offset) > time.Minute {
		t.Errorf("clock-skewed reported %v ahead of nominal, want %v", delta, offset)
	}
	if drift := absDuration(time.Since(nominal)); drift > time.Minute {
		t.Errorf("nominal timestamp is %v away from now; it should be real time", drift)
	}
}

// firstLocationTime runs one device long enough to capture a position report
// and returns the instant it claimed.
func firstLocationTime(t *testing.T, p Personality, offset time.Duration) time.Time {
	t.Helper()

	g := newGateway(t)
	cfg := fastConfig(g, p)
	cfg.ClockOffset = offset
	_, stop := runDevice(t, cfg)

	wires := g.waitFor(t, "a location report", func(fs [][]byte) bool {
		return containsID(decodeFrames(t, fs), msgLocation)
	})
	stop()

	f := firstOf(t, decodeFrames(t, wires), msgLocation)
	b, ok := f.Body.(*jtbody.UpLocation)
	if !ok {
		t.Fatalf("location body is %T", f.Body)
	}
	if b.Time.IsZero() {
		t.Fatal("location carries a zero timestamp")
	}
	return b.Time
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// TestMalformedEmitsAllThreeDeviations asserts the malformed personality emits
// frames that are actually malformed — and malformed in each of the three ways
// it claims. A personality that quietly sends valid traffic would let a gateway
// with no error handling at all pass a conformance run.
func TestMalformedEmitsAllThreeDeviations(t *testing.T) {
	t.Parallel()

	g := newGateway(t)
	d, stop := runDevice(t, fastConfig(g, Malformed))

	wires := g.waitFor(t, "all three deviations", func(fs [][]byte) bool {
		unknown, truncated, badSum := classifyDeviations(decodeFrames(t, fs))
		return unknown && truncated && badSum
	})
	stop()

	frames := decodeFrames(t, wires)
	unknown, truncated, badSum := classifyDeviations(frames)
	if !unknown || !truncated || !badSum {
		t.Fatalf("deviations seen: unknown=%v truncated=%v bad_checksum=%v", unknown, truncated, badSum)
	}
	if got := d.Stats().Malformed.Load(); got < 3 {
		t.Errorf("Malformed counter = %d, want at least 3", got)
	}

	// Every deviant frame must still be a *frame*. A deviation that breaks
	// framing corrupts the frame that follows it, so the gateway would report
	// a framing fault on innocent traffic and the finding would name the wrong
	// layer entirely.
	rep := decoder(t).Stream("malformed", rejoin(wires))
	if len(rep.Frames) != len(wires) {
		t.Errorf("stream yielded %d frames from %d written; a deviation broke framing", len(rep.Frames), len(wires))
	}
	for _, p := range rep.Problems {
		t.Errorf("stream-level finding %v; deviations must stay inside their own frame", p)
	}
}

// classifyDeviations reports which of the three injected deviations are present.
func classifyDeviations(frames []dump.Frame) (unknown, truncated, badSum bool) {
	for i := range frames {
		f := &frames[i]
		if f.ChecksumChecked && !f.Checksum.OK {
			badSum = true
			continue
		}
		switch f.MsgID {
		case msgUnknownDeviant:
			if !f.Known {
				unknown = true
			}
		case msgLocation:
			if len(f.BodyBytes) < 28 {
				truncated = true
			}
		}
	}
	return unknown, truncated, badSum
}

// TestHostileEmitsBytesThatAreNotFrames asserts the hostile personality puts
// genuine junk on the wire. It is the only personality that tests the gateway's
// resynchronisation path, so a hostile device that politely emitted valid
// frames would leave that path unexercised.
func TestHostileEmitsBytesThatAreNotFrames(t *testing.T) {
	t.Parallel()

	g := newGateway(t)
	d, stop := runDevice(t, fastConfig(g, Hostile))

	waitForStat(t, "hostile garbage", d.Stats().Malformed.Load, 4)
	// Wait for a further complete frame so the garbage is bracketed by frames
	// and cannot be mistaken for a truncated tail.
	before := len(g.snapshot())
	g.waitForCount(t, before+2)
	stop()

	rep := decoder(t).Stream("hostile", g.rawBytes())
	skipped := false
	for _, p := range rep.Problems {
		if p.Key == "stream:skipped_bytes" {
			skipped = true
		}
	}
	if !skipped && !rep.Failed() {
		t.Fatalf("hostile output decoded as a clean stream of %d frames; nothing was hostile about it", len(rep.Frames))
	}
}

// TestSeedIsReproducible pins the promise the -seed flag makes: the same seed
// replays the same run. Without it a load failure at ten thousand devices is
// unreproducible, which makes it undiagnosable.
func TestSeedIsReproducible(t *testing.T) {
	t.Parallel()

	const frames = 30
	runOne := func(t *testing.T, seed uint64) []string {
		t.Helper()
		g := newGateway(t)
		cfg := fastConfig(g, Malformed)
		// No heartbeats: two tickers racing each other would reorder frames
		// for reasons the seed does not and should not control.
		cfg.HeartbeatInterval = time.Hour
		cfg.Rand = rand.New(rand.NewPCG(seed, seed+1))
		_, stop := runDevice(t, cfg)
		wires := g.waitForCount(t, frames)
		stop()
		return signatures(wires[:frames])
	}

	a := runOne(t, 42)
	b := runOne(t, 42)
	if !slices.Equal(a, b) {
		for i := range a {
			if a[i] != b[i] {
				t.Fatalf("same seed diverged at frame %d:\n  %s\n  %s", i, a[i], b[i])
			}
		}
		t.Fatalf("same seed produced %d and %d frames", len(a), len(b))
	}

	c := runOne(t, 7)
	if slices.Equal(a, c) {
		t.Error("seeds 42 and 7 produced identical runs; the seed is not reaching the device")
	}
}

// TestReconnectsAfterPeerClose covers the path a gateway restart puts every
// device through at once. The device must come back, and it must come back
// with its cached credential rather than re-registering: a fleet that
// re-registers on every reconnect turns a gateway restart into a registration
// storm.
func TestReconnectsAfterPeerClose(t *testing.T) {
	t.Parallel()

	g := newGateway(t, withCloseAfter(3))
	cfg := fastConfig(g, Nominal)
	cfg.HeartbeatInterval = time.Hour
	d, stop := runDevice(t, cfg)

	wires := g.waitForCount(t, 6)
	stop()

	ids := msgIDs(decodeFrames(t, wires))
	if got := len(slices.DeleteFunc(slices.Clone(ids), func(id uint16) bool { return id != msgRegistration })); got != 1 {
		t.Errorf("registered %d times across %v; the auth code should survive a reconnect", got, ids)
	}
	// Frames 0..2 are the first session; the second session must open with
	// authentication.
	if ids[3] != msgAuthentication {
		t.Errorf("second session opened with 0x%04X, want authentication: %v", ids[3], ids)
	}
	if got := d.Stats().Connects.Load(); got < 2 {
		t.Errorf("Connects = %d, want at least 2", got)
	}
	if got := d.Stats().Disconnects.Load(); got < 1 {
		t.Errorf("Disconnects = %d, want at least 1", got)
	}
}

// TestFlakyAPNDropsItsOwnConnection asserts the flaky personality is the one
// dropping the connection, not the gateway. This is the personality that
// exercises the gateway's session-takeover path, which is where a fleet on
// carrier NAT spends its life.
func TestFlakyAPNDropsItsOwnConnection(t *testing.T) {
	t.Parallel()

	g := newGateway(t)
	cfg := fastConfig(g, FlakyAPN)
	cfg.HeartbeatInterval = time.Hour
	cfg.FlakyDropInterval = 15 * time.Millisecond
	d, stop := runDevice(t, cfg)

	waitForStat(t, "reconnects", d.Stats().Connects.Load, 3)
	g.waitFor(t, "a second authentication", func(fs [][]byte) bool {
		n := 0
		for _, id := range msgIDs(decodeFrames(t, fs)) {
			if id == msgAuthentication {
				n++
			}
		}
		return n >= 2
	})
	stop()

	if got := d.Stats().Disconnects.Load(); got < 2 {
		t.Errorf("Disconnects = %d, want at least 2", got)
	}
	if got := d.Stats().Registers.Load(); got != 1 {
		t.Errorf("Registers = %d, want 1: an APN drop does not lose the auth code", got)
	}
}

// TestRegistrationRejectedNeverAuthenticates asserts a device the platform
// refuses to register does not proceed as if it had. A simulator that
// authenticated anyway would make a broken registration path look healthy.
func TestRegistrationRejectedNeverAuthenticates(t *testing.T) {
	t.Parallel()

	g := newGateway(t, withRegistrationResult(1))
	cfg := fastConfig(g, Nominal)
	d, stop := runDevice(t, cfg)

	wires := g.waitForCount(t, 3)
	stop()

	for i, id := range msgIDs(decodeFrames(t, wires)) {
		if id != msgRegistration {
			t.Errorf("frame %d is 0x%04X; a rejected device may only retry registration", i, id)
		}
	}
	if got := d.Stats().Auths.Load(); got != 0 {
		t.Errorf("Auths = %d, want 0", got)
	}
	if got := d.Stats().Registers.Load(); got < 3 {
		t.Errorf("Registers = %d, want at least 3 retries", got)
	}
}

// TestAuthRejectionForcesReRegistration covers recovery from a platform that
// lost its credential store. Real firmware would be stranded; the simulator
// clears its code and re-registers so a load run survives a gateway that came
// back empty.
func TestAuthRejectionForcesReRegistration(t *testing.T) {
	t.Parallel()

	g := newGateway(t, withAuthResult(1))
	cfg := fastConfig(g, Nominal)
	d, stop := runDevice(t, cfg)

	wires := g.waitForCount(t, 4)
	ids := msgIDs(decodeFrames(t, wires))
	if ids[2] != msgRegistration {
		t.Errorf("after a rejected credential the device sent 0x%04X, want a fresh registration: %v", ids[2], ids)
	}
	waitForStat(t, "auth failures", d.Stats().AuthFailures.Load, 2)

	// Once the platform recovers, the device must too, without operator help.
	g.setAuthResult(0)
	waitForStat(t, "recovered authentication", d.Stats().Auths.Load, 1)
	stop()
}

// TestSurvivesUnreadableDownlink asserts junk arriving from the gateway does
// not stop the device. A middlebox on a shared APN injecting a stray byte must
// not take a fleet off the air.
func TestSurvivesUnreadableDownlink(t *testing.T) {
	t.Parallel()

	// A frame whose checksum is wrong, then a frame that is valid but too
	// short to hold a header. Both must be skipped, not fatal.
	junk := []byte{
		frame.Delimiter, 0x11, 0x22, frame.Delimiter,
		frame.Delimiter, 0x01, 0x01, frame.Delimiter,
	}
	g := newGateway(t, withPreamble(junk))
	d, stop := runDevice(t, fastConfig(g, Nominal))

	waitForStat(t, "locations despite junk downlink", d.Stats().Locations.Load, 2)
	stop()

	if got := d.Stats().Auths.Load(); got < 1 {
		t.Errorf("Auths = %d; the device never got past the junk", got)
	}
}

// TestCancellationDuringHandshake asserts a device waiting on a reply that
// never comes still stops cleanly. Ten thousand of them blocked on a five
// second await is what a Ctrl-C during a gateway outage looks like.
func TestCancellationDuringHandshake(t *testing.T) {
	t.Parallel()

	g := newGateway(t, withSilence())
	d := New(fastConfig(g, Nominal))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); d.Run(ctx) }()

	g.waitForCount(t, 1)
	cancel()

	select {
	case <-done:
	case <-time.After(waitTimeout):
		t.Fatal("Run did not return after cancellation while awaiting a reply")
	}
	if got := d.Stats().Auths.Load(); got != 0 {
		t.Errorf("Auths = %d, want 0: the gateway never answered", got)
	}
}

// TestRunStopsWhenTheGatewayIsUnreachable covers the dial-failure backoff. A
// device that spun without backoff would turn an outage into a connect storm
// that stops the gateway coming back at all.
//
// It also pins what a refused dial is *not*. A dial that never connected is a
// DialFailure, never a Disconnect: an operator watching a fleet during an
// outage reads a rising Disconnects against a flat Connects as "the gateway is
// dropping healthy sessions", which is the opposite diagnosis to "the gateway
// is not accepting connections at all" and sends the on-call to the wrong
// system.
func TestRunStopsWhenTheGatewayIsUnreachable(t *testing.T) {
	t.Parallel()

	addr := deadAddr(t)
	d := New(Config{IMEI: testIMEI, ServerAddr: addr, ReportInterval: time.Millisecond})

	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()

	d.Run(ctx)

	s := d.Stats()
	if got := s.Connects.Load(); got != 0 {
		t.Errorf("Connects = %d against a dead address, want 0", got)
	}
	if got := s.Disconnects.Load(); got != 0 {
		t.Errorf("Disconnects = %d after only refused dials, want 0: nothing was ever connected", got)
	}
	if got := s.DialFailures.Load(); got < 1 {
		t.Errorf("DialFailures = %d, want at least 1: the attempts have to be visible somewhere", got)
	}
	// Backoff starts at 250ms and doubles, so a 700ms window admits a handful
	// of attempts at most. An unbounded spin would show up as hundreds.
	if got := s.DialFailures.Load(); got > 10 {
		t.Errorf("attempted %d reconnects in 700ms; the backoff is not holding", got)
	}
}

// TestConnectsAndDisconnectsBalance is the invariant the counter names promise:
// every connection that was established is eventually counted as closed, so at
// rest the two are equal.
//
// Without it the pair cannot be used to derive "sessions currently up" across a
// fleet, which is the single number an operator watches through a gateway
// restart. The two ways it used to break are both covered here: a refused dial
// inflating Disconnects, and a cancelled run leaving its last live connection
// uncounted.
func TestConnectsAndDisconnectsBalance(t *testing.T) {
	t.Parallel()

	// The gateway hangs up after two frames, so the device reconnects several
	// times before the test stops it mid-session.
	g := newGateway(t, withCloseAfter(2))
	cfg := fastConfig(g, Nominal)
	cfg.HeartbeatInterval = time.Hour
	d, stop := runDevice(t, cfg)

	waitForStat(t, "reconnects", d.Stats().Connects.Load, 3)
	stop()

	s := d.Stats()
	if c, dc := s.Connects.Load(), s.Disconnects.Load(); c != dc {
		t.Errorf("Connects = %d but Disconnects = %d; after a clean stop every established connection must be accounted closed", c, dc)
	}
	if got := s.DialFailures.Load(); got != 0 {
		t.Errorf("DialFailures = %d against a live gateway, want 0", got)
	}
}

// TestRunReturnsOnAlreadyCancelledContext asserts the loop is guarded on entry.
func TestRunReturnsOnAlreadyCancelledContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	d := New(Config{IMEI: testIMEI, ServerAddr: deadAddr(t)})
	d.Run(ctx)

	if got := d.Stats().Connects.Load(); got != 0 {
		t.Errorf("Connects = %d, want 0: nothing should have been attempted", got)
	}
}

// Run must report nothing, and this fails the build if an error return comes
// back.
//
// Run used to return an error that no path could ever make non-nil, so the
// caller in cmd/simulator carried a failure branch that could not execute and
// therefore was never exercised. There is no terminal failure for a simulated
// device — a refused dial, a gateway restart and a rejected credential are all
// conditions Run exists to retry through — so the honest signature is one with
// nothing for a caller to check. A run's failures live in [Stats], which is
// where an operator looks for them.
var _ func(*Device, context.Context) = (*Device).Run

// TestRunReportsNothing exercises the signature the assertion above pins, so
// that the guarantee is covered rather than merely declared.
func TestRunReportsNothing(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	New(Config{IMEI: testIMEI, ServerAddr: deadAddr(t)}).Run(ctx)
}

// TestHeartbeatAndReportAreSeparateSchedules asserts the two intervals drive
// two independent tickers. Swapping them would be invisible in any test that
// only counted frames, and would silently change the load profile a run
// measures.
func TestHeartbeatAndReportAreSeparateSchedules(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		heartbeat, report time.Duration
		wantMore          uint16
		wantFewer         uint16
	}{
		{name: "reports_dominate", heartbeat: 400 * time.Millisecond, report: time.Millisecond, wantMore: msgLocation, wantFewer: msgHeartbeat},
		{name: "heartbeats_dominate", heartbeat: time.Millisecond, report: 400 * time.Millisecond, wantMore: msgHeartbeat, wantFewer: msgLocation},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			g := newGateway(t)
			cfg := fastConfig(g, Nominal)
			cfg.HeartbeatInterval, cfg.ReportInterval = tt.heartbeat, tt.report
			_, stop := runDevice(t, cfg)

			wires := g.waitFor(t, "a decisive majority", func(fs [][]byte) bool {
				more, fewer := count(decodeFrames(t, fs), tt.wantMore, tt.wantFewer)
				return more >= 20 && fewer == 0
			})
			stop()

			more, fewer := count(decodeFrames(t, wires), tt.wantMore, tt.wantFewer)
			if more <= fewer {
				t.Errorf("0x%04X: %d frames, 0x%04X: %d; the faster interval must win",
					tt.wantMore, more, tt.wantFewer, fewer)
			}
		})
	}
}

func count(frames []dump.Frame, a, b uint16) (na, nb int) {
	for i := range frames {
		switch frames[i].MsgID {
		case a:
			na++
		case b:
			nb++
		}
	}
	return na, nb
}

// TestRunLeavesNoGoroutines is the only test here that must not run in
// parallel, because it reads a process-wide counter.
//
// Each session starts a read loop; if one survived its session, a fleet that
// reconnects every minute would accumulate ten thousand goroutines an hour and
// die of memory long before the load test proved anything.
func TestRunLeavesNoGoroutines(t *testing.T) {
	base := settledGoroutines(t, 0)

	g := newGateway(t, withCloseAfter(3))
	stops := make([]func(), 0, 4)
	for i := range 4 {
		cfg := fastConfig(g, Nominal)
		cfg.IMEI = testIMEI[:len(testIMEI)-1] + string(rune('0'+i))
		d, stop := runDevice(t, cfg)
		_ = d
		stops = append(stops, stop)
	}
	g.waitForCount(t, 16) // enough for every device to have reconnected

	for _, stop := range stops {
		stop()
	}
	g.close()

	if got := settledGoroutines(t, base); got > base {
		t.Errorf("goroutines settled at %d, started at %d:\n%s", got, base, goroutineDump())
	}
}

// settledGoroutines polls until the count stops falling or the wait budget is
// spent. Polling is unavoidable here: goroutine teardown is not observable on
// any channel.
func settledGoroutines(t *testing.T, target int) int {
	t.Helper()

	deadline := time.NewTimer(waitTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()

	last := runtime.NumGoroutine()
	stable := 0
	for {
		select {
		case <-tick.C:
		case <-deadline.C:
			return runtime.NumGoroutine()
		}
		n := runtime.NumGoroutine()
		if n <= target {
			return n
		}
		if n == last {
			stable++
			if stable >= 25 {
				return n
			}
			continue
		}
		last, stable = n, 0
	}
}

func goroutineDump() string {
	buf := make([]byte, 1<<16)
	return string(buf[:runtime.Stack(buf, true)])
}

// deadAddr returns an address nothing is listening on.
func deadAddr(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return addr
}
