package sim

import (
	"bufio"
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	jtbody "github.com/dashcams/platform/jt-protocol/jt808/message/body"
)

// TestSendAuthRefusesAnOversizedIMEI pins a real limit of the fleet generator.
//
// The 2019 authentication body carries the IMEI in a fixed fifteen-byte field,
// and the codec refuses to truncate rather than emit a field no decoder can
// read. Any IMEI wider than fifteen digits therefore cannot authenticate at
// all — which is what a fleet whose base IMEI plus device index crosses 10^15
// runs into.
func TestSendAuthRefusesAnOversizedIMEI(t *testing.T) {
	t.Parallel()

	d := New(Config{IMEI: "1000000000000000"}) // sixteen digits
	err := d.sendAuth("CODE")
	if err == nil {
		t.Fatal("sendAuth accepted a sixteen-digit IMEI; the field holds fifteen")
	}
	if !strings.Contains(err.Error(), "encode authentication") {
		t.Errorf("err = %v, want an authentication encode failure", err)
	}
}

// TestSendRegistrationRefusesAnOversizedField asserts an over-wide identity is
// refused loudly instead of being silently cut in half.
func TestSendRegistrationRefusesAnOversizedField(t *testing.T) {
	t.Parallel()

	d := New(Config{IMEI: testIMEI, Manufacturer: "THIS-IS-FAR-TOO-LONG"})
	err := d.sendRegistration()
	if err == nil {
		t.Fatal("sendRegistration accepted a twenty-byte manufacturer id; the field holds eleven")
	}
	if !strings.Contains(err.Error(), "encode registration") {
		t.Errorf("err = %v, want a registration encode failure", err)
	}
}

// TestSendRejectsAnUnencodableTerminalID asserts a header that cannot be
// written surfaces as an error rather than as a frame with a mangled identity,
// which would attribute telemetry to the wrong vehicle.
func TestSendRejectsAnUnencodableTerminalID(t *testing.T) {
	t.Parallel()

	d := New(Config{IMEI: testIMEI})
	d.terminalID = "0000086123456789000X" // BCD holds digits only

	err := d.sendHeartbeat()
	if err == nil {
		t.Fatal("send accepted a non-numeric terminal id")
	}
	if !errors.Is(err, header.ErrTerminalID) {
		t.Errorf("err = %v, want it to wrap header.ErrTerminalID", err)
	}
}

// TestMaybeMisbehaveIgnoresAnUnknownPersonality asserts a personality this
// build does not know sends nothing rather than guessing at a deviation.
func TestMaybeMisbehaveIgnoresAnUnknownPersonality(t *testing.T) {
	t.Parallel()

	d := New(Config{IMEI: testIMEI, Personality: Personality(99)})
	if err := d.maybeMisbehave(); err != nil {
		t.Errorf("maybeMisbehave = %v, want nil", err)
	}
	if got := d.stats.Malformed.Load(); got != 0 {
		t.Errorf("Malformed = %d, want 0", got)
	}
}

// TestWriteRecordsFailures asserts a failed send is counted. WriteErrors is the
// counter that separates "the gateway is slow" from "the gateway stopped
// reading", so a send that fails silently would misattribute an outage.
func TestWriteRecordsFailures(t *testing.T) {
	t.Parallel()

	t.Run("closed_socket", func(t *testing.T) {
		t.Parallel()

		var lc net.ListenConfig
		ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer func() { _ = ln.Close() }()

		var dialer net.Dialer
		conn, err := dialer.DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		if err := conn.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}

		d := New(Config{IMEI: testIMEI})
		d.conn = conn
		if err := d.write([]byte{0x7E, 0x7E}); err == nil {
			t.Fatal("write to a closed socket returned nil")
		}
		if got := d.stats.WriteErrors.Load(); got != 1 {
			t.Errorf("WriteErrors = %d, want 1", got)
		}
	})

	t.Run("broken_pipe", func(t *testing.T) {
		t.Parallel()

		local, remote := net.Pipe()
		if err := remote.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		defer func() { _ = local.Close() }()

		d := New(Config{IMEI: testIMEI})
		d.conn = local
		if err := d.write([]byte{0x7E, 0x7E}); err == nil {
			t.Fatal("write to a broken pipe returned nil")
		}
		if got := d.stats.WriteErrors.Load(); got != 1 {
			t.Errorf("WriteErrors = %d, want 1", got)
		}
	})
}

// TestAwait covers the reply matcher directly.
//
// Every handshake step hangs off it, so a missed timeout leaks a device
// forever and a mis-matched identifier would let a device treat a registration
// response as an authentication result.
func TestAwait(t *testing.T) {
	t.Parallel()

	t.Run("matches_the_wanted_id", func(t *testing.T) {
		t.Parallel()

		ch := make(chan reply, 3)
		ch <- reply{hdr: header.Header{MsgID: 0x8001}}
		ch <- reply{hdr: header.Header{MsgID: 0x8100}, body: []byte{1, 2, 3}}

		got, err := await(context.Background(), ch, 0x8100, waitTimeout)
		if err != nil {
			t.Fatalf("await = %v, want the 0x8100 reply", err)
		}
		if got.hdr.MsgID != 0x8100 || len(got.body) != 3 {
			t.Errorf("await returned %+v, want the 0x8100 reply", got)
		}
	})

	t.Run("times_out", func(t *testing.T) {
		t.Parallel()

		_, err := await(context.Background(), make(chan reply), 0x8100, time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("await = %v, want a timeout", err)
		}
	})

	t.Run("reports_a_closed_connection", func(t *testing.T) {
		t.Parallel()

		ch := make(chan reply)
		close(ch)

		_, err := await(context.Background(), ch, 0x8100, waitTimeout)
		if err == nil || !strings.Contains(err.Error(), "closed") {
			t.Fatalf("await = %v, want a closed-connection error", err)
		}
	})

	t.Run("honours_cancellation", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := await(ctx, make(chan reply), 0x8100, waitTimeout)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("await = %v, want context.Canceled", err)
		}
	})
}

// TestSouthWestHemisphereFlags asserts a vehicle south of the equator or west
// of Greenwich is reported where it actually is.
//
// The protocol carries an unsigned magnitude and keeps the hemisphere in two
// status bits. A device that sets the magnitude but not the bits places a
// Chilean truck in Kazakhstan, and nothing about the frame looks wrong.
func TestSouthWestHemisphereFlags(t *testing.T) {
	t.Parallel()

	point := Point{Lat: -33.4489, Lon: -70.6693, SpeedKPH: 44.4, Heading: 271}

	g := newGateway(t)
	cfg := fastConfig(g, Nominal)
	cfg.Route = []Point{point}
	cfg.Rand = rand.New(rand.NewPCG(3, 4))
	_, stop := runDevice(t, cfg)

	wires := g.waitFor(t, "a southern-hemisphere location", func(fs [][]byte) bool {
		return containsID(decodeFrames(t, fs), msgLocation)
	})
	stop()

	f := firstOf(t, decodeFrames(t, wires), msgLocation)
	b, ok := f.Body.(*jtbody.UpLocation)
	if !ok {
		t.Fatalf("location body is %T", f.Body)
	}
	if b.Status&jtbody.StatusSouthLatitude == 0 {
		t.Error("south latitude bit is clear for a negative latitude")
	}
	if b.Status&jtbody.StatusWestLongitude == 0 {
		t.Error("west longitude bit is clear for a negative longitude")
	}
	if got := b.Latitude(); got > 0 {
		t.Errorf("decoded latitude = %.6f, want negative", got)
	}
	if got := b.Longitude(); got > 0 {
		t.Errorf("decoded longitude = %.6f, want negative", got)
	}
	if b.LatitudeRaw != 33448900 || b.LongitudeRaw != 70669300 {
		t.Errorf("raw magnitudes = %d,%d, want 33448900,70669300", b.LatitudeRaw, b.LongitudeRaw)
	}
}

// TestSendLocationSerialisesTheRouteIndex asserts every position report
// carries a distinct, gapless sequence number even when several goroutines
// report at once.
//
// The mileage TLV is derived from the route index, which the mutex protects.
// Reading that field again outside the lock to build the TLV is a data race the
// moment anything other than loop reports a position — a downlink-triggered
// one-shot report is in the 808 command set and would add exactly that second
// caller — and the visible damage is worse than the race itself: a frame whose
// TLV disagrees with its own coordinates, which a conformance run would file
// against the gateway rather than against the simulator.
//
// Run under -race this fails on the unsynchronised read directly; without it,
// the duplicate and missing sequence numbers below are what catch the same bug.
func TestSendLocationSerialisesTheRouteIndex(t *testing.T) {
	t.Parallel()

	// net.Pipe is unbuffered, so the far side has to be drained or every
	// sendLocation would block on its write deadline instead of reporting.
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = local.Close() })

	drained := make(chan [][]byte, 1)
	go func() {
		sc := bufio.NewScanner(remote)
		sc.Buffer(make([]byte, 0, 4096), 1<<16)
		sc.Split(frame.SplitFrames(4096))
		var got [][]byte
		for sc.Scan() {
			got = append(got, append([]byte(nil), sc.Bytes()...))
		}
		drained <- got
	}()

	d := New(Config{IMEI: testIMEI})
	d.conn = local

	const callers, each = 8, 25
	failures := make(chan error, callers*each)
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range each {
				// t.Fatal is forbidden off the test goroutine; failures are
				// funnelled back and reported below.
				if err := d.sendLocation(); err != nil {
					failures <- err
				}
			}
		}()
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Errorf("sendLocation: %v", err)
	}

	// Closing ends the drain's scan, which is what makes the capture complete
	// rather than merely current.
	if err := local.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	var wires [][]byte
	select {
	case wires = <-drained:
	case <-time.After(waitTimeout):
		t.Fatal("the far side never finished draining")
	}

	frames := decodeFrames(t, wires)
	if len(frames) != callers*each {
		t.Fatalf("captured %d frames, want %d", len(frames), callers*each)
	}

	seen := make(map[uint32]bool, len(frames))
	for i := range frames {
		b, ok := frames[i].Body.(*jtbody.UpLocation)
		if !ok {
			t.Fatalf("frame %d body is %T, want *body.UpLocation", i, frames[i].Body)
		}
		if len(b.Extras) != 1 || len(b.Extras[0].Value) != 4 {
			t.Fatalf("frame %d extras = %+v, want one four-byte TLV", i, b.Extras)
		}
		v := b.Extras[0].Value
		n := uint32(v[0])<<24 | uint32(v[1])<<16 | uint32(v[2])<<8 | uint32(v[3])
		if seen[n] {
			t.Errorf("mileage TLV %d reported twice; the route index was read outside the lock", n)
		}
		seen[n] = true
	}
	for i := 1; i <= callers*each; i++ {
		if want := uint32(i) * 100; !seen[want] {
			t.Errorf("mileage TLV %d never reported; the sequence has a gap", want)
		}
	}
}
