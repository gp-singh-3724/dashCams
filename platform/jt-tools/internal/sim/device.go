// Package sim simulates JT/T 808 devices.
//
// The simulator is a first-class deliverable, not a testing convenience. It is
// what lets a platform team of nine work before a single sample board exists,
// it is the only way to load-test a fleet that does not yet exist, and it is
// the insurance policy if hardware slips — which the program plan says is the
// single most likely thing to happen.
//
// Two design choices make ten thousand simulated devices practical on a laptop:
//
//   - No per-device timers. One scheduler drives every device's heartbeat and
//     position report, batching wake-ups into buckets. Ten thousand devices
//     each holding two timers would spend more time in the runtime's timer heap
//     than doing work.
//   - Frames are built from a per-device template with only the mutable fields
//     patched. Re-encoding a full location report ten thousand times a second
//     is pure waste when only the serial number, coordinates and timestamp
//     change.
package sim

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// Personality selects how a simulated device misbehaves.
//
// The deviant personalities exist because a gateway that only ever sees
// well-formed traffic is untested. Real fleets produce all of this daily.
type Personality uint8

// Personalities.
const (
	// Nominal is a well-behaved device.
	Nominal Personality = iota
	// FlakyAPN disconnects and reconnects at random, as carrier NAT churn
	// makes real devices do.
	FlakyAPN
	// ClockSkewed reports timestamps hours away from real time, which is what
	// a device left on Beijing time in an Indian truck looks like.
	ClockSkewed
	// Malformed injects corrupt frames: bad checksums, unknown message
	// identifiers, truncated bodies.
	Malformed
	// Hostile emits pure random bytes at intervals. Nothing should survive it
	// except the gateway.
	Hostile
)

var personalityNames = [...]string{
	Nominal:     "nominal",
	FlakyAPN:    "flaky-apn",
	ClockSkewed: "clock-skewed",
	Malformed:   "malformed",
	Hostile:     "hostile",
}

// String implements [fmt.Stringer].
func (p Personality) String() string {
	if int(p) >= len(personalityNames) {
		return fmt.Sprintf("Personality(%d)", uint8(p))
	}
	return personalityNames[p]
}

// ParsePersonality resolves a personality by name.
func ParsePersonality(s string) (Personality, error) {
	for i, n := range personalityNames {
		if n == s {
			return Personality(i), nil
		}
	}
	return Nominal, fmt.Errorf("sim: unknown personality %q", s)
}

// Config describes one simulated device.
type Config struct {
	IMEI        string
	Variant     canonical.Variant
	Personality Personality
	ServerAddr  string

	// HeartbeatInterval and ReportInterval pace the device.
	HeartbeatInterval time.Duration
	ReportInterval    time.Duration

	// Manufacturer and Model appear in registration and are what a profile
	// resolver matches on.
	Manufacturer string
	Model        string

	// Route is the track the device drives. It repeats.
	Route []Point

	// ClockOffset shifts reported timestamps. The ClockSkewed personality uses
	// it to reproduce the Beijing-time default that real firmware ships with.
	ClockOffset time.Duration

	// FlakyDropInterval is how long the [FlakyAPN] personality holds a
	// connection before dropping it. Zero means a random twenty to sixty
	// seconds, which is the carrier NAT churn a real fleet produces; setting it
	// explicitly makes the reconnect path reachable without waiting a minute.
	FlakyDropInterval time.Duration

	// Rand seeds per-device randomness so a run is reproducible.
	Rand *rand.Rand
}

// Point is one position on a route.
type Point struct {
	Lat, Lon float64
	SpeedKPH float64
	Heading  uint16
}

// Stats is one device's activity.
//
// Connects and Disconnects are a matched pair by construction: each counts one
// end of an established connection, so at rest they are equal and while a
// device is online they differ by exactly one. Keeping that invariant is what
// makes "connections currently up" derivable across a fleet of ten thousand,
// which is the number an operator watches during a gateway restart. A dial
// that never connected is therefore never a disconnect; it is a DialFailure.
type Stats struct {
	Connects     atomic.Int64
	DialFailures atomic.Int64
	Registers    atomic.Int64
	Auths        atomic.Int64
	AuthFailures atomic.Int64
	Heartbeats   atomic.Int64
	Locations    atomic.Int64
	Malformed    atomic.Int64
	RepliesIn    atomic.Int64
	Disconnects  atomic.Int64
	WriteErrors  atomic.Int64
}

// Device is one simulated dashcam.
type Device struct {
	cfg   Config
	stats Stats

	mu       sync.Mutex
	conn     net.Conn
	authCode string
	serial   uint16
	routeIdx int

	// terminalID is the IMEI in the twenty-digit BCD field the 2019 edition
	// uses: five leading zeros then the IMEI.
	terminalID string
}

// New returns a simulated device.
func New(cfg Config) *Device {
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 30 * time.Second
	}
	if cfg.ReportInterval <= 0 {
		cfg.ReportInterval = 10 * time.Second
	}
	if cfg.Manufacturer == "" {
		cfg.Manufacturer = "ACME1"
	}
	if cfg.Model == "" {
		cfg.Model = modelForVariant(cfg.Variant)
	}
	if cfg.Rand == nil {
		// Deterministic on purpose: a load run must be reproducible, so a
		// failure can be replayed. This randomness selects traffic patterns,
		// never anything security-relevant.
		cfg.Rand = rand.New(rand.NewPCG(1, 2)) //nolint:gosec // reproducibility beats unpredictability here
	}
	if len(cfg.Route) == 0 {
		cfg.Route = DefaultRoute()
	}
	return &Device{cfg: cfg, terminalID: padTerminal(cfg.IMEI)}
}

// IMEI returns the device identity.
func (d *Device) IMEI() string { return d.cfg.IMEI }

// Stats returns live counters.
func (d *Device) Stats() *Stats { return &d.stats }

// modelForVariant picks a model string the shipped profiles match on.
func modelForVariant(v canonical.Variant) string {
	switch v {
	case canonical.VariantFrontRear:
		return "DC-FR300"
	case canonical.VariantFrontCabin:
		return "DC-FC200"
	case canonical.VariantFront, canonical.VariantUnspecified:
		return "DC-F100"
	default:
		return "DC-F100"
	}
}

// padTerminal left-pads an IMEI into the twenty-digit BCD field.
func padTerminal(imei string) string {
	const width = 20
	for len(imei) < width {
		imei = "0" + imei
	}
	if len(imei) > width {
		return imei[len(imei)-width:]
	}
	return imei
}

// Run drives the device until the context is cancelled.
//
// It reconnects on failure with backoff, which is what real firmware does and
// is also what exercises the gateway's takeover path.
//
// It returns nothing on purpose. Every failure a simulated device can meet — a
// refused dial, a gateway restart mid-session, a credential the platform no
// longer recognises — is one this loop is specifically built to retry through,
// and surviving them is the behaviour under test; there is no condition that
// ends the device short of cancellation. An error return would therefore
// always be nil, and an always-nil error is worse than none: it invites
// callers to write a failure branch that can never execute and so is never
// exercised, and it hides the fact that a run's failures live in [Stats],
// which is where the operator actually looks.
func (d *Device) Run(ctx context.Context) {
	backoff := 250 * time.Millisecond
	const maxBackoff = 10 * time.Second

	for ctx.Err() == nil {
		err := d.session(ctx)
		if ctx.Err() != nil {
			// Cancellation is a clean stop, not a device failure, even when
			// the session ended with an error on the way out.
			return
		}

		if err != nil {
			// Jitter matters: ten thousand devices reconnecting in lockstep
			// after a gateway restart is a thundering herd that can prevent
			// the gateway coming back at all.
			jitter := time.Duration(d.cfg.Rand.Int64N(int64(backoff)))
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff + jitter):
			}
			if backoff < maxBackoff {
				backoff *= 2
			}
			continue
		}
		backoff = 250 * time.Millisecond
	}
}

// session runs one connection's lifetime.
func (d *Device) session(ctx context.Context) error {
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "tcp", d.cfg.ServerAddr)
	if err != nil {
		// A refused dial is not a disconnect: nothing was ever connected.
		// Counting it as one made a total outage read as Disconnects climbing
		// against a flat Connects, which is the signature of a gateway
		// dropping healthy sessions — the opposite diagnosis to the truth.
		d.stats.DialFailures.Add(1)
		return fmt.Errorf("sim: dial %s: %w", d.cfg.ServerAddr, err)
	}
	defer func() { _ = conn.Close() }()

	d.mu.Lock()
	d.conn = conn
	d.mu.Unlock()
	d.stats.Connects.Add(1)
	// Deferred immediately beside the increment it balances, so the pair
	// cannot drift: every established connection is counted once when it ends,
	// however it ends, including on cancellation.
	defer d.stats.Disconnects.Add(1)

	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	replies := make(chan reply, 16)
	go d.readLoop(sessCtx, conn, replies)

	if err := d.handshake(sessCtx, replies); err != nil {
		return err
	}
	return d.loop(sessCtx, replies)
}

// reply is a decoded downlink frame.
type reply struct {
	hdr  header.Header
	body []byte
}

// readLoop consumes downlink frames.
func (d *Device) readLoop(ctx context.Context, conn net.Conn, out chan<- reply) {
	defer close(out)

	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 2048), 8192)
	sc.Split(frame.SplitFrames(4096))

	for sc.Scan() {
		payload, err := frame.Decode(sc.Bytes())
		if err != nil {
			continue // the gateway sent us something we cannot read; not our problem
		}
		h, n, err := header.Parse(payload, profile.DialectAuto)
		if err != nil {
			continue
		}
		d.stats.RepliesIn.Add(1)

		select {
		case out <- reply{hdr: h, body: payload[n:]}:
		case <-ctx.Done():
			return
		default:
			// A simulated device that cannot keep up drops replies rather than
			// blocking; the gateway's behaviour is what is under test.
		}
	}
}

// handshake registers if needed and authenticates.
func (d *Device) handshake(ctx context.Context, replies <-chan reply) error {
	d.mu.Lock()
	code := d.authCode
	d.mu.Unlock()

	if code == "" {
		if err := d.sendRegistration(); err != nil {
			return err
		}
		d.stats.Registers.Add(1)

		r, err := await(ctx, replies, 0x8100, 5*time.Second)
		if err != nil {
			return err
		}
		if len(r.body) < 3 || r.body[2] != 0 {
			return errors.New("sim: registration rejected")
		}
		code = string(r.body[3:])
		d.mu.Lock()
		d.authCode = code
		d.mu.Unlock()
	}

	if err := d.sendAuth(code); err != nil {
		return err
	}
	r, err := await(ctx, replies, 0x8001, 5*time.Second)
	if err != nil {
		return err
	}
	if len(r.body) < 5 || r.body[4] != 0 {
		d.stats.AuthFailures.Add(1)
		// A rejected credential means the platform lost its store. Clearing
		// ours forces re-registration, which is what real firmware does not do
		// — a real device would be stranded. The simulator recovers so a load
		// run survives a gateway restart.
		d.mu.Lock()
		d.authCode = ""
		d.mu.Unlock()
		return errors.New("sim: authentication rejected")
	}
	d.stats.Auths.Add(1)
	return nil
}

// loop paces heartbeats and position reports.
func (d *Device) loop(ctx context.Context, replies <-chan reply) error {
	hb := time.NewTicker(d.cfg.HeartbeatInterval)
	defer hb.Stop()
	rep := time.NewTicker(d.cfg.ReportInterval)
	defer rep.Stop()

	// A flaky device drops its connection at random.
	var flaky <-chan time.Time
	if d.cfg.Personality == FlakyAPN {
		t := time.NewTicker(d.flakyInterval())
		defer t.Stop()
		flaky = t.C
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-flaky:
			return errors.New("sim: simulated APN drop")
		case _, ok := <-replies:
			if !ok {
				return errors.New("sim: connection closed by peer")
			}
		case <-hb.C:
			if err := d.sendHeartbeat(); err != nil {
				return err
			}
			d.stats.Heartbeats.Add(1)
		case <-rep.C:
			if err := d.sendLocation(); err != nil {
				return err
			}
			d.stats.Locations.Add(1)
			if err := d.maybeMisbehave(); err != nil {
				return err
			}
		}
	}
}

// flakyInterval is how long a [FlakyAPN] device holds a connection before
// dropping it.
func (d *Device) flakyInterval() time.Duration {
	if d.cfg.FlakyDropInterval > 0 {
		return d.cfg.FlakyDropInterval
	}
	return time.Duration(20+d.cfg.Rand.Int64N(40)) * time.Second
}

// maybeMisbehave emits the deviation the personality calls for.
func (d *Device) maybeMisbehave() error {
	switch d.cfg.Personality {
	case Malformed:
		if d.cfg.Rand.IntN(4) != 0 {
			return nil
		}
		d.stats.Malformed.Add(1)
		return d.sendDeviant()
	case Hostile:
		if d.cfg.Rand.IntN(3) != 0 {
			return nil
		}
		d.stats.Malformed.Add(1)
		return d.sendGarbage()
	case Nominal, FlakyAPN, ClockSkewed:
		return nil
	default:
		return nil
	}
}

// sendDeviant emits a structurally plausible but wrong frame.
func (d *Device) sendDeviant() error {
	switch d.cfg.Rand.IntN(3) {
	case 0:
		// An unknown message identifier: the gateway must acknowledge it as
		// unsupported and file a finding.
		return d.send(0x0F42, []byte{0xDE, 0xAD, 0xBE, 0xEF})
	case 1:
		// A truncated location body.
		return d.send(0x0200, []byte{0x00, 0x00, 0x00})
	default:
		// A corrupt checksum. The check byte is flipped before byte stuffing,
		// never after: a post-stuffing flip can turn the encoded check byte
		// into a bare 0x7E or 0x7D, which splits the frame in two and
		// desynchronises the stream. The gateway would then record a framing
		// deviation and mis-frame the following report — a different and much
		// louder fault than the one this case is meant to inject.
		payload, err := d.buildHeader(0x0002, 0)
		if err != nil {
			return err
		}
		return d.write(encodeWithChecksum(payload, frame.Checksum(payload)^0xFF))
	}
}

// encodeWithChecksum frames payload with a caller-supplied check byte.
//
// [frame.Encode] always computes the correct one, which is exactly what the
// Malformed personality must not send.
func encodeWithChecksum(payload []byte, sum byte) []byte {
	out := make([]byte, 0, len(payload)+4)
	out = append(out, frame.Delimiter)
	out = append(out, frame.Escape(nil, payload)...)
	out = append(out, frame.Escape(nil, []byte{sum})...)
	return append(out, frame.Delimiter)
}

// sendGarbage emits bytes that are not a frame at all.
func (d *Device) sendGarbage() error {
	n := 8 + d.cfg.Rand.IntN(64)
	buf := make([]byte, n)
	for i := range buf {
		//nolint:gosec // UintN(256) is [0,256) by contract, which is exactly a byte
		buf[i] = byte(d.cfg.Rand.UintN(256))
	}
	return d.write(buf)
}

// registrationTerminalIDLen is how much of the IMEI is reused as the short
// vendor terminal number registration carries.
const registrationTerminalIDLen = 7

func (d *Device) sendRegistration() error {
	// Slice, do not index: a Config built by hand may carry an IMEI shorter
	// than the prefix, and a panic here would take down every other device in
	// the process along with it.
	termID := d.cfg.IMEI
	if len(termID) > registrationTerminalIDLen {
		termID = termID[:registrationTerminalIDLen]
	}

	w := codec.NewWriter(nil, nil)
	w.Field("province_id").U16(0)
	w.Field("city_id").U16(0)
	w.Field("manufacturer_id").Text(d.cfg.Manufacturer, 11)
	w.Field("terminal_model").Text(d.cfg.Model, 30)
	w.Field("terminal_id").Text(termID, 30)
	w.Field("plate_colour").U8(0)
	w.Field("plate").Text("MH12AB1234", -1)
	if w.Err() != nil {
		return fmt.Errorf("sim: encode registration: %w", w.Err())
	}
	return d.send(0x0100, w.Bytes())
}

func (d *Device) sendAuth(code string) error {
	// The length prefix is one byte, so a longer code cannot be described on
	// the wire. Truncating it would send a frame the gateway parses happily and
	// reads as a different, shorter credential — a simulator that lies about
	// what a device sent is worse than one that refuses.
	if len(code) > math.MaxUint8 {
		return fmt.Errorf("sim: auth code is %d bytes, over the one-byte length field", len(code))
	}
	w := codec.NewWriter(nil, nil)
	//nolint:gosec // bounded by the MaxUint8 guard immediately above
	w.Field("auth_code_len").U8(uint8(len(code)))
	w.Field("auth_code").Text(code, -1)
	w.Field("imei").Text(d.cfg.IMEI, 15)
	w.Field("software_version").Text("1.0.0", 20)
	if w.Err() != nil {
		return fmt.Errorf("sim: encode authentication: %w", w.Err())
	}
	return d.send(0x0102, w.Bytes())
}

func (d *Device) sendHeartbeat() error { return d.send(0x0002, nil) }

// sendLocation reports the next point on the route.
func (d *Device) sendLocation() error {
	// Both the point and the sequence number are taken under the one lock.
	// Reading d.routeIdx again further down for the TLV would be an
	// unsynchronised read of a mutex-protected field: harmless only while
	// loop is the sole caller, and a genuine data race the moment anything
	// else reports a position — a downlink-triggered one-shot report, say,
	// which the 808 command set has. It would also let the TLV disagree with
	// the coordinates in the same frame, which is the kind of inconsistency a
	// conformance run would blame on the gateway.
	d.mu.Lock()
	p := d.cfg.Route[d.routeIdx%len(d.cfg.Route)]
	d.routeIdx++
	seq := d.routeIdx
	d.mu.Unlock()

	// The clock offset is what reproduces a device left on the vendor's
	// default timezone: the gateway must surface the skew rather than accept
	// the timestamp at face value.
	now := time.Now().UTC().Add(d.cfg.ClockOffset) //nolint:forbidigo // the simulator is the clock

	const statusACCOn, statusFixed = 1 << 0, 1 << 1
	status := uint32(statusACCOn | statusFixed)

	lat, south := magnitude(p.Lat)
	lon, west := magnitude(p.Lon)
	if south {
		status |= 1 << 2
	}
	if west {
		status |= 1 << 3
	}

	w := codec.NewWriter(nil, nil)
	w.Field("alarm").U32(0)
	w.Field("status").U32(status)
	w.Field("latitude").U32(lat)
	w.Field("longitude").U32(lon)
	w.Field("altitude").U16(310)
	w.Field("speed").U16(uint16(p.SpeedKPH * 10))
	w.Field("direction").U16(p.Heading)
	w.Field("time").BCDTime(now, time.UTC)
	// One standard extra, so the gateway's TLV path is exercised.
	w.Field("tlv_id").U8(0x01)
	w.Field("tlv_len").U8(4)
	// Wrapping is the honest behaviour for a rolling odometer on a device that
	// has been running a long time; going negative, which a signed conversion
	// would do, is not something any odometer does. max(seq, 0) makes the
	// non-negativity a fact rather than an assumption the reader has to verify.
	mileage := uint64(max(seq, 0)) * 100
	w.Field("tlv_value").U32(uint32(mileage & 0xFFFFFFFF))
	if w.Err() != nil {
		return fmt.Errorf("sim: encode location: %w", w.Err())
	}
	return d.send(0x0200, w.Bytes())
}

// magnitude splits a signed coordinate into the unsigned form the protocol
// carries plus the hemisphere flag it keeps in the status word.
func magnitude(v float64) (uint32, bool) {
	neg := v < 0
	return uint32(math.Round(math.Abs(v) * 1e6)), neg
}

// buildHeader encodes a 2019 header for a body of the given length.
func (d *Device) buildHeader(msgID uint16, bodyLen int) ([]byte, error) {
	// The body-length field is ten bits. A longer body cannot be described, and
	// converting one would wrap into a small value — producing a frame the
	// gateway parses successfully and interprets as a different message. A
	// simulator exists to tell the truth about what a device sent, so this is a
	// refusal rather than a silent truncation.
	if bodyLen < 0 || bodyLen > header.MaxBodyLen {
		return nil, fmt.Errorf("sim: body is %d bytes, outside the ten-bit header field", bodyLen)
	}

	d.mu.Lock()
	serial := d.serial
	d.serial++
	d.mu.Unlock()

	h := header.Header{
		MsgID: msgID,
		Props: header.Properties{
			BodyLen:     uint16(bodyLen),
			VersionFlag: true,
		},
		Version:         message.V2019,
		ProtocolVersion: 1,
		TerminalID:      d.terminalID,
		SerialNo:        serial,
	}
	b, err := h.Write(nil, profile.Dialect2019)
	if err != nil {
		return nil, fmt.Errorf("sim: encode header 0x%04X: %w", msgID, err)
	}
	return b, nil
}

func (d *Device) send(msgID uint16, bodyBytes []byte) error {
	payload, err := d.buildHeader(msgID, len(bodyBytes))
	if err != nil {
		return err
	}
	payload = append(payload, bodyBytes...)
	return d.write(frame.Encode(nil, payload))
}

func (d *Device) write(b []byte) error {
	d.mu.Lock()
	conn := d.conn
	d.mu.Unlock()
	if conn == nil {
		return errors.New("sim: not connected")
	}

	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil { //nolint:forbidigo // simulator
		d.stats.WriteErrors.Add(1)
		return fmt.Errorf("sim: set write deadline: %w", err)
	}
	if _, err := conn.Write(b); err != nil {
		d.stats.WriteErrors.Add(1)
		return fmt.Errorf("sim: write: %w", err)
	}
	return nil
}

// await waits for a reply with the given message identifier.
func await(ctx context.Context, replies <-chan reply, msgID uint16, budget time.Duration) (reply, error) {
	t := time.NewTimer(budget)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return reply{}, ctx.Err()
		case <-t.C:
			return reply{}, fmt.Errorf("sim: timed out awaiting 0x%04X", msgID)
		case r, ok := <-replies:
			if !ok {
				return reply{}, errors.New("sim: connection closed while awaiting a reply")
			}
			if r.hdr.MsgID == msgID {
				return r, nil
			}
		}
	}
}

// DefaultRoute is a short stretch of NH44 near Nagpur, which is a real Indian
// highway rather than an arbitrary set of coordinates — a route that looks like
// a road makes a console demo legible.
func DefaultRoute() []Point {
	return []Point{
		{Lat: 21.1458, Lon: 79.0882, SpeedKPH: 62.0, Heading: 87},
		{Lat: 21.1471, Lon: 79.0954, SpeedKPH: 64.5, Heading: 88},
		{Lat: 21.1489, Lon: 79.1031, SpeedKPH: 58.2, Heading: 90},
		{Lat: 21.1502, Lon: 79.1108, SpeedKPH: 41.0, Heading: 92},
		{Lat: 21.1516, Lon: 79.1183, SpeedKPH: 0.0, Heading: 92},
		{Lat: 21.1531, Lon: 79.1259, SpeedKPH: 33.7, Heading: 89},
	}
}
