package sim

import (
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
)

// Names and identity strings the simulator's defaults are pinned to. They are
// constants here so that the production file remains the single place each
// literal is written.
const (
	nameNominal         = "nominal"
	nameMalformed       = "malformed"
	nameHostile         = "hostile"
	modelFront          = "DC-F100"
	defaultManufacturer = "ACME1"
)

// TestPersonalityString pins the names the -personality flag accepts. They are
// the operator-facing contract of the whole tool: renaming one silently breaks
// every runbook and CI invocation that names it.
func TestPersonalityString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   Personality
		want string
	}{
		{in: Nominal, want: nameNominal},
		{in: FlakyAPN, want: "flaky-apn"},
		{in: ClockSkewed, want: "clock-skewed"},
		{in: Malformed, want: nameMalformed},
		{in: Hostile, want: nameHostile},
		{in: Personality(99), want: "Personality(99)"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			t.Parallel()
			if got := tt.in.String(); got != tt.want {
				t.Errorf("Personality(%d).String() = %q, want %q", uint8(tt.in), got, tt.want)
			}
		})
	}
}

// TestParsePersonality asserts every name round-trips and that an unknown name
// is refused rather than quietly resolving to Nominal, which would turn a typo
// in a load-test invocation into a run that proves nothing.
func TestParsePersonality(t *testing.T) {
	t.Parallel()

	all := []Personality{Nominal, FlakyAPN, ClockSkewed, Malformed, Hostile}
	for _, p := range all {
		t.Run(p.String(), func(t *testing.T) {
			t.Parallel()
			got, err := ParsePersonality(p.String())
			if err != nil {
				t.Fatalf("ParsePersonality(%q) err = %v, want nil", p.String(), err)
			}
			if got != p {
				t.Errorf("ParsePersonality(%q) = %v, want %v", p.String(), got, p)
			}
		})
	}

	for _, bad := range []string{"", "mixed", "NOMINAL", "flaky", "Personality(0)"} {
		t.Run("rejects_"+bad, func(t *testing.T) {
			t.Parallel()
			if _, err := ParsePersonality(bad); err == nil {
				t.Errorf("ParsePersonality(%q) err = nil, want an error", bad)
			}
		})
	}
}

// TestNewDefaults pins the defaults a zero Config gets. A zero report interval
// silently meaning "never" would make a load run measure nothing at all.
func TestNewDefaults(t *testing.T) {
	t.Parallel()

	d := New(Config{IMEI: "861234567890000"})

	if d.cfg.HeartbeatInterval != 30*time.Second {
		t.Errorf("HeartbeatInterval = %v, want 30s", d.cfg.HeartbeatInterval)
	}
	if d.cfg.ReportInterval != 10*time.Second {
		t.Errorf("ReportInterval = %v, want 10s", d.cfg.ReportInterval)
	}
	if d.cfg.Manufacturer != defaultManufacturer {
		t.Errorf("Manufacturer = %q, want %q", d.cfg.Manufacturer, defaultManufacturer)
	}
	if d.cfg.Model != modelFront {
		t.Errorf("Model = %q, want %q", d.cfg.Model, modelFront)
	}
	if d.cfg.Rand == nil {
		t.Error("Rand is nil; a run without a seeded source is not reproducible")
	}
	if len(d.cfg.Route) == 0 {
		t.Error("Route is empty; a device with no route reports nothing")
	}
	if d.IMEI() != "861234567890000" {
		t.Errorf("IMEI() = %q, want the configured value", d.IMEI())
	}
	if d.Stats() == nil {
		t.Error("Stats() is nil")
	}
}

// TestNewKeepsExplicitConfig asserts the defaulting never overwrites a value
// the caller supplied.
func TestNewKeepsExplicitConfig(t *testing.T) {
	t.Parallel()

	route := []Point{{Lat: 1, Lon: 2}}
	r := rand.New(rand.NewPCG(7, 9))
	d := New(Config{
		IMEI:              "861234567890001",
		HeartbeatInterval: time.Second,
		ReportInterval:    2 * time.Second,
		Manufacturer:      "VNDR7",
		Model:             "XX-1",
		Route:             route,
		Rand:              r,
	})

	if d.cfg.HeartbeatInterval != time.Second || d.cfg.ReportInterval != 2*time.Second {
		t.Errorf("intervals = %v/%v, want 1s/2s", d.cfg.HeartbeatInterval, d.cfg.ReportInterval)
	}
	if d.cfg.Manufacturer != "VNDR7" || d.cfg.Model != "XX-1" {
		t.Errorf("identity = %q/%q, want VNDR7/XX-1", d.cfg.Manufacturer, d.cfg.Model)
	}
	if len(d.cfg.Route) != 1 || d.cfg.Rand != r {
		t.Error("New replaced a caller-supplied route or random source")
	}
}

// TestModelForVariant asserts every variant maps to a model string, including
// a variant this build does not know. An empty model would fail registration
// encoding and take the device off the air entirely.
func TestModelForVariant(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   canonical.Variant
		want string
	}{
		{name: "front_rear", in: canonical.VariantFrontRear, want: "DC-FR300"},
		{name: "front_cabin", in: canonical.VariantFrontCabin, want: "DC-FC200"},
		{name: "front", in: canonical.VariantFront, want: modelFront},
		{name: "unspecified", in: canonical.VariantUnspecified, want: modelFront},
		{name: "unknown", in: canonical.Variant(200), want: modelFront},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := modelForVariant(tt.in); got != tt.want {
				t.Errorf("modelForVariant(%v) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestPadTerminal pins the twenty-digit BCD identifier the 2019 header carries.
//
// Getting this width wrong does not garble a field, it attributes telemetry to
// the wrong vehicle, which is the single failure the 2019 edition was mandated
// to prevent.
func TestPadTerminal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "imei", in: "861234567890000", want: "00000861234567890000"},
		{name: "empty", in: "", want: "00000000000000000000"},
		{name: "exactly_twenty", in: "12345678901234567890", want: "12345678901234567890"},
		{name: "over_twenty_keeps_least_significant", in: "9912345678901234567890", want: "12345678901234567890"},
		{name: "single_digit", in: "7", want: "00000000000000000007"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := padTerminal(tt.in)
			if got != tt.want {
				t.Errorf("padTerminal(%q) = %q, want %q", tt.in, got, tt.want)
			}
			if len(got) != 20 {
				t.Errorf("padTerminal(%q) produced %d digits, want 20", tt.in, len(got))
			}
		})
	}
}

// TestMagnitude asserts the hemisphere is split out of the coordinate rather
// than lost. The protocol carries an unsigned magnitude, so a sign dropped
// here silently relocates a vehicle to the opposite hemisphere.
func TestMagnitude(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      float64
		want    uint32
		wantNeg bool
	}{
		{name: "north", in: 21.1458, want: 21145800},
		{name: "south", in: -21.1458, want: 21145800, wantNeg: true},
		{name: "zero", in: 0, want: 0},
		{name: "negative_zero_is_not_south", in: math.Copysign(0, -1), want: 0},
		{name: "rounds_half_up", in: 0.0000005, want: 1},
		{name: "rounds_down", in: 0.0000004, want: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, neg := magnitude(tt.in)
			if got != tt.want || neg != tt.wantNeg {
				t.Errorf("magnitude(%v) = %d,%v, want %d,%v", tt.in, got, neg, tt.want, tt.wantNeg)
			}
		})
	}
}

// TestDefaultRoute asserts the shipped route is usable: an empty or degenerate
// route would make every simulated device report the same point forever, which
// looks like a working load run and proves nothing.
func TestDefaultRoute(t *testing.T) {
	t.Parallel()

	route := DefaultRoute()
	if len(route) < 2 {
		t.Fatalf("DefaultRoute has %d points, want several", len(route))
	}
	seen := make(map[Point]bool, len(route))
	for i, p := range route {
		if p.Lat < -90 || p.Lat > 90 || p.Lon < -180 || p.Lon > 180 {
			t.Errorf("point %d is off the globe: %+v", i, p)
		}
		if p.Heading > 359 {
			t.Errorf("point %d heading = %d, want 0..359", i, p.Heading)
		}
		if seen[p] {
			t.Errorf("point %d repeats %+v within a single lap", i, p)
		}
		seen[p] = true
	}
	if !reflectEqualRoute(route, DefaultRoute()) {
		t.Error("DefaultRoute is not stable between calls")
	}
	route[0].Lat = 0
	if DefaultRoute()[0].Lat == 0 {
		t.Error("DefaultRoute returns shared state; one device mutating it would move every other device")
	}
}

func reflectEqualRoute(a, b []Point) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestFlakyInterval asserts the configured drop interval wins and that the
// default stays in the twenty-to-sixty-second band that models carrier NAT
// churn.
func TestFlakyInterval(t *testing.T) {
	t.Parallel()

	t.Run("configured", func(t *testing.T) {
		t.Parallel()
		d := New(Config{IMEI: "861234567890000", FlakyDropInterval: 7 * time.Millisecond})
		if got := d.flakyInterval(); got != 7*time.Millisecond {
			t.Errorf("flakyInterval = %v, want 7ms", got)
		}
	})

	t.Run("default_band", func(t *testing.T) {
		t.Parallel()
		d := New(Config{IMEI: "861234567890000"})
		for range 50 {
			got := d.flakyInterval()
			if got < 20*time.Second || got >= 60*time.Second {
				t.Fatalf("flakyInterval = %v, want [20s,60s)", got)
			}
		}
	})
}

// TestWriteWithoutConnection asserts a device that is not connected reports it
// instead of dereferencing a nil connection. Every send path funnels through
// here, so a nil panic would kill the whole fleet process.
func TestWriteWithoutConnection(t *testing.T) {
	t.Parallel()

	d := New(Config{IMEI: "861234567890000"})
	if err := d.write([]byte{0x7E, 0x7E}); err == nil {
		t.Fatal("write on an unconnected device returned nil, want an error")
	}
	if got := d.stats.WriteErrors.Load(); got != 0 {
		t.Errorf("WriteErrors = %d; a send that never reached a socket is not a write failure", got)
	}
}

// TestSendRegistrationSurvivesShortIMEI covers a Config built by hand with an
// IMEI shorter than the registration terminal-number prefix. Taking that prefix
// by indexing would panic, and a panic in one device's goroutine takes the
// entire simulated fleet down with it.
func TestSendRegistrationSurvivesShortIMEI(t *testing.T) {
	t.Parallel()

	d := New(Config{IMEI: "12"})
	// Not connected, so the write fails — the point is that encoding got that
	// far at all rather than panicking on the IMEI.
	if err := d.sendRegistration(); err == nil {
		t.Fatal("sendRegistration returned nil on an unconnected device")
	}
}

// TestEncodeWithChecksumKeepsFraming is the regression guard for the corrupt
// checksum the Malformed personality injects.
//
// Flipping the check byte after byte stuffing can turn it into a bare 0x7E,
// which ends the frame early and makes the *next* frame unreadable too. The
// gateway would then record a framing deviation instead of the checksum
// deviation the simulator meant to inject, and the conformance report would
// blame the wrong layer.
func TestEncodeWithChecksumKeepsFraming(t *testing.T) {
	t.Parallel()

	// 0x81 is the payload checksum that, flipped, becomes the delimiter; 0x82
	// becomes the escape byte. Both are the exact values that used to escape
	// the frame.
	for _, payload := range [][]byte{{0x81}, {0x82}, {0x00}, {0x7E}, {0x7D}, {0x01, 0x02, 0x03}} {
		sum := frame.Checksum(payload) ^ 0xFF
		raw := encodeWithChecksum(payload, sum)

		if raw[0] != frame.Delimiter || raw[len(raw)-1] != frame.Delimiter {
			t.Fatalf("payload % X: frame is not delimited: % X", payload, raw)
		}
		inner := raw[1 : len(raw)-1]
		for i, c := range inner {
			if c == frame.Delimiter {
				t.Fatalf("payload % X: bare delimiter at offset %d of % X", payload, i, raw)
			}
		}
		if _, err := frame.Decode(inner); err == nil {
			t.Fatalf("payload % X: frame decoded cleanly, want a checksum failure", payload)
		}
		got, err := frame.Unescape(nil, inner)
		if err != nil {
			t.Fatalf("payload % X: unescape failed (%v); the frame must be well formed apart from its checksum", payload, err)
		}
		if got[len(got)-1] != sum {
			t.Fatalf("payload % X: carried checksum 0x%02X, want 0x%02X", payload, got[len(got)-1], sum)
		}
	}
}
