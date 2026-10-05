package profile_test

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"

	"github.com/dashcams/platform/jt-protocol/profile"
)

// TestExtraDecodeAppliesTheDeclaredType covers the contract the profile schema
// advertises and the decode path used to ignore: a TLV described as a scalar
// surfaces as that scalar, big-endian, and not as its bytes.
func TestExtraDecodeAppliesTheDeclaredType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		extra profile.Extra
		raw   []byte
		want  string
	}{
		{
			name:  "u8",
			extra: profile.Extra{Name: "rssi", Type: profile.ExtraTypeU8},
			raw:   []byte{0x1F},
			want:  "31",
		},
		{
			// Byte order is the whole point: 0x0100 read little-endian would
			// be 1, which is a plausible-looking wrong answer.
			name:  "u16_is_big_endian",
			extra: profile.Extra{Name: "io_status", Type: profile.ExtraTypeU16},
			raw:   []byte{0x01, 0x00},
			want:  "256",
		},
		{
			name:  "u32_is_big_endian",
			extra: profile.Extra{Name: "mileage", Type: profile.ExtraTypeU32},
			raw:   []byte{0x00, 0x00, 0x01, 0x00},
			want:  "256",
		},
		{
			// A u32 at its maximum must survive exactly. Routing it through a
			// float64 would still be exact here, but the unscaled path avoids
			// the question entirely by never converting.
			name:  "u32_maximum_is_exact",
			extra: profile.Extra{Name: "analog", Type: profile.ExtraTypeU32},
			raw:   []byte{0xFF, 0xFF, 0xFF, 0xFF},
			want:  "4294967295",
		},
		{
			name:  "bytes_stay_hex",
			extra: profile.Extra{Name: "blob", Type: profile.ExtraTypeBytes},
			raw:   []byte{0xAB, 0xCD, 0xEF},
			want:  "abcdef",
		},
		{
			// An unspecified type is an author who has named the item but not
			// yet learned its layout. Hex is the honest rendering, and it is
			// not a finding: nothing was promised.
			name:  "unspecified_type_stays_hex",
			extra: profile.Extra{Name: "unknown_vendor_field"},
			raw:   []byte{0x01, 0x02},
			want:  "0102",
		},
		{
			name:  "empty_bytes",
			extra: profile.Extra{Name: "blob", Type: profile.ExtraTypeBytes},
			raw:   nil,
			want:  "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := tc.extra.Decode(tc.raw)
			if err != nil {
				t.Fatalf("Decode(% X) errored: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Errorf("Decode(% X) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

// TestExtraDecodeTreatsAZeroScaleAsUnscaled pins the distinction that the whole
// bug class turns on.
//
// YAML gives an omitted scale the zero value, so "no scale declared" and
// "multiply by zero" arrive as the same float64. Reading it as a factor would
// zero every odometer on the fleet while looking entirely plausible.
func TestExtraDecodeTreatsAZeroScaleAsUnscaled(t *testing.T) {
	t.Parallel()

	e := profile.Extra{Name: "mileage", Type: profile.ExtraTypeU32, Unit: "km"}
	got, err := e.Decode([]byte{0x00, 0x01, 0x86, 0xA0}) // 100000
	if err != nil {
		t.Fatalf("Decode errored: %v", err)
	}
	if got != "100000" {
		t.Fatalf("an omitted scale produced %q, want the unscaled value 100000", got)
	}
}

// TestExtraDecodeRendersScaledValuesExactly covers the representation. A value
// a consumer parses must not carry float64 debris: "1.2000000000000002" is not
// a distance anyone measured.
func TestExtraDecodeRendersScaledValuesExactly(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		extra profile.Extra
		raw   []byte
		want  string
	}{
		{
			// 12 * 0.1 is 1.2000000000000002 in binary floating point, which
			// is the canonical way this goes wrong.
			name:  "tenths_of_a_unit",
			extra: profile.Extra{Name: "fuel", Type: profile.ExtraTypeU8, Scale: 0.1, Unit: "L"},
			raw:   []byte{12},
			want:  "1.2",
		},
		{
			// 3 * 0.1 is 0.30000000000000004.
			name:  "a_single_tenth",
			extra: profile.Extra{Name: "fuel", Type: profile.ExtraTypeU8, Scale: 0.1},
			raw:   []byte{3},
			want:  "0.3",
		},
		{
			// The scaled value lands on a whole number, and a trailing ".0"
			// would be noise rather than precision.
			name:  "whole_result_drops_its_point",
			extra: profile.Extra{Name: "mileage", Type: profile.ExtraTypeU32, Scale: 0.1},
			raw:   []byte{0x00, 0x00, 0x03, 0xE8}, // 1000
			want:  "100",
		},
		{
			name:  "zero_stays_zero",
			extra: profile.Extra{Name: "mileage", Type: profile.ExtraTypeU32, Scale: 0.1},
			raw:   []byte{0x00, 0x00, 0x00, 0x00},
			want:  "0",
		},
		{
			// A full-range odometer in tenth-kilometre units. Ten significant
			// digits are well inside float64's exact range, so this must not
			// drift.
			name:  "u32_maximum_scaled",
			extra: profile.Extra{Name: "mileage", Type: profile.ExtraTypeU32, Scale: 0.1},
			raw:   []byte{0xFF, 0xFF, 0xFF, 0xFF},
			want:  "429496729.5",
		},
		{
			name:  "thousandths",
			extra: profile.Extra{Name: "analog", Type: profile.ExtraTypeU16, Scale: 0.001},
			raw:   []byte{0x00, 0x07},
			want:  "0.007",
		},
		{
			// A scale of one is the other way an author says "unscaled".
			name:  "unit_scale",
			extra: profile.Extra{Name: "satellites", Type: profile.ExtraTypeU8, Scale: 1},
			raw:   []byte{9},
			want:  "9",
		},
		{
			name:  "integral_scale_keeps_no_decimals",
			extra: profile.Extra{Name: "steps", Type: profile.ExtraTypeU8, Scale: 4},
			raw:   []byte{3},
			want:  "12",
		},
		{
			// Fine-grained scales appear on coordinates and accelerometers.
			name:  "one_ten_millionth",
			extra: profile.Extra{Name: "lat_offset", Type: profile.ExtraTypeU32, Scale: 1e-7},
			raw:   []byte{0x0D, 0x7F, 0x2E, 0x38}, // 226,438,712
			want:  "22.6438712",
		},
		{
			name:  "fractional_scale_above_one",
			extra: profile.Extra{Name: "speed", Type: profile.ExtraTypeU8, Scale: 1.5},
			raw:   []byte{7},
			want:  "10.5",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := tc.extra.Decode(tc.raw)
			if err != nil {
				t.Fatalf("Decode(% X) errored: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Errorf("Decode(% X) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

// TestExtraDecodeOmitsTheUnit pins that the decoded value is a bare number.
//
// Consumers parse these strings — differencing two odometer readings, plotting
// fuel — and a unit suffix would make every one of them strip a constant that
// the profile already states and that never varies per packet.
func TestExtraDecodeOmitsTheUnit(t *testing.T) {
	t.Parallel()

	e := profile.Extra{Name: "mileage", Type: profile.ExtraTypeU32, Scale: 0.1, Unit: "km"}
	got, err := e.Decode([]byte{0x00, 0x00, 0x01, 0x00})
	if err != nil {
		t.Fatalf("Decode errored: %v", err)
	}
	if got != "25.6" {
		t.Errorf("Decode = %q, want the bare number 25.6 with the unit left to the profile", got)
	}
}

// TestExtraDecodeReportsALengthMismatch covers a vendor contradicting its own
// profile. The deviation must be visible and the bytes must survive, because a
// length surprise is exactly the kind of thing a week of packet capture is
// supposed to teach.
func TestExtraDecodeReportsALengthMismatch(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		extra profile.Extra
		raw   []byte
		want  string
	}{
		{
			name:  "u32_arriving_short",
			extra: profile.Extra{Name: "mileage", Type: profile.ExtraTypeU32, Scale: 0.1},
			raw:   []byte{0x00, 0x01, 0x00},
			want:  "000100",
		},
		{
			// A long value is as much a deviation as a short one. Consuming
			// the first four bytes would decode something plausible and hide
			// the surprise.
			name:  "u32_arriving_long",
			extra: profile.Extra{Name: "mileage", Type: profile.ExtraTypeU32},
			raw:   []byte{0x00, 0x00, 0x01, 0x00, 0x99},
			want:  "0000010099",
		},
		{
			name:  "u8_arriving_empty",
			extra: profile.Extra{Name: "rssi", Type: profile.ExtraTypeU8},
			raw:   nil,
			want:  "",
		},
		{
			name:  "u16_arriving_short",
			extra: profile.Extra{Name: "fuel", Type: profile.ExtraTypeU16},
			raw:   []byte{0x07},
			want:  "07",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := tc.extra.Decode(tc.raw)
			if !errors.Is(err, profile.ErrExtraLength) {
				t.Fatalf("Decode(% X) error = %v, want one wrapping ErrExtraLength", tc.raw, err)
			}
			if got != tc.want {
				t.Errorf("Decode(% X) = %q, want the raw bytes as hex %q", tc.raw, got, tc.want)
			}
			// The message has to name both sides of the contradiction, or a
			// reader cannot tell whether the profile or the device is wrong.
			if !strings.Contains(err.Error(), string(tc.extra.Type)) ||
				!strings.Contains(err.Error(), tc.extra.Name) {
				t.Errorf("error %q names neither the extra nor its declared type", err)
			}
		})
	}
}

// TestExtraDecodeUsesARegisteredDecoder covers the composite path: a struct
// means "only a named decoder knows this layout".
func TestExtraDecodeUsesARegisteredDecoder(t *testing.T) {
	t.Parallel()

	const name = "test_dms_status"
	if err := profile.RegisterExtraDecoder(name, func(raw []byte) (string, error) {
		return fmt.Sprintf("driver=%d,confidence=%d", raw[0], raw[1]), nil
	}); err != nil {
		t.Fatalf("register: %v", err)
	}

	e := profile.Extra{Name: "dms", Type: profile.ExtraTypeStruct, Decoder: name}
	got, err := e.Decode([]byte{0x02, 0x5A})
	if err != nil {
		t.Fatalf("Decode errored: %v", err)
	}
	if got != "driver=2,confidence=90" {
		t.Errorf("Decode = %q, want the registered decoder's rendering", got)
	}
}

// TestExtraDecodeReportsADecodingItCannotPerform covers every way the profile
// asks for something this build cannot supply. None of them may fall back to
// hex silently: a consumer would read the profile, see a declared meaning, and
// believe it had been applied.
func TestExtraDecodeReportsADecodingItCannotPerform(t *testing.T) {
	t.Parallel()

	failing := "test_failing_decoder"
	if err := profile.RegisterExtraDecoder(failing, func([]byte) (string, error) {
		return "", errors.New("truncated composite")
	}); err != nil {
		t.Fatalf("register: %v", err)
	}

	tests := []struct {
		name     string
		extra    profile.Extra
		wantText string
	}{
		{
			name:     "unregistered_decoder",
			extra:    profile.Extra{Name: "dms", Type: profile.ExtraTypeStruct, Decoder: "no_such_decoder"},
			wantText: "no_such_decoder",
		},
		{
			// A struct with no decoder is refused at compile time, so this is
			// the defence for an Extra built in code rather than loaded.
			name:     "struct_without_a_decoder",
			extra:    profile.Extra{Name: "dms", Type: profile.ExtraTypeStruct},
			wantText: "does not register",
		},
		{
			name:     "decoder_that_fails",
			extra:    profile.Extra{Name: "dms", Type: profile.ExtraTypeStruct, Decoder: failing},
			wantText: "truncated composite",
		},
		{
			name:     "unknown_wire_type",
			extra:    profile.Extra{Name: "mileage", Type: "uint32"},
			wantText: "uint32",
		},
		{
			// Defensive: compilation rejects a non-finite scale, so reaching
			// this means an Extra was assembled in code.
			name:     "not_a_number_scale",
			extra:    profile.Extra{Name: "mileage", Type: profile.ExtraTypeU32, Scale: math.NaN()},
			wantText: "finite",
		},
		{
			name:     "scale_overflowing_the_product",
			extra:    profile.Extra{Name: "mileage", Type: profile.ExtraTypeU32, Scale: math.MaxFloat64},
			wantText: "overflow",
		},
	}

	const rawHex = "000000ff"
	raw := []byte{0x00, 0x00, 0x00, 0xFF}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := tc.extra.Decode(raw)
			if !errors.Is(err, profile.ErrExtraUndecodable) {
				t.Fatalf("Decode error = %v, want one wrapping ErrExtraUndecodable", err)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("error %q does not explain the cause (%q)", err, tc.wantText)
			}
			// Whatever went wrong, the observation survives.
			if got != rawHex {
				t.Errorf("Decode = %q, want the raw bytes as hex %q", got, rawHex)
			}
		})
	}
}

// TestRegisterExtraDecoderRefusesAmbiguity covers the registry's guard rails. A
// name bound twice would make a profile's meaning depend on package
// initialisation order, which is not a thing anyone should have to debug.
func TestRegisterExtraDecoderRefusesAmbiguity(t *testing.T) {
	t.Parallel()

	ok := func([]byte) (string, error) { return "", nil }

	if err := profile.RegisterExtraDecoder("", ok); err == nil {
		t.Error("registering under an empty name succeeded")
	}
	if err := profile.RegisterExtraDecoder("test_nil_decoder", nil); err == nil {
		t.Error("registering a nil decoder succeeded")
	}
	if err := profile.RegisterExtraDecoder("test_duplicate", ok); err != nil {
		t.Fatalf("first registration: %v", err)
	}
	err := profile.RegisterExtraDecoder("test_duplicate", ok)
	if err == nil {
		t.Fatal("re-registering a name succeeded, silently replacing a decoder")
	}
	if !errors.Is(err, profile.ErrInvalidProfile) {
		t.Errorf("error = %v, want one wrapping ErrInvalidProfile", err)
	}
	if _, found := profile.LookupExtraDecoder("test_never_registered"); found {
		t.Error("looked up a decoder nobody registered")
	}
}

// TestExtraDecodeIsSafeForConcurrentUse exercises the registry from many
// sessions at once, which is how it is actually used: one compiled profile is
// shared by every connection on the gateway.
func TestExtraDecodeIsSafeForConcurrentUse(t *testing.T) {
	t.Parallel()

	const name = "test_concurrent"
	if err := profile.RegisterExtraDecoder(name, func(raw []byte) (string, error) {
		return fmt.Sprintf("n=%d", len(raw)), nil
	}); err != nil {
		t.Fatalf("register: %v", err)
	}

	extras := []profile.Extra{
		{Name: "mileage", Type: profile.ExtraTypeU32, Scale: 0.1},
		{Name: "dms", Type: profile.ExtraTypeStruct, Decoder: name},
		{Name: "blob", Type: profile.ExtraTypeBytes},
	}

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e := extras[i%len(extras)]
			if _, err := e.Decode([]byte{0x00, 0x00, 0x01, 0x00}); err != nil {
				t.Errorf("Decode(%s): %v", e.Name, err)
			}
		}()
	}
	wg.Wait()
}

// TestShippedBaselineExtrasDecode checks the declarations that actually reach
// devices, with a realistic value for each.
//
// The baseline profile is where the standard's own TLVs are declared, so a
// wrong scale or width here is wrong for every vendor that extends it. The
// table is required to be exhaustive: an extra added to the profile without a
// sample here fails, because "it compiles" has never been the same as "it
// decodes to the right number".
func TestShippedBaselineExtrasDecode(t *testing.T) {
	t.Parallel()

	c, err := profile.Compile(loadFile(t, "baseline/jt808-2019.v1.yaml"))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	samples := map[uint8]struct {
		raw  []byte
		want string
	}{
		// 100000 tenth-kilometres is 10000 km, a plausible odometer.
		0x01: {[]byte{0x00, 0x01, 0x86, 0xA0}, "10000"},
		0x02: {[]byte{0x00, 0x64}, "10"}, // 100 tenth-litres
		0x03: {[]byte{0x02, 0xEE}, "75"}, // 750 tenth-km/h
		0x04: {[]byte{0x00, 0x07}, "7"},  // an event identifier, unscaled
		0x25: {[]byte{0x00, 0x00, 0x00, 0x03}, "3"},
		0x2A: {[]byte{0x00, 0x01}, "1"},
		0x2B: {[]byte{0x00, 0x64, 0x00, 0xC8}, "6553800"},
		0x30: {[]byte{0x1F}, "31"},
		0x31: {[]byte{0x0C}, "12"},
	}

	for id, s := range samples {
		e, ok := c.Extra(id)
		if !ok {
			t.Errorf("the baseline no longer declares extra 0x%02X", id)
			continue
		}
		got, decErr := e.Decode(s.raw)
		if decErr != nil {
			t.Errorf("extra 0x%02X (%s): %v", id, e.Name, decErr)
			continue
		}
		if got != s.want {
			t.Errorf("extra 0x%02X (%s) = %q, want %q", id, e.Name, got, s.want)
		}
	}

	// Exhaustiveness in the other direction: a newly declared extra must come
	// with a sample rather than slipping in undecoded.
	for id := range uint16(256) {
		e, ok := c.Extra(uint8(id))
		if !ok {
			continue
		}
		if _, sampled := samples[uint8(id)]; !sampled {
			t.Errorf("baseline extra 0x%02X (%s) has no decoding sample in this test", id, e.Name)
		}
	}
}

// TestCompileRejectsExtrasItCannotHonour covers the declarations that are
// contradictory on their face. Catching them at load is one error; catching
// them at decode would be one finding per packet per device, forever.
func TestCompileRejectsExtrasItCannotHonour(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		extras  map[uint8]profile.Extra
		wantMsg string
	}{
		{
			name:    "unnamed",
			extras:  map[uint8]profile.Extra{0x01: {Type: profile.ExtraTypeU32}},
			wantMsg: "has no name",
		},
		{
			// Extras are keyed by name downstream, so a duplicate means one
			// value silently overwrites the other, and map iteration order
			// decides which.
			name: "two_ids_one_name",
			extras: map[uint8]profile.Extra{
				0x01: {Name: "mileage", Type: profile.ExtraTypeU32},
				0x77: {Name: "mileage", Type: profile.ExtraTypeU32},
			},
			wantMsg: "silently overwrite",
		},
		{
			name:    "unknown_type",
			extras:  map[uint8]profile.Extra{0x01: {Name: "mileage", Type: "uint32"}},
			wantMsg: "is not u8, u16, u32, bytes or struct",
		},
		{
			name:    "struct_without_a_decoder",
			extras:  map[uint8]profile.Extra{0x01: {Name: "dms", Type: profile.ExtraTypeStruct}},
			wantMsg: "undecodable by construction",
		},
		{
			name:    "scalar_with_a_decoder",
			extras:  map[uint8]profile.Extra{0x01: {Name: "mileage", Type: profile.ExtraTypeU32, Decoder: "d"}},
			wantMsg: "a decoder describes a struct, not a scalar",
		},
		{
			name:    "bytes_with_a_decoder",
			extras:  map[uint8]profile.Extra{0x01: {Name: "blob", Type: profile.ExtraTypeBytes, Decoder: "d"}},
			wantMsg: "would never run",
		},
		{
			name:    "bytes_with_a_scale",
			extras:  map[uint8]profile.Extra{0x01: {Name: "blob", Type: profile.ExtraTypeBytes, Scale: 0.1}},
			wantMsg: "no number to scale",
		},
		{
			name:    "struct_with_a_scale",
			extras:  map[uint8]profile.Extra{0x01: {Name: "dms", Type: profile.ExtraTypeStruct, Decoder: "d", Scale: 0.1}},
			wantMsg: "no single number to scale",
		},
		{
			name:    "infinite_scale",
			extras:  map[uint8]profile.Extra{0x01: {Name: "mileage", Type: profile.ExtraTypeU32, Scale: math.Inf(1)}},
			wantMsg: "not a finite number",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := validProfile()
			p.Extras = tc.extras
			_, err := profile.Compile(p)
			if err == nil {
				t.Fatalf("Compile accepted extras %+v", tc.extras)
			}
			if !errors.Is(err, profile.ErrInvalidProfile) {
				t.Errorf("error = %v, want one wrapping ErrInvalidProfile", err)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Errorf("error = %v, want a message containing %q", err, tc.wantMsg)
			}
		})
	}
}

// TestCompileAcceptsHonourableExtras is the other half: the declarations that
// can be kept must load, including the ones that promise nothing.
func TestCompileAcceptsHonourableExtras(t *testing.T) {
	t.Parallel()

	p := validProfile()
	p.Extras = map[uint8]profile.Extra{
		0x01: {Name: "mileage", Type: profile.ExtraTypeU32, Scale: 0.1, Unit: "km"},
		0x30: {Name: "rssi", Type: profile.ExtraTypeU8},
		0x31: {Name: "opaque", Type: profile.ExtraTypeBytes},
		0x32: {Name: "not_yet_understood"},
		0x33: {Name: "dms", Type: profile.ExtraTypeStruct, Decoder: "dms_v1"},
	}
	c, err := profile.Compile(p)
	if err != nil {
		t.Fatalf("Compile rejected a profile it should accept: %v", err)
	}
	// A decoder named but not registered is deliberately not a load error: the
	// profile is a document about the device, and whether this particular
	// binary implements the decoder is a fact about the deployment, reported
	// as a finding when a packet actually needs it.
	e, ok := c.Extra(0x33)
	if !ok || e.Decoder != "dms_v1" {
		t.Fatalf("extra 0x33 = %+v (present %t), want the struct declaration preserved", e, ok)
	}
}

// TestCompileReportsEveryBadExtraInOrder pins that the extras validation, like
// the rest, reports everything at once and in a stable order. A profile author
// wants the whole list, and a reviewer wants the same list twice running.
func TestCompileReportsEveryBadExtraInOrder(t *testing.T) {
	t.Parallel()

	p := validProfile()
	p.Extras = map[uint8]profile.Extra{
		0x02: {Name: "b", Type: "nonsense"},
		0x01: {Name: "a", Type: profile.ExtraTypeStruct},
		0x03: {Name: "c", Type: profile.ExtraTypeBytes, Scale: 2},
	}
	_, err := profile.Compile(p)
	if err == nil {
		t.Fatal("Compile accepted three contradictory extras")
	}
	msg := err.Error()
	first, second, third :=
		strings.Index(msg, "0x01"), strings.Index(msg, "0x02"), strings.Index(msg, "0x03")
	if first < 0 || second < 0 || third < 0 {
		t.Fatalf("error names only some of the three bad extras: %v", err)
	}
	if first >= second || second >= third {
		t.Errorf("extras reported at offsets %d, %d, %d; want ascending identifier order", first, second, third)
	}
}
