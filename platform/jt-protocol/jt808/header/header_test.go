package header_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// testIMEI is a fifteen-digit IMEI, the identifier the requirement documents
// call "the sole identifier in the ecosystem".
const testIMEI = "861234567890123"

// bcd encodes a decimal string into n BCD bytes, left-padded with zeros.
func bcd(t *testing.T, s string, n int) []byte {
	t.Helper()
	if len(s) > n*2 {
		t.Fatalf("bcd: %d digits do not fit %d bytes", len(s), n)
	}
	padded := make([]byte, n*2)
	for i := range padded {
		padded[i] = '0'
	}
	copy(padded[n*2-len(s):], s)
	out := make([]byte, n)
	for i := range n {
		out[i] = (padded[i*2]-'0')<<4 | (padded[i*2+1] - '0')
	}
	return out
}

// build2019 assembles a 2019 header followed by bodyLen zero bytes.
func build2019(t *testing.T, msgID uint16, imei string, serial uint16, bodyLen int) []byte {
	t.Helper()
	props := uint16(bodyLen) | 1<<14
	b := []byte{byte(msgID >> 8), byte(msgID), byte(props >> 8), byte(props), 0x01}
	b = append(b, bcd(t, imei, 10)...)
	b = append(b, byte(serial>>8), byte(serial))
	return append(b, make([]byte, bodyLen)...)
}

// build2013 assembles a 2013 header followed by bodyLen zero bytes.
func build2013(t *testing.T, msgID uint16, terminal string, serial uint16, bodyLen int) []byte {
	t.Helper()
	props := uint16(bodyLen)
	b := []byte{byte(msgID >> 8), byte(msgID), byte(props >> 8), byte(props)}
	b = append(b, bcd(t, terminal, 6)...)
	b = append(b, byte(serial>>8), byte(serial))
	return append(b, make([]byte, bodyLen)...)
}

func TestPropertiesRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  uint16
	}{
		{name: "zero", raw: 0},
		{name: "body_len_only", raw: 42},
		{name: "max_body_len", raw: 1023},
		{name: "rsa", raw: 1 << 10},
		{name: "subpackage", raw: 1 << 13},
		{name: "version_flag", raw: 1 << 14},
		{name: "reserved", raw: 1 << 15},
		{name: "all_bits", raw: 0xFFFF},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := header.DecodeProperties(tt.raw)
			if got := p.Raw(); got != tt.raw {
				t.Errorf("Raw() = %#04x, want %#04x", got, tt.raw)
			}
			if want := tt.raw & 0x03FF; p.BodyLen != want {
				t.Errorf("BodyLen = %d, want %d", p.BodyLen, want)
			}
		})
	}
}

func TestParseForcedDialects(t *testing.T) {
	t.Parallel()

	t.Run("2019", func(t *testing.T) {
		t.Parallel()
		b := build2019(t, 0x0200, testIMEI, 42, 8)
		h, n, err := header.Parse(b, profile.Dialect2019)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if n != 17 {
			t.Errorf("consumed = %d, want 17", n)
		}
		if h.MsgID != 0x0200 {
			t.Errorf("MsgID = %#04x, want 0x0200", h.MsgID)
		}
		if h.SerialNo != 42 {
			t.Errorf("SerialNo = %d, want 42", h.SerialNo)
		}
		if h.Props.BodyLen != 8 {
			t.Errorf("BodyLen = %d, want 8", h.Props.BodyLen)
		}
		if h.Version != message.V2019 {
			t.Errorf("Version = %v, want 2019", h.Version)
		}
		// A fifteen-digit IMEI occupies the twenty-digit field with five
		// leading zeros; those zeros are preserved on the raw field.
		if want := "00000" + testIMEI; h.TerminalID != want {
			t.Errorf("TerminalID = %q, want %q", h.TerminalID, want)
		}
		imei, ok := h.IMEI()
		if !ok || imei != testIMEI {
			t.Errorf("IMEI() = %q, %v; want %q, true", imei, ok, testIMEI)
		}
	})

	t.Run("2013", func(t *testing.T) {
		t.Parallel()
		b := build2013(t, 0x0002, "013800138000", 7, 0)
		h, n, err := header.Parse(b, profile.Dialect2013)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if n != 12 {
			t.Errorf("consumed = %d, want 12", n)
		}
		if h.TerminalID != "013800138000" {
			t.Errorf("TerminalID = %q", h.TerminalID)
		}
		// Twelve digits cannot hold a fifteen-digit IMEI, which is the whole
		// reason the requirement documents mandate the 2019 edition.
		if _, ok := h.IMEI(); ok {
			t.Error("IMEI() reported an IMEI under the 2013 layout")
		}
	})
}

func TestParseSubpackage(t *testing.T) {
	t.Parallel()

	b := build2019(t, 0x0200, testIMEI, 1, 4)
	// Set the subpackage flag and splice in total=3, index=2.
	props := uint16(b[2])<<8 | uint16(b[3])
	props |= 1 << 13
	b[2], b[3] = byte(props>>8), byte(props)
	withPkg := append([]byte{}, b[:17]...)
	withPkg = append(withPkg, 0x00, 0x03, 0x00, 0x02)
	withPkg = append(withPkg, b[17:]...)

	h, n, err := header.Parse(withPkg, profile.Dialect2019)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if n != 21 {
		t.Errorf("consumed = %d, want 21", n)
	}
	pkg, ok := h.Package()
	if !ok {
		t.Fatal("Package() reported absent")
	}
	if pkg.Total != 3 || pkg.Index != 2 {
		t.Errorf("Package = %+v, want {Total:3 Index:2}", pkg)
	}
}

// TestParseAutoDetect is the important one: vendors ship both editions and
// mislabel them, so the structural cross-check must be able to override the
// version flag.
func TestParseAutoDetect(t *testing.T) {
	t.Parallel()

	t.Run("2019_flag_agrees", func(t *testing.T) {
		t.Parallel()
		b := build2019(t, 0x0200, testIMEI, 1, 8)
		h, d, _, err := header.ParseDetect(b, profile.DialectAuto)
		if err != nil {
			t.Fatalf("ParseDetect: %v", err)
		}
		if h.Version != message.V2019 {
			t.Errorf("Version = %v, want 2019", h.Version)
		}
		if !d.FlagAgrees || d.Ambiguous || d.Deviation() {
			t.Errorf("Detection = %+v, want agreement", d)
		}
	})

	t.Run("2013_flag_agrees", func(t *testing.T) {
		t.Parallel()
		b := build2013(t, 0x0002, "013800138000", 1, 6)
		h, d, _, err := header.ParseDetect(b, profile.DialectAuto)
		if err != nil {
			t.Fatalf("ParseDetect: %v", err)
		}
		if h.Version != message.V2013 {
			t.Errorf("Version = %v, want 2013", h.Version)
		}
		if !d.FlagAgrees || d.Ambiguous {
			t.Errorf("Detection = %+v, want agreement", d)
		}
	})

	t.Run("flag_lies_structure_wins", func(t *testing.T) {
		t.Parallel()
		// A genuine 2013 frame whose firmware wrongly sets the version flag.
		// Only the 2013 layout accounts for the frame length, so detection
		// must override the flag and record the deviation.
		b := build2013(t, 0x0002, "013800138000", 1, 6)
		props := uint16(b[2])<<8 | uint16(b[3])
		props |= 1 << 14
		b[2], b[3] = byte(props>>8), byte(props)

		h, d, _, err := header.ParseDetect(b, profile.DialectAuto)
		if err != nil {
			t.Fatalf("ParseDetect: %v", err)
		}
		if h.Version != message.V2013 {
			t.Errorf("Version = %v, want 2013 (structure must beat the flag)", h.Version)
		}
		if !d.Deviation() {
			t.Errorf("Detection = %+v, want Deviation() true", d)
		}
		if d.FindingKey() == "" || d.FindingDetail() == "" {
			t.Error("a deviation must produce a non-empty finding")
		}
	})

	t.Run("ambiguous_is_not_guessed", func(t *testing.T) {
		t.Parallel()
		// Declared body length matches neither layout.
		b := build2019(t, 0x0200, testIMEI, 1, 8)
		b = b[:len(b)-3]

		_, d, _, err := header.ParseDetect(b, profile.DialectAuto)
		if !errors.Is(err, header.ErrAmbiguousDialect) {
			t.Fatalf("err = %v, want ErrAmbiguousDialect", err)
		}
		if !d.Ambiguous {
			t.Errorf("Detection = %+v, want Ambiguous", d)
		}
	})
}

// TestParseTruncation walks a cut point across the whole header and asserts an
// error at every position, never a panic and never a silent short read.
func TestParseTruncation(t *testing.T) {
	t.Parallel()

	full := build2019(t, 0x0200, testIMEI, 1, 0)
	for cut := range len(full) {
		if _, n, err := header.Parse(full[:cut], profile.Dialect2019); err == nil {
			t.Errorf("Parse(len=%d) succeeded consuming %d, want error", cut, n)
		}
	}
}

func TestEncodeRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		dialect profile.Dialect
		raw     []byte
	}{
		{name: "2019", dialect: profile.Dialect2019, raw: build2019(t, 0x0200, testIMEI, 42, 8)},
		{name: "2013", dialect: profile.Dialect2013, raw: build2013(t, 0x0002, "013800138000", 7, 0)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, n, err := header.Parse(tt.raw, tt.dialect)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if got := h.Len(tt.dialect); got != n {
				t.Errorf("Len = %d, want %d", got, n)
			}
			out, err := h.Write(nil, tt.dialect)
			if err != nil {
				t.Fatalf("Write: %v", err)
			}
			if !bytes.Equal(out, tt.raw[:n]) {
				t.Errorf("re-encoded % X, want % X", out, tt.raw[:n])
			}
		})
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()

	t.Run("body_len_over_field", func(t *testing.T) {
		t.Parallel()
		h := header.Header{Props: header.Properties{BodyLen: header.MaxBodyLen + 1}}
		if err := h.Validate(profile.Dialect2019); !errors.Is(err, header.ErrBodyLenRange) {
			t.Errorf("Validate err = %v, want ErrBodyLenRange", err)
		}
	})

	t.Run("bad_terminal_id", func(t *testing.T) {
		t.Parallel()
		h := header.Header{TerminalID: "not-digits"}
		if err := h.Validate(profile.Dialect2019); !errors.Is(err, header.ErrTerminalID) {
			t.Errorf("Validate err = %v, want ErrTerminalID", err)
		}
	})

	t.Run("unknown_dialect", func(t *testing.T) {
		t.Parallel()
		h := header.Header{TerminalID: "00000" + testIMEI}
		if err := h.Validate(profile.Dialect("nonsense")); !errors.Is(err, header.ErrUnknownDialect) {
			t.Errorf("Validate err = %v, want ErrUnknownDialect", err)
		}
	})
}

// FuzzParseHeader asserts the invariants every caller depends on: arbitrary
// bytes never panic, a successful parse never claims to have consumed more than
// it was given, and a header that parsed cleanly re-encodes to exactly the
// bytes it was parsed from.
//
// The round-trip assertion was dead in two independent ways and is the reason
// this target proved so much less than it appeared to. It never compared
// anything — the encoded bytes went into a blank identifier — and the dialect
// it encoded under was built as profile.Dialect(h.Version.String()), which
// yields "2019" where the constant is "v2019", so every Write returned
// ErrUnknownDialect and the guarded body could not have run even if it had
// contained an assertion.
//
// The property matters because the whole archive strategy rests on it: an
// archived frame is replayed later under a corrected profile, and a header that
// does not re-encode byte for byte has silently altered a value on the way
// through. Re-encoding under the SAME dialect the frame was parsed with is what
// makes that a fair test; encoding under a different edition would compare two
// different layouts and fail for a header that did nothing wrong.
func FuzzParseHeader(f *testing.F) {
	f.Add(build2019(&testing.T{}, 0x0200, testIMEI, 1, 8))
	f.Add(build2013(&testing.T{}, 0x0002, "013800138000", 1, 0))
	f.Add([]byte{})
	f.Add([]byte{0x02, 0x00, 0x40, 0x08})
	f.Add(bytes.Repeat([]byte{0xFF}, 32))

	dialects := []profile.Dialect{profile.DialectAuto, profile.Dialect2013, profile.Dialect2019}

	f.Fuzz(func(t *testing.T, b []byte) {
		for _, d := range dialects {
			h, n, err := header.Parse(b, d)
			if err != nil {
				continue
			}
			if n > len(b) {
				t.Fatalf("dialect %s: consumed %d of %d bytes", d, n, len(b))
			}
			if n < 0 {
				t.Fatalf("dialect %s: negative consumption %d", d, n)
			}
			// A parsed header must re-encode to exactly the bytes it came from.
			out, werr := h.Write(nil, d)
			if werr != nil {
				t.Fatalf("dialect %s: header parsed from % X cannot be written back: %v", d, b[:n], werr)
			}
			if !bytes.Equal(out, b[:n]) {
				t.Fatalf("dialect %s: header round-trip changed the bytes:\n in  % X\n out % X",
					d, b[:n], out)
			}
		}
	})
}
