package body_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
)

// Registration field widths, restated here rather than imported so that a
// change to the production constants shows up as a test failure instead of
// being silently followed.
const (
	regMfrLen2013, regModelLen2013, regTIDLen2013 = 5, 20, 7
	regMfrLen2019, regModelLen2019, regTIDLen2019 = 11, 30, 30

	// regFixedLen2013 is province+city+mfr+model+tid+colour, everything before
	// the open-ended plate field.
	regFixedLen2013 = 2 + 2 + regMfrLen2013 + regModelLen2013 + regTIDLen2013 + 1
	regFixedLen2019 = 2 + 2 + regMfrLen2019 + regModelLen2019 + regTIDLen2019 + 1
)

// regWidths returns the three edition-dependent field widths.
func regWidths(v message.Version) (mfr, model, tid int) {
	if v == message.V2019 {
		return regMfrLen2019, regModelLen2019, regTIDLen2019
	}
	return regMfrLen2013, regModelLen2013, regTIDLen2013
}

// regFixedLen returns the length of the portion before the plate field.
func regFixedLen(v message.Version) int {
	mfr, model, tid := regWidths(v)
	return 2 + 2 + mfr + model + tid + 1
}

// regPad renders s into exactly n bytes, zero-padded on the right, which is
// what [codec.Writer.Text] does for a fixed-width field.
func regPad(s string, n int) []byte {
	b := make([]byte, n)
	copy(b, s)
	return b
}

// regBody assembles a 0x0100 registration body for the given edition.
func regBody(v message.Version, province, city uint16, mfr, model, tid string, colour uint8, plate string) []byte {
	mfrLen, modelLen, tidLen := regWidths(v)

	out := make([]byte, 0, regFixedLen(v)+len(plate))
	out = append(out, byte(province>>8), byte(province), byte(city>>8), byte(city))
	out = append(out, regPad(mfr, mfrLen)...)
	out = append(out, regPad(model, modelLen)...)
	out = append(out, regPad(tid, tidLen)...)
	out = append(out, colour)
	return append(out, plate...)
}

// regCtx builds a decode context for one protocol edition. No profile is bound:
// registration carries no timestamp, so the timezone is irrelevant here.
func regCtx(v message.Version) message.Context {
	return message.Context{Version: v}
}

// regDecode runs a decoder over raw and returns the reader's sticky error.
func regDecode(m message.Decodable, ctx message.Context, raw []byte) error {
	r := codec.NewReader(raw, nil)
	m.DecodeBody(r, ctx)
	return r.Err()
}

// regEncode runs an encoder and returns the bytes together with the writer's
// sticky error.
func regEncode(m message.Encodable, ctx message.Context) ([]byte, error) {
	w := codec.NewWriter(nil, nil)
	m.EncodeBody(w, ctx)
	return w.Bytes(), w.Err()
}

// TestRegistrationRoundTrip pins the property the whole archive strategy rests
// on: a registration decoded from the wire re-encodes to exactly the bytes that
// arrived, so an archived frame can be replayed later under a corrected
// profile without losing a byte. It runs under both editions because the field
// widths differ and a width mistake would only show as a shifted round-trip.
func TestRegistrationRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		version message.Version
		raw     []byte
	}{
		{
			name:    "2013_typical",
			version: message.V2013,
			raw:     regBody(message.V2013, 31, 100, "HOWEN", "HERO-ME41", "0123456", 2, "MH31AB1234"),
		},
		{
			name:    "2013_empty_plate",
			version: message.V2013,
			raw:     regBody(message.V2013, 0, 0, "", "", "", 0, ""),
		},
		{
			name:    "2013_vin_in_plate",
			version: message.V2013,
			// Colour zero means unregistered, in which case the plate field
			// carries the seventeen-character VIN instead.
			raw: regBody(message.V2013, 31, 100, "HOWEN", "HERO-ME41", "0123456", 0, "MA1TA2HD4K1234567"),
		},
		{
			name:    "2019_typical",
			version: message.V2019,
			raw:     regBody(message.V2019, 31, 100, "HOWEN-INDIA", "HERO-ME41-4G-AI", "864035054000123", 2, "MH31AB1234"),
		},
		{
			name:    "2019_full_width_fields",
			version: message.V2019,
			raw: regBody(message.V2019, 0xFFFF, 0xFFFF,
				strings.Repeat("M", regMfrLen2019),
				strings.Repeat("T", regModelLen2019),
				strings.Repeat("9", regTIDLen2019), 0xFF, "PLATE"),
		},
		{
			name:    "unspecified_decodes_as_2013",
			version: message.VersionUnspecified,
			raw:     regBody(message.V2013, 1, 2, "ABCDE", "MODEL", "TERM123", 1, "XX"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := regCtx(tt.version)
			var m body.UpRegistration
			if err := regDecode(&m, ctx, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}

			got, err := regEncode(&m, ctx)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestRegistrationEditionWidths pins the trap that gives this message its
// reputation: the descriptive fields widened in the 2019 edition, so the very
// same bytes split into completely different fields depending on which header
// dialect the frame was parsed under. Decoding a 2019 registration with 2013
// widths does not fail — it silently reports a manufacturer of "HOWEN-INDIA"[:5]
// and dumps the rest into the plate, which is how a fleet ends up with garbage
// vehicle records rather than an error.
func TestRegistrationEditionWidths(t *testing.T) {
	t.Parallel()

	raw := regBody(message.V2019, 31, 100, "HOWEN-INDIA", "HERO-ME41", "864035054000123", 2, "MH31AB1234")

	var wide body.UpRegistration
	if err := regDecode(&wide, regCtx(message.V2019), raw); err != nil {
		t.Fatalf("decode 2019: %v", err)
	}
	if got := strings.TrimRight(wide.ManufacturerID, "\x00"); got != "HOWEN-INDIA" {
		t.Errorf("2019 ManufacturerID = %q, want %q", got, "HOWEN-INDIA")
	}
	if got := strings.TrimRight(wide.TerminalID, "\x00"); got != "864035054000123" {
		t.Errorf("2019 TerminalID = %q, want a fifteen-digit IMEI", got)
	}
	if wide.Plate != "MH31AB1234" {
		t.Errorf("2019 Plate = %q, want MH31AB1234", wide.Plate)
	}

	// The same bytes under the narrower dialect: no error, wrong answer.
	var narrow body.UpRegistration
	if err := regDecode(&narrow, regCtx(message.V2013), raw); err != nil {
		t.Fatalf("decode 2013: %v", err)
	}
	if got := strings.TrimRight(narrow.ManufacturerID, "\x00"); got != "HOWEN" {
		t.Errorf("2013 ManufacturerID = %q, want the first five bytes only", got)
	}
	if narrow.Plate == "MH31AB1234" {
		t.Error("2013 widths recovered the plate correctly; the edition split is not being applied")
	}
}

// TestRegistrationUnknownVersionFallsBackToNarrowWidths covers the default arm
// of the width helpers. An edition byte the parser never produces must still
// resolve to the 2013 widths, because mis-guessing narrow truncates a
// registration whereas mis-guessing wide swallows the fields that follow.
func TestRegistrationUnknownVersionFallsBackToNarrowWidths(t *testing.T) {
	t.Parallel()

	const bogus = message.Version(200)
	raw := regBody(message.V2013, 7, 8, "ACME", "MODEL-X", "TERM001", 1, "KA01AA0001")

	var m body.UpRegistration
	if err := regDecode(&m, regCtx(bogus), raw); err != nil {
		t.Fatalf("decode with an unrecognised edition: %v", err)
	}
	if m.Plate != "KA01AA0001" {
		t.Errorf("Plate = %q; an unrecognised edition must use the 2013 widths", m.Plate)
	}

	got, err := regEncode(&m, regCtx(bogus))
	if err != nil {
		t.Fatalf("encode with an unrecognised edition: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("round trip under an unrecognised edition\n got % X\nwant % X", got, raw)
	}
}

// TestRegistrationPaddingIsNotTrimmed pins a deliberate decision that surprises
// readers: the fixed-width text fields keep their NUL padding. Trimming here
// would be lossy in the one direction that matters — a vendor that pads with
// spaces, or that packs two values into one field, would no longer round-trip.
// Presentation trimming belongs above the codec.
func TestRegistrationPaddingIsNotTrimmed(t *testing.T) {
	t.Parallel()

	raw := regBody(message.V2013, 0, 0, "AB", "", "", 0, "")

	var m body.UpRegistration
	if err := regDecode(&m, regCtx(message.V2013), raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(m.ManufacturerID) != regMfrLen2013 {
		t.Errorf("ManufacturerID is %d bytes, want the full %d-byte field", len(m.ManufacturerID), regMfrLen2013)
	}
	if m.ManufacturerID != "AB\x00\x00\x00" {
		t.Errorf("ManufacturerID = %q, want the padding preserved", m.ManufacturerID)
	}
}

// TestRegistration2013CannotHoldAnIMEI names the trap directly. A fifteen-digit
// IMEI does not fit the 2013 seven-byte terminal identifier, which is the whole
// reason the requirement documents mandate the 2019 edition. The encoder must
// refuse rather than emit a truncated identifier: a silently shortened IMEI is
// a device that can never be matched back to its inventory record.
func TestRegistration2013CannotHoldAnIMEI(t *testing.T) {
	t.Parallel()

	const imei = "864035054000123"

	m := body.UpRegistration{
		ProvinceID:     31,
		CityID:         100,
		ManufacturerID: "HOWEN",
		TerminalModel:  "HERO-ME41",
		TerminalID:     imei,
		PlateColour:    2,
		Plate:          "MH31AB1234",
	}

	if _, err := regEncode(&m, regCtx(message.V2013)); err == nil {
		t.Fatalf("encoding a %d-digit IMEI into the %d-byte 2013 field succeeded", len(imei), regTIDLen2013)
	}

	// The same body under the 2019 widths must encode cleanly.
	raw, err := regEncode(&m, regCtx(message.V2019))
	if err != nil {
		t.Fatalf("encode under 2019: %v", err)
	}
	if len(raw) != regFixedLen2019+len(m.Plate) {
		t.Errorf("2019 body is %d bytes, want %d", len(raw), regFixedLen2019+len(m.Plate))
	}
}

// TestRegistrationOverlongDescriptiveFields covers the remaining encoder
// overflow arms: any of the three fixed-width text fields can be handed a value
// wider than the wire field by a hand-built body, and each must fail the writer.
func TestRegistrationOverlongDescriptiveFields(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		m    body.UpRegistration
	}{
		{name: "manufacturer", m: body.UpRegistration{ManufacturerID: strings.Repeat("M", regMfrLen2013+1)}},
		{name: "model", m: body.UpRegistration{TerminalModel: strings.Repeat("T", regModelLen2013+1)}},
		{name: "terminal_id", m: body.UpRegistration{TerminalID: strings.Repeat("9", regTIDLen2013+1)}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := regEncode(&tt.m, regCtx(message.V2013)); err == nil {
				t.Errorf("an over-wide %s was encoded instead of failing the writer", tt.name)
			}
		})
	}
}

// TestRegistrationTruncation walks a cut point across the body under both
// editions. Anything shorter than the fixed portion must set the reader's
// sticky error; a cut at or beyond it is a legitimate registration with a short
// or empty plate and must round-trip exactly. Never a panic, never a silent
// short read.
func TestRegistrationTruncation(t *testing.T) {
	t.Parallel()

	versions := []message.Version{message.V2013, message.V2019}

	for _, v := range versions {
		t.Run(v.String(), func(t *testing.T) {
			t.Parallel()

			full := regBody(v, 31, 100, "HOWEN", "HERO-ME41", "0123456", 2, "MH31AB1234")
			fixed := regFixedLen(v)
			ctx := regCtx(v)

			for cut := range len(full) {
				prefix := full[:cut]

				var m body.UpRegistration
				err := regDecode(&m, ctx, prefix)

				if cut < fixed {
					if err == nil {
						t.Errorf("a %d-byte prefix decoded; the fixed portion needs %d bytes", cut, fixed)
					}
					continue
				}
				if err != nil {
					t.Errorf("a %d-byte prefix failed to decode: %v", cut, err)
					continue
				}

				got, encErr := regEncode(&m, ctx)
				if encErr != nil {
					t.Errorf("a %d-byte prefix decoded but failed to re-encode: %v", cut, encErr)
					continue
				}
				if !bytes.Equal(got, prefix) {
					t.Errorf("a %d-byte prefix did not round-trip\n got % X\nwant % X", cut, got, prefix)
				}
			}
		})
	}
}

// TestAuthenticationRoundTrip covers both body shapes. The 2013 body is the
// code alone running to the end of the frame; the 2019 body is a
// length-prefixed code followed by an IMEI and a software version, and is the
// first point in a session where a device states its IMEI in a field wide
// enough to hold one.
func TestAuthenticationRoundTrip(t *testing.T) {
	t.Parallel()

	auth2019 := func(code, imei, sw string) []byte {
		out := make([]byte, 0, 1+len(code)+15+20)
		out = append(out, byte(len(code)))
		out = append(out, code...)
		out = append(out, regPad(imei, 15)...)
		return append(out, regPad(sw, 20)...)
	}

	tests := []struct {
		name    string
		version message.Version
		raw     []byte
	}{
		{name: "2013_code_only", version: message.V2013, raw: []byte("A1B2C3D4E5")},
		{name: "2013_empty_body", version: message.V2013, raw: []byte{}},
		{name: "2013_binary_code", version: message.V2013, raw: []byte{0x00, 0x01, 0xFE, 0xFF}},
		{name: "unspecified_uses_2013_shape", version: message.VersionUnspecified, raw: []byte("LEGACY")},
		{name: "2019_full", version: message.V2019, raw: auth2019("A1B2C3D4E5", "864035054000123", "HERO-ME41-1.4.7")},
		{name: "2019_empty_code", version: message.V2019, raw: auth2019("", "864035054000123", "")},
		{
			name:    "2019_max_code",
			version: message.V2019,
			raw:     auth2019(strings.Repeat("Z", 0xFF), "864035054000123", "v1"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := regCtx(tt.version)
			var m body.UpAuthentication
			if err := regDecode(&m, ctx, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}

			got, err := regEncode(&m, ctx)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestAuthentication2013HasNoIMEI pins the shape difference itself: under the
// 2013 dialect the entire body is the authentication code, so a decoder that
// reached for an IMEI would consume bytes that are part of the code.
func TestAuthentication2013HasNoIMEI(t *testing.T) {
	t.Parallel()

	raw := []byte("A1B2C3D4E5")

	var m body.UpAuthentication
	if err := regDecode(&m, regCtx(message.V2013), raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.AuthCode != "A1B2C3D4E5" {
		t.Errorf("AuthCode = %q, want the whole body", m.AuthCode)
	}
	if m.IMEI != "" || m.SoftwareVersion != "" {
		t.Errorf("2013 decode produced IMEI %q and version %q; neither field exists in that edition",
			m.IMEI, m.SoftwareVersion)
	}
}

// TestAuthenticationLyingCodeLength covers the classic hostile input in this
// protocol family: a one-byte length prefix declaring more bytes than the frame
// holds. The sticky reader must record a decode error rather than panic or
// return a short read that later code would treat as a valid credential.
func TestAuthenticationLyingCodeLength(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "length_beyond_body", raw: []byte{0xFF, 'A', 'B'}},
		{name: "code_fits_but_imei_missing", raw: []byte{0x02, 'A', 'B'}},
		{name: "imei_fits_but_version_short", raw: append([]byte{0x00}, regPad("864035054000123", 15+10)...)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var m body.UpAuthentication
			if err := regDecode(&m, regCtx(message.V2019), tt.raw); err == nil {
				t.Error("a body shorter than its declared fields decoded without an error")
			}
		})
	}
}

// TestAuthenticationCodeTooLongForLengthByte covers the encoder overflow arm.
// Only a hand-built body can reach it — a decoded one was read through the same
// one-byte width — and it must fail the writer rather than emit a truncated
// count that would desynchronise every field after it.
func TestAuthenticationCodeTooLongForLengthByte(t *testing.T) {
	t.Parallel()

	m := body.UpAuthentication{
		AuthCode:        strings.Repeat("A", 0x100),
		IMEI:            "864035054000123",
		SoftwareVersion: "v1",
	}

	if _, err := regEncode(&m, regCtx(message.V2019)); err == nil {
		t.Error("a 256-byte authentication code was written behind a one-byte length field")
	}

	// Under the 2013 shape there is no length byte at all, so the same value
	// is legal and must encode.
	got, err := regEncode(&m, regCtx(message.V2013))
	if err != nil {
		t.Fatalf("encode under 2013: %v", err)
	}
	if len(got) != 0x100 {
		t.Errorf("2013 body is %d bytes, want %d", len(got), 0x100)
	}
}

// TestAuthenticationOverlongIMEIOrVersion covers the two remaining fixed-width
// encoder arms in the 2019 body.
func TestAuthenticationOverlongIMEIOrVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		m    body.UpAuthentication
	}{
		{name: "imei", m: body.UpAuthentication{IMEI: strings.Repeat("9", 16)}},
		{name: "software_version", m: body.UpAuthentication{SoftwareVersion: strings.Repeat("v", 21)}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := regEncode(&tt.m, regCtx(message.V2019)); err == nil {
				t.Errorf("an over-wide %s was encoded instead of failing the writer", tt.name)
			}
		})
	}
}

// regFakeCodec is a StringEncoder/StringDecoder pair standing in for a GBK
// binding, where one rune occupies two bytes. It exists only to expose the
// difference between "length of the UTF-8 string" and "length of the encoded
// bytes"; see [TestAuthenticationLengthPrefixCountsUTF8Bytes].
type regFakeCodec struct{}

// EncodeString collapses every rune to a single byte, so the encoded form is
// shorter than the UTF-8 form for any non-ASCII input.
func (regFakeCodec) EncodeString(s string) ([]byte, error) {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		out = append(out, byte(r))
	}
	return out, nil
}

// DecodeString is the inverse for the ASCII range.
func (regFakeCodec) DecodeString(b []byte) string {
	out := make([]rune, 0, len(b))
	for _, c := range b {
		out = append(out, rune(c))
	}
	return string(out)
}

// TestAuthenticationLengthPrefixCountsEncodedBytes pins the fix for a real
// defect: the one-byte prefix must count ENCODED bytes, not the UTF-8 length of
// the Go string.
//
// JT/T 808 specifies GBK, where a rune commonly occupies two bytes. Counting
// the string instead emits a prefix that disagrees with the payload behind it,
// and the frame can never be re-parsed — by us or by the device. The encoded
// count is only knowable after encoding, so the writer patches it in place.
func TestAuthenticationLengthPrefixCountsEncodedBytes(t *testing.T) {
	t.Parallel()

	// Two runes, four UTF-8 bytes, but two bytes under the fake encoder.
	const code = "éé"

	m := body.UpAuthentication{AuthCode: code, IMEI: "864035054000123", SoftwareVersion: "v1"}

	w := codec.NewWriter(nil, regFakeCodec{})
	m.EncodeBody(w, regCtx(message.V2019))
	if err := w.Err(); err != nil {
		t.Fatalf("encode: %v", err)
	}

	raw := w.Bytes()
	if raw[0] != 2 {
		t.Fatalf("length prefix = %d, want the encoded byte count 2 (not the UTF-8 length %d)",
			raw[0], len(code))
	}

	// The property that actually matters: what the encoder produced must decode
	// back to what went in.
	r := codec.NewReader(raw, regFakeCodec{})
	var back body.UpAuthentication
	back.DecodeBody(r, regCtx(message.V2019))
	if err := r.Err(); err != nil {
		t.Fatalf("re-decode: %v", err)
	}
	if back.AuthCode != code {
		t.Errorf("AuthCode round-tripped to %q, want %q", back.AuthCode, code)
	}
	if back.IMEI != m.IMEI {
		t.Errorf("IMEI round-tripped to %q, want %q", back.IMEI, m.IMEI)
	}
}

// FuzzDecodeRegistration asserts the invariant the gateway depends on:
// arbitrary bytes never panic these decoders, under any protocol edition.
// Devices share a private APN and a panic here takes down every session on the
// node, so this is a availability property, not a tidiness one.
func FuzzDecodeRegistration(f *testing.F) {
	f.Add(regBody(message.V2013, 31, 100, "HOWEN", "HERO-ME41", "0123456", 2, "MH31AB1234"))
	f.Add(regBody(message.V2019, 31, 100, "HOWEN-INDIA", "HERO", "864035054000123", 2, "MH31AB1234"))
	f.Add([]byte{0xFF, 'A', 'B'})
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xFF}, 128))

	versions := []message.Version{
		message.VersionUnspecified, message.V2013, message.V2019, message.Version(250),
	}

	f.Fuzz(func(t *testing.T, b []byte) {
		for _, v := range versions {
			ctx := regCtx(v)

			var reg body.UpRegistration
			fuzzRoundTrip(t, "0x0100 registration", &reg, ctx, b)

			var auth body.UpAuthentication
			fuzzRoundTrip(t, "0x0102 authentication", &auth, ctx, b)
		}
	})
}
