package body_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
)

// Attribute field widths. These deliberately do NOT vary by protocol edition,
// unlike the registration fields; see [TestAttributesWidthsAreEditionInvariant].
const (
	prmMfrLen   = 5
	prmModelLen = 20
	prmTIDLen   = 7
	prmICCIDLen = 10

	// prmAttrFixedLen is everything up to and including the ICCID, before the
	// two length-prefixed version strings.
	prmAttrFixedLen = 2 + prmMfrLen + prmModelLen + prmTIDLen + prmICCIDLen
)

// prmDecode runs a decoder over raw and returns the reader's sticky error.
func prmDecode(m message.Decodable, ctx message.Context, raw []byte) error {
	r := codec.NewReader(raw, nil)
	m.DecodeBody(r, ctx)
	return r.Err()
}

// prmEncode runs an encoder and returns the bytes with the writer's error.
func prmEncode(m message.Encodable, ctx message.Context) ([]byte, error) {
	w := codec.NewWriter(nil, nil)
	m.EncodeBody(w, ctx)
	return w.Bytes(), w.Err()
}

// prmPad renders s into exactly n bytes, zero-padded, matching what a
// fixed-width text field looks like on the wire.
func prmPad(s string, n int) []byte {
	b := make([]byte, n)
	copy(b, s)
	return b
}

// prmParamsBody assembles a 0x0104 parameter query response.
func prmParamsBody(serial uint16, items ...body.ParamItem) []byte {
	out := make([]byte, 0, 3+len(items)*8)
	out = append(out, byte(serial>>8), byte(serial), byte(len(items)))
	for _, it := range items {
		out = append(out,
			byte(it.ID>>24), byte(it.ID>>16), byte(it.ID>>8), byte(it.ID),
			byte(len(it.Value)))
		out = append(out, it.Value...)
	}
	return out
}

// prmAttrBody assembles a 0x0107 terminal attributes response. iccid is the
// raw BCD bytes so that a malformed nibble can be injected.
func prmAttrBody(termType uint16, mfr, model, tid string, iccid []byte, hw, fw string, gnss, comm uint8) []byte {
	out := make([]byte, 0, prmAttrFixedLen+2+len(hw)+len(fw)+2)
	out = append(out, byte(termType>>8), byte(termType))
	out = append(out, prmPad(mfr, prmMfrLen)...)
	out = append(out, prmPad(model, prmModelLen)...)
	out = append(out, prmPad(tid, prmTIDLen)...)
	out = append(out, iccid...)
	out = append(out, byte(len(hw)))
	out = append(out, hw...)
	out = append(out, byte(len(fw)))
	out = append(out, fw...)
	return append(out, gnss, comm)
}

// prmBCD packs an even-length decimal string into BCD bytes.
func prmBCD(t *testing.T, digits string) []byte {
	t.Helper()
	if len(digits)%2 != 0 {
		t.Fatalf("BCD literal %q has an odd number of digits", digits)
	}
	out := make([]byte, 0, len(digits)/2)
	for i := 0; i < len(digits); i += 2 {
		out = append(out, (digits[i]-'0')<<4|(digits[i+1]-'0'))
	}
	return out
}

// TestQueryParamsResponseRoundTrip pins that a parameter response re-encodes to
// exactly the bytes that arrived. The values stay raw on purpose — the
// parameter identifier space is open and vendors use different widths for the
// same identifier — so byte-exact preservation is the only correctness property
// this layer can offer.
func TestQueryParamsResponseRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "no_params", raw: prmParamsBody(0x1234)},
		{
			name: "mixed_widths",
			raw: prmParamsBody(0x0007,
				body.ParamItem{ID: 0x0001, Value: []byte{0x00, 0x00, 0x00, 0x3C}}, // heartbeat, u32
				body.ParamItem{ID: 0x0013, Value: []byte("api.example.net")},      // server address, text
				body.ParamItem{ID: 0x0055, Value: []byte{0x50}},                   // max speed, u8 in this vendor's build
			),
		},
		{
			name: "zero_length_value",
			raw:  prmParamsBody(1, body.ParamItem{ID: 0xF001, Value: nil}),
		},
		{
			name: "max_width_value",
			raw:  prmParamsBody(1, body.ParamItem{ID: 0xF002, Value: bytes.Repeat([]byte{0xAB}, 0xFF)}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var m body.UpQueryParamsResponse
			if err := prmDecode(&m, message.Context{}, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}

			got, err := prmEncode(&m, message.Context{})
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestQueryParamsResponseValues pins the decoded field layout, so a transposed
// identifier and length would show up here rather than as an unexplained
// parameter mapping failure three layers up.
func TestQueryParamsResponseValues(t *testing.T) {
	t.Parallel()

	raw := prmParamsBody(0x0042,
		body.ParamItem{ID: 0x0001, Value: []byte{0x00, 0x00, 0x00, 0x3C}},
		body.ParamItem{ID: 0x0013, Value: []byte("api.example.net")},
	)

	var m body.UpQueryParamsResponse
	if err := prmDecode(&m, message.Context{}, raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.ReplySerialNo != 0x0042 {
		t.Errorf("ReplySerialNo = 0x%04X, want 0x0042", m.ReplySerialNo)
	}
	if len(m.Params) != 2 {
		t.Fatalf("decoded %d params, want 2", len(m.Params))
	}
	if m.Params[0].ID != 0x0001 || !bytes.Equal(m.Params[0].Value, []byte{0, 0, 0, 0x3C}) {
		t.Errorf("param[0] = %+v, want id 0x0001 value 0000003C", m.Params[0])
	}
	if m.Params[1].ID != 0x0013 || !bytes.Equal(m.Params[1].Value, []byte("api.example.net")) {
		t.Errorf("param[1] = %+v, want id 0x0013 with the server address", m.Params[1])
	}
}

// TestQueryParamsResponseLyingLength covers the hostile input this message is
// most exposed to: a parameter that declares more bytes than the body holds.
// The sticky reader must record the truncation and stop, never panic and never
// hand back a value assembled from whatever followed in the frame buffer.
func TestQueryParamsResponseLyingLength(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "value_beyond_body", raw: []byte{0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x01, 0xFF, 0xAA}},
		{name: "count_beyond_body", raw: []byte{0x00, 0x01, 0x64, 0x00, 0x00, 0x00, 0x01, 0x01, 0xAA}},
		{name: "count_with_no_items", raw: []byte{0x00, 0x01, 0x01}},
		{name: "truncated_before_count", raw: []byte{0x00, 0x01}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var m body.UpQueryParamsResponse
			if err := prmDecode(&m, message.Context{}, tt.raw); err == nil {
				t.Error("a body declaring more than it holds decoded without an error")
			}
		})
	}
}

// TestQueryParamsResponseEncoderOverflow covers the two writer guards. Only a
// hand-built body can reach them — anything decoded from the wire was read
// through the same widths — and each must fail the writer rather than emit a
// wrapped count that would desynchronise every field after it.
func TestQueryParamsResponseEncoderOverflow(t *testing.T) {
	t.Parallel()

	t.Run("too_many_params", func(t *testing.T) {
		t.Parallel()

		m := body.UpQueryParamsResponse{Params: make([]body.ParamItem, 0x100)}
		if _, err := prmEncode(&m, message.Context{}); err == nil {
			t.Errorf("%d parameters were written behind a one-byte count", len(m.Params))
		}
	})

	t.Run("value_too_wide", func(t *testing.T) {
		t.Parallel()

		m := body.UpQueryParamsResponse{
			Params: []body.ParamItem{
				{ID: 1, Value: []byte{0x01}},
				{ID: 2, Value: bytes.Repeat([]byte{0xAB}, 0x100)},
			},
		}
		if _, err := prmEncode(&m, message.Context{}); err == nil {
			t.Error("a 256-byte parameter value was written behind a one-byte length field")
		}
	})
}

// TestQueryParamsResponseTruncation walks a cut point across the body. The item
// count is baked into byte three, so every proper prefix must fail: there is no
// prefix of this message that is itself a valid message.
func TestQueryParamsResponseTruncation(t *testing.T) {
	t.Parallel()

	full := prmParamsBody(0x0042,
		body.ParamItem{ID: 0x0001, Value: []byte{0x00, 0x00, 0x00, 0x3C}},
		body.ParamItem{ID: 0x0013, Value: []byte("api")},
	)

	for cut := range len(full) {
		var m body.UpQueryParamsResponse
		if err := prmDecode(&m, message.Context{}, full[:cut]); err == nil {
			t.Errorf("a %d-byte prefix of a %d-byte body decoded without an error", cut, len(full))
		}
	}
}

// TestAttributesRoundTrip pins the byte layout of the terminal attributes
// response, the message that carries the SIM ICCID the requirement documents
// make mandatory.
func TestAttributesRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{
			name: "typical",
			raw: prmAttrBody(0x0107, "HOWEN", "HERO-ME41", "0123456",
				prmBCD(t, "89910123456789012345"), "HW-1.2", "FW-3.4.5", 0x03, 0x07),
		},
		{
			name: "empty_versions",
			raw: prmAttrBody(0, "", "", "",
				prmBCD(t, "00000000000000000000"), "", "", 0, 0),
		},
		{
			name: "max_width_versions",
			raw: prmAttrBody(0xFFFF, "ACME1", "MODEL", "TERM001",
				prmBCD(t, "89910123456789012345"),
				strings.Repeat("h", 0xFF), strings.Repeat("f", 0xFF), 0xFF, 0xFF),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var m body.UpAttributes
			if err := prmDecode(&m, message.Context{}, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}

			got, err := prmEncode(&m, message.Context{})
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestAttributesICCIDDecodesAsBCD pins that the ICCID is read as twenty decimal
// digits rather than ten opaque bytes. Getting this wrong does not fail — it
// produces a plausible-looking identifier that never matches the operator's
// records.
func TestAttributesICCIDDecodesAsBCD(t *testing.T) {
	t.Parallel()

	const iccid = "89910123456789012345"

	raw := prmAttrBody(0x0107, "HOWEN", "HERO-ME41", "0123456",
		prmBCD(t, iccid), "HW-1.2", "FW-3.4.5", 0x03, 0x07)

	var m body.UpAttributes
	if err := prmDecode(&m, message.Context{}, raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.ICCID != iccid {
		t.Errorf("ICCID = %q, want %q", m.ICCID, iccid)
	}
	if m.TerminalType != 0x0107 {
		t.Errorf("TerminalType = 0x%04X, want 0x0107", m.TerminalType)
	}
	if m.HardwareVersion != "HW-1.2" || m.FirmwareVersion != "FW-3.4.5" {
		t.Errorf("versions = %q / %q, want HW-1.2 / FW-3.4.5", m.HardwareVersion, m.FirmwareVersion)
	}
	if m.GNSSProperty != 0x03 || m.CommProperty != 0x07 {
		t.Errorf("properties = 0x%02X / 0x%02X, want 0x03 / 0x07", m.GNSSProperty, m.CommProperty)
	}
}

// TestAttributesInvalidBCDICCID pins that a nibble outside 0-9 is a decode
// failure, not a silent coercion. A device emitting 0xAB in a BCD field is
// deviating, and that must surface as a finding rather than as a plausible
// wrong ICCID that inventory reconciliation will chase for a week.
func TestAttributesInvalidBCDICCID(t *testing.T) {
	t.Parallel()

	iccid := prmBCD(t, "89910123456789012345")
	iccid[3] = 0xAB

	raw := prmAttrBody(0x0107, "HOWEN", "HERO-ME41", "0123456", iccid, "HW", "FW", 0, 0)

	var m body.UpAttributes
	err := prmDecode(&m, message.Context{}, raw)
	if err == nil {
		t.Fatal("a non-decimal nibble in the ICCID decoded without an error")
	}
	if !errors.Is(err, codec.ErrInvalidBCD) {
		t.Errorf("error = %v, want it to wrap ErrInvalidBCD", err)
	}
}

// TestAttributesWidthsAreEditionInvariant pins a distinction that is easy to
// get backwards: the registration message widened its descriptive fields in the
// 2019 edition, but the attributes message did not. Applying the registration
// widths here would shift every field after the manufacturer identifier.
func TestAttributesWidthsAreEditionInvariant(t *testing.T) {
	t.Parallel()

	raw := prmAttrBody(0x0107, "HOWEN", "HERO-ME41", "0123456",
		prmBCD(t, "89910123456789012345"), "HW-1.2", "FW-3.4.5", 0x03, 0x07)

	var v2013, v2019 body.UpAttributes
	if err := prmDecode(&v2013, message.Context{Version: message.V2013}, raw); err != nil {
		t.Fatalf("decode under 2013: %v", err)
	}
	if err := prmDecode(&v2019, message.Context{Version: message.V2019}, raw); err != nil {
		t.Fatalf("decode under 2019: %v", err)
	}
	if v2013 != v2019 {
		t.Errorf("the edition changed the decode:\n2013 %+v\n2019 %+v", v2013, v2019)
	}
}

// TestAttributesEncoderOverflow covers every writer guard in this body: the two
// length-prefixed version strings, the fixed-width descriptive fields, and the
// BCD ICCID.
func TestAttributesEncoderOverflow(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		m    body.UpAttributes
	}{
		{name: "hardware_version", m: body.UpAttributes{HardwareVersion: strings.Repeat("h", 0x100)}},
		{name: "firmware_version", m: body.UpAttributes{FirmwareVersion: strings.Repeat("f", 0x100)}},
		{name: "manufacturer", m: body.UpAttributes{ManufacturerID: strings.Repeat("M", prmMfrLen+1)}},
		{name: "model", m: body.UpAttributes{TerminalModel: strings.Repeat("T", prmModelLen+1)}},
		{name: "terminal_id", m: body.UpAttributes{TerminalID: strings.Repeat("9", prmTIDLen+1)}},
		{name: "iccid_too_many_digits", m: body.UpAttributes{ICCID: strings.Repeat("8", prmICCIDLen*2+1)}},
		{name: "iccid_not_decimal", m: body.UpAttributes{ICCID: "8991012345678901234X"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := prmEncode(&tt.m, message.Context{}); err == nil {
				t.Errorf("an out-of-range %s was encoded instead of failing the writer", tt.name)
			}
		})
	}
}

// TestAttributesTruncation walks a cut point across the body. Every field is
// mandatory and the two version lengths are self-declaring, so no proper prefix
// is a valid message; each must set the reader's sticky error.
func TestAttributesTruncation(t *testing.T) {
	t.Parallel()

	full := prmAttrBody(0x0107, "HOWEN", "HERO-ME41", "0123456",
		prmBCD(t, "89910123456789012345"), "HW-1.2", "FW-3.4.5", 0x03, 0x07)

	for cut := range len(full) {
		var m body.UpAttributes
		if err := prmDecode(&m, message.Context{}, full[:cut]); err == nil {
			t.Errorf("a %d-byte prefix of a %d-byte body decoded without an error", cut, len(full))
		}
	}
}

// TestAttributesLyingVersionLength covers the length-prefixed fields directly:
// a hardware or firmware version declaring more bytes than remain must fail.
func TestAttributesLyingVersionLength(t *testing.T) {
	t.Parallel()

	base := make([]byte, 0, prmAttrFixedLen+2)
	base = append(base, 0x01, 0x07)
	base = append(base, prmPad("HOWEN", prmMfrLen)...)
	base = append(base, prmPad("HERO", prmModelLen)...)
	base = append(base, prmPad("012345", prmTIDLen)...)
	base = append(base, prmBCD(t, "89910123456789012345")...)

	tests := []struct {
		name string
		tail []byte
	}{
		{name: "hardware_length_lies", tail: []byte{0xFF, 'H', 'W'}},
		{name: "firmware_length_lies", tail: []byte{0x02, 'H', 'W', 0xFF, 'F'}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			raw := append(append([]byte{}, base...), tt.tail...)
			var m body.UpAttributes
			if err := prmDecode(&m, message.Context{}, raw); err == nil {
				t.Error("a version field longer than the remaining body decoded without an error")
			}
		})
	}
}

// TestUpgradeResultRoundTrip pins the two-byte upgrade report. It is the only
// signal that a staged rollout succeeded, so a transposed pair of bytes here
// would report the wrong module's outcome to an OTA promotion gate.
func TestUpgradeResultRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		raw        []byte
		wantType   body.UpgradeType
		wantResult body.UpgradeResult
	}{
		{name: "terminal_success", raw: []byte{0x00, 0x00}, wantType: body.UpgradeTypeTerminal, wantResult: body.UpgradeResultSuccess},
		{name: "card_reader_failure", raw: []byte{0x0C, 0x01}, wantType: body.UpgradeTypeICCardReader, wantResult: body.UpgradeResultFailure},
		{name: "beidou_cancel", raw: []byte{0x34, 0x02}, wantType: body.UpgradeTypeBeidou, wantResult: body.UpgradeResultCancel},
		{name: "undefined_pair", raw: []byte{0x7F, 0x09}, wantType: body.UpgradeType(0x7F), wantResult: body.UpgradeResult(0x09)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var m body.UpUpgradeResult
			if err := prmDecode(&m, message.Context{}, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if m.Type != tt.wantType {
				t.Errorf("Type = %d, want %d", m.Type, tt.wantType)
			}
			if m.Result != tt.wantResult {
				t.Errorf("Result = %d, want %d", m.Result, tt.wantResult)
			}

			got, err := prmEncode(&m, message.Context{})
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestUpgradeResultTruncation pins that a one-byte body fails rather than
// reporting a default success, which an OTA gate would act on.
func TestUpgradeResultTruncation(t *testing.T) {
	t.Parallel()

	full := []byte{0x0C, 0x01}
	for cut := range len(full) {
		var m body.UpUpgradeResult
		if err := prmDecode(&m, message.Context{}, full[:cut]); err == nil {
			t.Errorf("a %d-byte upgrade report decoded without an error", cut)
		}
	}
}

// TestUpgradeResultString pins the rendered names, including the undefined
// value. A vendor value the standard does not define must render diagnosably
// rather than as an empty string, or an operator reading a dashboard sees a
// blank cell and concludes the field is missing.
func TestUpgradeResultString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   body.UpgradeResult
		want string
	}{
		{in: body.UpgradeResultSuccess, want: "success"},
		{in: body.UpgradeResultFailure, want: "failure"},
		{in: body.UpgradeResultCancel, want: "cancel"},
		{in: body.UpgradeResult(0x09), want: "unknown"},
		{in: body.UpgradeResult(0xFF), want: "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.want+"_"+string(rune('0'+tt.in%10)), func(t *testing.T) {
			t.Parallel()
			if got := tt.in.String(); got != tt.want {
				t.Errorf("UpgradeResult(%d).String() = %q, want %q", tt.in, got, tt.want)
			}
			if got := tt.in.String(); got == "" {
				t.Error("String() returned empty; an undefined value must still be diagnosable")
			}
		})
	}
}

// FuzzDecodeParams asserts that arbitrary bytes never panic any decoder in this
// file. The parameter response is the most exposed of the three: it is the only
// uplink body with a device-controlled repeat count.
func FuzzDecodeParams(f *testing.F) {
	f.Add(prmParamsBody(1, body.ParamItem{ID: 0x0001, Value: []byte{0, 0, 0, 0x3C}}))
	f.Add(prmAttrBody(0x0107, "HOWEN", "HERO", "0123456",
		bytes.Repeat([]byte{0x89}, prmICCIDLen), "HW", "FW", 1, 2))
	f.Add([]byte{0x00, 0x01, 0xFF})
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xFF}, 96))

	f.Fuzz(func(t *testing.T, b []byte) {
		ctx := message.Context{}

		var params body.UpQueryParamsResponse
		fuzzRoundTrip(t, "0x0104 parameter response", &params, ctx, b)

		var attrs body.UpAttributes
		fuzzRoundTrip(t, "0x0107 attributes", &attrs, ctx, b)

		var upgrade body.UpUpgradeResult
		fuzzRoundTrip(t, "0x0108 upgrade result", &upgrade, ctx, b)
		_ = upgrade.Result.String()
	})
}
