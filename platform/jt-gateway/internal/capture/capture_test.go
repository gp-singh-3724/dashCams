package capture

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
)

func TestMessageName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		id   uint16
		want string
	}{
		{name: "location report", id: 0x0200, want: "location_report"},
		{name: "terminal auth", id: 0x0102, want: "authentication"},
		{name: "registration response", id: 0x8100, want: "registration_response"},
		{name: "unregistered identifier", id: 0xFFFF, want: NameUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := MessageName(tc.id); got != tc.want {
				t.Errorf("MessageName(0x%04X) = %q, want %q", tc.id, got, tc.want)
			}
		})
	}
}

func TestInferType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		field codec.TraceField
		want  string
	}{
		{name: "u8", field: codec.TraceField{Length: 1, Raw: "05", Value: "5"}, want: TypeU8},
		{name: "u16", field: codec.TraceField{Length: 2, Raw: "1234", Value: "4660"}, want: TypeU16},
		{name: "u32", field: codec.TraceField{Length: 4, Raw: "00000000", Value: "0"}, want: TypeU32},
		{
			name:  "u64",
			field: codec.TraceField{Length: 8, Raw: "0000000000000001", Value: "1"},
			want:  TypeU64,
		},
		{
			name:  "bcd digits are not the decimal of their own bytes",
			field: codec.TraceField{Length: 6, Raw: "260819100000", Value: "260819100000"},
			want:  TypeBCD,
		},
		{
			name:  "timestamp",
			field: codec.TraceField{Length: 6, Raw: "260819100000", Value: "2026-08-19T10:00:00Z"},
			want:  TypeTime,
		},
		{
			name:  "opaque bytes render as their own hex",
			field: codec.TraceField{Length: 3, Raw: "aabbcc", Value: "aabbcc"},
			want:  TypeBytes,
		},
		{
			name:  "text",
			field: codec.TraceField{Length: 3, Raw: "e4b8ad", Value: "中"},
			want:  TypeText,
		},
		{name: "skipped", field: codec.TraceField{Length: 4, Value: skippedValue}, want: TypeSkip},
		{
			name:  "wide field is not an integer",
			field: codec.TraceField{Length: 12, Raw: strings.Repeat("ab", 12), Value: "x"},
			want:  TypeText,
		},
		{
			name:  "zero-length field",
			field: codec.TraceField{Length: 0, Raw: "", Value: ""},
			want:  TypeBytes,
		},
		{
			name:  "non-hex raw is not an integer",
			field: codec.TraceField{Length: 2, Raw: "zzzz", Value: "1"},
			want:  TypeText,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := inferType(tc.field); got != tc.want {
				t.Errorf("inferType(%+v) = %q, want %q", tc.field, got, tc.want)
			}
		})
	}
}

func TestIntTypeForUnexpectedWidth(t *testing.T) {
	t.Parallel()

	// Unreachable through inferType, which only calls it for the four integer
	// widths; pinned so that widening that switch cannot silently mislabel.
	if got := intTypeFor(3); got != TypeBytes {
		t.Errorf("intTypeFor(3) = %q, want %q", got, TypeBytes)
	}
}

// TestEscapedSpan pins the mapping the hex masking depends on. Byte stuffing
// makes body offsets and wire offsets drift apart, and a mapping that is one
// byte out would either leak a byte of the credential or corrupt an innocent
// one.
func TestEscapedSpan(t *testing.T) {
	t.Parallel()

	// payload 01 7E 02 7D 03 escapes to 01 7D02 02 7D01 03.
	wire := []byte{0x01, 0x7D, 0x02, 0x02, 0x7D, 0x01, 0x03}

	tests := []struct {
		name  string
		wire  []byte
		off   int
		n     int
		want  Span
		wantK bool
	}{
		{name: "leading field", wire: wire, off: 0, n: 1, want: Span{Start: 0, End: 1}, wantK: true},
		{name: "across an escape", wire: wire, off: 1, n: 2, want: Span{Start: 1, End: 4}, wantK: true},
		{name: "to the end", wire: wire, off: 0, n: 5, want: Span{Start: 0, End: 7}, wantK: true},
		{name: "runs past the stored bytes", wire: wire, off: 3, n: 9, want: Span{Start: 4, End: 7}, wantK: true},
		{name: "starts past the stored bytes", wire: wire, off: 9, n: 1},
		{name: "negative offset", wire: wire, off: -1, n: 1},
		{name: "empty span", wire: wire, off: 0, n: 0},
		{name: "no bytes", wire: nil, off: 0, n: 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := escapedSpan(tc.wire, tc.off, tc.n)
			if ok != tc.wantK {
				t.Fatalf("escapedSpan ok = %v, want %v", ok, tc.wantK)
			}
			if ok && got != tc.want {
				t.Errorf("escapedSpan = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// authFrame builds a captured 0x0102 whose body is the six-byte credential
// "SECRET", preceded by a two-byte stand-in header.
func authFrame(t *testing.T) Frame {
	t.Helper()

	r, _ := newTestRecorder(t, Config{})
	r.SetGlobalEnabled(true)

	b := r.Begin(testDevice, testSession, DirectionIn)
	if b == nil {
		t.Fatal("Begin returned nil with global capture on")
	}
	b.SetWire([]byte{0xAA, 0xBB, 'S', 'E', 'C', 'R', 'E', 'T'})
	b.SetHeader(0x0102, 7, "00000861234567890123", 2019, 2)
	*b.Trace() = append(*b.Trace(), codec.TraceField{
		Name:   FieldNameAuthCode,
		Offset: 0,
		Length: 6,
		Raw:    "534543524554",
		Value:  "SECRET",
	})
	b.AddFinding("quirk", "example", 4)
	b.Commit()

	frames, _ := r.Frames(testDevice, 1)
	if len(frames) != 1 {
		t.Fatalf("captured %d frames, want 1", len(frames))
	}
	return frames[0]
}

// TestCredentialIsMaskedByDefault is requirement four. The authentication code
// is the device's one unrotatable credential, so it must not reach a browser
// page unless someone deliberately asked for it.
func TestCredentialIsMaskedByDefault(t *testing.T) {
	t.Parallel()

	f := authFrame(t)
	masked := f.Render(false)

	if len(masked.Fields) != 1 {
		t.Fatalf("rendered %d fields, want 1", len(masked.Fields))
	}
	got := masked.Fields[0]
	// The trace row was body-relative at offset 0; the header is two bytes, so
	// the published offset must be 2. Getting this wrong misaligns every
	// highlight in the inspector by exactly one header.
	if got.Offset != 2 {
		t.Errorf("field offset = %d, want 2: offsets must be payload-relative", got.Offset)
	}
	if got.Length != 6 {
		t.Errorf("field length = %d, want 6", got.Length)
	}
	if !got.Sensitive {
		t.Error("the auth_code field is not marked sensitive")
	}
	if got.Value != MaskedValue {
		t.Errorf("field value = %q, want %q", got.Value, MaskedValue)
	}
	if got.Raw != strings.Repeat(maskedByte, 6) {
		t.Errorf("field raw = %q, want the masked form", got.Raw)
	}
	if !masked.Redacted {
		t.Error("Redacted is false on a rendering that masked a credential")
	}
	if strings.Contains(masked.Hex, "534543524554") {
		t.Errorf("the credential survives in the hex dump: %s", masked.Hex)
	}
	if want := "7eaabb" + strings.Repeat(maskedByte, 6) + "7e"; masked.Hex != want {
		t.Errorf("hex = %q, want %q", masked.Hex, want)
	}
}

// TestRevealShowsTheCredentialWithoutMovingAnything pins the property that
// makes masking safe to render: the masked and revealed hex are the same length,
// so every field offset points at the same byte either way.
func TestRevealShowsTheCredentialWithoutMovingAnything(t *testing.T) {
	t.Parallel()

	f := authFrame(t)
	masked, revealed := f.Render(false), f.Render(true)

	if !strings.Contains(revealed.Hex, "534543524554") {
		t.Errorf("the revealed hex does not contain the credential: %s", revealed.Hex)
	}
	if revealed.Fields[0].Value != "SECRET" {
		t.Errorf("revealed value = %q, want %q", revealed.Fields[0].Value, "SECRET")
	}
	if revealed.Fields[0].Raw != "534543524554" {
		t.Errorf("revealed raw = %q, want the field's bytes", revealed.Fields[0].Raw)
	}
	if revealed.Redacted {
		t.Error("Redacted is true on a fully revealed rendering")
	}
	if len(masked.Hex) != len(revealed.Hex) {
		t.Errorf("masking changed the hex length: %d vs %d", len(masked.Hex), len(revealed.Hex))
	}
	if !revealed.Fields[0].Sensitive {
		t.Error("revealing cleared the sensitive marker, which the console needs to warn on")
	}
}

// TestRenderShape asserts the wire contract the console parses, key by key. It
// is a deliberate belt against a rename: the console is a separate deployment
// and a silently dropped key is a blank column nobody notices for a week.
func TestRenderShape(t *testing.T) {
	t.Parallel()

	f := authFrame(t)
	buf, err := json.Marshal(f.Render(false))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var got map[string]json.RawMessage
	if uerr := json.Unmarshal(buf, &got); uerr != nil {
		t.Fatalf("unmarshal: %v", uerr)
	}

	want := []string{
		"seq", "deviceId", "sessionId", "direction", "at", "msgId", "msgName",
		"serial", "terminalId", "version", "lengthBytes", "hex", "decodeError",
		"fields", "findings",
	}
	for _, k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("rendered frame is missing key %q: %s", k, buf)
		}
	}

	var fields []map[string]json.RawMessage
	if uerr := json.Unmarshal(got["fields"], &fields); uerr != nil {
		t.Fatalf("unmarshal fields: %v", uerr)
	}
	for _, k := range []string{"name", "offset", "length", "type", "value", "sensitive"} {
		if _, ok := fields[0][k]; !ok {
			t.Errorf("rendered field is missing key %q", k)
		}
	}

	if !strings.Contains(string(buf), `"at":"2026-08-19T10:00:00Z"`) {
		t.Errorf("timestamp is not the fake clock's, in UTC: %s", buf)
	}
	if !strings.Contains(string(buf), `"direction":"in"`) {
		t.Errorf("direction is not rendered as in: %s", buf)
	}
	if !strings.Contains(string(buf), `"msgName":"`+MessageName(0x0102)+`"`) {
		t.Errorf("message name is not rendered: %s", buf)
	}
}

// TestRenderEmptyCollections pins that a frame with nothing to show renders
// empty arrays rather than null, because a console iterating null is a crash
// in the one view an operator opens when things are already wrong.
func TestRenderEmptyCollections(t *testing.T) {
	t.Parallel()

	buf, err := json.Marshal(Frame{}.Render(false))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, want := range []string{`"fields":[]`, `"findings":[]`, `"hex":"7e7e"`, `"lengthBytes":2`} {
		if !strings.Contains(string(buf), want) {
			t.Errorf("rendering of an empty frame lacks %s: %s", want, buf)
		}
	}
	// Truncated and Redacted are omitted when false, so the common frame does
	// not carry two noise keys.
	for _, unwanted := range []string{"truncated", "redacted"} {
		if strings.Contains(string(buf), unwanted) {
			t.Errorf("empty rendering carries %q: %s", unwanted, buf)
		}
	}
}

func TestRenderFindingsAndDecodeError(t *testing.T) {
	t.Parallel()

	f := authFrame(t)
	f.DecodeError = "codec: short buffer"
	out := f.Render(false)

	if len(out.Findings) != 1 {
		t.Fatalf("rendered %d findings, want 1", len(out.Findings))
	}
	if out.Findings[0].Key != "quirk" || out.Findings[0].Offset != 4 {
		t.Errorf("finding = %+v, want the one that was attached", out.Findings[0])
	}
	if out.DecodeError != "codec: short buffer" {
		t.Errorf("DecodeError = %q", out.DecodeError)
	}
}

// TestTruncatedFrameStillMasks covers the interaction between the byte cap and
// the credential masking: a frame cut short must not expose the tail of a
// credential it did manage to store.
func TestTruncatedFrameStillMasks(t *testing.T) {
	t.Parallel()

	r, _ := newTestRecorder(t, Config{MaxFrameBytes: 5})
	r.SetGlobalEnabled(true)

	b := r.Begin(testDevice, testSession, DirectionIn)
	b.SetWire([]byte{0xAA, 0xBB, 'S', 'E', 'C', 'R', 'E', 'T'})
	b.SetHeader(0x0102, 1, "", 2019, 2)
	*b.Trace() = append(*b.Trace(), codec.TraceField{
		Name: FieldNameAuthCode, Offset: 0, Length: 6, Raw: "534543524554", Value: "SECRET",
	})
	b.Commit()

	frames, _ := r.Frames(testDevice, 1)
	out := frames[0].Render(false)
	if !out.Truncated {
		t.Error("Truncated is false on a frame that exceeded the cap")
	}
	if want := "7eaabb" + strings.Repeat(maskedByte, 3) + "7e"; out.Hex != want {
		t.Errorf("hex = %q, want %q", out.Hex, want)
	}
}

// TestNonSensitiveFieldIsUntouched guards against over-masking: everything that
// is not the credential must render verbatim, or the inspector stops being
// useful for the ninety-nine frames in a hundred that carry nothing secret.
func TestNonSensitiveFieldIsUntouched(t *testing.T) {
	t.Parallel()

	r, _ := newTestRecorder(t, Config{})
	r.SetGlobalEnabled(true)

	b := r.Begin(testDevice, testSession, DirectionOut)
	b.SetWire([]byte{0x00, 0x01, 0x02, 0x03})
	b.SetHeader(0x0200, 3, "", 2013, 2)
	*b.Trace() = append(*b.Trace(),
		codec.TraceField{Name: "alarm_flags", Offset: 0, Length: 2, Raw: "0203", Value: "515"})
	b.Commit()

	frames, _ := r.Frames(testDevice, 1)
	out := frames[0].Render(false)

	if out.Redacted {
		t.Error("Redacted is true on a frame with nothing sensitive in it")
	}
	if out.Hex != "7e000102037e" {
		t.Errorf("hex = %q, want the whole frame", out.Hex)
	}
	if out.Fields[0].Value != "515" || out.Fields[0].Type != TypeU16 {
		t.Errorf("field = %+v, want the value and type the codec produced", out.Fields[0])
	}
	if out.Direction != string(DirectionOut) || out.Version != 2013 {
		t.Errorf("direction/version = %q/%d", out.Direction, out.Version)
	}
}

func TestDecimalOfHex(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "byte", raw: "ff", want: "255"},
		{name: "word", raw: "1234", want: "4660"},
		{name: "empty", raw: ""},
		{name: "not hex", raw: "zz"},
		{name: "wider than 64 bits", raw: strings.Repeat("a", 17)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := decimalOfHex(tc.raw); got != tc.want {
				t.Errorf("decimalOfHex(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}
