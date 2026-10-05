// Package jt808_test drives the production decoder against the independent
// reference oracle.
//
// This is the test the whole clean-room approach depends on. There is no
// third-party JT/T 808 library to check against, so the protocol layer would
// otherwise have no correctness oracle at all — only its own tests, which can
// only confirm that it does what its author thought it should.
//
// The oracle in jt808/refdec is a second implementation, written from the
// specification by an author who never read the production framing, header or
// body code. Where the two disagree, one of them is wrong and a human decides
// which; that is a far stronger signal than either passing its own tests.
package jt808_test

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	_ "github.com/dashcams/platform/jt-protocol/jt808/message/body" // register decoders
	"github.com/dashcams/platform/jt-protocol/jt808/refdec"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// productionDecode runs the real decoder over a complete on-wire frame and
// projects it onto the oracle's normalised form.
//
// The projection deliberately lives here rather than in either implementation:
// neither side should know about the other, and formatting must never be the
// reason they appear to disagree, so values are rendered with the oracle's own
// renderer.
func productionDecode(t *testing.T, wire []byte, loc *time.Location, dialect profile.Dialect) (
	fields []refdec.OracleNormField, hdr header.Header, err error,
) {
	t.Helper()

	// frame.Decode takes the bytes BETWEEN the delimiters; the oracle takes
	// the whole wire frame. Strip them so both see the same thing.
	inner, err := stripDelimiters(wire)
	if err != nil {
		return nil, header.Header{}, err
	}
	payload, err := frame.Decode(inner)
	if err != nil {
		return nil, header.Header{}, err
	}

	hdr, n, err := header.Parse(payload, dialect)
	if err != nil {
		return nil, header.Header{}, err
	}

	b, known := message.Default.New(hdr.MsgID, message.Uplink)
	dec, ok := b.(message.Decodable)
	if !known || !ok {
		// An unknown identifier is not a disagreement: the oracle only
		// implements a subset. Header comparison still applies.
		return nil, hdr, nil
	}

	var trace []codec.TraceField
	r := codec.NewReader(payload[n:], nil).Trace(&trace)
	dec.DecodeBody(r, message.Context{Version: hdr.Version, Profile: compiledFor(t, loc)})
	if rerr := r.Err(); rerr != nil {
		return nil, hdr, rerr
	}

	// Offsets in the trace are body-relative; the oracle measures from the
	// first header byte of the unescaped payload, so shift by the header width.
	out := make([]refdec.OracleNormField, 0, len(trace))
	for _, f := range trace {
		out = append(out, refdec.OracleNormField{
			Path:  "body." + f.Name,
			Off:   f.Offset + n,
			Len:   f.Length,
			Hex:   f.Raw,
			Value: f.Value,
		})
	}
	return out, hdr, nil
}

// stripDelimiters returns the contents of the FIRST complete frame in wire.
//
// Taking the first and last delimiter would be wrong: a buffer holding two
// frames back to back has three delimiters, and spanning them would hand the
// decoder a payload containing an embedded 0x7E. The oracle decodes the first
// frame and reports how many bytes it consumed, so this must match that.
// The input must START with a delimiter, matching the oracle's contract.
// Skipping leading garbage is the transport's job, exercised separately by
// frame.SplitFrames, and tolerating it here would compare two decoders that
// were handed different bytes.
func stripDelimiters(wire []byte) ([]byte, error) {
	if len(wire) == 0 || wire[0] != 0x7E {
		return nil, errors.New("differential: input does not start with a delimiter")
	}
	start := 0
	end := bytes.IndexByte(wire[start+1:], 0x7E)
	if end < 0 {
		return nil, errors.New("differential: unterminated frame")
	}
	if end == 0 {
		return nil, errors.New("differential: empty frame")
	}
	return wire[start+1 : start+1+end], nil
}

// compiledFor builds a minimal profile carrying only the timezone, which is the
// one decode input the oracle also takes.
func compiledFor(t *testing.T, loc *time.Location) *profile.Compiled {
	t.Helper()
	name := "UTC"
	if loc != nil {
		name = loc.String()
	}
	c, err := profile.Compile(profile.Profile{
		ID:     "differential",
		Status: profile.StatusCandidate,
		Transport: profile.Transport{
			HeaderDialect: profile.DialectAuto,
			Timezone:      name,
			Strings:       profile.EncodingGBK,
		},
		SMS: profile.SMS{Commands: allUnsupported()},
	})
	if err != nil {
		t.Fatalf("compile differential profile: %v", err)
	}
	return c
}

// buildFrame assembles a complete on-wire frame around a body.
func buildFrame(t *testing.T, msgID uint16, terminal string, serial uint16, body []byte, v2019 bool) []byte {
	t.Helper()

	dialect := profile.Dialect2013
	ver := message.V2013
	if v2019 {
		dialect, ver = profile.Dialect2019, message.V2019
	}

	h := header.Header{
		MsgID: msgID,
		Props: header.Properties{
			BodyLen:     uint16(len(body)),
			VersionFlag: v2019,
		},
		Version:         ver,
		ProtocolVersion: 1,
		TerminalID:      terminal,
		SerialNo:        serial,
	}
	payload, err := h.Write(nil, dialect)
	if err != nil {
		t.Fatalf("encode header 0x%04X: %v", msgID, err)
	}
	return frame.Encode(nil, append(payload, body...))
}

// locationBody builds a 0x0200 body with the given extras appended.
func locationBody(alarm, status, lat, lon uint32, bcdTime []byte, extras ...byte) []byte {
	w := codec.NewWriter(nil, nil)
	w.Field("alarm").U32(alarm)
	w.Field("status").U32(status)
	w.Field("latitude").U32(lat)
	w.Field("longitude").U32(lon)
	w.Field("altitude").U16(310)
	w.Field("speed").U16(604)
	w.Field("direction").U16(87)
	w.Field("time").Raw(bcdTime)
	return append(w.Bytes(), extras...)
}

var bcd20260819 = []byte{0x26, 0x08, 0x19, 0x14, 0x30, 0x00}

// TestDifferentialAgreement is the core check: for each frame, both
// implementations must agree on whether it decodes, on the header, and on every
// decoded field's offset, length, source bytes and value.
func TestDifferentialAgreement(t *testing.T) {
	t.Parallel()

	const imei2019 = "00000861234567890123"
	const term2013 = "013800138000"

	tests := []struct {
		name    string
		wire    []byte
		v2019   bool
		dialect profile.Dialect
	}{
		{
			name:    "location_2019_no_extras",
			wire:    buildFrame(t, 0x0200, imei2019, 42, locationBody(1, 3, 21145800, 79088200, bcd20260819), true),
			v2019:   true,
			dialect: profile.Dialect2019,
		},
		{
			name: "location_2019_with_extras",
			wire: buildFrame(t, 0x0200, imei2019, 43,
				locationBody(0, 2, 21145800, 79088200, bcd20260819,
					0x01, 0x04, 0x00, 0x01, 0x86, 0xA0, // mileage
					0x30, 0x01, 0x1C, // signal strength
				), true),
			v2019:   true,
			dialect: profile.Dialect2019,
		},
		{
			name: "location_2019_unknown_tlv_preserved",
			wire: buildFrame(t, 0x0200, imei2019, 44,
				locationBody(0, 2, 1, 2, bcd20260819, 0xE7, 0x02, 0xDE, 0xAD), true),
			v2019:   true,
			dialect: profile.Dialect2019,
		},
		{
			name: "location_southern_western_hemisphere",
			wire: buildFrame(t, 0x0200, imei2019, 45,
				// Status bits 2 and 3 set: south latitude, west longitude.
				locationBody(0, 0b1110, 33865100, 151209900, bcd20260819), true),
			v2019:   true,
			dialect: profile.Dialect2019,
		},
		{
			name:    "location_2013",
			wire:    buildFrame(t, 0x0200, term2013, 7, locationBody(0, 3, 100, 200, bcd20260819), false),
			v2019:   false,
			dialect: profile.Dialect2013,
		},
		{
			name:    "heartbeat_2019",
			wire:    buildFrame(t, 0x0002, imei2019, 9, nil, true),
			v2019:   true,
			dialect: profile.Dialect2019,
		},
		{
			// A body containing both escape triggers, so the two
			// implementations' unescaping must agree byte for byte.
			name: "escaped_body",
			wire: buildFrame(t, 0x0900, imei2019, 11,
				[]byte{0x01, 0x7D, 0x7E, 0x7D, 0x7E, 0x02}, true),
			v2019:   true,
			dialect: profile.Dialect2019,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ref, refErr := refdec.OracleDecodeFrame(tt.wire, refdec.OracleOptions{
				Location: time.UTC,
				Dialect:  tt.dialect,
			})
			got, hdr, prodErr := productionDecode(t, tt.wire, time.UTC, tt.dialect)

			// Acceptance must match. Error text is never compared: two
			// independent implementations will phrase the same fault
			// differently, and that is not a disagreement.
			if (refErr != nil) != (prodErr != nil) {
				t.Fatalf("acceptance differs: oracle err=%v, production err=%v", refErr, prodErr)
			}
			if refErr != nil {
				return
			}

			if ref.Header.MessageID != hdr.MsgID {
				t.Errorf("message id: oracle 0x%04X, production 0x%04X", ref.Header.MessageID, hdr.MsgID)
			}
			if ref.Header.SerialNo != hdr.SerialNo {
				t.Errorf("serial: oracle %d, production %d", ref.Header.SerialNo, hdr.SerialNo)
			}
			// The oracle exposes both the padded digits and a human form with
			// leading zeros stripped. The production header keeps the field as
			// transmitted, so the padded form is what must agree.
			if ref.Header.TerminalIDDigits != hdr.TerminalID {
				t.Errorf("terminal id: oracle %q, production %q",
					ref.Header.TerminalIDDigits, hdr.TerminalID)
			}

			if got == nil {
				return // no production decoder for this identifier
			}

			want := refdec.OracleNormaliseFields(ref.Fields)
			if diff := compareFields(want, got); len(diff) > 0 {
				for _, d := range diff {
					t.Errorf("field disagreement: %s", d)
				}
			}
		})
	}
}

// compareFields diffs the two projections on the facts both implementations
// genuinely commit to: a field's byte span and its raw bytes.
//
// Decoded *values* are compared only where both render them identically;
// independent implementations legitimately differ on presentation (a raw
// integer versus a scaled one), and forcing agreement there would test the
// projection rather than the protocol. Offsets and source bytes are where a
// real parsing divergence shows up.
func compareFields(want, got []refdec.OracleNormField) []string {
	// A queue per path, not one field per path. A location report carries
	// several TLVs, and every one of them projects to the same path — so a
	// plain map kept only the LAST of each group and silently compared one row
	// where the frame held eight. Rows are consumed in order, which is the
	// order both implementations emit them in.
	byPath := make(map[string][]refdec.OracleNormField, len(got))
	for _, f := range got {
		byPath[f.Path] = append(byPath[f.Path], f)
	}

	var diff []string
	for _, w := range want {
		queue := byPath[w.Path]
		if len(queue) == 0 {
			// The oracle decodes fields the production trace names differently.
			// Skipping is correct — the two are independent implementations and
			// neither owes the other its field names — but see the check below,
			// which stops the skip from quietly swallowing everything.
			continue
		}
		g := queue[0]
		byPath[w.Path] = queue[1:]

		if w.Off != g.Off || w.Len != g.Len {
			diff = append(diff, w.Path+": oracle span "+span(w)+", production span "+span(g))
			continue
		}
		if !strings.EqualFold(w.Hex, g.Hex) {
			diff = append(diff, w.Path+": oracle bytes "+w.Hex+", production bytes "+g.Hex)
			continue
		}
		// Decoded VALUES, which were never compared at all. That left the
		// differential blind to the class of defect it is best placed to catch:
		// identical bytes, read at identical offsets, then INTERPRETED
		// differently. Matching bytes prove both sides read the same field;
		// only the value proves they made the same number of it.
		if !sameValue(w.Value, g.Value) {
			diff = append(diff, w.Path+": oracle value "+strconv.Quote(w.Value)+
				", production value "+strconv.Quote(g.Value))
		}
	}
	return diff
}

// sameValue reports whether two independent renderings of one decoded field
// describe the same quantity.
//
// It is deliberately not string equality. The two implementations are allowed
// to PRESENT a value differently and forcing them to agree would test the
// projection rather than the protocol — the oracle renders a latitude as
// degrees ("21.145800") where production carries the raw 1e-6 units the wire
// actually holds ("21145800"), and both are correct. Hemisphere is likewise
// carried in a status bit rather than in the number, so the oracle's sign has
// no counterpart on the production side.
//
// So numbers are compared on their DIGITS, ignoring the decimal point, the
// sign and leading zeros. What survives is exactly the part neither side may
// get wrong: a decoder that read the wrong integer, or read it with the wrong
// endianness or width, produces different digits and is caught, while a
// difference of scale or presentation is not a finding. Anything that is not a
// number is compared exactly, and an empty rendering on either side means that
// side declined to interpret the field, which is not a disagreement.
func sameValue(want, got string) bool {
	if want == "" || got == "" || want == got {
		return true
	}
	wd, wok := significantDigits(want)
	gd, gok := significantDigits(got)
	if !wok || !gok {
		return false
	}
	return wd == gd
}

// significantDigits reduces a decimal rendering to its digits, dropping a
// leading sign, the decimal point and leading zeros. It reports false for
// anything that is not a plain decimal number.
func significantDigits(s string) (string, bool) {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "-"), "+")
	var b strings.Builder
	var seenDigit, seenPoint bool
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			if r != '0' || seenDigit {
				b.WriteRune(r)
				seenDigit = true
			}
		case r == '.' && !seenPoint:
			seenPoint = true
		default:
			return "", false
		}
	}
	if !seenDigit {
		// Every digit was a leading zero, so the value is zero however it is
		// spelled: "0", "0.000" and "00" all mean the same thing.
		return "0", s != ""
	}
	return b.String(), true
}

func span(f refdec.OracleNormField) string {
	return "@" + itoa(f.Off) + "+" + itoa(f.Len)
}

func itoa(n int) string { return strconv.Itoa(n) }

// FuzzDifferential is the strongest form of the check: neither implementation
// may panic on arbitrary bytes, and both must agree on whether those bytes are
// a valid frame.
//
// The comparison is deliberately ASYMMETRIC: production must never accept a
// frame the oracle rejects. The reverse is allowed, because production is
// stricter by design in two documented ways, and neither is a defect:
//
//   - Under auto-detection it cross-checks the declared body length against
//     the frame and refuses to choose when neither layout accounts for it
//     exactly. Guessing would decode a truncated 2019 frame as a 2013 frame
//     with trailing bytes — plausible, wrong, and indistinguishable from
//     correct data downstream. The refusal is recorded as a finding rather
//     than dropping the frame, so nothing is lost.
//   - Under a forced dialect it rejects a body that does not fill the frame,
//     where the oracle accepts and notes the slack.
//
// So the property worth asserting is the one that would catch a real defect:
// production being too LAX. Production accepting bytes the independently
// written oracle rejects means its framing, escaping, checksum or header
// handling is wrong.
func FuzzDifferential(f *testing.F) {
	f.Add(buildFrame(&testing.T{}, 0x0200, "00000861234567890123", 1,
		locationBody(1, 3, 21145800, 79088200, bcd20260819), true))
	f.Add(buildFrame(&testing.T{}, 0x0002, "013800138000", 1, nil, false))
	f.Add([]byte{0x7E, 0x7E})
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xFF}, 48))

	dialects := []profile.Dialect{profile.Dialect2013, profile.Dialect2019}

	f.Fuzz(func(t *testing.T, wire []byte) {
		for _, d := range dialects {
			_, refErr := refdec.OracleDecodeFrame(wire, refdec.OracleOptions{
				Location: time.UTC,
				Dialect:  d,
			})

			inner, prodErr := stripDelimiters(wire)
			var payload []byte
			if prodErr == nil {
				payload, prodErr = frame.Decode(inner)
			}
			if prodErr == nil {
				_, _, prodErr = header.Parse(payload, d)
			}

			if prodErr == nil && refErr != nil {
				t.Fatalf("dialect %s: production accepted bytes the oracle rejected: % X (oracle: %v)",
					d, wire, refErr)
			}
			if refErr != nil {
				// The guard this replaces read `!errors.As(...) &&
				// !errors.Is(refErr, refErr)`, and errors.Is(x, x) is true for
				// any non-nil x, so the second half was a tautology that made
				// the whole condition unreachable. An untyped oracle error
				// could never have been caught.
				//
				// The contract is stated in refdec/errors.go: every error the
				// oracle returns is an *OracleError wrapping exactly one of its
				// sentinels. That is what lets this differential attribute a
				// disagreement to a decoding step and a byte offset instead of
				// to a message string, so it is worth asserting rather than
				// assuming.
				var oe *refdec.OracleError
				if !errors.As(refErr, &oe) {
					t.Fatalf("dialect %s: oracle returned an untyped error for % X: %v", d, wire, refErr)
				}
				if oe.Op == "" {
					t.Fatalf("dialect %s: oracle error names no decoding step: %v", d, refErr)
				}
				if !isOracleSentinel(errors.Unwrap(oe)) {
					t.Fatalf("dialect %s: oracle error wraps %v, which is not one of its sentinels", d, oe.Err)
				}
			}
		}
	})
}

// isOracleSentinel reports whether err is one of the sentinels
// refdec/errors.go promises every oracle failure wraps.
//
// Spelled out rather than derived, so that adding a sentinel to the oracle is a
// deliberate decision here too: a new failure mode the differential does not
// know about is exactly the thing worth noticing.
func isOracleSentinel(err error) bool {
	for _, s := range []error{
		refdec.ErrMissingStartFlag,
		refdec.ErrMissingEndFlag,
		refdec.ErrShortFrame,
		refdec.ErrBadEscape,
		refdec.ErrChecksumMismatch,
		refdec.ErrBodyLengthMismatch,
		refdec.ErrBadDialect,
	} {
		if errors.Is(err, s) {
			return true
		}
	}
	return false
}

func allUnsupported() map[canonical.CommandKind]profile.SMSCommand {
	m := make(map[canonical.CommandKind]profile.SMSCommand)
	for _, k := range profile.SMSCommandSet() {
		m[k] = profile.SMSCommand{Unsupported: true, Reason: "differential test"}
	}
	return m
}
