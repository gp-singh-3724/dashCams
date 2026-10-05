package dump_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/profile"

	"github.com/dashcams/platform/jt-tools/internal/dump"
)

// --- fixtures -------------------------------------------------------------

// buildFrame assembles a complete on-wire frame: header, body, checksum,
// delimiters and byte stuffing.
func buildFrame(t *testing.T, h header.Header, body []byte, d profile.Dialect) []byte {
	t.Helper()
	h.Props.BodyLen = uint16(len(body))
	hb, err := h.Write(nil, d)
	if err != nil {
		t.Fatalf("header.Write: %v", err)
	}
	return frame.Encode(nil, append(hb, body...))
}

// registration2019 is a well-formed 2019 terminal registration.
func registration2019(t *testing.T) []byte {
	t.Helper()
	body := make([]byte, 0, 90)
	body = append(body, 0x00, 0x26, 0x00, 0x64) // province, city
	body = append(body, pad("ACME000TEST", 11)...)
	body = append(body, pad("FC200", 30)...)
	body = append(body, pad("SN0001", 30)...)
	body = append(body, 0x01)                // plate colour
	body = append(body, []byte("MH12AB")...) // plate
	h := header.Header{
		MsgID:           0x0100,
		Version:         message.V2019,
		ProtocolVersion: 1,
		TerminalID:      "00000123456789012345",
		SerialNo:        7,
		Props:           header.Properties{VersionFlag: true},
	}
	return buildFrame(t, h, body, profile.Dialect2019)
}

// heartbeat2013 is a well-formed 2013 heartbeat, which has an empty body.
func heartbeat2013(t *testing.T) []byte {
	t.Helper()
	h := header.Header{
		MsgID:      0x0002,
		Version:    message.V2013,
		TerminalID: "012345678901",
		SerialNo:   3,
	}
	return buildFrame(t, h, nil, profile.Dialect2013)
}

// locationBody is the 28-byte fixed portion of a location report.
func locationBody() []byte {
	return []byte{
		0x00, 0x00, 0x00, 0x00, // alarm
		0x00, 0x00, 0x00, 0x03, // status: fixed, acc on
		0x01, 0x2E, 0xEE, 0x40, // latitude
		0x06, 0xEE, 0x6C, 0x40, // longitude
		0x00, 0x64, // altitude
		0x00, 0x3C, // speed
		0x00, 0x5A, // heading
		0x25, 0x08, 0x19, 0x12, 0x00, 0x00, // 2025-08-19T12:00:00
	}
}

// subpackageFrame is a 2019 location report carrying subpackage fields.
func subpackageFrame(t *testing.T) []byte {
	t.Helper()
	h := header.Header{
		MsgID:           0x0200,
		Version:         message.V2019,
		ProtocolVersion: 1,
		TerminalID:      "00000123456789012345",
		SerialNo:        11,
		PackageTotal:    3,
		PackageIndex:    2,
		Props:           header.Properties{VersionFlag: true, Subpackage: true},
	}
	return buildFrame(t, h, locationBody(), profile.Dialect2019)
}

// locationWithTLV is a 2013 location report with an undocumented TLV appended.
func locationWithTLV(t *testing.T) []byte {
	t.Helper()
	body := append(locationBody(), 0xE4, 0x02, 0xAB, 0xCD)
	h := header.Header{
		MsgID:      0x0200,
		Version:    message.V2013,
		TerminalID: "012345678901",
		SerialNo:   12,
	}
	return buildFrame(t, h, body, profile.Dialect2013)
}

// escapedFrame is a pass-through message whose body contains both bytes that
// must be stuffed.
func escapedFrame(t *testing.T) []byte {
	t.Helper()
	body := []byte{0x01, 0x7D, 0x7E, 0x7D, 0x02, 0x00}
	h := header.Header{
		MsgID:      0x0900,
		Version:    message.V2013,
		TerminalID: "012345678901",
		SerialNo:   21,
	}
	return buildFrame(t, h, body, profile.Dialect2013)
}

// unknownIDFrame carries a message identifier nothing has registered.
func unknownIDFrame(t *testing.T) []byte {
	t.Helper()
	h := header.Header{
		MsgID:      0x7777,
		Version:    message.V2013,
		TerminalID: "012345678901",
		SerialNo:   31,
	}
	return buildFrame(t, h, []byte("vendor payload"), profile.Dialect2013)
}

// truncatedFrame declares more body bytes than it carries.
func truncatedFrame(t *testing.T) []byte {
	t.Helper()
	h := header.Header{
		MsgID:      0x0002,
		Version:    message.V2013,
		TerminalID: "012345678901",
		SerialNo:   41,
		Props:      header.Properties{BodyLen: 40},
	}
	hb, err := h.Write(nil, profile.Dialect2013)
	if err != nil {
		t.Fatalf("header.Write: %v", err)
	}
	return frame.Encode(nil, append(hb, 0x01, 0x02, 0x03))
}

// corruptChecksum flips the frame check byte of an otherwise valid frame.
func corruptChecksum(t *testing.T, wire []byte) []byte {
	t.Helper()
	out := append([]byte(nil), wire...)
	i := len(out) - 2 // the byte before the closing delimiter
	for _, delta := range []byte{0x01, 0x02, 0x04, 0x08} {
		c := out[i] ^ delta
		if c != frame.Delimiter && c != 0x7D && out[i-1] != 0x7D {
			out[i] = c
			return out
		}
	}
	t.Fatalf("could not corrupt the checksum of %x", wire)
	return nil
}

// pad right-pads s with zero bytes to n.
func pad(s string, n int) []byte {
	b := make([]byte, n)
	copy(b, s)
	return b
}

// newDecoder builds a decoder over the permissive default profile.
func newDecoder(t *testing.T) *dump.Decoder {
	t.Helper()
	d, err := dump.New(dump.Options{})
	if err != nil {
		t.Fatalf("dump.New: %v", err)
	}
	return d
}

// forcedDecoder builds a decoder that forces one header dialect, which is what
// makes the body-length findings reachable: under automatic detection a wrong
// length is an ambiguous dialect instead.
func forcedDecoder(t *testing.T, d profile.Dialect) *dump.Decoder {
	t.Helper()
	cmds := make(map[canonical.CommandKind]profile.SMSCommand)
	for _, k := range profile.SMSCommandSet() {
		cmds[k] = profile.SMSCommand{Unsupported: true, Reason: "test profile"}
	}
	c, err := profile.Compile(profile.Profile{
		APIVersion: profile.SchemaVersion,
		ID:         "test/forced",
		Status:     profile.StatusDraft,
		Transport: profile.Transport{
			HeaderDialect: d,
			Timezone:      "UTC",
			Strings:       profile.EncodingGBK,
		},
		UnknownPolicy: profile.UnknownPolicyRecord,
		SMS:           profile.SMS{Commands: cmds},
	})
	if err != nil {
		t.Fatalf("profile.Compile: %v", err)
	}
	dec, err := dump.New(dump.Options{Profile: c})
	if err != nil {
		t.Fatalf("dump.New: %v", err)
	}
	return dec
}

// hasProblem reports whether any finding carries key.
func hasProblem(f *dump.Frame, key string) bool {
	for _, p := range f.Problems {
		if p.Key == key {
			return true
		}
	}
	return false
}

// --- tests ----------------------------------------------------------------

func TestDecodeFrames(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		wire       func(*testing.T) []byte
		wantMsgID  uint16
		wantName   string
		wantKnown  bool
		wantCkOK   bool
		wantFailed bool
		wantKeys   []string
		check      func(*testing.T, *dump.Frame)
	}{
		{
			name:      "well-formed 2019 registration",
			wire:      registration2019,
			wantMsgID: 0x0100,
			wantName:  "terminal registration",
			wantKnown: true,
			wantCkOK:  true,
			check: func(t *testing.T, f *dump.Frame) {
				t.Helper()
				if f.Header.Version != message.V2019 {
					t.Errorf("edition = %v, want 2019", f.Header.Version)
				}
				imei, ok := f.Header.IMEI()
				if !ok || imei != "123456789012345" {
					t.Errorf("IMEI = %q %v, want 123456789012345 true", imei, ok)
				}
				if len(f.Fields) != 7 {
					t.Errorf("traced %d fields, want 7", len(f.Fields))
				}
				if f.Fields[0].Name != "province_id" || f.Fields[0].Offset != 0 {
					t.Errorf("first field = %+v", f.Fields[0])
				}
				if !f.Clean() {
					t.Errorf("problems on a clean frame: %v", f.Problems)
				}
			},
		},
		{
			name:      "well-formed 2013 heartbeat",
			wire:      heartbeat2013,
			wantMsgID: 0x0002,
			wantName:  "terminal heartbeat",
			wantKnown: true,
			wantCkOK:  true,
			check: func(t *testing.T, f *dump.Frame) {
				t.Helper()
				if f.Header.Version != message.V2013 {
					t.Errorf("edition = %v, want 2013", f.Header.Version)
				}
				if f.HeaderLen != header.Len2013 {
					t.Errorf("header length = %d, want %d", f.HeaderLen, header.Len2013)
				}
			},
		},
		{
			name:      "subpackage frame",
			wire:      subpackageFrame,
			wantMsgID: 0x0200,
			wantName:  "location report",
			wantKnown: true,
			wantCkOK:  true,
			check: func(t *testing.T, f *dump.Frame) {
				t.Helper()
				pkg, ok := f.Header.Package()
				if !ok || pkg.Total != 3 || pkg.Index != 2 {
					t.Errorf("package = %+v %v, want {3 2} true", pkg, ok)
				}
				if len(f.Times) != 1 {
					t.Fatalf("decoded %d timestamps, want 1", len(f.Times))
				}
				if got := f.Times[0].Format("2006-01-02T15:04:05Z"); got != "2025-08-19T12:00:00Z" {
					t.Errorf("timestamp = %s", got)
				}
			},
		},
		{
			name:      "escaped body containing 0x7D and 0x7E",
			wire:      escapedFrame,
			wantMsgID: 0x0900,
			wantName:  "data uplink pass-through",
			wantKnown: true,
			wantCkOK:  true,
			check: func(t *testing.T, f *dump.Frame) {
				t.Helper()
				if !f.Stuffed {
					t.Error("frame should be reported as byte stuffed")
				}
				if f.EscapedLen <= f.UnescapedLen {
					t.Errorf("escaped %d not longer than unescaped %d", f.EscapedLen, f.UnescapedLen)
				}
				if !bytes.Equal(f.BodyBytes, []byte{0x01, 0x7D, 0x7E, 0x7D, 0x02, 0x00}) {
					t.Errorf("body = % x", f.BodyBytes)
				}
			},
		},
		{
			name:      "bad checksum",
			wire:      func(t *testing.T) []byte { t.Helper(); return corruptChecksum(t, heartbeat2013(t)) },
			wantMsgID: 0x0002,
			wantName:  "terminal heartbeat",
			wantKnown: true,
			wantCkOK:  false,
			wantKeys:  []string{"frame:bad_checksum"},
			check: func(t *testing.T, f *dump.Frame) {
				t.Helper()
				// The point of the tool: a bad checksum is still decoded.
				if f.Header == nil {
					t.Fatal("a bad checksum must not stop the header decoding")
				}
				if f.Failed() {
					t.Error("a checksum failure is a finding, not a fatal error")
				}
			},
		},
		{
			name:      "unknown message id",
			wire:      unknownIDFrame,
			wantMsgID: 0x7777,
			wantName:  "unnamed message",
			wantKnown: false,
			wantCkOK:  true,
			wantKeys:  []string{"message:unknown_id:0x7777"},
			check: func(t *testing.T, f *dump.Frame) {
				t.Helper()
				raw, ok := f.Body.(*message.Raw)
				if !ok {
					t.Fatalf("body type = %T, want *message.Raw", f.Body)
				}
				if string(raw.Payload) != "vendor payload" {
					t.Errorf("preserved payload = %q", raw.Payload)
				}
			},
		},
		{
			name:       "truncated frame",
			wire:       truncatedFrame,
			wantCkOK:   true,
			wantFailed: true,
			wantKeys:   []string{"header:ambiguous_dialect"},
			check: func(t *testing.T, f *dump.Frame) {
				t.Helper()
				if f.Header != nil {
					t.Error("an ambiguous dialect must not produce a guessed header")
				}
				if !errors.Is(f.Err(), header.ErrAmbiguousDialect) {
					t.Errorf("Err() = %v, want ErrAmbiguousDialect", f.Err())
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dec := newDecoder(t)
			wire := tt.wire(t)
			rep := dec.Single(tt.name, wire)
			if len(rep.Frames) != 1 {
				t.Fatalf("decoded %d frames, want 1: %+v", len(rep.Frames), rep.Problems)
			}
			f := &rep.Frames[0]

			if tt.wantMsgID != 0 && f.MsgID != tt.wantMsgID {
				t.Errorf("MsgID = %#04x, want %#04x", f.MsgID, tt.wantMsgID)
			}
			if tt.wantName != "" && f.MsgName != tt.wantName {
				t.Errorf("MsgName = %q, want %q", f.MsgName, tt.wantName)
			}
			if f.Known != tt.wantKnown {
				t.Errorf("Known = %v, want %v", f.Known, tt.wantKnown)
			}
			if f.Checksum.OK != tt.wantCkOK {
				t.Errorf("checksum ok = %v, want %v (declared %#02x computed %#02x)",
					f.Checksum.OK, tt.wantCkOK, f.Checksum.Declared, f.Checksum.Computed)
			}
			if f.Failed() != tt.wantFailed {
				t.Errorf("Failed = %v, want %v: %v", f.Failed(), tt.wantFailed, f.Problems)
			}
			for _, key := range tt.wantKeys {
				if !hasProblem(f, key) {
					t.Errorf("missing finding %q, have %v", key, f.Problems)
				}
			}
			if tt.check != nil {
				tt.check(t, f)
			}
		})
	}
}

func TestUnmappedTLVIsAFinding(t *testing.T) {
	t.Parallel()
	dec := newDecoder(t)
	rep := dec.Single("tlv", locationWithTLV(t))
	f := &rep.Frames[0]

	if len(f.Extras) != 1 {
		t.Fatalf("extras = %+v, want one TLV", f.Extras)
	}
	if f.Extras[0].ID != 0xE4 || f.Extras[0].Mapped {
		t.Errorf("extra = %+v, want unmapped 0xE4", f.Extras[0])
	}
	if !hasProblem(f, "profile:unmapped_tlv:0xe4") {
		t.Errorf("unmapped TLV not reported: %v", f.Problems)
	}
	if s := dump.Summarise(rep); s.UnmappedTLVs != 1 {
		t.Errorf("summary UnmappedTLVs = %d, want 1", s.UnmappedTLVs)
	}
}

func TestForcedDialectReportsLengthProblems(t *testing.T) {
	t.Parallel()
	dec := forcedDecoder(t, profile.Dialect2013)
	rep := dec.Single("forced", truncatedFrame(t))
	f := &rep.Frames[0]

	if f.Header == nil {
		t.Fatal("a forced dialect must still parse the header")
	}
	if !hasProblem(f, "header:body_length_mismatch") {
		t.Errorf("length mismatch not reported: %v", f.Problems)
	}
	if !hasProblem(f, "body:truncated") {
		t.Errorf("truncated body not reported: %v", f.Problems)
	}
	if f.BodyActualLen != 3 || f.BodyDeclaredLen != 40 {
		t.Errorf("declared %d actual %d, want 40 and 3", f.BodyDeclaredLen, f.BodyActualLen)
	}
}

func TestStreamTolerance(t *testing.T) {
	t.Parallel()

	good := heartbeat2013(t)
	loc := locationWithTLV(t)

	var buf bytes.Buffer
	buf.Write([]byte{0x00, 0xFF, 0x11}) // leading garbage from a mid-frame reconnect
	buf.Write(good)
	buf.WriteByte(frame.Delimiter) // doubled delimiter between frames
	buf.Write(loc)
	buf.Write(good[:len(good)-4]) // a tail the connection cut short

	dec := newDecoder(t)
	rep := dec.Stream("capture.bin", buf.Bytes())

	if len(rep.Frames) != 2 {
		t.Fatalf("decoded %d frames, want 2: %+v", len(rep.Frames), rep.Problems)
	}
	if rep.Frames[0].Offset != 3 {
		t.Errorf("first frame offset = %d, want 3", rep.Frames[0].Offset)
	}
	if got := buf.Bytes()[rep.Frames[1].Offset]; got != frame.Delimiter {
		t.Errorf("second frame offset %d does not point at a delimiter (%#02x)", rep.Frames[1].Offset, got)
	}
	wantStream := map[string]bool{"stream:skipped_bytes": false, "stream:truncated_tail": false}
	for _, p := range rep.Problems {
		if _, ok := wantStream[p.Key]; ok {
			wantStream[p.Key] = true
		}
	}
	for key, seen := range wantStream {
		if !seen {
			t.Errorf("missing stream finding %q, have %v", key, rep.Problems)
		}
	}
	if rep.Failed() {
		t.Errorf("a tolerated stream must not be reported as failed: %v", rep.Problems)
	}
}

func TestStreamWithoutFrames(t *testing.T) {
	t.Parallel()
	dec := newDecoder(t)
	rep := dec.Stream("junk", []byte{0x01, 0x02, 0x03})
	if len(rep.Frames) != 0 {
		t.Fatalf("decoded %d frames, want 0", len(rep.Frames))
	}
	if !rep.Failed() {
		t.Error("an input with no frames must fail the run")
	}
	if len(rep.Problems) == 0 || !errors.Is(rep.Problems[len(rep.Problems)-1], dump.ErrNoFrames) {
		t.Errorf("problems = %v, want ErrNoFrames", rep.Problems)
	}
}

func TestSingleWithoutDelimiters(t *testing.T) {
	t.Parallel()
	wire := heartbeat2013(t)
	dec := newDecoder(t)
	rep := dec.Single("bare", wire[1:len(wire)-1])
	if len(rep.Frames) != 1 {
		t.Fatalf("decoded %d frames, want 1", len(rep.Frames))
	}
	if rep.Frames[0].MsgID != 0x0002 {
		t.Errorf("MsgID = %#04x, want 0x0002", rep.Frames[0].MsgID)
	}
	if rep.Clean() {
		t.Error("decoding delimiter-less input should be reported")
	}
}

func TestShortFrameIsNotFatalToTheRun(t *testing.T) {
	t.Parallel()
	dec := newDecoder(t)
	// A single stray byte between delimiters: too short to carry a checksum.
	rep := dec.Stream("short", []byte{0x7E, 0x01, 0x7E, 0x7E})
	if len(rep.Frames) != 1 {
		t.Fatalf("decoded %d frames, want 1", len(rep.Frames))
	}
	if !hasProblem(&rep.Frames[0], "frame:short_frame") {
		t.Errorf("short frame not reported: %v", rep.Frames[0].Problems)
	}
}

func TestBadEscapeIsReported(t *testing.T) {
	t.Parallel()
	dec := newDecoder(t)
	rep := dec.Stream("escape", []byte{0x7E, 0x01, 0x7D, 0x09, 0x02, 0x7E})
	if len(rep.Frames) != 1 {
		t.Fatalf("decoded %d frames, want 1", len(rep.Frames))
	}
	f := &rep.Frames[0]
	if !hasProblem(f, "frame:bad_escape") {
		t.Errorf("bad escape not reported: %v", f.Problems)
	}
	if !errors.Is(f.Err(), frame.ErrBadEscape) {
		t.Errorf("Err() = %v, want ErrBadEscape", f.Err())
	}
}

func TestSummaryAggregates(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	buf.Write(heartbeat2013(t))
	buf.Write(heartbeat2013(t))
	buf.Write(registration2019(t))
	buf.Write(unknownIDFrame(t))
	buf.Write(corruptChecksum(t, locationWithTLV(t)))

	dec := newDecoder(t)
	rep := dec.Stream("audit.bin", buf.Bytes())
	s := dump.Summarise(rep)

	if s.Frames != 5 || s.Decoded != 5 {
		t.Fatalf("frames = %d decoded = %d, want 5 and 5", s.Frames, s.Decoded)
	}
	if s.ChecksumFailures != 1 {
		t.Errorf("checksum failures = %d, want 1", s.ChecksumFailures)
	}
	if s.UnknownMessages != 1 {
		t.Errorf("unknown messages = %d, want 1", s.UnknownMessages)
	}
	if s.UnmappedTLVs != 1 {
		t.Errorf("unmapped TLVs = %d, want 1", s.UnmappedTLVs)
	}
	if len(s.Messages) == 0 || s.Messages[0].MsgID != 0x0002 || s.Messages[0].Count != 2 {
		t.Errorf("messages[0] = %+v, want two 0x0002", s.Messages)
	}
	if len(s.Terminals) != 2 {
		t.Errorf("terminals = %+v, want 2 distinct", s.Terminals)
	}
	if s.Span() != 0 {
		t.Errorf("span = %v, want 0 for a single timestamp", s.Span())
	}
	if len(s.Editions) != 2 {
		t.Errorf("editions = %+v, want 2013 and 2019", s.Editions)
	}
	if !rep.Failed() {
		t.Error("a capture with a checksum failure must fail the run")
	}

	var out bytes.Buffer
	if err := dump.WriteSummary(&out, s); err != nil {
		t.Fatalf("WriteSummary: %v", err)
	}
	for _, want := range []string{"checksum failures  1", "0x0002", "terminal heartbeat", "unmapped_tlv"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("summary output missing %q:\n%s", want, out.String())
		}
	}
}

func TestSummaryTimeSpan(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	buf.Write(subpackageFrame(t))
	buf.Write(locationWithTLV(t))
	dec := newDecoder(t)
	s := dump.Summarise(dec.Stream("span", buf.Bytes()))
	if s.FirstSeen.IsZero() || s.LastSeen.IsZero() {
		t.Fatalf("no time span decoded: %+v", s)
	}
	var out bytes.Buffer
	if err := dump.WriteSummaryJSON(&out, s); err != nil {
		t.Fatalf("WriteSummaryJSON: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("summary JSON is not parseable: %v", err)
	}
	if doc["firstSeen"] == nil {
		t.Errorf("summary JSON missing firstSeen: %s", out.String())
	}
}

func TestRenderers(t *testing.T) {
	t.Parallel()

	var capture bytes.Buffer
	capture.Write(registration2019(t))
	capture.Write(escapedFrame(t))
	capture.Write(unknownIDFrame(t))
	capture.Write(truncatedFrame(t))

	dec := newDecoder(t)
	rep := dec.Stream("render.bin", capture.Bytes())

	t.Run("tree", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		if err := dump.WriteTree(&out, rep); err != nil {
			t.Fatalf("WriteTree: %v", err)
		}
		got := out.String()
		for _, want := range []string{
			"frame 1 at offset 0x0000",
			"0x0100 terminal registration",
			"edition 2019 (auto-detected, version flag agrees)",
			"imei 123456789012345",
			"province_id",
			"legend",
			"checksum   declared",
			"message:unknown_id:0x7777",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("tree output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("hex", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		if err := dump.WriteHex(&out, rep); err != nil {
			t.Fatalf("WriteHex: %v", err)
		}
		if !strings.Contains(out.String(), "wire bytes, byte stuffing applied") {
			t.Errorf("hex output missing the stuffed-wire block:\n%s", out.String())
		}
	})

	t.Run("json", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		if err := dump.WriteJSON(&out, rep); err != nil {
			t.Fatalf("WriteJSON: %v", err)
		}
		var doc dump.JSONReport
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("JSON output is not parseable: %v", err)
		}
		if doc.Schema != dump.JSONSchema {
			t.Errorf("schema = %q, want %q", doc.Schema, dump.JSONSchema)
		}
		if len(doc.Detail) != 4 {
			t.Fatalf("frames in JSON = %d, want 4", len(doc.Detail))
		}
		if doc.Detail[0].Header == nil || doc.Detail[0].Header.MsgID != "0x0100" {
			t.Errorf("first frame header = %+v", doc.Detail[0].Header)
		}
		if doc.Detail[3].Header != nil {
			t.Error("the truncated frame must serialise with a null header")
		}
		if !doc.Failed {
			t.Error("a report with an undecodable frame must serialise failed=true")
		}

		// Stability: rendering the same report twice is byte identical.
		var second bytes.Buffer
		if err := dump.WriteJSON(&second, rep); err != nil {
			t.Fatalf("WriteJSON: %v", err)
		}
		if !bytes.Equal(out.Bytes(), second.Bytes()) {
			t.Error("JSON output is not stable across renders")
		}
	})
}

func TestWriteErrorsPropagate(t *testing.T) {
	t.Parallel()
	dec := newDecoder(t)
	rep := dec.Single("err", heartbeat2013(t))
	for name, fn := range map[string]func(w *failingWriter) error{
		"tree":    func(w *failingWriter) error { return dump.WriteTree(w, rep) },
		"hex":     func(w *failingWriter) error { return dump.WriteHex(w, rep) },
		"json":    func(w *failingWriter) error { return dump.WriteJSON(w, rep) },
		"summary": func(w *failingWriter) error { return dump.WriteSummary(w, dump.Summarise(rep)) },
	} {
		if err := fn(&failingWriter{}); !errors.Is(err, dump.ErrWrite) {
			t.Errorf("%s: error = %v, want ErrWrite", name, err)
		}
	}
}

// failingWriter fails every write, so renderers' error paths are exercised.
type failingWriter struct{}

func (*failingWriter) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

func TestParseHex(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		in      string
		want    []byte
		wantErr error
	}{
		{name: "plain", in: "7e0002", want: []byte{0x7E, 0x00, 0x02}},
		{name: "spaced", in: "7e 00 02", want: []byte{0x7E, 0x00, 0x02}},
		{name: "prefixed", in: "0x7E,0x00,0x02", want: []byte{0x7E, 0x00, 0x02}},
		{name: "separators", in: "7e-00:02", want: []byte{0x7E, 0x00, 0x02}},
		{name: "newlines", in: "7e00\n0207\r\n", want: []byte{0x7E, 0x00, 0x02, 0x07}},
		{name: "empty", in: "   ", wantErr: dump.ErrNoInput},
		{name: "odd digits", in: "7e0", wantErr: dump.ErrBadHex},
		{name: "not hex", in: "zzzz", wantErr: dump.ErrBadHex},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := dump.ParseHex(tt.in)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("got % x, want % x", got, tt.want)
			}
		})
	}
}

func TestParseFormat(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"tree", "json", "hex"} {
		if _, err := dump.ParseFormat(name); err != nil {
			t.Errorf("ParseFormat(%q) = %v", name, err)
		}
	}
	if _, err := dump.ParseFormat("yaml"); !errors.Is(err, dump.ErrUnknownFormat) {
		t.Errorf("ParseFormat(yaml) = %v, want ErrUnknownFormat", err)
	}
}

func TestMessageName(t *testing.T) {
	t.Parallel()
	if name, ok := dump.MessageName(0x0200); !ok || name != "location report" {
		t.Errorf("MessageName(0x0200) = %q %v", name, ok)
	}
	if _, ok := dump.MessageName(0x7777); ok {
		t.Error("MessageName(0x7777) should not be known")
	}
}

func TestPermissiveProfileCompiles(t *testing.T) {
	t.Parallel()
	p, err := dump.PermissiveProfile()
	if err != nil {
		t.Fatalf("PermissiveProfile: %v", err)
	}
	if p.Transport.HeaderDialect != profile.DialectAuto {
		t.Errorf("dialect = %q, want auto", p.Transport.HeaderDialect)
	}
	dec := newDecoder(t)
	if dec.Profile().ID != p.ID {
		t.Errorf("decoder profile = %q, want %q", dec.Profile().ID, p.ID)
	}
}

func TestReadInputs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "capture.bin")
	want := heartbeat2013(t)
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	got, err := dump.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("ReadFile returned % x", got)
	}
	if _, err := dump.ReadFile(filepath.Join(dir, "absent.bin")); !errors.Is(err, dump.ErrNoInput) {
		t.Errorf("ReadFile(absent) = %v, want ErrNoInput", err)
	}
	if _, err := dump.ReadAll(bytes.NewReader(want)); err != nil {
		t.Errorf("ReadAll: %v", err)
	}
}

func TestLoadProfileErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := dump.LoadProfile(filepath.Join(dir, "missing.yaml")); !errors.Is(err, dump.ErrProfile) {
		t.Errorf("LoadProfile(missing) = %v, want ErrProfile", err)
	}
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("this: [is: not: a: profile"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := dump.LoadProfile(bad); !errors.Is(err, dump.ErrProfile) {
		t.Errorf("LoadProfile(bad) = %v, want ErrProfile", err)
	}
}

func TestLoadProfileFromRepositoryTestdata(t *testing.T) {
	t.Parallel()
	path := filepath.Join("..", "..", "..", "testdata", "profiles", "vendor", "front.v1.yaml")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("repository profile fixtures not present: %v", err)
	}
	c, err := dump.LoadProfile(path)
	if err != nil {
		t.Fatalf("LoadProfile: %v", err)
	}
	dec, err := dump.New(dump.Options{Profile: c})
	if err != nil {
		t.Fatalf("dump.New: %v", err)
	}
	rep := dec.Single("profiled", locationWithTLV(t))
	if len(rep.Frames) != 1 {
		t.Fatalf("decoded %d frames, want 1", len(rep.Frames))
	}
}

func TestAsProblem(t *testing.T) {
	t.Parallel()
	dec := newDecoder(t)
	rep := dec.Single("truncated", truncatedFrame(t))
	p, ok := dump.AsProblem(rep.Frames[0].Err())
	if !ok {
		t.Fatalf("AsProblem returned false for %v", rep.Frames[0].Err())
	}
	if p.Stage != dump.StageHeader || !p.Fatal {
		t.Errorf("problem = %+v, want a fatal header problem", p)
	}
	if p.Error() == "" {
		t.Error("Problem.Error() is empty")
	}
	other, ok := dump.AsProblem(errors.New("plain"))
	if ok || other.Key != "" {
		t.Errorf("AsProblem matched an unrelated error: %+v", other)
	}
}
