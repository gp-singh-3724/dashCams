package handler_test

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/capture"
	"github.com/dashcams/platform/jt-gateway/internal/handler"
	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-protocol/jt808/gbk"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
	"github.com/dashcams/platform/jt-protocol/profile"
	"github.com/dashcams/platform/jt-runtime/clock"
)

const (
	testIMEI     = "861234567890123"
	testTerminal = "00000861234567890123" // the IMEI in a BCD[10] header field
	testAuthCode = "C0DEC0DEC0DE"
	// header2019Len is the 2019 header width: message id, body properties,
	// protocol version, terminal identifier and serial number.
	header2019Len = 17
)

type rig struct {
	h    *handler.Handler
	sess *session.Session
	rec  *capture.Recorder
	reg  *session.Registry
	crd  *handler.MemoryCredentialStore
}

func newRig(t *testing.T) *rig {
	t.Helper()

	rec := capture.NewRecorder(capture.Config{Clock: clock.NewFake(time.Date(2026, 8, 19, 10, 0, 0, 0, time.UTC))})
	reg := session.NewRegistry()
	crd := handler.NewMemoryCredentialStore()

	h := handler.New(handler.Config{
		Credentials: crd,
		Capture:     rec,
		Clock:       clock.NewFake(time.Date(2026, 8, 19, 10, 0, 0, 0, time.UTC)),
		Logger:      slog.New(slog.DiscardHandler),
	}, reg)

	sess := session.New("s1", netip.AddrPort{}, time.Time{}, session.Config{})
	t.Cleanup(sess.Close)
	return &rig{h: h, sess: sess, rec: rec, reg: reg, crd: crd}
}

// frameOf encodes a message the way a device would, and hands back the escaped
// bytes without delimiters — exactly what the transport passes to OnFrame.
func frameOf(t *testing.T, msgID, serial uint16, bodyBytes []byte) []byte {
	t.Helper()

	hdr := header.Header{
		MsgID: msgID,
		Props: header.Properties{
			BodyLen:     uint16(len(bodyBytes)),
			VersionFlag: true,
		},
		Version:         message.V2019,
		ProtocolVersion: 1,
		TerminalID:      testTerminal,
		SerialNo:        serial,
	}
	payload, err := hdr.Write(nil, profile.Dialect2019)
	if err != nil {
		t.Fatalf("encode header 0x%04X: %v", msgID, err)
	}
	if len(payload) != header2019Len {
		t.Fatalf("2019 header is %d bytes, the test assumes %d", len(payload), header2019Len)
	}
	payload = append(payload, bodyBytes...)

	wire := frame.Encode(nil, payload)
	return wire[1 : len(wire)-1]
}

func encodeBody(t *testing.T, b message.Encodable) []byte {
	t.Helper()
	w := codec.NewWriter(nil, gbk.NewGBK())
	b.EncodeBody(w, message.Context{Version: message.V2019})
	if err := w.Err(); err != nil {
		t.Fatalf("encode body 0x%04X: %v", b.MsgID(), err)
	}
	return w.Bytes()
}

func authBody(t *testing.T, code string) []byte {
	t.Helper()
	return encodeBody(t, &body.UpAuthentication{
		AuthCode:        code,
		IMEI:            testIMEI,
		SoftwareVersion: "v1.0",
	})
}

// framesFor drains the capture ring for the test device.
func (r *rig) framesFor(t *testing.T) []capture.Frame {
	t.Helper()
	frames, _ := r.rec.Frames(testIMEI, 100)
	return frames
}

func (r *rig) onFrame(t *testing.T, raw []byte) {
	t.Helper()
	if err := r.h.OnFrame(context.Background(), r.sess, raw); err != nil {
		t.Fatalf("OnFrame: %v", err)
	}
}

// findFrame returns the first captured frame matching a message id and
// direction.
func findFrame(t *testing.T, frames []capture.Frame, msgID uint16, dir capture.Direction) capture.Frame {
	t.Helper()
	for _, f := range frames {
		if f.MsgID == msgID && f.Direction == dir {
			return f
		}
	}
	t.Fatalf("no %s frame 0x%04X among %d captured", dir, msgID, len(frames))
	return capture.Frame{}
}

// TestCaptureIsOffUntilAsked pins requirement three at the handler seam: a
// gateway that nobody asked to capture retains nothing, whatever a device sends.
func TestCaptureIsOffUntilAsked(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	if err := r.crd.Issue(context.Background(), testTerminal, testAuthCode); err != nil {
		t.Fatalf("issue credential: %v", err)
	}
	r.onFrame(t, frameOf(t, 0x0102, 1, authBody(t, testAuthCode)))

	// Including the frames that would otherwise always be retained: an
	// undecodable frame is valuable, but not valuable enough to retain traffic
	// nobody asked to retain.
	corrupt := frameOf(t, 0x0002, 2, nil)
	corrupt[len(corrupt)-1] ^= 0xFF
	r.onFrame(t, corrupt)

	if got := r.framesFor(t); len(got) != 0 {
		t.Errorf("captured %d frames with capture off", len(got))
	}
	if got := r.rec.TrackedDevices(); got != 0 {
		t.Errorf("tracked %d devices with capture off", got)
	}
}

// TestAuthenticationFrameIsCapturedAndMasked is requirement four end to end. The
// credential is on the wire in cleartext; it must reach the ring intact and the
// browser masked.
func TestAuthenticationFrameIsCapturedAndMasked(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	// Enabling by IMEI must catch a frame whose header carries the zero-padded
	// twenty-digit form, which is the only form available before authentication.
	r.rec.SetDeviceEnabled(testIMEI, true)
	if err := r.crd.Issue(context.Background(), testTerminal, testAuthCode); err != nil {
		t.Fatalf("issue credential: %v", err)
	}

	r.onFrame(t, frameOf(t, 0x0102, 7, authBody(t, testAuthCode)))

	frames := r.framesFor(t)
	if len(frames) != 2 {
		t.Fatalf("captured %d frames, want the request and its response", len(frames))
	}

	// The request must be shown above the reply it provoked, even though the
	// reply is committed first: the request's capture stays open until its
	// decode finishes.
	if frames[0].Direction != capture.DirectionIn || frames[1].Direction != capture.DirectionOut {
		t.Errorf("frames are ordered %s then %s, want the request first",
			frames[0].Direction, frames[1].Direction)
	}
	if frames[0].Seq >= frames[1].Seq {
		t.Errorf("sequence numbers %d,%d do not order the exchange", frames[0].Seq, frames[1].Seq)
	}

	in := findFrame(t, frames, 0x0102, capture.DirectionIn)
	if in.SessionID != "s1" || in.Serial != 7 || in.Version != 2019 {
		t.Errorf("frame metadata = %+v", in)
	}
	if in.TerminalID != testTerminal {
		t.Errorf("terminal id = %q, want the padded header form %q", in.TerminalID, testTerminal)
	}
	if in.DecodeError != "" {
		t.Errorf("DecodeError = %q on a well-formed frame", in.DecodeError)
	}

	var authField capture.Field
	for _, f := range in.Fields {
		if f.Name == capture.FieldNameAuthCode {
			authField = f
		}
	}
	if authField.Name == "" {
		t.Fatalf("no %s field among %+v", capture.FieldNameAuthCode, in.Fields)
	}
	if !authField.Sensitive {
		t.Error("the credential field is not marked sensitive")
	}
	// The 2019 body is a one-byte length followed by the code, so the code
	// starts one byte into the body — and the offset published is payload
	// relative, so one byte past the header.
	if want := header2019Len + 1; authField.Offset != want {
		t.Errorf("auth code offset = %d, want %d (payload-relative)", authField.Offset, want)
	}

	hexOfCode := strings.ToLower(hexString([]byte(testAuthCode)))
	masked := in.Render(false)
	if strings.Contains(masked.Hex, hexOfCode) {
		t.Errorf("the credential survives in the default hex rendering: %s", masked.Hex)
	}
	if masked.Fields[0].Value == testAuthCode {
		t.Error("the credential survives in a field value")
	}

	revealed := in.Render(true)
	if !strings.Contains(revealed.Hex, hexOfCode) {
		t.Errorf("the credential is not in the revealed hex: %s", revealed.Hex)
	}
	if len(revealed.Hex) != len(masked.Hex) {
		t.Error("masking changed the hex length, which misaligns every offset")
	}
}

// TestIssuedCredentialIsMaskedOnTheWayOut covers the half of requirement four
// that is easy to miss: the registration response carries the same credential in
// the opposite direction.
func TestIssuedCredentialIsMaskedOnTheWayOut(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	r.rec.SetDeviceEnabled(testIMEI, true)

	reg := encodeBody(t, &body.UpRegistration{
		ProvinceID:     11,
		CityID:         1,
		ManufacturerID: "TESTMFG",
		TerminalModel:  "MODEL",
		TerminalID:     "T1",
		PlateColour:    1,
		Plate:          "TEST",
	})
	r.onFrame(t, frameOf(t, 0x0100, 1, reg))

	// The issued code is only knowable from the response the gateway queued.
	var issued string
	select {
	case out := <-r.sess.Outbound():
		payload, err := frame.Decode(out.Payload[1 : len(out.Payload)-1])
		if err != nil {
			t.Fatalf("decode queued response: %v", err)
		}
		var resp body.RegistrationResponse
		resp.DecodeBody(codec.NewReader(payload[header2019Len:], gbk.NewGBK()),
			message.Context{Version: message.V2019})
		issued = resp.AuthCode
	default:
		t.Fatal("no registration response was queued")
	}
	if issued == "" {
		t.Fatal("the registration response carried no credential")
	}

	out := findFrame(t, r.framesFor(t), 0x8100, capture.DirectionOut)
	hexOfCode := strings.ToLower(hexString([]byte(issued)))

	masked := out.Render(false)
	if strings.Contains(masked.Hex, hexOfCode) {
		t.Errorf("the issued credential survives in the outbound hex: %s", masked.Hex)
	}
	if !strings.Contains(out.Render(true).Hex, hexOfCode) {
		t.Error("the issued credential is not in the revealed outbound hex")
	}
	if !masked.Redacted {
		t.Error("the outbound rendering does not report itself as redacted")
	}
}

// TestUndecodableFrameIsCaptured is requirement six. A frame the decoder
// rejected is the one an operator opened the inspector for, so it must survive
// with the reason attached.
func TestUndecodableFrameIsCaptured(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		raw      func(t *testing.T) []byte
		wantErr  string
		wantMsg  uint16
		wantKeys []string
	}{
		{
			name: "bad checksum",
			raw: func(t *testing.T) []byte {
				t.Helper()
				raw := frameOf(t, 0x0002, 1, nil)
				raw[len(raw)-1] ^= 0xFF
				return raw
			},
			wantErr:  "checksum",
			wantKeys: []string{"frame"},
		},
		{
			name: "truncated header",
			raw: func(t *testing.T) []byte {
				t.Helper()
				payload := []byte{0x00, 0x02, 0x00}
				wire := frame.Encode(nil, payload)
				return wire[1 : len(wire)-1]
			},
			wantErr: "header",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			// Nothing identifies these frames, so only global capture sees them.
			r.rec.SetGlobalEnabled(true)
			r.onFrame(t, tc.raw(t))

			frames, _ := r.rec.Frames("session:s1", 10)
			if len(frames) != 1 {
				t.Fatalf("captured %d frames, want the rejected one", len(frames))
			}
			got := frames[0]
			if got.DecodeError == "" {
				t.Error("the rejected frame carries no decode error")
			}
			if got.MsgID != tc.wantMsg {
				t.Errorf("MsgID = 0x%04X, want 0x%04X", got.MsgID, tc.wantMsg)
			}
			if len(got.Wire) == 0 {
				t.Error("the rejected frame kept none of its bytes")
			}
			if len(got.Findings) != 1 {
				t.Errorf("attached %d findings, want the one that explains it", len(got.Findings))
			}
			// The bytes are what make it useful; the render must show them all.
			if want := (len(got.Wire) + 2) * 2; len(got.Render(false).Hex) != want {
				t.Errorf("hex is %d characters, want %d", len(got.Render(false).Hex), want)
			}
		})
	}
}

// TestUnknownMessageIsCapturedWithItsBytes covers the other half of requirement
// six: a message identifier no decoder claims still produces a field row.
func TestUnknownMessageIsCapturedWithItsBytes(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	r.rec.SetDeviceEnabled(testIMEI, true)
	r.onFrame(t, frameOf(t, 0x0F01, 3, []byte{0xDE, 0xAD, 0xBE, 0xEF}))

	in := findFrame(t, r.framesFor(t), 0x0F01, capture.DirectionIn)
	if in.MsgName() != capture.NameUnknown {
		t.Errorf("MsgName = %q, want %q", in.MsgName(), capture.NameUnknown)
	}
	if len(in.Fields) != 1 || in.Fields[0].Raw != "deadbeef" {
		t.Errorf("fields = %+v, want one row holding the preserved bytes", in.Fields)
	}
	if in.Fields[0].Offset != header2019Len {
		t.Errorf("raw field offset = %d, want the payload-relative %d", in.Fields[0].Offset, header2019Len)
	}
	if len(in.Findings) != 1 || !strings.Contains(in.Findings[0].Key, "0x0F01") {
		t.Errorf("findings = %+v, want the unknown-message finding", in.Findings)
	}
}

// TestMalformedBodyReportsAPayloadRelativeOffset pins the coordinate space the
// console highlights from. A body-relative offset here would put every
// highlight one header to the left, which looks plausible rather than broken.
func TestMalformedBodyReportsAPayloadRelativeOffset(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	r.rec.SetDeviceEnabled(testIMEI, true)

	// A 2019 authentication body that stops after the length prefix.
	r.onFrame(t, frameOf(t, 0x0102, 4, []byte{0x08}))

	in := findFrame(t, r.framesFor(t), 0x0102, capture.DirectionIn)
	if in.DecodeError == "" {
		t.Fatal("a truncated body produced no decode error")
	}
	if len(in.Findings) != 1 {
		t.Fatalf("attached %d findings, want one", len(in.Findings))
	}
	if got := in.Findings[0].Offset; got < header2019Len {
		t.Errorf("finding offset = %d, want at least the header length %d", got, header2019Len)
	}
	// Every field row that did decode is in the same space.
	for _, f := range in.Fields {
		if f.Offset < header2019Len {
			t.Errorf("field %q at offset %d is body-relative", f.Name, f.Offset)
		}
	}
}

// TestLocationFrameFieldsAreTraced is the ordinary case the inspector spends its
// life on: one row per wire field, in wire order, none of them doubled.
func TestLocationFrameFieldsAreTraced(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	r.rec.SetGlobalEnabled(true)

	loc := encodeBody(t, &body.UpLocation{
		Status:       2,
		LatitudeRaw:  22_547_000,
		LongitudeRaw: 114_085_000,
		AltitudeM:    30,
		SpeedRaw:     600,
		HeadingDeg:   90,
		Time:         time.Date(2026, 8, 19, 10, 0, 0, 0, time.UTC),
	})
	r.onFrame(t, frameOf(t, 0x0200, 9, loc))

	in := findFrame(t, r.framesFor(t), 0x0200, capture.DirectionIn)
	if in.MsgName() != "location_report" {
		t.Errorf("MsgName = %q", in.MsgName())
	}
	if len(in.Fields) < 8 {
		t.Fatalf("traced %d fields, want one per wire field: %+v", len(in.Fields), in.Fields)
	}

	// One row per field, strictly advancing, and each row inside the frame.
	prev := -1
	for _, f := range in.Fields {
		if f.Offset <= prev {
			t.Errorf("field %q at offset %d does not advance past %d", f.Name, f.Offset, prev)
		}
		if f.Offset+f.Length > len(in.Wire)+1 {
			t.Errorf("field %q at %d+%d runs past the frame", f.Name, f.Offset, f.Length)
		}
		prev = f.Offset
	}

	// The timestamp is one field on the wire and must be one row here: a prior
	// fix stopped BCDTime emitting both its own row and the inner BCD read's.
	var times int
	for _, f := range in.Fields {
		if f.Name == "time" {
			times++
		}
	}
	if times != 1 {
		t.Errorf("the timestamp produced %d rows, want exactly 1", times)
	}
}

// hexString renders bytes as lower-case hex without a dependency on the
// package under test.
func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	var sb strings.Builder
	for _, c := range b {
		sb.WriteByte(digits[c>>4])
		sb.WriteByte(digits[c&0x0F])
	}
	return sb.String()
}

// TestCorruptFrameLandsInTheClaimedDeviceRing covers the identity fallback that
// makes a corrupt frame useful: once a device has claimed an identifier, its
// undecodable frames belong in that device's ring rather than in a session
// bucket the operator cannot find.
func TestCorruptFrameLandsInTheClaimedDeviceRing(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	r.rec.SetDeviceEnabled(testIMEI, true)

	// A good frame first, which is what teaches the session its claimed id.
	r.onFrame(t, frameOf(t, 0x0002, 1, nil))

	corrupt := frameOf(t, 0x0002, 2, nil)
	corrupt[len(corrupt)-1] ^= 0xFF
	r.onFrame(t, corrupt)

	var undecodable int
	for _, f := range r.framesFor(t) {
		if f.DecodeError != "" {
			undecodable++
		}
	}
	if undecodable != 1 {
		t.Errorf("the device's ring holds %d undecodable frames, want 1", undecodable)
	}
	if frames, _ := r.rec.Frames("session:s1", 10); len(frames) != 0 {
		t.Errorf("%d frames went to the session bucket instead", len(frames))
	}
}
