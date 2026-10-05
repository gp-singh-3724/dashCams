package body_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// umdEventLen is the width of a 0x0800 media event notification.
const umdEventLen = 4 + 1 + 1 + 1 + 1

// umdDataFixedLen is the 0x0801 header plus the embedded location report,
// everything before the media payload.
const umdDataFixedLen = umdEventLen + body.LocationFixedLen

// umdKolkata is the zone an Indian fleet's devices are configured for. The
// protocol carries no timezone, so it comes from the profile; a fixed zone is
// used rather than a named one so the test does not depend on the host tzdata.
var umdKolkata = time.FixedZone("IST", 5*3600+30*60)

// umdDecode runs a decoder over raw and returns the reader's sticky error.
func umdDecode(m message.Decodable, ctx message.Context, raw []byte) error {
	r := codec.NewReader(raw, nil)
	m.DecodeBody(r, ctx)
	return r.Err()
}

// umdEncode runs an encoder and returns the bytes with the writer's error.
func umdEncode(m message.Encodable, ctx message.Context) ([]byte, error) {
	w := codec.NewWriter(nil, nil)
	m.EncodeBody(w, ctx)
	return w.Bytes(), w.Err()
}

// umdEventBody assembles the eight bytes common to 0x0800 and the head of
// 0x0801.
func umdEventBody(id uint32, format body.MediaFormat, mediaCodec uint8, event body.MediaEventCode, channel uint8) []byte {
	return []byte{
		byte(id >> 24), byte(id >> 16), byte(id >> 8), byte(id),
		byte(format), mediaCodec, byte(event), channel,
	}
}

// umdLocationBytes is the fixed 28-byte portion of a location report: a fix in
// Nagpur at 2026-08-19 14:30:00 local time.
func umdLocationBytes() []byte {
	return []byte{
		0x00, 0x00, 0x00, 0x01, // alarm
		0x00, 0x00, 0x00, 0x03, // status: ACC on, fixed
		0x01, 0x42, 0x9E, 0xC8, // latitude
		0x04, 0xB6, 0x0F, 0x8A, // longitude
		0x01, 0x36, // altitude
		0x02, 0x5C, // speed
		0x00, 0x57, // heading
		0x26, 0x08, 0x19, 0x14, 0x30, 0x00, // BCD time
	}
}

// umdDataBody assembles a complete 0x0801 multimedia data upload.
func umdDataBody(id uint32, format body.MediaFormat, mediaCodec uint8, event body.MediaEventCode, channel uint8, loc, payload []byte) []byte {
	out := make([]byte, 0, umdDataFixedLen+len(payload))
	out = append(out, umdEventBody(id, format, mediaCodec, event, channel)...)
	out = append(out, loc...)
	return append(out, payload...)
}

// TestMediaEventRoundTrip pins the eight-byte notification that tells the
// platform media exists. The identifier is the only handle a later retrieval
// request has, so a transposed field here loses the clip.
func TestMediaEventRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{
			name: "platform_command_jpeg",
			raw:  umdEventBody(0x0001_0002, body.MediaFormatJPEG, 0, body.MediaEventPlatformCommand, 1),
		},
		{
			name: "collision_rollover",
			raw:  umdEventBody(0xDEAD_BEEF, body.MediaFormatWMV, 0x62, body.MediaEventCollisionRollover, 5),
		},
		{name: "all_zero", raw: umdEventBody(0, body.MediaFormatJPEG, 0, body.MediaEventPlatformCommand, 0)},
		{name: "all_ones", raw: umdEventBody(0xFFFF_FFFF, body.MediaFormat(0xFF), 0xFF, body.MediaEventCode(0xFF), 0xFF)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var m body.UpMediaEvent
			if err := umdDecode(&m, message.Context{}, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}

			got, err := umdEncode(&m, message.Context{})
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestMediaEventFields pins the field order explicitly. Format, codec, event
// and channel are four adjacent single bytes, which is exactly the shape a
// transposition survives silently: every value stays in range and nothing
// fails, but a G-sensor clip is filed as a timed snapshot.
func TestMediaEventFields(t *testing.T) {
	t.Parallel()

	raw := umdEventBody(0x0102_0304, body.MediaFormatMP3, 0x62, body.MediaEventRobberyAlarm, 3)

	var m body.UpMediaEvent
	if err := umdDecode(&m, message.Context{}, raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.MediaID != 0x0102_0304 {
		t.Errorf("MediaID = 0x%08X, want 0x01020304", m.MediaID)
	}
	if m.Format != body.MediaFormatMP3 {
		t.Errorf("Format = %d, want MP3 (%d)", m.Format, body.MediaFormatMP3)
	}
	if m.Codec != 0x62 {
		t.Errorf("Codec = 0x%02X, want 0x62", m.Codec)
	}
	if m.EventCode != body.MediaEventRobberyAlarm {
		t.Errorf("EventCode = %d, want robbery alarm (%d)", m.EventCode, body.MediaEventRobberyAlarm)
	}
	if m.LogicalChannel != 3 {
		t.Errorf("LogicalChannel = %d, want 3", m.LogicalChannel)
	}
}

// TestMediaEventTruncation walks a cut point across the body. Every field is
// mandatory, so no proper prefix decodes; the sticky error must be set rather
// than a zero MediaID being reported for a clip that does exist.
func TestMediaEventTruncation(t *testing.T) {
	t.Parallel()

	full := umdEventBody(0x0001_0002, body.MediaFormatJPEG, 0, body.MediaEventTimed, 1)

	for cut := range len(full) {
		var m body.UpMediaEvent
		if err := umdDecode(&m, message.Context{}, full[:cut]); err == nil {
			t.Errorf("a %d-byte prefix of a %d-byte notification decoded without an error", cut, len(full))
		}
	}
}

// TestMediaDataRoundTrip pins the multimedia upload, which embeds the fixed
// portion of a location report so that a photograph carries the position and
// time it was taken at rather than where the vehicle had reached by the time
// the upload finished. Over a congested link those are kilometres apart.
func TestMediaDataRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{
			name: "jpeg_with_payload",
			raw: umdDataBody(0x0001_0002, body.MediaFormatJPEG, 0, body.MediaEventCollisionRollover, 1,
				umdLocationBytes(), []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10}),
		},
		{
			name: "empty_payload",
			raw: umdDataBody(1, body.MediaFormatJPEG, 0, body.MediaEventTimed, 2,
				umdLocationBytes(), nil),
		},
		{
			name: "large_payload",
			raw: umdDataBody(2, body.MediaFormatWMV, 0x62, body.MediaEventPlatformCommand, 3,
				umdLocationBytes(), bytes.Repeat([]byte{0xA5}, 1024)),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := message.Context{}
			var m body.UpMediaData
			if err := umdDecode(&m, ctx, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}

			got, err := umdEncode(&m, ctx)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestMediaDataEmbeddedLocationIsExactlyFixed pins that the embedded location
// is read through a bounded sub-reader of exactly the fixed width. If the outer
// reader were used directly, the location's TLV parser would happily consume
// the JPEG that follows and the payload would vanish.
func TestMediaDataEmbeddedLocationIsExactlyFixed(t *testing.T) {
	t.Parallel()

	// A payload whose first bytes look exactly like a well-formed TLV. If the
	// embedded location were decoded against the outer reader it would swallow
	// them.
	payload := []byte{0x01, 0x04, 0x00, 0x01, 0x86, 0xA0, 0xFF, 0xD8}

	raw := umdDataBody(7, body.MediaFormatJPEG, 0, body.MediaEventTimed, 1, umdLocationBytes(), payload)

	var m body.UpMediaData
	if err := umdDecode(&m, message.Context{}, raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(m.Location.Extras) != 0 {
		t.Errorf("the embedded location absorbed %d TLVs; it must read exactly %d bytes",
			len(m.Location.Extras), body.LocationFixedLen)
	}
	if !bytes.Equal(m.Data, payload) {
		t.Errorf("Data = % X, want % X", m.Data, payload)
	}
}

// TestMediaDataLocationTimezone is the 2.5-hour trap in its most expensive
// form. The embedded timestamp is when the camera fired, so a wrong profile
// zone files a collision snapshot hours from the incident. With no profile the
// decode must fall back to UTC, so an unconfigured decode is obviously
// unconverted rather than plausibly wrong.
func TestMediaDataLocationTimezone(t *testing.T) {
	t.Parallel()

	raw := umdDataBody(1, body.MediaFormatJPEG, 0, body.MediaEventCollisionRollover, 1,
		umdLocationBytes(), []byte{0xFF, 0xD8})

	tests := []struct {
		name string
		ctx  message.Context
		want time.Time
	}{
		{
			name: "no_profile_falls_back_to_utc",
			ctx:  message.Context{},
			want: time.Date(2026, 8, 19, 14, 30, 0, 0, time.UTC),
		},
		{
			name: "profile_without_zone_falls_back_to_utc",
			ctx:  message.Context{Profile: &profile.Compiled{}},
			want: time.Date(2026, 8, 19, 14, 30, 0, 0, time.UTC),
		},
		{
			name: "profile_zone_is_applied",
			ctx:  message.Context{Profile: &profile.Compiled{Timezone: umdKolkata}},
			want: time.Date(2026, 8, 19, 9, 0, 0, 0, time.UTC),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var m body.UpMediaData
			if err := umdDecode(&m, tt.ctx, raw); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !m.Location.Time.Equal(tt.want) {
				t.Errorf("capture time = %v, want %v", m.Location.Time.UTC(), tt.want)
			}

			// The same zone must be used on the way out, or an archived frame
			// stops matching what arrived.
			got, err := umdEncode(&m, tt.ctx)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, raw) {
				t.Errorf("round trip under this profile\n got % X\nwant % X", got, raw)
			}
		})
	}
}

// TestMediaDataTruncation walks a cut point across the body. Anything shorter
// than the header plus the embedded location must fail; at or beyond that the
// payload is open-ended, so the prefix is a legitimate short upload and must
// round-trip exactly.
func TestMediaDataTruncation(t *testing.T) {
	t.Parallel()

	full := umdDataBody(0x0001_0002, body.MediaFormatJPEG, 0, body.MediaEventTimed, 1,
		umdLocationBytes(), []byte{0xFF, 0xD8, 0xFF, 0xE0})
	ctx := message.Context{}

	for cut := range len(full) {
		prefix := full[:cut]

		var m body.UpMediaData
		err := umdDecode(&m, ctx, prefix)

		if cut < umdDataFixedLen {
			if err == nil {
				t.Errorf("a %d-byte prefix decoded; the header and location need %d bytes", cut, umdDataFixedLen)
			}
			continue
		}
		if err != nil {
			t.Errorf("a %d-byte prefix failed to decode: %v", cut, err)
			continue
		}

		got, encErr := umdEncode(&m, ctx)
		if encErr != nil {
			t.Errorf("a %d-byte prefix decoded but failed to re-encode: %v", cut, encErr)
			continue
		}
		if !bytes.Equal(got, prefix) {
			t.Errorf("a %d-byte prefix did not round-trip\n got % X\nwant % X", cut, got, prefix)
		}
	}
}

// TestMediaDataInvalidEmbeddedLocation pins how a nested decode failure
// surfaces. The embedded location is parsed through its own reader, which
// exposes no way to set the outer reader's error, so the outer read is made to
// fail on purpose. The caller must still see a single sticky error and never a
// half-populated body reported as valid.
func TestMediaDataInvalidEmbeddedLocation(t *testing.T) {
	t.Parallel()

	loc := umdLocationBytes()
	loc[len(loc)-6] = 0xAB // a non-decimal nibble in the BCD timestamp

	raw := umdDataBody(1, body.MediaFormatJPEG, 0, body.MediaEventTimed, 1, loc, []byte{0xFF, 0xD8})

	var m body.UpMediaData
	if err := umdDecode(&m, message.Context{}, raw); err == nil {
		t.Error("a media upload carrying a malformed embedded location decoded without an error")
	}
}

// TestMediaDataUnencodableEmbeddedLocation covers the encoder's guard on the
// embedded location. Only a hand-built body can reach it — a time the BCD
// timestamp cannot express — and it must fail the writer rather than emit a
// body whose location field is the wrong width, which would shift the media
// payload and corrupt every clip in the archive.
func TestMediaDataUnencodableEmbeddedLocation(t *testing.T) {
	t.Parallel()

	var m body.UpMediaData
	m.MediaID = 1
	// A year before the common era renders as a non-decimal BCD string, so the
	// embedded location cannot be written.
	m.Location.Time = time.Date(-1, time.January, 1, 0, 0, 0, 0, time.UTC)

	if _, err := umdEncode(&m, message.Context{}); err == nil {
		t.Error("a location whose timestamp cannot be BCD-encoded produced a body instead of failing the writer")
	}
}

// TestMediaDataDropsEmbeddedTLVs pins that the encoder clears the location's
// TLV list. This message carries only the 28 fixed bytes; emitting extras would
// widen the field and desynchronise the payload that follows.
func TestMediaDataDropsEmbeddedTLVs(t *testing.T) {
	t.Parallel()

	raw := umdDataBody(1, body.MediaFormatJPEG, 0, body.MediaEventTimed, 1, umdLocationBytes(), []byte{0xFF, 0xD8})

	var m body.UpMediaData
	if err := umdDecode(&m, message.Context{}, raw); err != nil {
		t.Fatalf("decode: %v", err)
	}

	// Attach an extra the way an upper layer might when reusing the struct.
	m.Location.Extras = []body.TLV{{ID: 0x01, Value: []byte{0x00, 0x01, 0x86, 0xA0}}}

	got, err := umdEncode(&m, message.Context{})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("a TLV attached to the embedded location leaked into the body\n got % X\nwant % X", got, raw)
	}
}

// TestPassThroughRoundTrip pins the protocol's escape hatch. The content stays
// raw because its meaning comes from the device profile, not the specification:
// this is where driver-monitoring events and storage health actually live, and
// dropping an unbound type is how a vendor extension stays invisible for a
// quarter.
func TestPassThroughRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "type_only", raw: []byte{0xF0}},
		{name: "vendor_dms_event", raw: []byte{0xF1, 0x01, 0x02, 0x03, 0x04}},
		{name: "binary_content", raw: append([]byte{0x00}, bytes.Repeat([]byte{0xFF}, 64)...)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var m body.UpPassThrough
			if err := umdDecode(&m, message.Context{}, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if m.Type != tt.raw[0] {
				t.Errorf("Type = 0x%02X, want 0x%02X", m.Type, tt.raw[0])
			}
			if !bytes.Equal(m.Content, tt.raw[1:]) {
				t.Errorf("Content = % X, want % X", m.Content, tt.raw[1:])
			}

			got, err := umdEncode(&m, message.Context{})
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestPassThroughEmptyBodyFails pins that even the escape hatch requires its
// one mandatory byte. An empty body is a malformed frame, not a pass-through of
// type zero.
func TestPassThroughEmptyBodyFails(t *testing.T) {
	t.Parallel()

	var m body.UpPassThrough
	if err := umdDecode(&m, message.Context{}, nil); err == nil {
		t.Error("an empty pass-through body decoded without an error")
	}
}

// FuzzDecodeUplinkMedia asserts that arbitrary bytes never panic these
// decoders. The multimedia upload is the highest-risk of the three: it nests
// another decoder inside itself and then hands the remainder over as a payload.
func FuzzDecodeUplinkMedia(f *testing.F) {
	f.Add(umdEventBody(1, body.MediaFormatJPEG, 0, body.MediaEventTimed, 1))
	f.Add(umdDataBody(1, body.MediaFormatJPEG, 0, body.MediaEventTimed, 1,
		umdLocationBytes(), []byte{0xFF, 0xD8}))
	f.Add([]byte{0xF1, 0x01, 0x02})
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xFF}, 64))

	contexts := []message.Context{
		{},
		{Profile: &profile.Compiled{Timezone: umdKolkata}},
	}

	f.Fuzz(func(t *testing.T, b []byte) {
		for _, ctx := range contexts {
			var event body.UpMediaEvent
			fuzzRoundTrip(t, "0x0800 media event", &event, ctx, b)

			var data body.UpMediaData
			fuzzRoundTrip(t, "0x0801 media upload", &data, ctx, b)

			var pass body.UpPassThrough
			fuzzRoundTrip(t, "0x0900 pass-through", &pass, ctx, b)
		}
	})
}
