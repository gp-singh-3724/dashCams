package body_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
)

// rtDecode runs a decoder over raw and returns the reader's sticky error.
func rtDecode(m message.Decodable, ctx message.Context, raw []byte) error {
	r := codec.NewReader(raw, nil)
	m.DecodeBody(r, ctx)
	return r.Err()
}

// rtEncode runs an encoder and returns the bytes with the writer's error.
func rtEncode(m message.Encodable, ctx message.Context) ([]byte, error) {
	w := codec.NewWriter(nil, nil)
	m.EncodeBody(w, ctx)
	return w.Bytes(), w.Err()
}

// rtLenPrefixed renders a one-byte length followed by the string's bytes, the
// shape every address and credential field in the 1078 signalling set uses.
func rtLenPrefixed(s string) []byte {
	out := make([]byte, 0, 1+len(s))
	out = append(out, byte(len(s)))
	return append(out, s...)
}

// rtLiveRequestBody assembles a 0x9101 real-time transmission request.
func rtLiveRequestBody(ip string, tcp, udp uint16, channel uint8, dt body.DataType, st body.StreamType) []byte {
	out := rtLenPrefixed(ip)
	out = append(out, byte(tcp>>8), byte(tcp), byte(udp>>8), byte(udp))
	return append(out, channel, byte(dt), byte(st))
}

// rtAVAttributesBody assembles a 0x1003 audio/video attribute upload.
func rtAVAttributesBody(audioCodec, channels, sampleRate, bitDepth uint8, frameLen uint16,
	output, videoCodec, maxAudio, maxVideo uint8,
) []byte {
	return []byte{
		audioCodec, channels, sampleRate, bitDepth,
		byte(frameLen >> 8), byte(frameLen),
		output, videoCodec, maxAudio, maxVideo,
	}
}

// TestLiveRequestRoundTrip pins the message the entire media plane depends on.
// The platform never dials the camera — a device behind carrier-grade NAT has
// no reachable address — so this body names an address and the device dials
// out. A byte wrong in the address or port and live view simply never connects,
// with no error anywhere in the platform to say why.
func TestLiveRequestRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{
			name: "dotted_quad_sub_stream",
			raw:  rtLiveRequestBody("103.21.58.7", 7618, 7618, 1, body.DataTypeAudioVideo, body.StreamTypeSub),
		},
		{
			name: "hostname_main_stream",
			raw:  rtLiveRequestBody("media.fleet.example.in", 1078, 0, 5, body.DataTypeVideoOnly, body.StreamTypeMain),
		},
		{
			name: "two_way_intercom",
			raw:  rtLiveRequestBody("10.0.0.1", 0, 7618, 33, body.DataTypeTwoWayIntercom, body.StreamTypeSub),
		},
		{name: "empty_address", raw: rtLiveRequestBody("", 0, 0, 0, body.DataTypeAudioVideo, body.StreamTypeMain)},
		{
			name: "max_width_address",
			raw:  rtLiveRequestBody(strings.Repeat("h", 0xFF), 0xFFFF, 0xFFFF, 0xFF, body.DataType(0xFF), body.StreamType(0xFF)),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var m body.MediaLiveRequest
			if err := rtDecode(&m, message.Context{}, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}

			got, err := rtEncode(&m, message.Context{})
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestLiveRequestFields pins the field order. The two ports are adjacent
// sixteen-bit fields and either may legitimately be zero, so a transposition
// survives every structural check and shows up only as a device that connects
// over the wrong transport.
func TestLiveRequestFields(t *testing.T) {
	t.Parallel()

	raw := rtLiveRequestBody("103.21.58.7", 7618, 1078, 3, body.DataTypeListenIn, body.StreamTypeSub)

	var m body.MediaLiveRequest
	if err := rtDecode(&m, message.Context{}, raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.ServerIP != "103.21.58.7" {
		t.Errorf("ServerIP = %q, want 103.21.58.7", m.ServerIP)
	}
	if m.TCPPort != 7618 {
		t.Errorf("TCPPort = %d, want 7618", m.TCPPort)
	}
	if m.UDPPort != 1078 {
		t.Errorf("UDPPort = %d, want 1078", m.UDPPort)
	}
	if m.LogicalChannel != 3 {
		t.Errorf("LogicalChannel = %d, want 3", m.LogicalChannel)
	}
	if m.DataType != body.DataTypeListenIn {
		t.Errorf("DataType = %v, want listen-in", m.DataType)
	}
	if m.StreamType != body.StreamTypeSub {
		t.Errorf("StreamType = %v, want sub", m.StreamType)
	}
}

// TestLiveRequestLyingAddressLength covers the classic hostile input in this
// protocol family: a length prefix declaring more bytes than the body holds. It
// is exactly how a malformed frame from cheap firmware would take down a
// fleet's gateway, so it must produce a recorded decode error rather than a
// panic or a string built from adjacent frame memory.
func TestLiveRequestLyingAddressLength(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "length_far_beyond_body", raw: []byte{0xFF, '1', '0', '.', '0'}},
		{name: "length_one_past_end", raw: append([]byte{0x05}, "1.2."...)},
		{name: "length_only", raw: []byte{0x0A}},
		{name: "empty_body", raw: nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var m body.MediaLiveRequest
			if err := rtDecode(&m, message.Context{}, tt.raw); err == nil {
				t.Error("an address longer than the remaining body decoded without an error")
			}
		})
	}
}

// TestLiveRequestAddressTooLongToEncode covers the writer's guard. A hostname
// longer than a one-byte length can express must fail the writer rather than
// emit a truncated field: a silently shortened address is a device that dials
// somewhere else entirely.
func TestLiveRequestAddressTooLongToEncode(t *testing.T) {
	t.Parallel()

	m := body.MediaLiveRequest{ServerIP: strings.Repeat("h", 0x100), TCPPort: 7618}
	if _, err := rtEncode(&m, message.Context{}); err == nil {
		t.Error("a 256-byte address was written behind a one-byte length field")
	}

	// One byte shorter is the largest legal value and must encode.
	m.ServerIP = strings.Repeat("h", 0xFF)
	got, err := rtEncode(&m, message.Context{})
	if err != nil {
		t.Fatalf("encode of the maximum-width address: %v", err)
	}
	if got[0] != 0xFF {
		t.Errorf("length prefix = %d, want 255", got[0])
	}
}

// TestLiveRequestTruncation walks a cut point across the body. Every field is
// mandatory, so no proper prefix is a valid request.
func TestLiveRequestTruncation(t *testing.T) {
	t.Parallel()

	full := rtLiveRequestBody("103.21.58.7", 7618, 7618, 1, body.DataTypeAudioVideo, body.StreamTypeSub)

	for cut := range len(full) {
		var m body.MediaLiveRequest
		if err := rtDecode(&m, message.Context{}, full[:cut]); err == nil {
			t.Errorf("a %d-byte prefix of a %d-byte request decoded without an error", cut, len(full))
		}
	}
}

// TestLiveControlRoundTrip pins the four-byte stream control. Switching between
// the main and sub stream without tearing down the connection is how a viewer
// escalates to full resolution, and it is also the only lever a fleet has over
// what live view costs in mobile data.
func TestLiveControlRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "close_all", raw: []byte{1, byte(body.LiveCommandClose), byte(body.CloseTypeAudioVideo), byte(body.StreamTypeMain)}},
		{name: "close_video_only", raw: []byte{2, byte(body.LiveCommandClose), byte(body.CloseTypeVideoOnly), byte(body.StreamTypeSub)}},
		{name: "close_audio_only", raw: []byte{3, byte(body.LiveCommandClose), byte(body.CloseTypeAudioOnly), byte(body.StreamTypeMain)}},
		{name: "switch_to_main", raw: []byte{1, byte(body.LiveCommandSwitchStream), 0, byte(body.StreamTypeMain)}},
		{name: "pause", raw: []byte{1, byte(body.LiveCommandPause), 0, byte(body.StreamTypeSub)}},
		{name: "resume", raw: []byte{1, byte(body.LiveCommandResume), 0, byte(body.StreamTypeSub)}},
		{name: "close_intercom", raw: []byte{1, byte(body.LiveCommandCloseIntercom), 0, 0}},
		{name: "undefined_values", raw: []byte{0xFF, 0xFE, 0xFD, 0xFC}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var m body.MediaLiveControl
			if err := rtDecode(&m, message.Context{}, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if m.LogicalChannel != tt.raw[0] || uint8(m.Command) != tt.raw[1] ||
				uint8(m.CloseType) != tt.raw[2] || uint8(m.StreamType) != tt.raw[3] {
				t.Errorf("decoded %+v from % X; the field order does not match", m, tt.raw)
			}

			got, err := rtEncode(&m, message.Context{})
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestLiveControlTruncation pins that a short control frame fails rather than
// defaulting the missing bytes to zero — which for this body would mean
// "close the audio and video on channel zero".
func TestLiveControlTruncation(t *testing.T) {
	t.Parallel()

	full := []byte{1, byte(body.LiveCommandSwitchStream), 0, byte(body.StreamTypeMain)}

	for cut := range len(full) {
		var m body.MediaLiveControl
		if err := rtDecode(&m, message.Context{}, full[:cut]); err == nil {
			t.Errorf("a %d-byte control frame decoded without an error", cut)
		}
	}
}

// TestLiveStatusRoundTrip pins the two-byte packet-loss notification. It is the
// only in-band signal of a degrading cellular link, and worth recording per
// stream: a climbing loss rate is what distinguishes "the video looks bad" from
// "the vehicle drove into a tunnel".
func TestLiveStatusRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "clean_link", raw: []byte{1, 0}},
		{name: "degrading", raw: []byte{1, 37}},
		{name: "total_loss", raw: []byte{5, 100}},
		{name: "out_of_range_percentage", raw: []byte{5, 200}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var m body.MediaLiveStatus
			if err := rtDecode(&m, message.Context{}, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if m.LogicalChannel != tt.raw[0] || m.PacketLossPercent != tt.raw[1] {
				t.Errorf("decoded %+v from % X", m, tt.raw)
			}

			got, err := rtEncode(&m, message.Context{})
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestLiveStatusOutOfRangeLossIsPreserved pins that a percentage above 100 is
// carried through rather than clamped. Devices do emit it, and a clamp would
// erase the evidence that the firmware's own estimate is unreliable.
func TestLiveStatusOutOfRangeLossIsPreserved(t *testing.T) {
	t.Parallel()

	var m body.MediaLiveStatus
	if err := rtDecode(&m, message.Context{}, []byte{2, 250}); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.PacketLossPercent != 250 {
		t.Errorf("PacketLossPercent = %d, want the raw 250 preserved", m.PacketLossPercent)
	}
}

// TestLiveStatusTruncation pins that a one-byte status frame fails.
func TestLiveStatusTruncation(t *testing.T) {
	t.Parallel()

	full := []byte{1, 37}
	for cut := range len(full) {
		var m body.MediaLiveStatus
		if err := rtDecode(&m, message.Context{}, full[:cut]); err == nil {
			t.Errorf("a %d-byte status frame decoded without an error", cut)
		}
	}
}

// TestAVAttributesRoundTrip pins the ten-byte capability upload. It is worth
// trusting over a datasheet: the requirement documents specify G.711A audio and
// H.264/H.265 video, but what a given firmware build actually negotiates is a
// separate question only this message answers.
func TestAVAttributesRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "g711a_h264", raw: rtAVAttributesBody(6, 1, 2, 1, 320, 1, 98, 1, 4)},
		{name: "no_audio_output", raw: rtAVAttributesBody(6, 1, 2, 1, 320, 0, 98, 1, 8)},
		{name: "all_zero", raw: rtAVAttributesBody(0, 0, 0, 0, 0, 0, 0, 0, 0)},
		{name: "all_ones", raw: rtAVAttributesBody(0xFF, 0xFF, 0xFF, 0xFF, 0xFFFF, 0xFF, 0xFF, 0xFF, 0xFF)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var m body.MediaAVAttributes
			if err := rtDecode(&m, message.Context{}, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}

			got, err := rtEncode(&m, message.Context{})
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestAVAttributesFields pins the layout around the one multi-byte field. The
// audio frame length is the single uint16 in a run of single bytes, so an
// off-by-one in its position shifts every field after it while leaving the body
// exactly the right length.
func TestAVAttributesFields(t *testing.T) {
	t.Parallel()

	raw := rtAVAttributesBody(6, 1, 2, 1, 320, 1, 98, 2, 4)

	var m body.MediaAVAttributes
	if err := rtDecode(&m, message.Context{}, raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.AudioCodec != 6 || m.AudioChannels != 1 || m.AudioSampleRate != 2 || m.AudioBitDepth != 1 {
		t.Errorf("audio fields = %d/%d/%d/%d, want 6/1/2/1",
			m.AudioCodec, m.AudioChannels, m.AudioSampleRate, m.AudioBitDepth)
	}
	if m.AudioFrameLength != 320 {
		t.Errorf("AudioFrameLength = %d, want 320", m.AudioFrameLength)
	}
	if m.AudioOutputSupported != 1 {
		t.Errorf("AudioOutputSupported = %d, want 1; intercom and broadcast depend on it", m.AudioOutputSupported)
	}
	if m.VideoCodec != 98 || m.MaxAudioChannels != 2 || m.MaxVideoChannels != 4 {
		t.Errorf("video fields = %d/%d/%d, want 98/2/4", m.VideoCodec, m.MaxAudioChannels, m.MaxVideoChannels)
	}
}

// TestAVAttributesTruncation walks a cut point across the body. Every field is
// mandatory, so a short capability report must fail rather than declare a
// device incapable of audio it can in fact play.
func TestAVAttributesTruncation(t *testing.T) {
	t.Parallel()

	full := rtAVAttributesBody(6, 1, 2, 1, 320, 1, 98, 1, 4)

	for cut := range len(full) {
		var m body.MediaAVAttributes
		if err := rtDecode(&m, message.Context{}, full[:cut]); err == nil {
			t.Errorf("a %d-byte prefix of a %d-byte attribute upload decoded without an error", cut, len(full))
		}
	}
}

// TestDataTypeString pins the rendered names of the live-view modes, including
// an undefined value. Listen-in in particular has to be legible in an audit
// log: it is one-way audio from the cab with no indication to the driver, and
// "DataType(3)" in a compliance export is not an answer.
func TestDataTypeString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   body.DataType
		want string
	}{
		{name: "audio_video", in: body.DataTypeAudioVideo, want: "audio+video"},
		{name: "video_only", in: body.DataTypeVideoOnly, want: "video"},
		{name: "intercom", in: body.DataTypeTwoWayIntercom, want: "two-way intercom"},
		{name: "listen_in", in: body.DataTypeListenIn, want: "listen-in"},
		{name: "broadcast", in: body.DataTypeBroadcast, want: "broadcast"},
		{name: "pass_through", in: body.DataTypePassThrough, want: "pass-through"},
		{name: "undefined", in: body.DataType(0x2A), want: "DataType(42)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.in.String(); got != tt.want {
				t.Errorf("DataType(%d).String() = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestStreamTypeString pins the main/sub names and, for an undefined value, a
// rendering that carries the number. An empty string here would read as a
// missing field on a dashboard rather than as a vendor deviation.
func TestStreamTypeString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   body.StreamType
		want string
	}{
		{name: "main", in: body.StreamTypeMain, want: "main"},
		{name: "sub", in: body.StreamTypeSub, want: "sub"},
		{name: "undefined", in: body.StreamType(0x07), want: "StreamType(7)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := tt.in.String()
			if got != tt.want {
				t.Errorf("StreamType(%d).String() = %q, want %q", tt.in, got, tt.want)
			}
			if got == "" {
				t.Error("String() returned empty; an undefined value must still be diagnosable")
			}
		})
	}
}

// FuzzDecodeMediaRealtime asserts that arbitrary bytes never panic these
// decoders. The live request is the exposed one: it is the only body here with
// a device-supplied length prefix.
func FuzzDecodeMediaRealtime(f *testing.F) {
	f.Add(rtLiveRequestBody("103.21.58.7", 7618, 7618, 1, body.DataTypeAudioVideo, body.StreamTypeSub))
	f.Add([]byte{1, 1, 0, 1})
	f.Add(rtAVAttributesBody(6, 1, 2, 1, 320, 1, 98, 1, 4))
	f.Add([]byte{0xFF, 'a'})
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xFF}, 64))

	f.Fuzz(func(t *testing.T, b []byte) {
		ctx := message.Context{}

		var req body.MediaLiveRequest
		fuzzRoundTrip(t, "0x9101 live request", &req, ctx, b)
		_ = req.DataType.String()
		_ = req.StreamType.String()

		var ctrl body.MediaLiveControl
		fuzzRoundTrip(t, "0x9102 live control", &ctrl, ctx, b)

		var status body.MediaLiveStatus
		fuzzRoundTrip(t, "0x1003 live status", &status, ctx, b)

		var attrs body.MediaAVAttributes
		fuzzRoundTrip(t, "0x1003 av attributes", &attrs, ctx, b)
	})
}

// TestRealtimeMessagesRegistered asserts that the four real-time signalling
// bodies are reachable through the registry and report the direction their type
// declares.
//
// The direction check is the point. JT/T 1078 breaks the JT/T 808 convention
// that uplink identifiers sit below 0x8000: 0x1003 is device-to-platform
// despite its low identifier. Anything that infers direction from the number
// gets it backwards, so it has to come from the body type.
func TestRealtimeMessagesRegistered(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		id   uint16
		dir  message.Direction
	}{
		{name: "av_attributes_is_uplink_despite_low_id", id: body.MsgAVAttributes, dir: message.Uplink},
		{name: "realtime_request", id: body.MsgRealtimeAVRequest, dir: message.Downlink},
		{name: "realtime_control", id: body.MsgRealtimeAVControl, dir: message.Downlink},
		{name: "realtime_status_is_uplink", id: body.MsgRealtimeAVStatus, dir: message.Uplink},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b, ok := message.Default.New(tt.id, tt.dir)
			if !ok {
				t.Fatalf("message 0x%04X is not registered", tt.id)
			}
			if got := b.MsgID(); got != tt.id {
				t.Errorf("MsgID = 0x%04X, want 0x%04X", got, tt.id)
			}
			if got := b.Direction(); got != tt.dir {
				t.Errorf("Direction = %v, want %v", got, tt.dir)
			}
			if _, isDecodable := b.(message.Decodable); !isDecodable {
				t.Errorf("body for 0x%04X does not implement Decodable", tt.id)
			}
			if _, isEncodable := b.(message.Encodable); !isEncodable {
				t.Errorf("body for 0x%04X does not implement Encodable", tt.id)
			}
		})
	}
}
