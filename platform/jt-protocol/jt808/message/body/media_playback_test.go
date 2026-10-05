package body_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// pbUnbounded is the all-zero BCD timestamp JT/T 1078 uses as its "unbounded"
// sentinel: an all-zero start means "from the earliest recording held", an
// all-zero end means "up to the newest". It is not the year 2000.
var pbUnbounded = []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}

// pbNagpurBCD is 2026-08-19 14:30:00 local time, as a device emits it.
var pbNagpurBCD = []byte{0x26, 0x08, 0x19, 0x14, 0x30, 0x00}

// pbKolkata is the zone an Indian fleet's devices are configured for. A fixed
// zone is used rather than a named one so the test does not depend on the host
// tzdata being installed.
var pbKolkata = time.FixedZone("IST", 5*3600+30*60)

// pbDecode runs a decoder over raw and returns the reader's sticky error.
func pbDecode(m message.Decodable, ctx message.Context, raw []byte) error {
	r := codec.NewReader(raw, nil)
	m.DecodeBody(r, ctx)
	return r.Err()
}

// pbEncode runs an encoder and returns the bytes with the writer's error.
func pbEncode(m message.Encodable, ctx message.Context) ([]byte, error) {
	w := codec.NewWriter(nil, nil)
	m.EncodeBody(w, ctx)
	return w.Bytes(), w.Err()
}

// pbCtx binds a profile timezone, or none when loc is nil.
func pbCtx(loc *time.Location) message.Context {
	if loc == nil {
		return message.Context{}
	}
	return message.Context{Profile: &profile.Compiled{Timezone: loc}}
}

// pbRequestBody assembles a 0x9201 remote playback request.
func pbRequestBody(ip string, tcp, udp uint16, channel uint8,
	mt body.MediaType, sf body.StreamFilter, st body.StorageType,
	mode body.PlaybackMode, speed body.PlaybackSpeed, start, end []byte,
) []byte {
	out := make([]byte, 0, 1+len(ip)+4+6+12)
	out = append(out, byte(len(ip)))
	out = append(out, ip...)
	out = append(out,
		byte(tcp>>8), byte(tcp), byte(udp>>8), byte(udp),
		channel, byte(mt), byte(sf), byte(st), byte(mode), byte(speed))
	out = append(out, start...)
	return append(out, end...)
}

// pbControlBody assembles a 0x9202 playback control.
func pbControlBody(channel uint8, cmd body.PlaybackCommand, speed body.PlaybackSpeed, drag []byte) []byte {
	out := make([]byte, 0, 3+6)
	out = append(out, channel, byte(cmd), byte(speed))
	return append(out, drag...)
}

// TestPlaybackRequestRoundTrip pins the remote playback request. Like a
// live-view request the platform names an address and the device dials out to
// it, so the address and port fields carry the same weight; the time range is
// what makes this message additionally dangerous to get wrong.
func TestPlaybackRequestRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		loc  *time.Location
		raw  []byte
	}{
		{
			name: "bounded_range_normal_speed",
			loc:  pbKolkata,
			raw: pbRequestBody("103.21.58.7", 7618, 7618, 1,
				body.MediaTypeAudioVideo, body.StreamFilterSub, body.StorageTypeMain,
				body.PlaybackModeNormal, body.PlaybackSpeedInvalid, pbNagpurBCD, pbNagpurBCD),
		},
		{
			name: "unbounded_both_ends",
			loc:  pbKolkata,
			raw: pbRequestBody("media.example.in", 1078, 0, 5,
				body.MediaTypeAudioOrVideo, body.StreamFilterAll, body.StorageTypeAll,
				body.PlaybackModeKeyframePlay, body.PlaybackSpeed16x, pbUnbounded, pbUnbounded),
		},
		{
			name: "unbounded_start_only",
			loc:  nil,
			raw: pbRequestBody("10.0.0.1", 7618, 7618, 2,
				body.MediaTypeVideo, body.StreamFilterMain, body.StorageTypeBackup,
				body.PlaybackModeFastForward, body.PlaybackSpeed4x, pbUnbounded, pbNagpurBCD),
		},
		{
			name: "empty_address",
			loc:  nil,
			raw: pbRequestBody("", 0, 0, 0,
				body.MediaTypeAudio, body.StreamFilterAll, body.StorageTypeAll,
				body.PlaybackModeSingleFrame, body.PlaybackSpeed1x, pbNagpurBCD, pbUnbounded),
		},
		{
			name: "keyframe_rewind",
			loc:  pbKolkata,
			raw: pbRequestBody("103.21.58.7", 7618, 7618, 33,
				body.MediaType(0xFF), body.StreamFilter(0xFF), body.StorageType(0xFF),
				body.PlaybackModeKeyframeRewind, body.PlaybackSpeed8x, pbNagpurBCD, pbNagpurBCD),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := pbCtx(tt.loc)
			var m body.MediaPlaybackRequest
			if err := pbDecode(&m, ctx, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}

			got, err := pbEncode(&m, ctx)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestPlaybackRequestFields pins the field order through the run of six
// adjacent single-byte selectors. Media type, stream filter, storage type, mode
// and speed are all one byte and all legitimately zero, so a transposition
// leaves the body exactly the right length and simply returns the wrong
// footage.
func TestPlaybackRequestFields(t *testing.T) {
	t.Parallel()

	raw := pbRequestBody("103.21.58.7", 7618, 1078, 3,
		body.MediaTypeVideo, body.StreamFilterSub, body.StorageTypeBackup,
		body.PlaybackModeFastForward, body.PlaybackSpeed4x, pbNagpurBCD, pbUnbounded)

	var m body.MediaPlaybackRequest
	if err := pbDecode(&m, pbCtx(pbKolkata), raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.ServerIP != "103.21.58.7" || m.TCPPort != 7618 || m.UDPPort != 1078 || m.LogicalChannel != 3 {
		t.Errorf("address fields = %q/%d/%d/%d", m.ServerIP, m.TCPPort, m.UDPPort, m.LogicalChannel)
	}
	if m.MediaType != body.MediaTypeVideo {
		t.Errorf("MediaType = %d, want video (%d)", m.MediaType, body.MediaTypeVideo)
	}
	if m.StreamFilter != body.StreamFilterSub {
		t.Errorf("StreamFilter = %d, want sub (%d)", m.StreamFilter, body.StreamFilterSub)
	}
	if m.StorageType != body.StorageTypeBackup {
		t.Errorf("StorageType = %d, want backup (%d)", m.StorageType, body.StorageTypeBackup)
	}
	if m.Mode != body.PlaybackModeFastForward {
		t.Errorf("Mode = %d, want fast-forward (%d)", m.Mode, body.PlaybackModeFastForward)
	}
	if m.Speed != body.PlaybackSpeed4x {
		t.Errorf("Speed = %v, want 4x", m.Speed)
	}
}

// TestPlaybackRequestTimezone is the trap that surfaces as "the video for the
// crash is missing". A seek is expressed in the device's local zone, which the
// protocol does not carry, so a wrong profile zone does not fail — it quietly
// returns footage from hours away from the incident.
func TestPlaybackRequestTimezone(t *testing.T) {
	t.Parallel()

	raw := pbRequestBody("10.0.0.1", 7618, 7618, 1,
		body.MediaTypeAudioVideo, body.StreamFilterAll, body.StorageTypeAll,
		body.PlaybackModeNormal, body.PlaybackSpeedInvalid, pbNagpurBCD, pbUnbounded)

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
			name: "india_profile_shifts_by_five_and_a_half_hours",
			ctx:  pbCtx(pbKolkata),
			want: time.Date(2026, 8, 19, 9, 0, 0, 0, time.UTC),
		},
		{
			name: "vendor_default_beijing_shifts_by_eight",
			ctx:  pbCtx(time.FixedZone("CST", 8*3600)),
			want: time.Date(2026, 8, 19, 6, 30, 0, 0, time.UTC),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var m body.MediaPlaybackRequest
			if err := pbDecode(&m, tt.ctx, raw); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !m.StartTime.Equal(tt.want) {
				t.Errorf("StartTime = %v, want %v", m.StartTime, tt.want)
			}

			got, err := pbEncode(&m, tt.ctx)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, raw) {
				t.Errorf("round trip under this zone\n got % X\nwant % X", got, raw)
			}
		})
	}
}

// TestPlaybackRequestUnboundedSentinel pins the all-zero timestamp as a
// sentinel rather than a date. Decoding it as the year 2000 would turn "from
// the earliest recording held" into a range that excludes everything, and the
// device would answer an empty list with no error to explain it.
func TestPlaybackRequestUnboundedSentinel(t *testing.T) {
	t.Parallel()

	raw := pbRequestBody("10.0.0.1", 7618, 7618, 1,
		body.MediaTypeAudioVideo, body.StreamFilterAll, body.StorageTypeAll,
		body.PlaybackModeNormal, body.PlaybackSpeedInvalid, pbUnbounded, pbUnbounded)

	ctx := pbCtx(pbKolkata)
	var m body.MediaPlaybackRequest
	if err := pbDecode(&m, ctx, raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !m.StartTime.IsZero() {
		t.Errorf("StartTime = %v, want the zero time for the unbounded sentinel", m.StartTime)
	}
	if !m.EndTime.IsZero() {
		t.Errorf("EndTime = %v, want the zero time for the unbounded sentinel", m.EndTime)
	}

	// And it must go back out as all zeros, not as the year 2000.
	got, err := pbEncode(&m, ctx)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("the unbounded sentinel did not round-trip\n got % X\nwant % X", got, raw)
	}
}

// TestPlaybackRequestInvalidBCDTime pins that a non-decimal nibble in a
// timestamp is a decode failure, not a coerced value. A device emitting 0xAB in
// a BCD field is deviating, and a plausible-looking wrong seek time is far
// worse than a recorded finding.
func TestPlaybackRequestInvalidBCDTime(t *testing.T) {
	t.Parallel()

	bad := []byte{0x26, 0x08, 0x19, 0xAB, 0x30, 0x00}
	raw := pbRequestBody("10.0.0.1", 7618, 7618, 1,
		body.MediaTypeAudioVideo, body.StreamFilterAll, body.StorageTypeAll,
		body.PlaybackModeNormal, body.PlaybackSpeedInvalid, bad, pbUnbounded)

	var m body.MediaPlaybackRequest
	err := pbDecode(&m, pbCtx(pbKolkata), raw)
	if err == nil {
		t.Fatal("a non-decimal nibble in the start time decoded without an error")
	}
	if !errors.Is(err, codec.ErrInvalidBCD) {
		t.Errorf("error = %v, want it to wrap ErrInvalidBCD", err)
	}
}

// TestPlaybackRequestOutOfRangeCalendarDate documents a defect rather than a
// desired behaviour.
//
// The BCD digits 26/13/32 are all decimal, so the reader accepts them, and
// time.Date then normalises month 13 day 32 into a real date in the following
// year. The frame therefore decodes without a finding and re-encodes to
// different bytes, which breaks the round-trip property the archive depends on:
// an archived frame replayed under a corrected profile no longer matches what
// the device sent. A calendar-range check belongs alongside the BCD digit check.
//
// If this test starts failing, the defect has been fixed: delete the test.
func TestPlaybackRequestOutOfRangeCalendarDate(t *testing.T) {
	t.Parallel()

	impossible := []byte{0x26, 0x13, 0x32, 0x25, 0x61, 0x61} // month 13, day 32, 25:61:61
	raw := pbRequestBody("10.0.0.1", 7618, 7618, 1,
		body.MediaTypeAudioVideo, body.StreamFilterAll, body.StorageTypeAll,
		body.PlaybackModeNormal, body.PlaybackSpeedInvalid, impossible, pbUnbounded)

	ctx := pbCtx(pbKolkata)
	var m body.MediaPlaybackRequest
	if err := pbDecode(&m, ctx, raw); err != nil {
		t.Skipf("an impossible calendar date is now rejected (%v); the defect is fixed, delete this test", err)
	}

	got, err := pbEncode(&m, ctx)
	if err != nil {
		t.Skipf("an impossible calendar date now fails to re-encode (%v); delete this test", err)
	}
	if bytes.Equal(got, raw) {
		t.Fatal("an impossible calendar date now round-trips; the defect is fixed, delete this test")
	}
	t.Logf("known defect: % X decoded as %v and re-encoded as % X", impossible, m.StartTime, got[len(got)-12:len(got)-6])
}

// TestPlaybackRequestLyingAddressLength covers the length-prefixed address, the
// classic hostile input in this protocol family. A declared length longer than
// the remaining body must set the reader's error, never panic.
func TestPlaybackRequestLyingAddressLength(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "length_far_beyond_body", raw: []byte{0xFF, '1', '0'}},
		{name: "address_fits_but_nothing_follows", raw: append([]byte{0x02}, "10"...)},
		{name: "empty_body", raw: nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var m body.MediaPlaybackRequest
			if err := pbDecode(&m, pbCtx(pbKolkata), tt.raw); err == nil {
				t.Error("an address longer than the remaining body decoded without an error")
			}
		})
	}
}

// TestPlaybackRequestAddressTooLongToEncode covers the writer's guard on the
// one-byte length prefix.
func TestPlaybackRequestAddressTooLongToEncode(t *testing.T) {
	t.Parallel()

	m := body.MediaPlaybackRequest{ServerIP: strings.Repeat("h", 0x100), TCPPort: 7618}
	if _, err := pbEncode(&m, pbCtx(pbKolkata)); err == nil {
		t.Error("a 256-byte address was written behind a one-byte length field")
	}
}

// TestPlaybackRequestTruncation walks a cut point across the body. Every field
// is mandatory, so no proper prefix is a valid request; each must set the
// reader's sticky error rather than yield a request with a defaulted time range.
func TestPlaybackRequestTruncation(t *testing.T) {
	t.Parallel()

	full := pbRequestBody("103.21.58.7", 7618, 7618, 1,
		body.MediaTypeAudioVideo, body.StreamFilterSub, body.StorageTypeMain,
		body.PlaybackModeNormal, body.PlaybackSpeedInvalid, pbNagpurBCD, pbNagpurBCD)

	for cut := range len(full) {
		var m body.MediaPlaybackRequest
		if err := pbDecode(&m, pbCtx(pbKolkata), full[:cut]); err == nil {
			t.Errorf("a %d-byte prefix of a %d-byte request decoded without an error", cut, len(full))
		}
	}
}

// TestPlaybackControlRoundTrip pins the nine-byte playback control. The drag
// time is always transmitted even for commands that ignore it, so a zero value
// has to round-trip as the all-zero sentinel rather than as a date.
func TestPlaybackControlRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		loc  *time.Location
		raw  []byte
	}{
		{name: "start", loc: pbKolkata, raw: pbControlBody(1, body.PlaybackCommandStart, body.PlaybackSpeedInvalid, pbUnbounded)},
		{name: "pause", loc: pbKolkata, raw: pbControlBody(1, body.PlaybackCommandPause, body.PlaybackSpeedInvalid, pbUnbounded)},
		{name: "stop", loc: nil, raw: pbControlBody(1, body.PlaybackCommandStop, body.PlaybackSpeedInvalid, pbUnbounded)},
		{name: "fast_forward_8x", loc: pbKolkata, raw: pbControlBody(2, body.PlaybackCommandFastForward, body.PlaybackSpeed8x, pbUnbounded)},
		{name: "keyframe_rewind_2x", loc: pbKolkata, raw: pbControlBody(2, body.PlaybackCommandKeyframeRewind, body.PlaybackSpeed2x, pbUnbounded)},
		{name: "drag_to_time", loc: pbKolkata, raw: pbControlBody(3, body.PlaybackCommandDragToTime, body.PlaybackSpeedInvalid, pbNagpurBCD)},
		{name: "keyframe_play", loc: nil, raw: pbControlBody(3, body.PlaybackCommandKeyframePlay, body.PlaybackSpeed16x, pbNagpurBCD)},
		{name: "undefined_command", loc: nil, raw: pbControlBody(0xFF, body.PlaybackCommand(0x7F), body.PlaybackSpeed(0x7F), pbNagpurBCD)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := pbCtx(tt.loc)
			var m body.MediaPlaybackControl
			if err := pbDecode(&m, ctx, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}

			got, err := pbEncode(&m, ctx)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestPlaybackControlDragTime pins that the seek target is interpreted in the
// profile's zone, and that a command which does not use it still carries the
// all-zero sentinel. A drag decoded in the wrong zone seeks hours away from
// where the operator clicked.
func TestPlaybackControlDragTime(t *testing.T) {
	t.Parallel()

	raw := pbControlBody(3, body.PlaybackCommandDragToTime, body.PlaybackSpeedInvalid, pbNagpurBCD)

	var m body.MediaPlaybackControl
	if err := pbDecode(&m, pbCtx(pbKolkata), raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	want := time.Date(2026, 8, 19, 9, 0, 0, 0, time.UTC)
	if !m.DragTime.Equal(want) {
		t.Errorf("DragTime = %v, want %v", m.DragTime, want)
	}
	if m.Command != body.PlaybackCommandDragToTime {
		t.Errorf("Command = %d, want drag-to-time (%d)", m.Command, body.PlaybackCommandDragToTime)
	}

	// A command that ignores the drag time still transmits the sentinel.
	stop := pbControlBody(3, body.PlaybackCommandStop, body.PlaybackSpeedInvalid, pbUnbounded)
	var s body.MediaPlaybackControl
	if err := pbDecode(&s, pbCtx(pbKolkata), stop); err != nil {
		t.Fatalf("decode stop: %v", err)
	}
	if !s.DragTime.IsZero() {
		t.Errorf("DragTime = %v, want the zero time for the all-zero sentinel", s.DragTime)
	}
}

// TestPlaybackControlTruncation walks a cut point across the body. Every field
// is mandatory, including the six trailing timestamp bytes.
func TestPlaybackControlTruncation(t *testing.T) {
	t.Parallel()

	full := pbControlBody(3, body.PlaybackCommandDragToTime, body.PlaybackSpeedInvalid, pbNagpurBCD)

	for cut := range len(full) {
		var m body.MediaPlaybackControl
		if err := pbDecode(&m, pbCtx(pbKolkata), full[:cut]); err == nil {
			t.Errorf("a %d-byte prefix of a %d-byte control decoded without an error", cut, len(full))
		}
	}
}

// TestPlaybackControlInvalidBCDDragTime pins that a malformed drag time fails
// the read rather than seeking somewhere arbitrary.
func TestPlaybackControlInvalidBCDDragTime(t *testing.T) {
	t.Parallel()

	raw := pbControlBody(3, body.PlaybackCommandDragToTime, body.PlaybackSpeedInvalid,
		[]byte{0x26, 0x08, 0x19, 0x14, 0x30, 0xFF})

	var m body.MediaPlaybackControl
	err := pbDecode(&m, pbCtx(pbKolkata), raw)
	if err == nil {
		t.Fatal("a non-decimal nibble in the drag time decoded without an error")
	}
	if !errors.Is(err, codec.ErrInvalidBCD) {
		t.Errorf("error = %v, want it to wrap ErrInvalidBCD", err)
	}
}

// TestPlaybackControlUnencodableDragTime covers the writer's BCD guard. Only a
// hand-built body can reach it — a time the six-byte BCD field cannot express —
// and it must fail the writer rather than emit a body of the wrong width.
func TestPlaybackControlUnencodableDragTime(t *testing.T) {
	t.Parallel()

	m := body.MediaPlaybackControl{
		LogicalChannel: 1,
		Command:        body.PlaybackCommandDragToTime,
		// A year before the common era renders with a sign, which is not a BCD
		// digit.
		DragTime: time.Date(-1, time.January, 1, 0, 0, 0, 0, time.UTC),
	}

	if _, err := pbEncode(&m, pbCtx(pbKolkata)); err == nil {
		t.Error("a drag time the BCD field cannot express produced a body instead of failing the writer")
	}
}

// TestPlaybackSpeedString pins the rate names, including the standard's
// "invalid" zero — which means the field does not apply to the selected mode,
// not that something went wrong — and an undefined value, which must render
// diagnosably rather than as an empty string.
func TestPlaybackSpeedString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   body.PlaybackSpeed
		want string
	}{
		{name: "invalid", in: body.PlaybackSpeedInvalid, want: "invalid"},
		{name: "one_x", in: body.PlaybackSpeed1x, want: "1x"},
		{name: "two_x", in: body.PlaybackSpeed2x, want: "2x"},
		{name: "four_x", in: body.PlaybackSpeed4x, want: "4x"},
		{name: "eight_x", in: body.PlaybackSpeed8x, want: "8x"},
		{name: "sixteen_x", in: body.PlaybackSpeed16x, want: "16x"},
		{name: "undefined_six", in: body.PlaybackSpeed(6), want: "unknown"},
		{name: "undefined_max", in: body.PlaybackSpeed(0xFF), want: "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := tt.in.String()
			if got != tt.want {
				t.Errorf("PlaybackSpeed(%d).String() = %q, want %q", uint8(tt.in), got, tt.want)
			}
			if got == "" {
				t.Error("String() returned empty; an undefined value must still be diagnosable")
			}
		})
	}
}

// FuzzDecodeMediaPlayback asserts that arbitrary bytes never panic these
// decoders, under a profile zone and without one. The playback request combines
// the two risky constructs in this protocol — a device-supplied length prefix
// and BCD timestamps — in a single body.
func FuzzDecodeMediaPlayback(f *testing.F) {
	f.Add(pbRequestBody("103.21.58.7", 7618, 7618, 1,
		body.MediaTypeAudioVideo, body.StreamFilterSub, body.StorageTypeMain,
		body.PlaybackModeNormal, body.PlaybackSpeedInvalid, pbNagpurBCD, pbNagpurBCD))
	f.Add(pbControlBody(3, body.PlaybackCommandDragToTime, body.PlaybackSpeedInvalid, pbUnbounded))
	f.Add([]byte{0xFF, 'a'})
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xFF}, 64))

	contexts := []message.Context{pbCtx(nil), pbCtx(pbKolkata)}

	f.Fuzz(func(t *testing.T, b []byte) {
		for _, ctx := range contexts {
			var req body.MediaPlaybackRequest
			fuzzRoundTrip(t, "0x9201 playback request", &req, ctx, b)
			_ = req.Speed.String()

			var ctrl body.MediaPlaybackControl
			fuzzRoundTrip(t, "0x9202 playback control", &ctrl, ctx, b)
			_ = ctrl.Speed.String()
		}
	})
}

// TestPlaybackMessagesRegistered asserts that both playback bodies are
// reachable through the registry and report themselves correctly. A body that
// compiles and is fully tested in isolation but is never registered decodes as
// an unknown message, and the gateway files a finding for something it already
// understands.
func TestPlaybackMessagesRegistered(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		id   uint16
	}{
		{name: "playback_request", id: body.MsgPlaybackRequest},
		{name: "playback_control", id: body.MsgPlaybackControl},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b, ok := message.Default.New(tt.id, message.Downlink)
			if !ok {
				t.Fatalf("message 0x%04X is not registered", tt.id)
			}
			if got := b.MsgID(); got != tt.id {
				t.Errorf("MsgID = 0x%04X, want 0x%04X", got, tt.id)
			}
			if got := b.Direction(); got != message.Downlink {
				t.Errorf("Direction = %v, want downlink", got)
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
