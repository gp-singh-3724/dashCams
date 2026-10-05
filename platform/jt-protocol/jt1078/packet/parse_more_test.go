package packet_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt1078/packet"
)

// TestLayoutValidAndString pins the only two widths this package will parse.
// A third value must never be accepted: the width decides where every field
// after the terminal identifier begins, so a layout nobody validated
// desynchronises the stream on the first packet.
func TestLayoutValidAndString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		layout    packet.Layout
		wantValid bool
		wantStr   string
	}{
		{name: "2013", layout: packet.Layout2013, wantValid: true, wantStr: "BCD[6]"},
		{name: "2019", layout: packet.Layout2019, wantValid: true, wantStr: "BCD[10]"},
		{name: "zero_value", layout: packet.Layout{}, wantValid: false, wantStr: "BCD[0]"},
		{name: "eight", layout: packet.Layout{TerminalIDWidth: 8}, wantValid: false, wantStr: "BCD[8]"},
		{name: "negative", layout: packet.Layout{TerminalIDWidth: -1}, wantValid: false, wantStr: "BCD[-1]"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.layout.Valid(); got != tt.wantValid {
				t.Errorf("Valid = %v, want %v", got, tt.wantValid)
			}
			if got := tt.layout.String(); got != tt.wantStr {
				t.Errorf("String = %q, want %q", got, tt.wantStr)
			}
		})
	}
}

// TestHeaderLen pins the header length for every layout and data type against
// hand-counted field widths. This arithmetic is the whole reason the parser can
// find bodyLength: one wrong constant reads the length from the wrong two bytes
// and every subsequent packet boundary is wrong.
func TestHeaderLen(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		layout packet.Layout
		dt     packet.DataType
		want   int
	}{
		// BCD[6]: 4 magic + 1 + 1 + 2 seq + 6 id + 1 chan + 1 type = 16 fixed.
		{name: "2013_i_frame", layout: packet.Layout2013, dt: packet.DataTypeIFrame, want: 16 + 8 + 4 + 2},
		{name: "2013_p_frame", layout: packet.Layout2013, dt: packet.DataTypePFrame, want: 30},
		{name: "2013_b_frame", layout: packet.Layout2013, dt: packet.DataTypeBFrame, want: 30},
		{name: "2013_audio", layout: packet.Layout2013, dt: packet.DataTypeAudio, want: 16 + 8 + 2},
		{name: "2013_pass_through", layout: packet.Layout2013, dt: packet.DataTypePassThrough, want: 16 + 2},

		// BCD[10]: the same layout with a four-byte-wider identifier.
		{name: "2019_i_frame", layout: packet.Layout2019, dt: packet.DataTypeIFrame, want: 20 + 8 + 4 + 2},
		{name: "2019_p_frame", layout: packet.Layout2019, dt: packet.DataTypePFrame, want: 34},
		{name: "2019_b_frame", layout: packet.Layout2019, dt: packet.DataTypeBFrame, want: 34},
		{name: "2019_audio", layout: packet.Layout2019, dt: packet.DataTypeAudio, want: 20 + 8 + 2},
		{name: "2019_pass_through", layout: packet.Layout2019, dt: packet.DataTypePassThrough, want: 20 + 2},

		// Zero rather than a plausible-looking guess, so a caller cannot walk a
		// stream with a length it never validated.
		{name: "invalid_layout", layout: packet.Layout{}, dt: packet.DataTypeIFrame, want: 0},
		{name: "invalid_data_type", layout: packet.Layout2019, dt: packet.DataType(5), want: 0},
		{name: "invalid_both", layout: packet.Layout{TerminalIDWidth: 7}, dt: packet.DataType(15), want: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.layout.HeaderLen(tt.dt); got != tt.want {
				t.Errorf("HeaderLen(%v) = %d, want %d", tt.dt, got, tt.want)
			}
		})
	}
}

// TestHeaderLenMatchesBuiltPacket cross-checks the arithmetic against real
// bytes: the header length plus the body must be the whole packet. A constant
// that drifted from the encoder would show up here rather than as a
// desynchronised production stream.
func TestHeaderLenMatchesBuiltPacket(t *testing.T) {
	t.Parallel()

	for _, l := range packet.CandidateLayouts {
		for _, dt := range []packet.DataType{
			packet.DataTypeIFrame, packet.DataTypePFrame, packet.DataTypeBFrame,
			packet.DataTypeAudio, packet.DataTypePassThrough,
		} {
			b := newBuilder(l)
			b.dataType = dt
			raw := b.bytes()
			if want := l.HeaderLen(dt) + len(b.body); len(raw) != want {
				t.Errorf("%v/%v: built %d bytes, HeaderLen+body says %d", l, dt, len(raw), want)
			}
		}
	}
}

// TestDataTypeClassification pins the three predicates that decide which
// conditional fields a header carries, including the values above the defined
// range. An unknown type must classify as nothing rather than default to video,
// because guessing adds twelve bytes that are not there.
func TestDataTypeClassification(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		dt            packet.DataType
		wantValid     bool
		wantVideo     bool
		wantTimestamp bool
		wantIntervals bool
		wantString    string
	}{
		{name: "i_frame", dt: packet.DataTypeIFrame, wantValid: true, wantVideo: true, wantTimestamp: true, wantIntervals: true, wantString: "i-frame"},
		{name: "p_frame", dt: packet.DataTypePFrame, wantValid: true, wantVideo: true, wantTimestamp: true, wantIntervals: true, wantString: "p-frame"},
		{name: "b_frame", dt: packet.DataTypeBFrame, wantValid: true, wantVideo: true, wantTimestamp: true, wantIntervals: true, wantString: "b-frame"},
		{name: "audio", dt: packet.DataTypeAudio, wantValid: true, wantTimestamp: true, wantString: "audio"},
		{name: "pass_through", dt: packet.DataTypePassThrough, wantValid: true, wantString: "pass-through"},
		{name: "first_undefined", dt: packet.DataType(5), wantString: "data type 5"},
		{name: "top_nibble", dt: packet.DataType(15), wantString: "data type 15"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.dt.Valid(); got != tt.wantValid {
				t.Errorf("Valid = %v, want %v", got, tt.wantValid)
			}
			if got := tt.dt.IsVideo(); got != tt.wantVideo {
				t.Errorf("IsVideo = %v, want %v", got, tt.wantVideo)
			}
			if got := tt.dt.HasTimestamp(); got != tt.wantTimestamp {
				t.Errorf("HasTimestamp = %v, want %v", got, tt.wantTimestamp)
			}
			if got := tt.dt.HasFrameIntervals(); got != tt.wantIntervals {
				t.Errorf("HasFrameIntervals = %v, want %v", got, tt.wantIntervals)
			}
			if got := tt.dt.String(); got != tt.wantString {
				t.Errorf("String = %q, want %q", got, tt.wantString)
			}
		})
	}
}

// TestFragmentValidAndString pins the fragment nibble. It is four bits wide, so
// values 4-15 are reachable from any device and must render as themselves
// rather than collide with a defined position.
func TestFragmentValidAndString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		frag      packet.Fragment
		wantValid bool
		wantStr   string
	}{
		{name: "atomic", frag: packet.FragmentAtomic, wantValid: true, wantStr: "atomic"},
		{name: "first", frag: packet.FragmentFirst, wantValid: true, wantStr: "first"},
		{name: "last", frag: packet.FragmentLast, wantValid: true, wantStr: "last"},
		{name: "middle", frag: packet.FragmentMiddle, wantValid: true, wantStr: "middle"},
		{name: "first_undefined", frag: packet.Fragment(4), wantStr: "fragment 4"},
		{name: "top_nibble", frag: packet.Fragment(15), wantStr: "fragment 15"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.frag.Valid(); got != tt.wantValid {
				t.Errorf("Valid = %v, want %v", got, tt.wantValid)
			}
			if got := tt.frag.String(); got != tt.wantStr {
				t.Errorf("String = %q, want %q", got, tt.wantStr)
			}
		})
	}
}

// TestPayloadTypeString pins the codec names the console displays. An unknown
// payload type must render its number rather than fall back to a codec name,
// since an operator reading "H.264" for an unrecognised type would chase the
// wrong decoder.
func TestPayloadTypeString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		pt   packet.PayloadType
		want string
	}{
		{pt: packet.PayloadTypeG711A, want: "G.711A"},
		{pt: packet.PayloadTypeG711U, want: "G.711U"},
		{pt: packet.PayloadTypeG726, want: "G.726"},
		{pt: packet.PayloadTypeJPEG, want: "JPEG"},
		{pt: packet.PayloadTypeH264, want: "H.264"},
		{pt: packet.PayloadTypeH265, want: "H.265"},
		{pt: packet.PayloadType(0), want: "payload type 0"},
		{pt: packet.PayloadType(127), want: "payload type 127"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			t.Parallel()
			if got := tt.pt.String(); got != tt.want {
				t.Errorf("String = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestPacketTime pins that a timestamp is only surfaced for the data types that
// actually carry one. Pass-through packets have no timestamp field at all, so
// reporting 1970-01-01 for them would look like a device with a dead clock.
func TestPacketTime(t *testing.T) {
	t.Parallel()

	ms := uint64(refTime.UnixMilli())

	withTS := packet.Packet{DataType: packet.DataTypeAudio, Timestamp: ms}
	if got := withTS.Time(); !got.Equal(refTime) {
		t.Errorf("Time = %v, want %v", got, refTime)
	}
	if got := withTS.Time().Location(); got != time.UTC {
		t.Errorf("Time location = %v, want UTC", got)
	}

	noTS := packet.Packet{DataType: packet.DataTypePassThrough, Timestamp: ms}
	if got := noTS.Time(); !got.IsZero() {
		t.Errorf("Time on a pass-through packet = %v, want the zero time", got)
	}

	unknown := packet.Packet{DataType: packet.DataType(9), Timestamp: ms}
	if got := unknown.Time(); !got.IsZero() {
		t.Errorf("Time on an unknown data type = %v, want the zero time", got)
	}
}

// TestPacketClone pins the escape hatch from the zero-copy body. A gateway that
// queues a packet without cloning it serves whatever the next device's frame
// overwrote the buffer with.
func TestPacketClone(t *testing.T) {
	t.Parallel()

	raw := newBuilder(packet.Layout2019).bytes()
	p, _, err := packet.Parse(raw, packet.Layout2019)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	clone := p.Clone()

	if !bytes.Equal(clone.Body, p.Body) {
		t.Fatalf("Clone body = %q, want %q", clone.Body, p.Body)
	}
	raw[len(raw)-1] = 0xFF
	if p.Body[len(p.Body)-1] != 0xFF {
		t.Error("parsed body did not alias the input; the documented zero-copy contract is broken")
	}
	if clone.Body[len(clone.Body)-1] == 0xFF {
		t.Error("Clone aliased the input buffer, so a queued packet would be corrupted by buffer reuse")
	}

	// A nil body must clone to a nil body rather than an empty allocation, so a
	// zero-length pass-through packet stays distinguishable.
	empty := packet.Packet{DataType: packet.DataTypePassThrough}.Clone()
	if empty.Body != nil {
		t.Errorf("Clone of a nil body = %#v, want nil", empty.Body)
	}
}

// TestPacketErrorFormatting pins the rendering and the unwrap chain. The
// console highlights the offending bytes from Offset, and the conformance
// harness classifies deviations with errors.Is on the sentinel.
func TestPacketErrorFormatting(t *testing.T) {
	t.Parallel()

	err := &packet.PacketError{Offset: 22, Detail: "body length 2048 exceeds 950", Reason: packet.ErrBodyTooLarge}
	const want = "packet: offset 22: packet: body exceeds maximum length: body length 2048 exceeds 950"
	if got := err.Error(); got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if got := errors.Unwrap(err); !errors.Is(got, packet.ErrBodyTooLarge) {
		t.Errorf("Unwrap() = %v, want ErrBodyTooLarge", got)
	}
}

// TestParseErrorClassification pins each distinct finding Parse reports.
// The classification matters operationally: a short packet is the ordinary
// "need more bytes" on a stream, whereas bad magic, an oversized body and a
// non-BCD terminal identifier are the three symptoms of the wrong terminal
// identifier width, and seeing them means re-probing rather than retrying.
func TestParseErrorClassification(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		mutate     func([]byte) []byte
		layout     packet.Layout
		wantErr    error
		wantOffset int
	}{
		{
			name:       "bad_magic",
			mutate:     func(b []byte) []byte { b[3] = 0x00; return b },
			layout:     packet.Layout2019,
			wantErr:    packet.ErrBadMagic,
			wantOffset: 0,
		},
		{
			name:       "truncated_magic",
			mutate:     func(b []byte) []byte { return b[:2] },
			layout:     packet.Layout2019,
			wantErr:    packet.ErrShortPacket,
			wantOffset: 0,
		},
		{
			// 0xAB is not two decimal digits. Under the wrong width the
			// identifier lands on arbitrary bytes, which is exactly how this
			// surfaces in production.
			name:       "non_bcd_terminal_id",
			mutate:     func(b []byte) []byte { b[8] = 0xAB; return b },
			layout:     packet.Layout2019,
			wantErr:    packet.ErrInvalidTerminalID,
			wantOffset: 8,
		},
		{
			name:       "unknown_data_type",
			mutate:     func(b []byte) []byte { b[19] = 0x50; return b },
			layout:     packet.Layout2019,
			wantErr:    packet.ErrUnknownDataType,
			wantOffset: 19,
		},
		{
			// The fragment nibble shares a byte with the data type and was the
			// only half of it never checked. A value outside 0-3 names no place
			// in a frame, so the reassembler could only discard the packet
			// silently — losing bytes with nothing recorded. It is the same
			// symptom of a wrong terminal-identifier width as the data type
			// beside it, and it is rejected at the same offset.
			name:       "undefined_fragment_nibble",
			mutate:     func(b []byte) []byte { b[19] = 0x09; return b },
			layout:     packet.Layout2019,
			wantErr:    packet.ErrUnknownFragment,
			wantOffset: 19,
		},
		{
			name: "body_length_over_the_cap",
			mutate: func(b []byte) []byte {
				b[32], b[33] = 0x04, 0x00 // 1024 > 950
				return b
			},
			layout:     packet.Layout2019,
			wantErr:    packet.ErrBodyTooLarge,
			wantOffset: 32,
		},
		{
			// A length prefix that promises more than the buffer holds. On a
			// stream this is "more bytes needed"; on a datagram it is a lie.
			name: "body_shorter_than_its_length",
			mutate: func(b []byte) []byte {
				b[32], b[33] = 0x03, 0x00 // claims 768 bytes, carries 10
				return b
			},
			layout:     packet.Layout2019,
			wantErr:    packet.ErrShortPacket,
			wantOffset: 34,
		},
		{
			name:    "invalid_layout",
			mutate:  func(b []byte) []byte { return b },
			layout:  packet.Layout{TerminalIDWidth: 8},
			wantErr: packet.ErrInvalidLayout,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			raw := tt.mutate(newBuilder(packet.Layout2019).bytes())

			_, n, err := packet.Parse(raw, tt.layout)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if n != 0 {
				t.Errorf("consumed %d bytes on a failed parse, want 0", n)
			}
			var pe *packet.PacketError
			if !errors.As(err, &pe) {
				t.Fatalf("err is %T, want *packet.PacketError", err)
			}
			if pe.Offset != tt.wantOffset {
				t.Errorf("PacketError.Offset = %d, want %d", pe.Offset, tt.wantOffset)
			}
			if pe.Detail == "" {
				t.Error("PacketError.Detail is empty; the inspector has nothing to render")
			}
		})
	}
}

// TestParseConsumesOnlyOnePacket pins the streaming contract: Parse reports how
// many bytes it used so the caller can advance, and must not swallow the packet
// that follows.
func TestParseConsumesOnlyOnePacket(t *testing.T) {
	t.Parallel()

	first := newBuilder(packet.Layout2019)
	first.seq = 7
	second := newBuilder(packet.Layout2019)
	second.seq = 8
	buf := append(first.bytes(), second.bytes()...)

	p, n, err := packet.Parse(buf, packet.Layout2019)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Sequence != 7 {
		t.Errorf("Sequence = %d, want 7", p.Sequence)
	}
	if n != len(first.bytes()) {
		t.Fatalf("consumed %d bytes, want %d", n, len(first.bytes()))
	}

	p2, _, err := packet.Parse(buf[n:], packet.Layout2019)
	if err != nil {
		t.Fatalf("Parse of the second packet: %v", err)
	}
	if p2.Sequence != 8 {
		t.Errorf("second Sequence = %d, want 8", p2.Sequence)
	}
}

// TestParseMarkerBit pins the split of the M+PT byte. The marker is bit 7 and
// the payload type is the low seven bits; folding the marker into the payload
// type would report H.264 as payload type 226 and lose the end-of-frame signal
// the assembler needs.
func TestParseMarkerBit(t *testing.T) {
	t.Parallel()

	raw := newBuilder(packet.Layout2019).bytes()
	raw[5] |= 0x80

	p, _, err := packet.Parse(raw, packet.Layout2019)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !p.Marker {
		t.Error("Marker = false with bit 7 set")
	}
	if p.PayloadType != packet.PayloadTypeH264 {
		t.Errorf("PayloadType = %v, want H.264; the marker bit leaked into it", p.PayloadType)
	}
	if p.Version != 0x81 {
		t.Errorf("Version = %#x, want 0x81", p.Version)
	}
}

// TestAppendRoundTrip pins that Append is the exact inverse of Parse under both
// layouts. The simulator and conformance corpus emit both candidate widths on
// demand, so an encoder that disagreed with the parser would make every
// generated fixture meaningless.
func TestAppendRoundTrip(t *testing.T) {
	t.Parallel()

	for _, l := range packet.CandidateLayouts {
		t.Run(l.String(), func(t *testing.T) {
			t.Parallel()

			for _, dt := range []packet.DataType{
				packet.DataTypeIFrame, packet.DataTypePFrame, packet.DataTypeBFrame,
				packet.DataTypeAudio, packet.DataTypePassThrough,
			} {
				src := packet.Packet{
					Version:            0x81,
					Marker:             true,
					PayloadType:        packet.PayloadTypeH265,
					Sequence:           0xBEEF,
					TerminalID:         "123456789012",
					LogicalChannel:     3,
					DataType:           dt,
					Fragment:           packet.FragmentMiddle,
					Body:               []byte("payload"),
					Timestamp:          uint64(refTime.UnixMilli()),
					LastIFrameInterval: 40,
					LastFrameInterval:  20,
				}
				if !dt.HasTimestamp() {
					src.Timestamp = 0
				}
				if !dt.HasFrameIntervals() {
					src.LastIFrameInterval, src.LastFrameInterval = 0, 0
				}

				// A non-empty prefix proves Append really appends.
				encoded, err := src.Append([]byte{0xFF}, l)
				if err != nil {
					t.Fatalf("%v: Append: %v", dt, err)
				}
				got, n, perr := packet.Parse(encoded[1:], l)
				if perr != nil {
					t.Fatalf("%v: Parse: %v", dt, perr)
				}
				if n != len(encoded)-1 {
					t.Errorf("%v: consumed %d of %d", dt, n, len(encoded)-1)
				}

				want := src
				// BCD is left-padded to the layout width, so the identifier
				// comes back with leading zeroes.
				want.TerminalID = leftPad(src.TerminalID, l.TerminalIDWidth*2)
				got.Body = append([]byte(nil), got.Body...)
				if got.TerminalID != want.TerminalID {
					t.Errorf("%v: TerminalID = %q, want %q", dt, got.TerminalID, want.TerminalID)
				}
				if !bytes.Equal(got.Body, want.Body) {
					t.Errorf("%v: Body = %q, want %q", dt, got.Body, want.Body)
				}
				// Bodies are compared above; blank them so the remaining
				// scalar fields can be compared in one shot.
				got.TerminalID, got.Body, want.Body = want.TerminalID, nil, nil
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%v: round trip = %+v, want %+v", dt, got, want)
				}
			}
		})
	}
}

// leftPad zero-pads s to n characters, matching how a short identifier is
// written into a fixed-width BCD field.
func leftPad(s string, n int) string {
	for len(s) < n {
		s = "0" + s
	}
	return s
}

// TestAppendRejections pins what the encoder refuses. Each one would produce
// bytes no conforming device or parser could interpret, and silently coercing
// them is how a corpus fixture becomes quietly wrong.
func TestAppendRejections(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		pkt     packet.Packet
		layout  packet.Layout
		wantErr error
	}{
		{
			name:    "invalid_layout",
			pkt:     packet.Packet{TerminalID: "1"},
			layout:  packet.Layout{},
			wantErr: packet.ErrInvalidLayout,
		},
		{
			name:    "unknown_data_type",
			pkt:     packet.Packet{TerminalID: "1", DataType: packet.DataType(7)},
			layout:  packet.Layout2019,
			wantErr: packet.ErrUnknownDataType,
		},
		{
			// Append is the inverse of Parse, so it has to refuse what Parse
			// refuses; emitting a nibble the parser rejects would let the
			// simulator produce a corpus no decoder can read.
			name:    "undefined_fragment",
			pkt:     packet.Packet{TerminalID: "1", Fragment: packet.Fragment(9)},
			layout:  packet.Layout2019,
			wantErr: packet.ErrUnknownFragment,
		},
		{
			name:    "body_over_the_cap",
			pkt:     packet.Packet{TerminalID: "1", Body: make([]byte, packet.MaxBodyLen+1)},
			layout:  packet.Layout2019,
			wantErr: packet.ErrBodyTooLarge,
		},
		{
			// A 15-digit IMEI does not fit BCD[6]'s twelve digits. This is the
			// exact reason the requirement documents mandate JT/T 808-2019.
			name:    "imei_too_wide_for_the_2013_field",
			pkt:     packet.Packet{TerminalID: "861234567890123"},
			layout:  packet.Layout2013,
			wantErr: packet.ErrInvalidTerminalID,
		},
		{
			name:    "non_decimal_terminal_id",
			pkt:     packet.Packet{TerminalID: "86123456789012x"},
			layout:  packet.Layout2019,
			wantErr: packet.ErrInvalidTerminalID,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out, err := tt.pkt.Append(nil, tt.layout)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if out != nil {
				t.Errorf("Append returned %d bytes alongside an error", len(out))
			}
		})
	}
}

// TestAppendBodyAtTheMediaCap documents a spec inconsistency rather than
// asserting a preference: Append validates the body against MaxBodyLen (950),
// which is the JT/T 1078 media cap, and Parse applies the same cap, so the two
// agree. A body of exactly the cap must survive the round trip.
func TestAppendBodyAtTheMediaCap(t *testing.T) {
	t.Parallel()

	p := packet.Packet{
		TerminalID: "1",
		DataType:   packet.DataTypePassThrough,
		Body:       bytes.Repeat([]byte{0x5A}, packet.MaxBodyLen),
	}
	encoded, err := p.Append(nil, packet.Layout2019)
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	got, n, err := packet.Parse(encoded, packet.Layout2019)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if n != len(encoded) {
		t.Errorf("consumed %d of %d", n, len(encoded))
	}
	if len(got.Body) != packet.MaxBodyLen {
		t.Errorf("Body length = %d, want %d", len(got.Body), packet.MaxBodyLen)
	}
}
