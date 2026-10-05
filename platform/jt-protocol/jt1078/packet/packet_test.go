package packet_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt1078/packet"
)

// refTime is the reference instant probing measures timestamps against. Fixed
// rather than taken from the clock, so the tests are deterministic.
var refTime = time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC)

// builder assembles a JT/T 1078 media packet for a given layout.
type builder struct {
	layout     packet.Layout
	terminalID string // decimal digits, zero-padded to the layout width
	seq        uint16
	channel    uint8
	dataType   packet.DataType
	fragment   packet.Fragment
	payload    packet.PayloadType
	timestamp  uint64
	body       []byte
}

func (b builder) bytes() []byte {
	out := make([]byte, 0, 64+len(b.body))
	out = append(out, packet.Magic[:]...)
	out = append(out, 0x81, byte(b.payload), byte(b.seq>>8), byte(b.seq))

	// BCD fields are right-aligned and zero-padded, so an identifier wider
	// than the field keeps its rightmost digits. That is exactly why a
	// 15-digit IMEI cannot survive the 12-digit 2013 field, and why the
	// requirement documents mandate the 2019 edition.
	digits := b.layout.TerminalIDWidth * 2
	s := b.terminalID
	for len(s) < digits {
		s = "0" + s
	}
	if len(s) > digits {
		s = s[len(s)-digits:]
	}
	for i := 0; i < digits; i += 2 {
		out = append(out, (s[i]-'0')<<4|(s[i+1]-'0'))
	}

	out = append(out, b.channel, byte(b.dataType)<<4|byte(b.fragment))

	if b.dataType.HasTimestamp() {
		var ts [8]byte
		for i := range 8 {
			ts[7-i] = byte(b.timestamp >> (8 * i))
		}
		out = append(out, ts[:]...)
	}
	if b.dataType.HasFrameIntervals() {
		out = append(out, 0x00, 0x28, 0x00, 0x14) // 40 ms, 20 ms
	}

	out = append(out, byte(len(b.body)>>8), byte(len(b.body)))
	return append(out, b.body...)
}

func newBuilder(l packet.Layout) builder {
	return builder{
		layout:     l,
		terminalID: "861234567890123",
		seq:        1,
		channel:    1,
		dataType:   packet.DataTypeIFrame,
		fragment:   packet.FragmentAtomic,
		payload:    packet.PayloadTypeH264,
		timestamp:  uint64(refTime.UnixMilli()),
		body:       []byte("frame-data"),
	}
}

func TestParseBothLayouts(t *testing.T) {
	t.Parallel()

	for _, l := range packet.CandidateLayouts {
		t.Run(l.String(), func(t *testing.T) {
			t.Parallel()
			b := newBuilder(l)
			raw := b.bytes()

			p, n, err := packet.Parse(raw, l)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if n != len(raw) {
				t.Errorf("consumed %d of %d bytes", n, len(raw))
			}
			if p.LogicalChannel != 1 {
				t.Errorf("LogicalChannel = %d, want 1", p.LogicalChannel)
			}
			if p.DataType != packet.DataTypeIFrame {
				t.Errorf("DataType = %v, want i-frame", p.DataType)
			}
			if p.PayloadType != packet.PayloadTypeH264 {
				t.Errorf("PayloadType = %v, want h264", p.PayloadType)
			}
			if !bytes.Equal(p.Body, []byte("frame-data")) {
				t.Errorf("Body = %q", p.Body)
			}
			// A 15-digit IMEI occupies the 20-digit field with five leading
			// zeros; under the 12-digit field it cannot appear at all.
			if l.TerminalIDWidth == packet.TerminalIDWidth2019 {
				if want := "00000861234567890123"; p.TerminalID != want {
					t.Errorf("TerminalID = %q, want %q", p.TerminalID, want)
				}
			}
		})
	}
}

// TestConditionalFields pins the layout rules that make the header
// variable-length: pass-through carries no timestamp, and only video carries
// frame intervals. Getting these wrong shifts every later field.
func TestConditionalFields(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		dataType      packet.DataType
		wantTimestamp bool
		wantIntervals bool
	}{
		{name: "i_frame", dataType: packet.DataTypeIFrame, wantTimestamp: true, wantIntervals: true},
		{name: "p_frame", dataType: packet.DataTypePFrame, wantTimestamp: true, wantIntervals: true},
		{name: "b_frame", dataType: packet.DataTypeBFrame, wantTimestamp: true, wantIntervals: true},
		{name: "audio", dataType: packet.DataTypeAudio, wantTimestamp: true, wantIntervals: false},
		{name: "pass_through", dataType: packet.DataTypePassThrough, wantTimestamp: false, wantIntervals: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.dataType.HasTimestamp(); got != tt.wantTimestamp {
				t.Errorf("HasTimestamp = %v, want %v", got, tt.wantTimestamp)
			}
			if got := tt.dataType.HasFrameIntervals(); got != tt.wantIntervals {
				t.Errorf("HasFrameIntervals = %v, want %v", got, tt.wantIntervals)
			}

			b := newBuilder(packet.Layout2019)
			b.dataType = tt.dataType
			if tt.dataType == packet.DataTypeAudio {
				b.payload = packet.PayloadTypeG711A
			}
			raw := b.bytes()

			p, n, err := packet.Parse(raw, packet.Layout2019)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if n != len(raw) {
				t.Errorf("consumed %d of %d", n, len(raw))
			}
			if tt.wantTimestamp && p.Timestamp == 0 {
				t.Error("timestamp expected but not decoded")
			}
			if !tt.wantTimestamp && p.Timestamp != 0 {
				t.Errorf("timestamp %d decoded for a type that carries none", p.Timestamp)
			}
			if !tt.wantIntervals && (p.LastIFrameInterval != 0 || p.LastFrameInterval != 0) {
				t.Errorf("intervals decoded for a type that carries none: %d/%d",
					p.LastIFrameInterval, p.LastFrameInterval)
			}
		})
	}
}

func TestParseAllFragments(t *testing.T) {
	t.Parallel()

	for _, f := range []packet.Fragment{
		packet.FragmentAtomic, packet.FragmentFirst,
		packet.FragmentLast, packet.FragmentMiddle,
	} {
		b := newBuilder(packet.Layout2019)
		b.fragment = f
		p, _, err := packet.Parse(b.bytes(), packet.Layout2019)
		if err != nil {
			t.Fatalf("fragment %v: %v", f, err)
		}
		if p.Fragment != f {
			t.Errorf("Fragment = %v, want %v", p.Fragment, f)
		}
	}
}

func TestParseErrors(t *testing.T) {
	t.Parallel()

	t.Run("bad_magic", func(t *testing.T) {
		t.Parallel()
		raw := newBuilder(packet.Layout2019).bytes()
		raw[0] = 0xFF
		if _, _, err := packet.Parse(raw, packet.Layout2019); !errors.Is(err, packet.ErrBadMagic) {
			t.Errorf("err = %v, want ErrBadMagic", err)
		}
	})

	t.Run("body_at_limit_accepted", func(t *testing.T) {
		t.Parallel()
		b := newBuilder(packet.Layout2019)
		b.body = make([]byte, packet.MaxBodyLen)
		if _, _, err := packet.Parse(b.bytes(), packet.Layout2019); err != nil {
			t.Errorf("body of exactly %d bytes rejected: %v", packet.MaxBodyLen, err)
		}
	})

	t.Run("body_over_limit_rejected", func(t *testing.T) {
		t.Parallel()
		b := newBuilder(packet.Layout2019)
		b.body = make([]byte, packet.MaxBodyLen+1)
		if _, _, err := packet.Parse(b.bytes(), packet.Layout2019); !errors.Is(err, packet.ErrBodyTooLarge) {
			t.Errorf("err = %v, want ErrBodyTooLarge", err)
		}
	})

	t.Run("truncation_at_every_offset", func(t *testing.T) {
		t.Parallel()
		full := newBuilder(packet.Layout2019).bytes()
		for cut := range len(full) {
			if _, _, err := packet.Parse(full[:cut], packet.Layout2019); err == nil {
				t.Fatalf("Parse(len=%d) succeeded, want error", cut)
			}
		}
	})

	t.Run("invalid_layout_rejected", func(t *testing.T) {
		t.Parallel()
		raw := newBuilder(packet.Layout2019).bytes()
		if _, _, err := packet.Parse(raw, packet.Layout{}); err == nil {
			t.Error("zero Layout accepted; it must be rejected so an unresolved probe fails loudly")
		}
	})
}

// stream concatenates n packets under one layout, which is what Probe scores.
func stream(l packet.Layout, n int) []byte {
	out := make([]byte, 0, n*(len(newBuilder(l).bytes())+1))
	for i := range n {
		b := newBuilder(l)
		b.seq = uint16(i)
		b.channel = uint8(1 + i%2)
		if i%3 == 0 {
			b.dataType = packet.DataTypePFrame
		}
		out = append(out, b.bytes()...)
	}
	return out
}

// TestProbeResolvesLayout is the most important test in this package. The
// terminal-identifier width is genuinely ambiguous between JT/T 1078-2016 and
// JT/T 808-2019, and guessing wrong desynchronises the parser on the first
// packet. Probe must decide it from evidence.
func TestProbeResolvesLayout(t *testing.T) {
	t.Parallel()

	for _, want := range packet.CandidateLayouts {
		t.Run(want.String(), func(t *testing.T) {
			t.Parallel()
			got, conf := packet.Probe(stream(want, 8), refTime)
			if conf != packet.ConfidenceHigh {
				t.Fatalf("confidence = %v, want high", conf)
			}
			if got.TerminalIDWidth != want.TerminalIDWidth {
				t.Errorf("layout = %v, want %v", got, want)
			}

			resolved, err := packet.ResolveLayout(stream(want, 8), refTime)
			if err != nil {
				t.Fatalf("ResolveLayout: %v", err)
			}
			if resolved.TerminalIDWidth != want.TerminalIDWidth {
				t.Errorf("ResolveLayout = %v, want %v", resolved, want)
			}
		})
	}
}

// TestProbeRefusesToGuess is the other half of the contract: with no usable
// evidence Probe must report ambiguity rather than pick. A silent default is
// exactly the failure this package exists to prevent.
func TestProbeRefusesToGuess(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		sample []byte
	}{
		{name: "empty", sample: nil},
		{name: "not_a_stream", sample: bytes.Repeat([]byte{0xAB}, 128)},
		{name: "magic_only", sample: packet.Magic[:]},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			l, conf := packet.Probe(tt.sample, refTime)
			if conf == packet.ConfidenceHigh {
				t.Fatalf("confidence high on %s: %v", tt.name, l)
			}
			if conf == packet.ConfidenceAmbiguous && l.Valid() {
				t.Errorf("ambiguous probe returned a usable layout %v; it must return the zero Layout so a caller that ignores confidence fails loudly", l)
			}
			if _, err := packet.ResolveLayout(tt.sample, refTime); !errors.Is(err, packet.ErrAmbiguousLayout) {
				t.Errorf("ResolveLayout err = %v, want ErrAmbiguousLayout", err)
			}
		})
	}
}

// FuzzParsePacket asserts the invariants the media ingest path depends on:
// arbitrary bytes never panic, and a successful parse never claims more bytes
// than it was given. A panic here is a media-gateway outage for every device
// on the node.
func FuzzParsePacket(f *testing.F) {
	f.Add(newBuilder(packet.Layout2019).bytes())
	f.Add(newBuilder(packet.Layout2013).bytes())
	f.Add(packet.Magic[:])
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xFF}, 64))

	f.Fuzz(func(t *testing.T, b []byte) {
		for _, l := range packet.CandidateLayouts {
			p, n, err := packet.Parse(b, l)
			if err != nil {
				continue
			}
			if n > len(b) || n < 0 {
				t.Fatalf("layout %v consumed %d of %d bytes", l, n, len(b))
			}
			if len(p.Body) > packet.MaxBodyLen {
				t.Fatalf("body of %d bytes exceeds the %d limit", len(p.Body), packet.MaxBodyLen)
			}
		}
	})
}

// FuzzProbe asserts that probing arbitrary bytes never panics and never
// reports high confidence in an invalid layout.
func FuzzProbe(f *testing.F) {
	f.Add(stream(packet.Layout2019, 4))
	f.Add(stream(packet.Layout2013, 4))
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0x30, 0x31, 0x63, 0x64}, 8))

	f.Fuzz(func(t *testing.T, b []byte) {
		l, conf := packet.Probe(b, refTime)
		if conf == packet.ConfidenceHigh && !l.Valid() {
			t.Fatalf("high confidence in invalid layout %v", l)
		}
		if conf == packet.ConfidenceAmbiguous && l.Valid() {
			t.Fatalf("ambiguous probe returned usable layout %v", l)
		}
	})
}
