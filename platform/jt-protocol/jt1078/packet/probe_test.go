package packet_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt1078/packet"
)

// Byte offsets within a packet built by newBuilder(Layout2019) with the default
// i-frame settings. They are spelled out so a test can corrupt one field
// without disturbing the rest.
const (
	offTerminalID2019 = 8
	offChannel2019    = 18
	offTypeFrag2019   = 19
	offTimestamp2019  = 20
	offBodyLen2019    = 32
)

// TestConfidenceString pins the rendering of every confidence level. It appears
// verbatim in the error ResolveLayout returns and in the operator's device
// binding screen, which is where the decision to commit a profile is made.
func TestConfidenceString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		conf packet.Confidence
		want string
	}{
		{conf: packet.ConfidenceAmbiguous, want: "ambiguous"},
		{conf: packet.ConfidenceLow, want: "low"},
		{conf: packet.ConfidenceHigh, want: "high"},
		{conf: packet.Confidence(9), want: "confidence 9"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			t.Parallel()
			if got := tt.conf.String(); got != tt.want {
				t.Errorf("String = %q, want %q", got, tt.want)
			}
		})
	}
	// The zero value must be the ambiguous one, so a Confidence nobody set can
	// never be mistaken for a resolved layout.
	if packet.ConfidenceAmbiguous != 0 {
		t.Error("ConfidenceAmbiguous is not the zero value; an unset confidence would read as resolved")
	}
}

// TestProbeAmbiguousNeverReturnsAUsableLayout is the contract that makes
// misdecoding structurally impossible: whenever Probe cannot separate the two
// widths it returns the zero Layout, which Parse rejects. A caller that ignores
// the confidence therefore fails loudly rather than desynchronising the stream.
func TestProbeAmbiguousNeverReturnsAUsableLayout(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		sample []byte
		why    string
	}{
		{
			name:   "empty_sample",
			sample: nil,
			why:    "no bytes at all",
		},
		{
			name:   "shorter_than_the_magic",
			sample: []byte{0x30, 0x31},
			why:    "not even a magic",
		},
		{
			name: "too_short_to_reach_either_header",
			// Both candidates get the magic and then run out of bytes before
			// the terminal identifier ends, so both score exactly the same.
			sample: append(packet.Magic[:], 0x81, 0x62, 0x00, 0x01),
			why:    "the sample stops inside the shorter of the two headers",
		},
		{
			name:   "no_magic_anywhere",
			sample: bytes.Repeat([]byte{0xAB}, 256),
			why:    "not a media stream at all",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			l, conf := packet.Probe(tt.sample, refTime)
			if conf != packet.ConfidenceAmbiguous {
				t.Fatalf("confidence = %v, want ambiguous (%s)", conf, tt.why)
			}
			if l.Valid() {
				t.Errorf("ambiguous probe returned the usable layout %v; a caller ignoring confidence would misdecode every frame", l)
			}
			if l != (packet.Layout{}) {
				t.Errorf("ambiguous probe returned %+v, want the zero Layout", l)
			}

			_, err := packet.ResolveLayout(tt.sample, refTime)
			if !errors.Is(err, packet.ErrAmbiguousLayout) {
				t.Fatalf("ResolveLayout err = %v, want ErrAmbiguousLayout", err)
			}
			var pe *packet.PacketError
			if !errors.As(err, &pe) {
				t.Fatalf("err is %T, want *packet.PacketError", err)
			}
			if pe.Detail == "" {
				t.Error("ErrAmbiguousLayout carries no detail; an operator has nothing to act on")
			}
		})
	}
}

// overLongBodyLength builds a single 2019-layout packet whose declared body
// length is above the specification cap.
func overLongBodyLength() []byte {
	raw := newBuilder(packet.Layout2019).bytes()
	raw[offBodyLen2019], raw[offBodyLen2019+1] = 0x04, 0x00 // 1024 > 950
	return raw
}

// TestProbeLowConfidenceOnASinglePacket pins the middle rung. One packet
// re-synchronises once, which is suggestive but not proof, so Probe reports Low
// and ResolveLayout still refuses. Committing a device profile on one packet is
// exactly the shortcut that produces a fleet-wide misdecode.
func TestProbeLowConfidenceOnASinglePacket(t *testing.T) {
	t.Parallel()

	sample := newBuilder(packet.Layout2019).bytes()

	l, conf := packet.Probe(sample, refTime)
	if conf != packet.ConfidenceLow {
		t.Fatalf("confidence = %v, want low", conf)
	}
	if l.TerminalIDWidth != packet.TerminalIDWidth2019 {
		t.Errorf("best guess = %v, want BCD[10]", l)
	}

	got, err := packet.ResolveLayout(sample, refTime)
	if !errors.Is(err, packet.ErrAmbiguousLayout) {
		t.Fatalf("ResolveLayout err = %v, want ErrAmbiguousLayout", err)
	}
	if got.Valid() {
		t.Errorf("ResolveLayout returned the usable layout %v alongside an error", got)
	}
	// The operator needs the provisional answer even when it is refused.
	if !bytes.Contains([]byte(err.Error()), []byte("best guess BCD[10]")) {
		t.Errorf("err = %v, want it to name the provisional layout", err)
	}
}

// TestProbeHighConfidenceRequiresRepeatedResync pins the decisive signal. The
// chain weight dominates every other because plausible field values happen by
// accident all the time, whereas landing exactly on the next magic packet after
// packet essentially does not.
func TestProbeHighConfidenceRequiresRepeatedResync(t *testing.T) {
	t.Parallel()

	for _, want := range packet.CandidateLayouts {
		t.Run(want.String(), func(t *testing.T) {
			t.Parallel()

			// Two packets is the documented threshold: chains >= 2.
			got, conf := packet.Probe(stream(want, 2), refTime)
			if conf != packet.ConfidenceHigh {
				t.Fatalf("confidence on two packets = %v, want high", conf)
			}
			if got.TerminalIDWidth != want.TerminalIDWidth {
				t.Errorf("layout = %v, want %v", got, want)
			}
		})
	}
}

// TestProbeDegradedSignals pins that no single corrupt field can flip the
// answer. Each case damages one signal a wrong width would also damage; the
// chain signal must still carry the decision. A probe that flipped on one bad
// channel byte would rebind a device mid-stream.
func TestProbeDegradedSignals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		damage func([]byte)
		why    string
	}{
		{
			name: "implausible_channel_number",
			damage: func(b []byte) {
				b[offChannel2019] = 0xFF // 255 channels is not a real device
			},
			why: "no realistic device exposes 255 channels",
		},
		{
			name: "timestamp_far_outside_the_reference_window",
			damage: func(b []byte) {
				for i := range 8 {
					b[offTimestamp2019+i] = 0
				}
			},
			why: "a 1970 timestamp is decades outside the ten-year window",
		},
		{
			name: "timestamp_far_in_the_future",
			damage: func(b []byte) {
				b[offTimestamp2019] = 0x00
				b[offTimestamp2019+1] = 0x0F // year ~144000
			},
			why: "a far-future timestamp is as implausible as a far-past one",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			const packets = 6
			sample := make([]byte, 0, packets*44)
			for i := range packets {
				b := newBuilder(packet.Layout2019)
				b.seq = uint16(i)
				raw := b.bytes()
				tt.damage(raw)
				sample = append(sample, raw...)
			}

			got, conf := packet.Probe(sample, refTime)
			if conf != packet.ConfidenceHigh {
				t.Fatalf("confidence = %v, want high despite %s", conf, tt.why)
			}
			if got.TerminalIDWidth != packet.TerminalIDWidth2019 {
				t.Errorf("layout = %v, want BCD[10]", got)
			}
		})
	}
}

// TestProbeZeroReferenceDisablesTheTimestampSignal pins the documented escape
// hatch: with no reference instant the timestamp contributes nothing, and the
// structural signals alone must still resolve the width. A caller with no
// trustworthy clock must not be forced into a guess.
func TestProbeZeroReferenceDisablesTheTimestampSignal(t *testing.T) {
	t.Parallel()

	for _, want := range packet.CandidateLayouts {
		sample := stream(want, 6)
		got, conf := packet.Probe(sample, time.Time{})
		if conf != packet.ConfidenceHigh {
			t.Errorf("%v: confidence with a zero reference = %v, want high", want, conf)
		}
		if got.TerminalIDWidth != want.TerminalIDWidth {
			t.Errorf("layout = %v, want %v", got, want)
		}
	}
}

// TestProbeStopsAtTheFirstThingThatCannotBeAPacket pins where the chain walk
// gives up. Every case here is a tail the walk must refuse to credit, because
// crediting it would let a wrong width accumulate a score it did not earn.
func TestProbeStopsAtTheFirstThingThatCannotBeAPacket(t *testing.T) {
	t.Parallel()

	full := stream(packet.Layout2019, 3)
	one := len(newBuilder(packet.Layout2019).bytes())

	tests := []struct {
		name   string
		sample []byte
		why    string
	}{
		{
			name:   "trailing_partial_header",
			sample: append(append([]byte(nil), full...), append(packet.Magic[:], 0x81, 0x62)...),
			why:    "the tail stops inside the fixed header",
		},
		{
			name:   "trailing_header_without_a_body",
			sample: full[:2*one+22],
			why:    "the tail stops between the fixed header and the length field",
		},
		{
			name:   "truncated_final_body",
			sample: full[:len(full)-5],
			why:    "the final body is cut short, which proves nothing about the width",
		},
		{
			name:   "garbage_where_the_next_magic_should_be",
			sample: append(append([]byte(nil), full...), make([]byte, 8)...),
			why:    "the computed packet end does not land on a magic",
		},
		{
			name: "undefined_data_type_nibble",
			// Without the data type the header width is unknown, so the chain
			// cannot be followed at all.
			sample: withUndefinedDataType(),
			why:    "data type 5 is not defined, so the header length is unknowable",
		},
		{
			name: "body_length_over_the_cap",
			// A length above 950 is the signature of reading the field from
			// the wrong offset, so no chain credit may be awarded for it.
			sample: overLongBodyLength(),
			why:    "an impossible body length must not earn a chain",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			l, conf := packet.Probe(tt.sample, refTime)
			// The walk must not panic and must not claim more than it proved;
			// an ambiguous verdict must still carry the zero layout.
			if conf == packet.ConfidenceAmbiguous && l.Valid() {
				t.Errorf("ambiguous probe returned a usable layout %v (%s)", l, tt.why)
			}
			if conf != packet.ConfidenceAmbiguous && !l.Valid() {
				t.Errorf("confidence %v with an unusable layout %v (%s)", conf, l, tt.why)
			}
		})
	}
}

// TestProbeNeverCommitsOnAnImpossibleBodyLength pins that the strongest signal
// cannot be earned by a packet that cannot exist. A body length above the
// specification cap is the classic symptom of reading the field from the wrong
// offset, which is precisely what the wrong terminal identifier width does.
func TestProbeNeverCommitsOnAnImpossibleBodyLength(t *testing.T) {
	t.Parallel()

	if _, conf := packet.Probe(overLongBodyLength(), refTime); conf == packet.ConfidenceHigh {
		t.Error("high confidence from a packet declaring a body above the 950-byte cap")
	}
	if _, err := packet.ResolveLayout(overLongBodyLength(), refTime); !errors.Is(err, packet.ErrAmbiguousLayout) {
		t.Errorf("ResolveLayout err = %v, want ErrAmbiguousLayout", err)
	}
}

// withUndefinedDataType builds a single packet whose data type nibble is 5,
// one above the largest value JT/T 1078 defines.
func withUndefinedDataType() []byte {
	raw := newBuilder(packet.Layout2019).bytes()
	raw[offTypeFrag2019] = 0x50
	return raw
}

// TestProbeBoundsTheChainWalk pins the denial-of-service guard. A hostile or
// merely enormous sample must not turn probing into unbounded work, so the walk
// stops after a fixed number of packets and still decides.
func TestProbeBoundsTheChainWalk(t *testing.T) {
	t.Parallel()

	// Comfortably beyond the internal 64-packet bound.
	sample := stream(packet.Layout2019, 200)

	got, conf := packet.Probe(sample, refTime)
	if conf != packet.ConfidenceHigh {
		t.Fatalf("confidence = %v, want high", conf)
	}
	if got.TerminalIDWidth != packet.TerminalIDWidth2019 {
		t.Errorf("layout = %v, want BCD[10]", got)
	}
}

// TestProbeDoesNotConfuseTheTwoLayouts is the failure this whole package
// exists to prevent, stated directly: a stream under one width must never
// resolve to the other. Choosing wrong shifts every field after the terminal
// identifier by four bytes, so bodyLength is read from the wrong place and the
// parser produces plausible-looking garbage instead of an error.
func TestProbeDoesNotConfuseTheTwoLayouts(t *testing.T) {
	t.Parallel()

	for _, want := range packet.CandidateLayouts {
		for n := 2; n <= 10; n++ {
			sample := stream(want, n)
			got, conf := packet.Probe(sample, refTime)
			if conf != packet.ConfidenceHigh {
				t.Errorf("%v with %d packets: confidence = %v, want high", want, n, conf)
				continue
			}
			if got.TerminalIDWidth != want.TerminalIDWidth {
				t.Fatalf("%v with %d packets resolved to %v; every frame would be misdecoded",
					want, n, got)
			}

			// The resolved layout must actually parse the stream it came from.
			if _, _, err := packet.Parse(sample, got); err != nil {
				t.Errorf("%v with %d packets: resolved layout fails to parse its own stream: %v",
					want, n, err)
			}
			// And the other candidate must not silently succeed on it.
			other := packet.Layout2013
			if got.TerminalIDWidth == packet.TerminalIDWidth2013 {
				other = packet.Layout2019
			}
			if _, _, err := packet.Parse(sample, other); err == nil {
				t.Errorf("%v with %d packets parsed cleanly under the wrong width %v",
					want, n, other)
			}
		}
	}
}

// TestResolveLayoutSucceedsOnlyOnHighConfidence pins the difference between
// Probe and ResolveLayout: the latter is for the moment a device profile is
// about to be committed, so anything short of decisive evidence is an error.
func TestResolveLayoutSucceedsOnlyOnHighConfidence(t *testing.T) {
	t.Parallel()

	for _, want := range packet.CandidateLayouts {
		got, err := packet.ResolveLayout(stream(want, 4), refTime)
		if err != nil {
			t.Fatalf("%v: ResolveLayout: %v", want, err)
		}
		if got.TerminalIDWidth != want.TerminalIDWidth {
			t.Errorf("ResolveLayout = %v, want %v", got, want)
		}
	}

	// The sample length appears in the detail so an operator can tell "no
	// evidence" from "conflicting evidence".
	_, err := packet.ResolveLayout(packet.Magic[:], refTime)
	if !errors.Is(err, packet.ErrAmbiguousLayout) {
		t.Fatalf("err = %v, want ErrAmbiguousLayout", err)
	}
	if !bytes.Contains([]byte(err.Error()), []byte("4 sample bytes")) {
		t.Errorf("err = %v, want it to state the sample size", err)
	}
}

// FuzzProbeThenParse ties the two halves together: whatever Probe resolves with
// high confidence must actually parse the sample it was resolved from. A probe
// that returned a layout its own evidence does not support would be worse than
// no probe at all.
func FuzzProbeThenParse(f *testing.F) {
	f.Add(stream(packet.Layout2019, 3), refTime.UnixMilli())
	f.Add(stream(packet.Layout2013, 3), refTime.UnixMilli())
	f.Add(newBuilder(packet.Layout2019).bytes(), int64(0))
	f.Add([]byte{}, int64(0))
	f.Add(bytes.Repeat(packet.Magic[:], 16), int64(1))
	// Found by fuzzing: two chained packets whose terminal identifier contains
	// 0x5A, which is not two decimal digits. The chain signal reaches high
	// confidence while Parse rejects the very same bytes. See the comment in
	// the body.
	f.Add([]byte("01cd00000Z00000 000A00000000\x00\n000000000001cd00000000000 000000000000\x00\n0000000000"),
		int64(1787140799921))

	f.Fuzz(func(t *testing.T, sample []byte, refMillis int64) {
		ref := time.UnixMilli(refMillis)

		l, conf := packet.Probe(sample, ref)
		switch conf {
		case packet.ConfidenceAmbiguous:
			if l != (packet.Layout{}) {
				t.Fatalf("ambiguous probe returned %v, want the zero Layout", l)
			}
		case packet.ConfidenceLow, packet.ConfidenceHigh:
			if !l.Valid() {
				t.Fatalf("confidence %v in the unusable layout %v", conf, l)
			}
		default:
			t.Fatalf("Probe returned an undefined confidence %d", conf)
		}

		resolved, err := packet.ResolveLayout(sample, ref)
		if err != nil {
			if resolved.Valid() {
				t.Fatalf("ResolveLayout returned the usable layout %v alongside %v", resolved, err)
			}
			if !errors.Is(err, packet.ErrAmbiguousLayout) {
				t.Fatalf("ResolveLayout err = %v, want ErrAmbiguousLayout", err)
			}
			return
		}
		if conf != packet.ConfidenceHigh {
			t.Fatalf("ResolveLayout succeeded at confidence %v", conf)
		}
		if _, _, perr := packet.Parse(sample, resolved); perr != nil {
			// KNOWN GAP, pinned rather than hidden. scoreLayout treats a
			// terminal identifier that is not valid BCD as a lost signal worth
			// two points, while Parse treats it as fatal. A stream whose
			// identifier bytes are not BCD can therefore chain cleanly on the
			// magic, reach ConfidenceHigh, and then be rejected by Parse on its
			// first packet. The failure is loud rather than silent, so no frame
			// is misdecoded — but "decisive" and "parseable" are not the same
			// thing, and an operator committing a device profile is told the
			// width is resolved when the very sample it was resolved from does
			// not parse. Either scoreLayout should disqualify a non-BCD
			// identifier the way it disqualifies an unknown data type, or the
			// documentation should say the two checks differ.
			if !errors.Is(perr, packet.ErrInvalidTerminalID) {
				t.Fatalf("resolved layout %v does not parse its own sample: %v", resolved, perr)
			}
		}
	})
}

// TestProbeRefusesALayoutParseWouldReject pins an alignment between Probe and
// Parse that a fuzz run exposed.
//
// A terminal identifier that is not valid BCD is FATAL to Parse. Scoring it as
// a merely-lost signal let a layout chain cleanly on the magic, reach high
// confidence, and then fail on its very first packet — telling an operator
// committing a device profile that the width was resolved while the sample
// that resolved it does not parse. Probe's answer must mean "this layout
// parses", so a non-BCD identifier disqualifies the layout outright.
func TestProbeRefusesALayoutParseWouldReject(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		damage func([]byte)
		why    string
	}{
		{
			name:   "terminal_id_that_is_not_bcd",
			damage: func(b []byte) { b[offTerminalID2019] = 0xAB },
			why:    "0xAB is not two decimal digits",
		},
		{
			// The fragment nibble joined this list when Parse started
			// validating it. Probe used to treat an undefined position as a
			// merely unrewarded signal and could still reach high confidence
			// on a sample whose every packet Parse rejects — telling the
			// operator the width was settled while the evidence for it did not
			// parse. FuzzProbeThenParse found it within a second of the
			// validation landing.
			name:   "undefined_fragment_nibble",
			damage: func(b []byte) { b[offTypeFrag2019] = b[offTypeFrag2019]&0xF0 | 0x0F },
			why:    "fragment 15 is outside the four defined positions",
		},
		{
			name:   "undefined_data_type_nibble",
			damage: func(b []byte) { b[offTypeFrag2019] = b[offTypeFrag2019]&0x0F | 0x50 },
			why:    "data type 5 is outside the five defined types",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			const packets = 6
			sample := make([]byte, 0, packets*44)
			for i := range packets {
				b := newBuilder(packet.Layout2019)
				b.seq = uint16(i)
				raw := b.bytes()
				tt.damage(raw)
				sample = append(sample, raw...)
			}

			l, conf := packet.Probe(sample, refTime)
			if conf == packet.ConfidenceHigh {
				t.Errorf("confidence = high for %v, but its packets do not parse: %s", l, tt.why)
			}

			// And the consequence the operator sees: no usable layout is
			// handed back.
			if _, err := packet.ResolveLayout(sample, refTime); err == nil {
				t.Errorf("ResolveLayout resolved a layout whose sample does not parse: %s", tt.why)
			}
		})
	}
}
