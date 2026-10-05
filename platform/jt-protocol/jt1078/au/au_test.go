package au_test

import (
	"bytes"
	"math"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt1078/au"
)

// annexB joins NAL payloads with four-byte start codes.
func annexB(nalus ...[]byte) []byte {
	var out []byte
	for _, n := range nalus {
		out = append(out, 0x00, 0x00, 0x00, 0x01)
		out = append(out, n...)
	}
	return out
}

// H.264 NAL payloads. The first byte carries the type in its low five bits.
//
// None of these end in 0x00, deliberately. A trailing zero byte is
// indistinguishable from the trailing_zero_8bits padding the byte-stream format
// allows between NAL units, so the splitter strips it — correctly, and by
// design. A fixture ending in 0x00 would be testing that ambiguity rather than
// the behaviour under test.
var (
	h264SPS    = []byte{0x67, 0x42, 0x00, 0x1E}
	h264PPS    = []byte{0x68, 0xCE, 0x3C, 0x80}
	h264IDR    = []byte{0x65, 0x88, 0x84, 0x21}
	h264Slice  = []byte{0x41, 0x9A, 0x00, 0x11}
	h264AUD    = []byte{0x09, 0x10}
	h264Filler = []byte{0x0C, 0xFF, 0xFF}
)

// H.265 NAL payloads. The type sits in bits 1 to 6 of the first byte.
var (
	h265VPS  = []byte{0x40, 0x01, 0x0C, 0x01}
	h265SPS  = []byte{0x42, 0x01, 0x01, 0x01}
	h265PPS  = []byte{0x44, 0x01, 0xC1, 0x72}
	h265IDR  = []byte{0x26, 0x01, 0xAF, 0x1E} // type 19, within IRAP range
	h265Tail = []byte{0x02, 0x01, 0xD0, 0x1E} // type 1, a non-key slice
)

func TestSplitAnnexB(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   []byte
		want [][]byte
	}{
		{
			name: "four_byte_start_codes",
			in:   annexB(h264SPS, h264PPS, h264IDR),
			want: [][]byte{h264SPS, h264PPS, h264IDR},
		},
		{
			name: "three_byte_start_codes",
			in:   []byte{0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x00, 0x01, 0x68, 0xCE},
			want: [][]byte{{0x67, 0x42}, {0x68, 0xCE}},
		},
		{
			name: "mixed_start_code_lengths",
			in:   []byte{0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x00, 0x01, 0x68, 0xCE},
			want: [][]byte{{0x67, 0x42}, {0x68, 0xCE}},
		},
		{
			name: "leading_garbage_discarded",
			in:   append([]byte{0xAA, 0xBB, 0xCC}, annexB(h264IDR)...),
			want: [][]byte{h264IDR},
		},
		{
			name: "trailing_zero_padding_stripped",
			in:   append(annexB([]byte{0x65, 0x88}), 0x00, 0x00),
			want: [][]byte{{0x65, 0x88}},
		},
		{
			name: "emulation_prevention_bytes_preserved",
			in:   annexB([]byte{0x65, 0x00, 0x00, 0x03, 0x01}),
			want: [][]byte{{0x65, 0x00, 0x00, 0x03, 0x01}},
		},
		{name: "empty", in: nil, want: nil},
		{name: "no_start_code", in: []byte{0x01, 0x02, 0x03}, want: nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := au.SplitAnnexB(tt.in)
			if len(got) != len(tt.want) {
				t.Fatalf("split into %d NALs, want %d: %v", len(got), len(tt.want), got)
			}
			for i := range got {
				if !bytes.Equal(got[i], tt.want[i]) {
					t.Errorf("NAL %d = % X, want % X", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestNALType(t *testing.T) {
	t.Parallel()

	if got := au.NALType(au.CodecH264, h264IDR); got != 5 {
		t.Errorf("H.264 IDR type = %d, want 5", got)
	}
	if got := au.NALType(au.CodecH264, h264SPS); got != 7 {
		t.Errorf("H.264 SPS type = %d, want 7", got)
	}
	if got := au.NALType(au.CodecH265, h265VPS); got != 32 {
		t.Errorf("H.265 VPS type = %d, want 32", got)
	}
	if got := au.NALType(au.CodecH265, h265IDR); got != 19 {
		t.Errorf("H.265 IDR type = %d, want 19", got)
	}
	if got := au.NALType(au.CodecH264, nil); got != 0 {
		t.Errorf("empty NAL type = %d, want 0", got)
	}
}

// TestFrameH264KeyFrame covers the ordinary case: parameter sets arrive with a
// key frame, are absorbed rather than forwarded, and are reported once.
func TestFrameH264KeyFrame(t *testing.T) {
	t.Parallel()

	f := au.NewFramer(au.CodecH264)
	u := f.Frame(annexB(h264AUD, h264SPS, h264PPS, h264IDR), 1000)

	if u == nil {
		t.Fatal("a key frame produced no access unit")
	}
	if !u.Key {
		t.Error("Key = false, want true for an IDR")
	}
	if u.PTS != time.Second || u.DTS != time.Second {
		t.Errorf("PTS/DTS = %v/%v, want 1s/1s", u.PTS, u.DTS)
	}
	// The delimiter and the parameter sets must not reach the muxer.
	if len(u.NALUs) != 1 || !bytes.Equal(u.NALUs[0], h264IDR) {
		t.Errorf("NALUs = %v, want just the IDR", u.NALUs)
	}
	if u.Params == nil {
		t.Fatal("Params = nil; a first-seen parameter set must be reported")
	}
	if !bytes.Equal(u.Params.SPS, h264SPS) || !bytes.Equal(u.Params.PPS, h264PPS) {
		t.Errorf("Params = %+v", u.Params)
	}
	if !u.Params.Complete(au.CodecH264) {
		t.Error("H.264 params with SPS and PPS reported incomplete")
	}
}

// TestFrameParamsOnlyReportedOnChange pins the muxer contract: rewriting the
// container header on every frame is wasteful, but missing a real change means
// everything after it decodes to garbage.
func TestFrameParamsOnlyReportedOnChange(t *testing.T) {
	t.Parallel()

	f := au.NewFramer(au.CodecH264)

	first := f.Frame(annexB(h264SPS, h264PPS, h264IDR), 0)
	if first == nil || first.Params == nil {
		t.Fatal("first key frame did not report parameter sets")
	}

	same := f.Frame(annexB(h264SPS, h264PPS, h264IDR), 40)
	if same == nil {
		t.Fatal("second key frame produced no unit")
	}
	if same.Params != nil {
		t.Error("unchanged parameter sets were reported again")
	}

	// A resolution change rewrites the SPS.
	newSPS := []byte{0x67, 0x42, 0x00, 0x28}
	changed := f.Frame(annexB(newSPS, h264PPS, h264IDR), 80)
	if changed == nil || changed.Params == nil {
		t.Fatal("a changed SPS was not reported")
	}
	if !bytes.Equal(changed.Params.SPS, newSPS) {
		t.Errorf("reported SPS = % X, want % X", changed.Params.SPS, newSPS)
	}
}

func TestFrameNonKeyAndDiscardables(t *testing.T) {
	t.Parallel()

	f := au.NewFramer(au.CodecH264)
	u := f.Frame(annexB(h264AUD, h264Slice, h264Filler), 2000)

	if u == nil {
		t.Fatal("a coded slice produced no access unit")
	}
	if u.Key {
		t.Error("Key = true for a non-IDR slice")
	}
	if len(u.NALUs) != 1 || !bytes.Equal(u.NALUs[0], h264Slice) {
		t.Errorf("NALUs = %v, want just the slice (AUD and filler dropped)", u.NALUs)
	}
}

// TestFrameParamsOnlyPayloadYieldsNoUnit covers the case where a device sends
// parameter sets between frames. There is no picture to emit, but the sets must
// still be absorbed so the next frame reports them.
//
// This is the shape almost every device uses: SPS and PPS standalone, then the
// IDR they describe. The framer used to compare the sets only after the
// no-picture return, so a standalone parameter-set payload updated the framer's
// state and told nobody — including across a mid-stream resolution change,
// where the muxer then keeps writing a decoder configuration that no longer
// matches the pictures behind it and every frame after the change decodes to
// garbage. The test asserted the buggy behaviour and passed.
func TestFrameParamsOnlyPayloadYieldsNoUnit(t *testing.T) {
	t.Parallel()

	f := au.NewFramer(au.CodecH264)
	if u := f.Frame(annexB(h264SPS, h264PPS), 0); u != nil {
		t.Fatalf("a parameter-set-only payload produced a unit: %+v", u)
	}
	if p := f.Params(); !p.Complete(au.CodecH264) {
		t.Error("parameter sets were not absorbed")
	}

	u := f.Frame(annexB(h264IDR), 40)
	if u == nil {
		t.Fatal("the following key frame produced no unit")
	}
	if u.Params == nil {
		t.Fatal("the sets arrived out of band and were never reported; the muxer would write no decoder config")
	}
	if !bytes.Equal(u.Params.SPS, h264SPS) || !bytes.Equal(u.Params.PPS, h264PPS) {
		t.Errorf("reported params = SPS % X / PPS % X, want SPS % X / PPS % X",
			u.Params.SPS, u.Params.PPS, h264SPS, h264PPS)
	}

	// Reported once, not on every frame afterwards: a muxer rewrites its
	// header whenever Params is non-nil, and doing that per frame would bloat
	// the container and force a decoder reset on each one.
	next := f.Frame(annexB(h264Slice), 80)
	if next == nil {
		t.Fatal("the following slice produced no unit")
	}
	if next.Params != nil {
		t.Error("parameter sets were reported again on a frame that did not change them")
	}
}

// TestFrameParamsChangeBetweenFramesIsReported is the mid-stream resolution
// change the package documentation warns about, arriving the way devices
// actually send it: new parameter sets standalone, then the IDR.
func TestFrameParamsChangeBetweenFramesIsReported(t *testing.T) {
	t.Parallel()

	f := au.NewFramer(au.CodecH264)
	if u := f.Frame(annexB(h264SPS, h264PPS, h264IDR), 0); u == nil || u.Params == nil {
		t.Fatalf("the first key frame did not report its parameter sets: %+v", u)
	}

	// A resolution command lands and the device re-sends its sets alone.
	newSPS := append(append([]byte(nil), h264SPS...), 0x99)
	if u := f.Frame(annexB(newSPS), 40); u != nil {
		t.Fatalf("a parameter-set-only payload produced a unit: %+v", u)
	}

	u := f.Frame(annexB(h264IDR), 80)
	if u == nil {
		t.Fatal("the key frame after the change produced no unit")
	}
	if u.Params == nil {
		t.Fatal("a mid-stream parameter-set change went unreported")
	}
	if !bytes.Equal(u.Params.SPS, newSPS) {
		t.Errorf("reported SPS = % X, want the changed set % X", u.Params.SPS, newSPS)
	}
}

// TestFramePTSNeverGoesNegative pins the guard on an unvalidated wire
// timestamp.
//
// The value is eight bytes straight off the device, and a time.Duration counts
// nanoseconds in an int64, so 9223372036855 ms multiplied out to a PTS BEFORE
// the epoch. Muxers accept a negative PTS, write it into the container, and the
// player then refuses the file or seeks nowhere — a broken device clock, which
// this module explicitly anticipates, silently corrupting a recording.
func TestFramePTSNeverGoesNegative(t *testing.T) {
	t.Parallel()

	for _, ms := range []uint64{9223372036855, 1 << 62, ^uint64(0)} {
		f := au.NewFramer(au.CodecH264)
		u := f.Frame(annexB(h264IDR), ms)
		if u == nil {
			t.Fatalf("timestamp %d produced no unit", ms)
		}
		if u.PTS < 0 || u.DTS < 0 {
			t.Errorf("timestamp %d gave PTS %v / DTS %v; a presentation time before the epoch corrupts the container",
				ms, u.PTS, u.DTS)
		}
	}

	// The largest timestamp that still converts exactly must not be clamped:
	// saturation is for the impossible values, not for the merely large.
	const maxExact = uint64(math.MaxInt64) / uint64(time.Millisecond)
	f := au.NewFramer(au.CodecH264)
	u := f.Frame(annexB(h264IDR), maxExact)
	if u == nil {
		t.Fatal("the boundary timestamp produced no unit")
	}
	if want := time.Duration(maxExact) * time.Millisecond; u.PTS != want {
		t.Errorf("PTS at the boundary = %v, want %v", u.PTS, want)
	}
}

func TestFrameEmptyAndGarbage(t *testing.T) {
	t.Parallel()

	f := au.NewFramer(au.CodecH264)
	for _, in := range [][]byte{nil, {}, {0xAA, 0xBB}, annexB(h264AUD)} {
		if u := f.Frame(in, 0); u != nil {
			t.Errorf("payload % X produced a unit, want nil", in)
		}
	}
}

func TestFrameH265(t *testing.T) {
	t.Parallel()

	f := au.NewFramer(au.CodecH265)
	u := f.Frame(annexB(h265VPS, h265SPS, h265PPS, h265IDR), 3000)

	if u == nil {
		t.Fatal("H.265 key frame produced no unit")
	}
	if !u.Key {
		t.Error("Key = false for an IRAP frame")
	}
	if u.Params == nil || !u.Params.Complete(au.CodecH265) {
		t.Fatalf("H.265 params incomplete: %+v", u.Params)
	}
	if !bytes.Equal(u.Params.VPS, h265VPS) {
		t.Errorf("VPS = % X, want % X", u.Params.VPS, h265VPS)
	}

	// H.265 needs a VPS as well, so H.264-style completeness is not enough.
	partial := &au.ParamSets{SPS: h265SPS, PPS: h265PPS}
	if partial.Complete(au.CodecH265) {
		t.Error("H.265 params without a VPS reported complete")
	}

	tail := f.Frame(annexB(h265Tail), 3040)
	if tail == nil || tail.Key {
		t.Errorf("H.265 trailing slice = %+v, want a non-key unit", tail)
	}
}

func TestAppendLengthPrefixed(t *testing.T) {
	t.Parallel()

	got := au.AppendLengthPrefixed(nil, [][]byte{{0xAA, 0xBB}, {0xCC}})
	want := []byte{
		0x00, 0x00, 0x00, 0x02, 0xAA, 0xBB,
		0x00, 0x00, 0x00, 0x01, 0xCC,
	}
	if !bytes.Equal(got, want) {
		t.Errorf("got % X, want % X", got, want)
	}
}

// TestSawBFrame checks the assumption rather than trusting it. JT/T 1078
// carries no DTS, so DTS = PTS is only sound while no B-frames appear.
func TestSawBFrame(t *testing.T) {
	t.Parallel()

	f := au.NewFramer(au.CodecH264)
	f.Frame(annexB(h264SPS, h264PPS, h264IDR), 0)
	if f.SawBFrame() {
		t.Error("SawBFrame = true after only an IDR")
	}
	f.Frame(annexB(h264Slice), 40)
	if f.SawBFrame() {
		t.Error("SawBFrame = true after a P-slice")
	}

	// first_mb_in_slice = 0 (bit 1), slice_type = 1 (bits 010) -> B-slice.
	bSlice := []byte{0x41, 0b1010_0000, 0x00}
	f.Frame(annexB(bSlice), 80)
	if !f.SawBFrame() {
		t.Error("SawBFrame = false after a B-slice; the DTS assumption is unverified")
	}
}

// FuzzSplitAnnexB asserts the invariant the media pipeline depends on:
// arbitrary bytes never panic, and no NAL ever escapes its input buffer.
func FuzzSplitAnnexB(f *testing.F) {
	f.Add(annexB(h264SPS, h264PPS, h264IDR))
	f.Add([]byte{0x00, 0x00, 0x01})
	f.Add([]byte{0x00, 0x00, 0x00, 0x01})
	f.Add([]byte{})
	f.Add(make([]byte, 32))

	f.Fuzz(func(t *testing.T, b []byte) {
		total := 0
		for _, n := range au.SplitAnnexB(b) {
			if len(n) == 0 {
				t.Fatal("split produced an empty NAL")
			}
			total += len(n)
		}
		if total > len(b) {
			t.Fatalf("split produced %d bytes from a %d-byte input", total, len(b))
		}
	})
}

// FuzzFrame asserts that framing arbitrary payloads never panics under either
// codec and never emits a unit with no NAL units.
func FuzzFrame(f *testing.F) {
	f.Add(annexB(h264SPS, h264PPS, h264IDR), uint64(1000))
	f.Add(annexB(h265VPS, h265SPS, h265PPS, h265IDR), uint64(2000))
	f.Add([]byte{}, uint64(0))

	f.Fuzz(func(t *testing.T, b []byte, ts uint64) {
		for _, codec := range []au.Codec{au.CodecH264, au.CodecH265} {
			fr := au.NewFramer(codec)
			if u := fr.Frame(b, ts); u != nil && len(u.NALUs) == 0 {
				t.Fatalf("codec %v emitted a unit with no NAL units", codec)
			}
		}
	})
}
