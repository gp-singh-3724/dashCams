package packet

import (
	"math"
	"testing"
	"time"
)

// probeRef is the reference instant the timestamp signal is measured against.
var probeRef = time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC) //nolint:gochecknoglobals // read-only test fixture

// TestPlausibleTimeRejectsArbitraryReads is an internal test on purpose.
//
// plausibleTime is unexported and its only caller folds two points into a
// weighted total, so a black-box test cannot separate "the signal was awarded"
// from "some other signal was". The signal itself is what broke, and it is what
// has to be pinned: weightTimestamp exists precisely to REJECT the arbitrary
// eight-byte values a wrong terminal-identifier width lands on, and half of all
// arbitrary reads have the high bit set.
//
// The old implementation went through time.Time.Sub, which saturates at
// minDuration for a wildly out-of-range instant; negating minDuration overflows
// straight back to minDuration, so the value stayed negative and the "within
// ten years" test passed trivially. Over that whole half of the domain the
// function returned the opposite of its own meaning, and the wrong width was
// rewarded for looking wrong.
func TestPlausibleTimeRejectsArbitraryReads(t *testing.T) {
	t.Parallel()

	refMS := uint64(probeRef.UnixMilli())

	tests := []struct {
		name string
		ms   uint64
		want bool
	}{
		{name: "the reference instant itself", ms: refMS, want: true},
		{name: "one year earlier", ms: refMS - 365*24*3600*1000, want: true},
		{name: "one year later", ms: refMS + 365*24*3600*1000, want: true},
		{name: "just inside the window", ms: refMS + uint64(probeWindowMS) - 1000, want: true},
		{name: "just outside the window", ms: refMS + uint64(probeWindowMS) + 1000},
		{name: "the epoch, fifty-six years out", ms: 0},

		// Every case below has the high bit of the eight-byte field set, which
		// is what a wrong header width produces half the time it lands on
		// arbitrary bytes. All of them used to be reported as plausible.
		{name: "high bit set", ms: 1 << 63},
		{name: "all ones", ms: ^uint64(0)},
		{name: "0x8000000000000000 plus a plausible epoch", ms: 1<<63 | refMS},
		{name: "just above the int64 boundary", ms: uint64(math.MaxInt64) + 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := plausibleTime(tt.ms, probeRef); got != tt.want {
				t.Errorf("plausibleTime(%#x, %v) = %v, want %v", tt.ms, probeRef, got, tt.want)
			}
		})
	}

	if plausibleTime(refMS, time.Time{}) {
		t.Error("a zero reference must disable the signal entirely")
	}
}

// TestScoreLayoutWithholdsTheTimestampSignal walks the score through
// scoreLayout, so the regression is pinned where it is actually consumed: a
// candidate layout whose timestamp field reads as an arbitrary high-bit value
// must earn strictly less than one whose timestamp is real.
//
// That difference is the whole point of the signal. When both candidate widths
// otherwise score alike — which is the ambiguous case Probe exists to detect —
// two misawarded points are the difference between "resolved" and "the operator
// resolves this device by hand", and resolving it wrongly desynchronises the
// media parser on the first packet.
func TestScoreLayoutWithholdsTheTimestampSignal(t *testing.T) {
	t.Parallel()

	build := func(ts uint64) []byte {
		out := make([]byte, 0, 64)
		out = append(out, Magic[:]...)
		// V/P/X/CC, M+PT, sequence, then the BCD[10] terminal identifier
		// 00000861234567890123, the logical channel and the type/fragment byte.
		out = append(out,
			0x81, byte(PayloadTypeH264), 0x00, 0x01,
			0x00, 0x00, 0x08, 0x61, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23,
			0x01, byte(DataTypeIFrame)<<4|byte(FragmentAtomic))
		for i := range 8 {
			out = append(out, byte(ts>>(8*(7-uint(i)))))
		}
		out = append(out, 0x00, 0x28, 0x00, 0x14) // frame intervals
		body := []byte("frame-data")
		out = append(out, byte(len(body)>>8), byte(len(body)))
		return append(out, body...)
	}

	sane := scoreLayout(build(uint64(probeRef.UnixMilli())), Layout2019, probeRef)
	junk := scoreLayout(build(1<<63|0x0123456789), Layout2019, probeRef)

	if sane.total != junk.total+weightTimestamp {
		t.Errorf("plausible timestamp scored %d, arbitrary high-bit timestamp scored %d; "+
			"want exactly %d less for the arbitrary one",
			sane.total, junk.total, weightTimestamp)
	}
}
