package refdec_test

import (
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/refdec"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// FuzzRefdecNoPanic asserts the two properties an oracle must hold whatever it
// is fed.
//
// First, arbitrary bytes must never panic. A decoder that panics cannot be used
// as a differential oracle, because the harness would die on the first
// interesting input instead of reporting a disagreement. Every read in this
// package is bounds-checked and every body fault becomes a finding rather than
// an index out of range, and this target is what keeps that true.
//
// Second, a successful decode must never claim to have consumed more than it
// was given. A caller decodes a stream by reslicing at Consumed, so a Consumed
// larger than the input would either panic in the caller or silently skip
// bytes; a Consumed of zero would loop forever.
//
// The corpus seeds every hand-written fixture from the tests plus a handful of
// degenerate inputs, so that mutation starts from structurally valid frames
// rather than from noise.
func FuzzRefdecNoPanic(f *testing.F) {
	seeds := [][]byte{
		nil,
		{},
		{0x7E},
		{0x7E, 0x7E},
		{0x7E, 0x7D},
		{0x7E, 0x7D, 0x7E},
		{0x7E, 0x00, 0x01, 0x00, 0x00, 0x7E},
		{0x00, 0x01, 0x02, 0x03},
		frame2013GeneralResponse,
		frame2019Authentication,
		frameSubpackage,
		frameEscaped,
		frameLocationTLVs,
		frameLocationPlain,
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	// A frame followed by the beginning of another, which is the shape a real
	// stream arrives in.
	f.Add(append(append([]byte{}, frameLocationTLVs...), frame2013GeneralResponse[:6]...))

	dialects := []profile.Dialect{
		profile.DialectAuto,
		profile.Dialect2013,
		profile.Dialect2019,
		profile.Dialect("nonsense"),
	}
	beijingZone := time.FixedZone("UTC+8", 8*60*60)

	f.Fuzz(func(t *testing.T, in []byte) {
		for _, dialect := range dialects {
			for _, loc := range []*time.Location{nil, time.UTC, beijingZone} {
				frame, err := refdec.OracleDecodeFrame(in, refdec.OracleOptions{
					Location: loc,
					Dialect:  dialect,
				})
				switch {
				case err != nil:
					if frame != nil {
						t.Fatalf("a failed decode must return a nil frame, got %+v", frame)
					}
					continue
				case frame == nil:
					t.Fatal("a successful decode must return a non-nil frame")
				}

				if frame.Consumed > len(in) {
					t.Fatalf("consumed %d of only %d input bytes", frame.Consumed, len(in))
				}
				if frame.Consumed <= 0 {
					t.Fatalf("a successful decode must consume at least one byte, got %d", frame.Consumed)
				}
				if len(frame.Raw) != frame.Consumed {
					t.Fatalf("Raw holds %d bytes but Consumed is %d", len(frame.Raw), frame.Consumed)
				}
				if frame.Checksum != frame.ComputedChecksum {
					t.Fatalf("a successful decode must have a matching checksum, got %02X and %02X",
						frame.Checksum, frame.ComputedChecksum)
				}
				if frame.Header.Len+len(frame.Body)+len(frame.Trailing)+1 != len(frame.Payload) {
					t.Fatalf("header %d, body %d, trailing %d and checksum do not span the %d byte payload",
						frame.Header.Len, len(frame.Body), len(frame.Trailing), len(frame.Payload))
				}
				if len(frame.Body) != frame.Header.BodyLen {
					t.Fatalf("body is %d bytes but the header declares %d",
						len(frame.Body), frame.Header.BodyLen)
				}

				// Normalising must be total too: it is on the differential
				// harness's hot path and must not become the thing that panics.
				rows := refdec.OracleNormalise(frame)
				for _, row := range rows {
					if row.Len < 0 {
						t.Fatalf("negative field length in %s", row)
					}
					_ = row.String()
				}
				if diffs := refdec.OracleDiff(rows, rows); len(diffs) != 0 {
					t.Fatalf("a projection must equal itself, got %v", diffs)
				}
			}
		}
	})
}
