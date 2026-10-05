package archive

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"math"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

// testEpoch is a fixed instant so that encoded segments are byte-identical
// between runs, which is what lets a test assert on offsets at all.
var testEpoch = time.Date(2026, time.August, 19, 10, 30, 0, 0, time.UTC)

// buildSegment assembles a sealed segment from frames, the way the archiver
// does, and returns it with the reference for each frame.
func buildSegment(t *testing.T, frames []Frame) ([]byte, []canonical.RawRef) {
	t.Helper()

	seg := appendSegmentHeader(nil, testEpoch)
	refs := make([]canonical.RawRef, 0, len(frames))
	for i, f := range frames {
		at := f.At
		if at.IsZero() {
			at = testEpoch.Add(time.Duration(i) * time.Second)
		}
		refs = append(refs, canonical.RawRef{
			CaptureID: "seg",
			Offset:    int64(len(seg)) + recordHeaderLen,
			Length:    int32(len(f.Bytes)),
		})
		seg = appendRecord(seg, f, at)
	}
	sealSegment(seg, len(frames))
	return seg, refs
}

// TestSegmentRoundTrip is the requirement that makes the archive an archive: a
// segment must be readable back into the exact frames that went into it, from
// the bytes alone.
func TestSegmentRoundTrip(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		frames []Frame
	}{
		{
			name:   "single inbound frame",
			frames: []Frame{{DeviceID: "013800138000", Bytes: []byte{0x7e, 0x02, 0x00, 0x7e}, Sequence: 1}},
		},
		{
			name: "mixed directions",
			frames: []Frame{
				{DeviceID: "861234567890123", Bytes: bytes.Repeat([]byte{0xaa}, 64), Sequence: 7, Direction: DirectionIn},
				{DeviceID: "861234567890123", Bytes: bytes.Repeat([]byte{0x55}, 9), Sequence: 8, Direction: DirectionOut},
			},
		},
		{
			name: "unidentified device",
			frames: []Frame{
				{Bytes: []byte{0x7e, 0x01, 0x02, 0x00, 0x7e}, Sequence: 0xffff},
			},
		},
		{
			name: "many frames",
			frames: func() []Frame {
				out := make([]Frame, 0, 32)
				for i := range 32 {
					out = append(out, Frame{
						DeviceID: "861234567890123",
						Bytes:    bytes.Repeat([]byte{byte(i)}, i+1),
						Sequence: uint16(i),
					})
				}
				return out
			}(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			raw, refs := buildSegment(t, tc.frames)

			seg, err := ParseSegment(raw)
			if err != nil {
				t.Fatalf("ParseSegment: %v", err)
			}
			if !seg.CreatedAt.Equal(testEpoch) {
				t.Errorf("CreatedAt = %v, want %v", seg.CreatedAt, testEpoch)
			}
			if seg.Version != segmentFormatVersion {
				t.Errorf("Version = %d, want %d", seg.Version, segmentFormatVersion)
			}
			if len(seg.Records) != len(tc.frames) {
				t.Fatalf("parsed %d records, want %d", len(seg.Records), len(tc.frames))
			}

			for i, rec := range seg.Records {
				want := tc.frames[i]
				if !bytes.Equal(rec.Payload, want.Bytes) {
					t.Errorf("record %d payload = % x, want % x", i, rec.Payload, want.Bytes)
				}
				if rec.DeviceID != want.DeviceID {
					t.Errorf("record %d device = %q, want %q", i, rec.DeviceID, want.DeviceID)
				}
				if rec.Sequence != want.Sequence {
					t.Errorf("record %d sequence = %d, want %d", i, rec.Sequence, want.Sequence)
				}
				if rec.Direction != want.Direction {
					t.Errorf("record %d direction = %v, want %v", i, rec.Direction, want.Direction)
				}
				if got := rec.Ref("seg"); got != refs[i] {
					t.Errorf("record %d Ref = %+v, want %+v", i, got, refs[i])
				}
			}
		})
	}
}

// TestParseSegmentRejectsDamage covers every way a segment can be wrong.
//
// These matter more than they look: a segment that parses as a shorter capture
// after a truncated write is indistinguishable from a device that stopped
// talking, and that is the shape of an archive that quietly lies.
func TestParseSegmentRejectsDamage(t *testing.T) {
	t.Parallel()

	good, _ := buildSegment(t, []Frame{
		{DeviceID: "861234567890123", Bytes: []byte{1, 2, 3, 4}, Sequence: 1},
		{DeviceID: "861234567890123", Bytes: []byte{5, 6, 7, 8}, Sequence: 2},
	})

	for _, tc := range []struct {
		name   string
		damage func([]byte) []byte
		want   error
	}{
		{
			name:   "empty",
			damage: func([]byte) []byte { return nil },
			want:   ErrBadSegment,
		},
		{
			name:   "shorter than the header",
			damage: func(b []byte) []byte { return b[:segmentHeaderLen-1] },
			want:   ErrBadSegment,
		},
		{
			name: "bad segment magic",
			damage: func(b []byte) []byte {
				out := clone(b)
				out[0] ^= 0xff
				return out
			},
			want: ErrBadSegment,
		},
		{
			name: "segment header crc",
			damage: func(b []byte) []byte {
				out := clone(b)
				out[31] ^= 0xff
				return out
			},
			want: ErrCorrupt,
		},
		{
			name: "unknown format version",
			damage: func(b []byte) []byte {
				out := clone(b)
				binary.BigEndian.PutUint16(out[8:10], segmentFormatVersion+1)
				binary.BigEndian.PutUint32(out[28:32], crc32.Checksum(out[0:28], crcTable))
				return out
			},
			want: ErrBadSegment,
		},
		{
			name: "record count disagrees",
			damage: func(b []byte) []byte {
				out := clone(b)
				sealSegment(out, 99)
				return out
			},
			want: ErrBadSegment,
		},
		{
			name:   "truncated record header",
			damage: func(b []byte) []byte { return clone(b)[:segmentHeaderLen+recordHeaderLen-1] },
			want:   ErrBadRecord,
		},
		{
			name: "bad record magic",
			damage: func(b []byte) []byte {
				out := clone(b)
				out[segmentHeaderLen] ^= 0xff
				return out
			},
			want: ErrBadRecord,
		},
		{
			name: "record header crc",
			damage: func(b []byte) []byte {
				out := clone(b)
				out[segmentHeaderLen+40] ^= 0xff // the serial number, covered by the header crc
				return out
			},
			want: ErrCorrupt,
		},
		{
			name: "unknown record version",
			damage: func(b []byte) []byte {
				out := clone(b)
				out[segmentHeaderLen+5] = recordFormatVersion + 1
				binary.BigEndian.PutUint32(out[segmentHeaderLen+44:segmentHeaderLen+48],
					crc32.Checksum(out[segmentHeaderLen:segmentHeaderLen+44], crcTable))
				return out
			},
			want: ErrBadRecord,
		},
		{
			name: "payload longer than the segment",
			damage: func(b []byte) []byte {
				out := clone(b)
				binary.BigEndian.PutUint32(out[segmentHeaderLen+16:segmentHeaderLen+20], 1<<20)
				binary.BigEndian.PutUint32(out[segmentHeaderLen+44:segmentHeaderLen+48],
					crc32.Checksum(out[segmentHeaderLen:segmentHeaderLen+44], crcTable))
				return out
			},
			want: ErrBadRecord,
		},
		{
			name: "payload crc",
			damage: func(b []byte) []byte {
				out := clone(b)
				out[segmentHeaderLen+recordHeaderLen] ^= 0xff
				return out
			},
			want: ErrCorrupt,
		},
		{
			name:   "truncated payload",
			damage: func(b []byte) []byte { return clone(b)[:len(b)-2] },
			want:   ErrBadRecord,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := ParseSegment(tc.damage(good))
			if !errors.Is(err, tc.want) {
				t.Fatalf("ParseSegment error = %v, want one wrapping %v", err, tc.want)
			}
		})
	}
}

// TestParseSegmentBoundsRecordSlice checks that a corrupt record count cannot
// make the parser allocate on the strength of an untrusted four-byte field.
func TestParseSegmentBoundsRecordSlice(t *testing.T) {
	t.Parallel()

	raw, _ := buildSegment(t, []Frame{{Bytes: []byte{1}}})
	sealSegment(raw, 1<<30)

	if _, err := ParseSegment(raw); !errors.Is(err, ErrBadSegment) {
		t.Fatalf("ParseSegment error = %v, want one wrapping %v", err, ErrBadSegment)
	}
}

// TestReadFrameRejectsBadReferences covers the references a caller can present
// that address nothing, including one that lands on the wrong record.
func TestReadFrameRejectsBadReferences(t *testing.T) {
	t.Parallel()

	frames := []Frame{
		{DeviceID: "861234567890123", Bytes: bytes.Repeat([]byte{0x11}, 16), Sequence: 1},
		{DeviceID: "861234567890123", Bytes: bytes.Repeat([]byte{0x22}, 16), Sequence: 2},
	}
	raw, refs := buildSegment(t, frames)
	src := &memSink{objects: map[string][]byte{"seg": raw}}

	for _, tc := range []struct {
		name string
		ref  canonical.RawRef
		want error
	}{
		{"zero reference", canonical.RawRef{}, ErrBadRef},
		{"no length", canonical.RawRef{CaptureID: "seg", Offset: refs[0].Offset}, ErrBadRef},
		{"negative length", canonical.RawRef{CaptureID: "seg", Offset: refs[0].Offset, Length: -1}, ErrBadRef},
		{"offset inside the segment header", canonical.RawRef{CaptureID: "seg", Offset: 8, Length: 4}, ErrBadRef},
		{"length shorter than the record", canonical.RawRef{CaptureID: "seg", Offset: refs[0].Offset, Length: 8}, ErrBadRecord},
		{"length longer than the record", canonical.RawRef{CaptureID: "seg", Offset: refs[0].Offset, Length: 24}, ErrBadRef},
		{"offset onto a payload rather than a record", canonical.RawRef{CaptureID: "seg", Offset: refs[0].Offset + 4, Length: 16}, ErrBadRecord},
		{"unknown segment", canonical.RawRef{CaptureID: "nope", Offset: refs[0].Offset, Length: 16}, ErrNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := ReadFrame(t.Context(), src, tc.ref)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ReadFrame error = %v, want one wrapping %v", err, tc.want)
			}
		})
	}
}

// TestReadFrameAndSegment checks the two read paths against the same segment.
func TestReadFrameAndSegment(t *testing.T) {
	t.Parallel()

	frames := []Frame{
		{DeviceID: "861234567890123", Bytes: []byte{0x7e, 0x01, 0x00, 0x7e}, Sequence: 3},
		{DeviceID: "861234567890123", Bytes: bytes.Repeat([]byte{0x5a}, 100), Sequence: 4, Direction: DirectionOut},
	}
	raw, refs := buildSegment(t, frames)
	src := &memSink{objects: map[string][]byte{"seg": raw}}
	ctx := t.Context()

	for i, ref := range refs {
		got, err := ReadFrame(ctx, src, ref)
		if err != nil {
			t.Fatalf("ReadFrame(%+v): %v", ref, err)
		}
		if !bytes.Equal(got, frames[i].Bytes) {
			t.Errorf("frame %d = % x, want % x", i, got, frames[i].Bytes)
		}
	}

	seg, err := ReadSegment(ctx, src, "seg")
	if err != nil {
		t.Fatalf("ReadSegment: %v", err)
	}
	if len(seg.Records) != len(frames) {
		t.Fatalf("ReadSegment returned %d records, want %d", len(seg.Records), len(frames))
	}

	if _, err := ReadSegment(ctx, src, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ReadSegment on a missing key = %v, want one wrapping %v", err, ErrNotFound)
	}
}

func TestDirectionString(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in   Direction
		want string
	}{
		{DirectionIn, "in"},
		{DirectionOut, "out"},
		{Direction(9), "Direction(9)"},
	} {
		if got := tc.in.String(); got != tc.want {
			t.Errorf("Direction(%d).String() = %q, want %q", uint8(tc.in), got, tc.want)
		}
	}
}

// TestOverlongDeviceIDIsTruncatedNotDropped documents the deliberate choice: a
// device identifier that does not fit the fixed field costs its own fidelity,
// never the frame's, because the frame is the evidence explaining why it did
// not fit.
func TestOverlongDeviceIDIsTruncatedNotDropped(t *testing.T) {
	t.Parallel()

	long := canonical.DeviceID("012345678901234567890123456789")
	raw, _ := buildSegment(t, []Frame{{DeviceID: long, Bytes: []byte{9, 9, 9}}})

	seg, err := ParseSegment(raw)
	if err != nil {
		t.Fatalf("ParseSegment: %v", err)
	}
	if got, want := seg.Records[0].DeviceID, long[:deviceIDLen]; got != want {
		t.Errorf("device id = %q, want %q", got, want)
	}
	if !bytes.Equal(seg.Records[0].Payload, []byte{9, 9, 9}) {
		t.Errorf("payload = % x, want 09 09 09", seg.Records[0].Payload)
	}
}

// TestSegmentTimestampsSurviveACorruptFile covers a timestamp read back from a
// segment that is not what this build wrote.
//
// A segment is a file: it can be truncated, corrupted, or written by another
// build. An unchecked uint64→int64 conversion turns any value above the signed
// range into a time before 1970, which sorts first, formats plausibly, and
// quietly misplaces an archived frame in whatever an operator is reading. The
// zero time reads as absent, which is the honest rendering of a value that
// cannot be a timestamp.
func TestSegmentTimestampsSurviveACorruptFile(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		ns   uint64
		want bool // want the zero time
	}{
		{"a real timestamp", uint64(time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC).UnixNano()), false},
		{"one past the signed range", uint64(math.MaxInt64) + 1, true},
		{"all ones", ^uint64(0), true},
		{"zero", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := nanosFromWire(tc.ns)
			if got.IsZero() != tc.want {
				t.Errorf("nanosFromWire(%d) = %s, zero=%v, want zero=%v", tc.ns, got, got.IsZero(), tc.want)
			}
			// The zero time is year 1 by definition, and that is the point:
			// it reads as absent. What must never happen is a value that is
			// neither zero nor a real date — a plausible-looking timestamp in
			// the wrong century.
			if !got.IsZero() && got.Year() < 1970 {
				t.Errorf("nanosFromWire(%d) = %s, a non-zero time before the epoch", tc.ns, got)
			}
		})
	}
}
