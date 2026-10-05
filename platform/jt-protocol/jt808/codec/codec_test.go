package codec_test

import (
	"errors"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
)

func TestReaderIntegers(t *testing.T) {
	t.Parallel()

	body := []byte{0x2A, 0x01, 0x02, 0xDE, 0xAD, 0xBE, 0xEF}
	r := codec.NewReader(body, nil)

	if got := r.U8(); got != 0x2A {
		t.Errorf("U8 = %#x, want 0x2A", got)
	}
	if got := r.U16(); got != 0x0102 {
		t.Errorf("U16 = %#x, want 0x0102", got)
	}
	if got := r.U32(); got != 0xDEADBEEF {
		t.Errorf("U32 = %#x, want 0xDEADBEEF", got)
	}
	if err := r.Err(); err != nil {
		t.Fatalf("Err = %v, want nil", err)
	}
	if got := r.Remaining(); got != 0 {
		t.Errorf("Remaining = %d, want 0", got)
	}
}

// TestReaderStickyError is the core contract: once a read fails, every later
// read is a no-op returning zero, and the reported error is the first failure
// rather than a cascade of consequences.
func TestReaderStickyError(t *testing.T) {
	t.Parallel()

	r := codec.NewReader([]byte{0x01}, nil)
	_ = r.U8()

	if got := r.Field("speed").U16(); got != 0 {
		t.Errorf("U16 past end = %d, want 0", got)
	}
	first := r.Err()
	if first == nil {
		t.Fatal("Err = nil after overrun, want error")
	}
	if !errors.Is(first, codec.ErrShortBuffer) {
		t.Errorf("Err = %v, want ErrShortBuffer", first)
	}

	// Subsequent failures must not replace the first.
	_ = r.U32()
	if !errors.Is(r.Err(), first) {
		t.Error("second failure replaced the first error")
	}

	var de *codec.DecodeError
	if !errors.As(first, &de) {
		t.Fatalf("Err is %T, want *codec.DecodeError", first)
	}
	if de.Field != "speed" {
		t.Errorf("DecodeError.Field = %q, want %q", de.Field, "speed")
	}
	if de.Offset != 1 {
		t.Errorf("DecodeError.Offset = %d, want 1", de.Offset)
	}
	if de.Want != 2 || de.Got != 0 {
		t.Errorf("DecodeError want/got = %d/%d, want 2/0", de.Want, de.Got)
	}
}

func TestReaderBCD(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      []byte
		n       int
		want    string
		wantErr error
	}{
		{name: "imei_padded", in: []byte{0x00, 0x00, 0x00, 0x08, 0x69, 0x12, 0x34, 0x56, 0x78, 0x90}, n: 10, want: "00000008691234567890"},
		{name: "six_byte", in: []byte{0x01, 0x38, 0x00, 0x12, 0x34, 0x56}, n: 6, want: "013800123456"},
		{name: "invalid_high_nibble", in: []byte{0xAB}, n: 1, wantErr: codec.ErrInvalidBCD},
		{name: "invalid_low_nibble", in: []byte{0x1F}, n: 1, wantErr: codec.ErrInvalidBCD},
		{name: "truncated", in: []byte{0x01}, n: 4, wantErr: codec.ErrShortBuffer},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := codec.NewReader(tt.in, nil)
			got := r.BCD(tt.n)

			if tt.wantErr != nil {
				if !errors.Is(r.Err(), tt.wantErr) {
					t.Fatalf("Err = %v, want %v", r.Err(), tt.wantErr)
				}
				return
			}
			if r.Err() != nil {
				t.Fatalf("Err = %v, want nil", r.Err())
			}
			if got != tt.want {
				t.Errorf("BCD = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestBCDTimeTimezone pins the behaviour that the protocol carries no timezone
// and the profile supplies it. A device reporting Beijing time while the
// vehicle is in India is the expected case, not an edge case.
func TestBCDTimeTimezone(t *testing.T) {
	t.Parallel()

	// 2026-08-18 14:30:00 as BCD.
	body := []byte{0x26, 0x08, 0x18, 0x14, 0x30, 0x00}

	beijing := time.FixedZone("UTC+8", 8*3600)
	kolkata := time.FixedZone("UTC+5:30", 5*3600+30*60)

	gotBeijing := codec.NewReader(body, nil).BCDTime(beijing)
	gotKolkata := codec.NewReader(body, nil).BCDTime(kolkata)

	wantBeijing := time.Date(2026, 8, 18, 6, 30, 0, 0, time.UTC)
	if !gotBeijing.Equal(wantBeijing) {
		t.Errorf("BCDTime(Beijing) = %v, want %v", gotBeijing, wantBeijing)
	}

	// The 2.5 hour gap is exactly the skew a wrong profile timezone produces.
	if diff := gotKolkata.Sub(gotBeijing); diff != 150*time.Minute {
		t.Errorf("zone difference = %v, want 2h30m", diff)
	}
}

func TestWriterRoundTrip(t *testing.T) {
	t.Parallel()

	zone := time.FixedZone("UTC+8", 8*3600)
	when := time.Date(2026, 8, 18, 6, 30, 0, 0, time.UTC)
	const imei = "861234567890123"

	w := codec.NewWriter(nil, nil)
	w.Field("alarm").U32(0x0000_0001)
	w.Field("terminal").BCD(imei, 10)
	w.Field("serial").U16(42)
	w.Field("time").BCDTime(when, zone)
	if err := w.Err(); err != nil {
		t.Fatalf("Writer.Err = %v", err)
	}

	r := codec.NewReader(w.Bytes(), nil)
	if got := r.U32(); got != 1 {
		t.Errorf("alarm = %d, want 1", got)
	}
	// A 15-digit IMEI occupies a 20-digit field with five leading zeros.
	if got := r.BCD(10); got != "00000"+imei {
		t.Errorf("terminal = %q, want %q", got, "00000"+imei)
	}
	if got := r.U16(); got != 42 {
		t.Errorf("serial = %d, want 42", got)
	}
	if got := r.BCDTime(zone); !got.Equal(when) {
		t.Errorf("time = %v, want %v", got, when)
	}
	if err := r.Err(); err != nil {
		t.Fatalf("Reader.Err = %v", err)
	}
	if got := r.Remaining(); got != 0 {
		t.Errorf("Remaining = %d, want 0", got)
	}
}

// TestWriterBCDOverflow guards the 2013-versus-2019 trap: a 15-digit IMEI does
// not fit the 6-byte (12-digit) terminal field of JT/T 808-2013.
func TestWriterBCDOverflow(t *testing.T) {
	t.Parallel()

	w := codec.NewWriter(nil, nil)
	w.Field("terminal").BCD("861234567890123", 6)

	if !errors.Is(w.Err(), codec.ErrInvalidLength) {
		t.Fatalf("Err = %v, want ErrInvalidLength", w.Err())
	}
}

func TestReaderTrace(t *testing.T) {
	t.Parallel()

	var trace []codec.TraceField
	r := codec.NewReader([]byte{0xDE, 0xAD, 0x01}, nil).Trace(&trace)
	r.Field("latitude").U16()
	r.Field("flag").U8()

	if err := r.Err(); err != nil {
		t.Fatalf("Err = %v", err)
	}
	if len(trace) != 2 {
		t.Fatalf("trace has %d fields, want 2", len(trace))
	}
	if trace[0].Name != "latitude" || trace[0].Offset != 0 || trace[0].Length != 2 {
		t.Errorf("trace[0] = %+v", trace[0])
	}
	if trace[0].Raw != "dead" {
		t.Errorf("trace[0].Raw = %q, want %q", trace[0].Raw, "dead")
	}
	if trace[1].Name != "flag" || trace[1].Offset != 2 {
		t.Errorf("trace[1] = %+v", trace[1])
	}
}

// FuzzReaderNoPanic asserts the invariant every decoder relies on: arbitrary
// bytes must never panic the reader, only set its sticky error. Devices on a
// shared APN can send anything.
func FuzzReaderNoPanic(f *testing.F) {
	f.Add([]byte{0x7E, 0x02, 0x00})
	f.Add([]byte{})
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})

	f.Fuzz(func(t *testing.T, body []byte) {
		r := codec.NewReader(body, nil)
		_ = r.U8()
		_ = r.U16()
		_ = r.U32()
		_ = r.BCD(6)
		_ = r.BCDTime(time.UTC)
		_ = r.Bytes(3)
		_ = r.Rest()
		// Reading past the end must be an error, never a panic.
		if r.Remaining() != 0 && r.Err() == nil {
			t.Fatalf("remaining=%d with no error", r.Remaining())
		}
	})
}
