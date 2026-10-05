package codec_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
)

// upperCodec is a fake [codec.StringDecoder] and [codec.StringEncoder]. The
// real implementation is GBK and lives in a sibling package; injecting a fake
// here proves the codec actually calls the injected converter rather than
// silently falling back to raw bytes. A decoder that ignored the profile's
// encoding would render every Chinese device name as mojibake.
type upperCodec struct {
	encErr error
}

// DecodeString implements [codec.StringDecoder], marking the text so a test can
// tell an injected conversion from the raw-bytes fallback.
func (u upperCodec) DecodeString(b []byte) string { return "<" + string(b) + ">" }

// EncodeString implements [codec.StringEncoder].
func (u upperCodec) EncodeString(s string) ([]byte, error) {
	if u.encErr != nil {
		return nil, u.encErr
	}
	return []byte(strings.ToUpper(s)), nil
}

// TestReaderEveryReadMethod walks each read method over a body sized exactly to
// it. The trap it pins is field width: every JT/T 808 body is a dense sequence
// with no self-description, so a method that consumed one byte too many or too
// few would shift every later field and still decode "successfully".
func TestReaderEveryReadMethod(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		body     []byte
		read     func(*codec.Reader) any
		want     any
		wantOff  int
		wantRest int
	}{
		{
			name: "u8",
			body: []byte{0x2A, 0xFF},
			read: func(r *codec.Reader) any { return r.U8() },
			want: uint8(0x2A), wantOff: 1, wantRest: 1,
		},
		{
			name: "u16",
			body: []byte{0x01, 0x02, 0xFF},
			read: func(r *codec.Reader) any { return r.U16() },
			want: uint16(0x0102), wantOff: 2, wantRest: 1,
		},
		{
			name: "u32",
			body: []byte{0xDE, 0xAD, 0xBE, 0xEF, 0xFF},
			read: func(r *codec.Reader) any { return r.U32() },
			want: uint32(0xDEADBEEF), wantOff: 4, wantRest: 1,
		},
		{
			name: "u64",
			body: []byte{0x00, 0x00, 0x01, 0x98, 0xE7, 0x8E, 0x2C, 0x00, 0xFF},
			read: func(r *codec.Reader) any { return r.U64() },
			want: uint64(0x000001_98E78E2C00), wantOff: 8, wantRest: 1,
		},
		{
			name: "u64_all_ones",
			body: bytes.Repeat([]byte{0xFF}, 8),
			read: func(r *codec.Reader) any { return r.U64() },
			want: uint64(0xFFFFFFFFFFFFFFFF), wantOff: 8, wantRest: 0,
		},
		{
			name: "bcd",
			body: []byte{0x01, 0x38, 0x00, 0xFF},
			read: func(r *codec.Reader) any { return r.BCD(3) },
			want: "013800", wantOff: 3, wantRest: 1,
		},
		{
			name: "text_fixed",
			body: []byte("hello!"),
			read: func(r *codec.Reader) any { return r.Text(5) },
			want: "hello", wantOff: 5, wantRest: 1,
		},
		{
			// A negative length means "everything left", which is how the
			// trailing free-text fields of 0x8300 and friends are decoded.
			name: "text_negative_reads_rest",
			body: []byte("tail text"),
			read: func(r *codec.Reader) any { return r.Text(-1) },
			want: "tail text", wantOff: 9, wantRest: 0,
		},
		{
			name: "text_negative_on_empty_body",
			body: []byte{},
			read: func(r *codec.Reader) any { return r.Text(-7) },
			want: "", wantOff: 0, wantRest: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := codec.NewReader(tt.body, nil)
			got := tt.read(r)
			if err := r.Err(); err != nil {
				t.Fatalf("Err = %v, want nil", err)
			}
			if got != tt.want {
				t.Errorf("read = %v (%T), want %v (%T)", got, got, tt.want, tt.want)
			}
			if r.Offset() != tt.wantOff {
				t.Errorf("Offset = %d, want %d", r.Offset(), tt.wantOff)
			}
			if r.Remaining() != tt.wantRest {
				t.Errorf("Remaining = %d, want %d", r.Remaining(), tt.wantRest)
			}
		})
	}
}

// TestReaderBytesAliasingAndCopy pins the documented ownership split. Bytes
// aliases the frame buffer for speed; BytesCopy owns its memory. A decoder that
// retained an aliased slice past the frame's lifetime would serve whatever the
// next device's packet happened to overwrite it with.
func TestReaderBytesAliasingAndCopy(t *testing.T) {
	t.Parallel()

	body := []byte{0x01, 0x02, 0x03, 0x04}

	aliased := codec.NewReader(body, nil).Bytes(2)
	owned := codec.NewReader(body, nil).BytesCopy(2)
	if !bytes.Equal(aliased, []byte{0x01, 0x02}) {
		t.Fatalf("Bytes = %x, want 0102", aliased)
	}
	if !bytes.Equal(owned, []byte{0x01, 0x02}) {
		t.Fatalf("BytesCopy = %x, want 0102", owned)
	}

	body[0] = 0xFF
	if aliased[0] != 0xFF {
		t.Error("Bytes did not alias the body; the documented zero-copy contract is broken")
	}
	if owned[0] != 0x01 {
		t.Error("BytesCopy aliased the body; a retained copy would be corrupted by buffer reuse")
	}
}

// TestReaderBytesAndRestOnFailure pins that the nil-returning read methods stay
// nil after the sticky error latches, so a decoder cannot mistake a failed read
// for an empty field.
func TestReaderBytesAndRestOnFailure(t *testing.T) {
	t.Parallel()

	t.Run("bytes_overrun", func(t *testing.T) {
		t.Parallel()
		r := codec.NewReader([]byte{0x01}, nil)
		if got := r.Field("payload").Bytes(4); got != nil {
			t.Errorf("Bytes past end = %x, want nil", got)
		}
		if !errors.Is(r.Err(), codec.ErrShortBuffer) {
			t.Errorf("Err = %v, want ErrShortBuffer", r.Err())
		}
	})

	t.Run("u64_overrun", func(t *testing.T) {
		t.Parallel()
		// Seven bytes is the classic off-by-one on a wide field: it must fail
		// rather than assemble a value from whatever follows in the frame.
		r := codec.NewReader(bytes.Repeat([]byte{0xFF}, 7), nil)
		if got := r.Field("timestamp").U64(); got != 0 {
			t.Errorf("U64 past end = %d, want 0", got)
		}
		if !errors.Is(r.Err(), codec.ErrShortBuffer) {
			t.Errorf("Err = %v, want ErrShortBuffer", r.Err())
		}
	})

	t.Run("bytes_copy_overrun", func(t *testing.T) {
		t.Parallel()
		r := codec.NewReader([]byte{0x01}, nil)
		if got := r.BytesCopy(4); got != nil {
			t.Errorf("BytesCopy past end = %x, want nil", got)
		}
		if r.Err() == nil {
			t.Error("BytesCopy past end left no error")
		}
	})

	t.Run("negative_length_is_a_short_buffer", func(t *testing.T) {
		t.Parallel()
		// A lying length prefix is the classic hostile input: a body claiming a
		// negative or absurd field length must fail, never index out of range.
		r := codec.NewReader([]byte{0x01, 0x02}, nil)
		if got := r.Bytes(-1); got != nil {
			t.Errorf("Bytes(-1) = %x, want nil", got)
		}
		if !errors.Is(r.Err(), codec.ErrShortBuffer) {
			t.Errorf("Err = %v, want ErrShortBuffer", r.Err())
		}
	})

	t.Run("rest_after_failure_is_empty", func(t *testing.T) {
		t.Parallel()
		r := codec.NewReader([]byte{0x01, 0x02, 0x03}, nil)
		r.U32() // fails: only three bytes
		if got := r.Rest(); got != nil {
			t.Errorf("Rest after failure = %x, want nil", got)
		}
		// Remaining must report zero once the reader has failed, so a decoder
		// looping "while there is more" terminates instead of spinning.
		if got := r.Remaining(); got != 0 {
			t.Errorf("Remaining after failure = %d, want 0", got)
		}
	})

	t.Run("text_after_failure_is_empty", func(t *testing.T) {
		t.Parallel()
		r := codec.NewReader([]byte{0x01}, upperCodec{})
		r.U32()
		if got := r.Text(-1); got != "" {
			t.Errorf("Text after failure = %q, want empty", got)
		}
	})
}

// TestReaderRestConsumesEverything pins Rest, which every pass-through and
// vendor-extension body relies on to hand the undecoded tail upwards intact.
func TestReaderRestConsumesEverything(t *testing.T) {
	t.Parallel()

	r := codec.NewReader([]byte{0xAA, 0xBB, 0xCC, 0xDD}, nil)
	r.U16()
	rest := r.Rest()
	if !bytes.Equal(rest, []byte{0xCC, 0xDD}) {
		t.Errorf("Rest = %x, want ccdd", rest)
	}
	if r.Remaining() != 0 {
		t.Errorf("Remaining after Rest = %d, want 0", r.Remaining())
	}
	// Rest on an exhausted reader is an empty read, not a failure.
	if again := r.Rest(); len(again) != 0 {
		t.Errorf("second Rest = %x, want empty", again)
	}
	if err := r.Err(); err != nil {
		t.Errorf("Err = %v, want nil; a zero-length Rest is legal", err)
	}
}

// TestReaderSkip pins Skip, used for reserved and vendor-opaque runs. It must
// advance exactly and must fail rather than clamp when the body is short, since
// a silent clamp would resynchronise the decoder onto the wrong field.
func TestReaderSkip(t *testing.T) {
	t.Parallel()

	t.Run("advances", func(t *testing.T) {
		t.Parallel()
		r := codec.NewReader([]byte{0x01, 0x02, 0x03, 0x04}, nil)
		r.Skip(3)
		if r.Offset() != 3 {
			t.Errorf("Offset after Skip(3) = %d, want 3", r.Offset())
		}
		if got := r.U8(); got != 0x04 {
			t.Errorf("U8 after Skip = %#x, want 0x04", got)
		}
	})

	t.Run("short_body_fails", func(t *testing.T) {
		t.Parallel()
		r := codec.NewReader([]byte{0x01}, nil)
		r.Field("reserved").Skip(9)
		if !errors.Is(r.Err(), codec.ErrShortBuffer) {
			t.Fatalf("Err = %v, want ErrShortBuffer", r.Err())
		}
		var de *codec.DecodeError
		if !errors.As(r.Err(), &de) {
			t.Fatalf("Err is %T, want *codec.DecodeError", r.Err())
		}
		if de.Field != "reserved" {
			t.Errorf("DecodeError.Field = %q, want %q", de.Field, "reserved")
		}
	})
}

// TestReaderInjectedDecoder proves Text routes through the injected
// [codec.StringDecoder] when one is supplied and falls back to raw bytes when
// it is not. JT/T 808 specifies GBK; a decoder that quietly treated GBK as
// UTF-8 would replace every non-ASCII driver name with question marks.
func TestReaderInjectedDecoder(t *testing.T) {
	t.Parallel()

	body := []byte("name")

	withDec := codec.NewReader(body, upperCodec{}).Text(4)
	if withDec != "<name>" {
		t.Errorf("Text with injected decoder = %q, want %q", withDec, "<name>")
	}
	withoutDec := codec.NewReader(body, nil).Text(4)
	if withoutDec != "name" {
		t.Errorf("Text with nil decoder = %q, want %q", withoutDec, "name")
	}
}

// TestReaderTraceEveryMethod pins that every read method records a trace entry.
// The console's packet inspector highlights bytes from these entries, so a
// method that forgot to record leaves an invisible hole exactly where a vendor
// deviation is being investigated.
func TestReaderTraceEveryMethod(t *testing.T) {
	t.Parallel()

	zone := time.FixedZone("UTC+8", 8*3600)
	body := []byte{
		0x2A,       // u8
		0x01, 0x02, // u16
		0xDE, 0xAD, 0xBE, 0xEF, // u32
		0, 0, 0, 0, 0, 0, 0, 0x07, // u64
		0xAA, 0xBB, // bytes
		0xCC, 0xDD, // bytescopy
		0x12, 0x34, // bcd
		0x26, 0x08, 0x18, 0x14, 0x30, 0x00, // bcdtime
		'h', 'i', // text
		0x00, // skip
		0xEE, // rest
	}

	var trace []codec.TraceField
	r := codec.NewReader(body, nil).Trace(&trace)
	r.Field("u8").U8()
	r.Field("u16").U16()
	r.Field("u32").U32()
	r.Field("u64").U64()
	r.Field("bytes").Bytes(2)
	r.Field("bytescopy").BytesCopy(2)
	r.Field("bcd").BCD(2)
	r.Field("bcdtime").BCDTime(zone)
	r.Field("text").Text(2)
	r.Field("skip").Skip(1)
	r.Field("rest").Rest()
	if err := r.Err(); err != nil {
		t.Fatalf("Err = %v", err)
	}

	want := []codec.TraceField{
		{Name: "u8", Offset: 0, Length: 1, Raw: "2a", Value: "42"},
		{Name: "u16", Offset: 1, Length: 2, Raw: "0102", Value: "258"},
		{Name: "u32", Offset: 3, Length: 4, Raw: "deadbeef", Value: "3735928559"},
		{Name: "u64", Offset: 7, Length: 8, Raw: "0000000000000007", Value: "7"},
		{Name: "bytes", Offset: 15, Length: 2, Raw: "aabb", Value: "aabb"},
		{Name: "bytescopy", Offset: 17, Length: 2, Raw: "ccdd", Value: "ccdd"},
		{Name: "bcd", Offset: 19, Length: 2, Raw: "1234", Value: "1234"},
		// One row per field on the wire. BCDTime reads through an inner BCD(6)
		// but suppresses that read's trace entry, so a timestamp appears once
		// with its resolved value. Anything else would show every timestamp
		// twice in the packet inspector and skew positional indexing of the
		// trace for every field after it.
		{Name: "bcdtime", Offset: 21, Length: 6, Raw: "260818143000", Value: "2026-08-18T06:30:00Z"},
		{Name: "text", Offset: 27, Length: 2, Raw: "6869", Value: "hi"},
		{Name: "skip", Offset: 29, Length: 1, Raw: "00", Value: "(skipped)"},
		{Name: "rest", Offset: 30, Length: 1, Raw: "ee", Value: "ee"},
	}
	if len(trace) != len(want) {
		t.Fatalf("trace has %d entries, want %d: %+v", len(trace), len(want), trace)
	}
	for i, w := range want {
		if trace[i] != w {
			t.Errorf("trace[%d] = %+v, want %+v", i, trace[i], w)
		}
	}
}

// TestReaderTraceStopsAtFirstFailure pins that a failed read records nothing.
// A trace entry for a read that never happened would point the inspector at
// bytes the decoder never consumed.
func TestReaderTraceStopsAtFirstFailure(t *testing.T) {
	t.Parallel()

	var trace []codec.TraceField
	r := codec.NewReader([]byte{0x01, 0x02}, nil).Trace(&trace)
	r.Field("ok").U16()
	r.Field("overrun").U32()
	r.Field("after").U8()

	if len(trace) != 1 {
		t.Fatalf("trace has %d entries, want 1: %+v", len(trace), trace)
	}
	if trace[0].Name != "ok" {
		t.Errorf("trace[0].Name = %q, want %q", trace[0].Name, "ok")
	}
}

// TestReaderFieldAnnotationClearsBetweenReads pins that Field annotates exactly
// one read. A sticky annotation would misattribute a later failure to an
// earlier field, sending a conformance investigation to the wrong byte.
func TestReaderFieldAnnotationClearsBetweenReads(t *testing.T) {
	t.Parallel()

	r := codec.NewReader([]byte{0x01, 0x02, 0x03}, nil)
	r.Field("annotated").U8()
	r.U32() // unannotated, and fails

	var de *codec.DecodeError
	if !errors.As(r.Err(), &de) {
		t.Fatalf("Err is %T, want *codec.DecodeError", r.Err())
	}
	if de.Field != "" {
		t.Errorf("DecodeError.Field = %q, want empty; the annotation leaked from the previous read", de.Field)
	}
	if de.Offset != 1 || de.Want != 4 || de.Got != 2 {
		t.Errorf("DecodeError = offset %d want %d got %d; want 1/4/2", de.Offset, de.Want, de.Got)
	}
}

// TestBCDPreservesOffsetOnInvalidDigit pins that a bad nibble rewinds to the
// start of the field. The error's offset is what the packet inspector
// highlights; pointing at the middle of the field would send an investigator to
// the wrong byte.
func TestBCDPreservesOffsetOnInvalidDigit(t *testing.T) {
	t.Parallel()

	r := codec.NewReader([]byte{0x00, 0x11, 0x22, 0xAB}, nil)
	r.U8()
	r.Field("terminal").BCD(3)

	var de *codec.DecodeError
	if !errors.As(r.Err(), &de) {
		t.Fatalf("Err is %T, want *codec.DecodeError", r.Err())
	}
	if de.Offset != 1 {
		t.Errorf("DecodeError.Offset = %d, want 1 (the start of the BCD field)", de.Offset)
	}
	if de.Field != "terminal" {
		t.Errorf("DecodeError.Field = %q, want %q", de.Field, "terminal")
	}
	if !errors.Is(r.Err(), codec.ErrInvalidBCD) {
		t.Errorf("Err = %v, want ErrInvalidBCD", r.Err())
	}
}

// TestBCDTimeInvalidDate is the round-trip hazard in one test: 30 February
// exists on no calendar, and time.Date would silently roll it to 1 March. A
// rolled timestamp looks plausible, so the archived bytes would no longer
// re-decode to the same value and a device deviation would vanish.
func TestBCDTimeInvalidDate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body []byte
	}{
		{name: "thirty_february", body: []byte{0x26, 0x02, 0x30, 0x12, 0x00, 0x00}},
		{name: "month_thirteen", body: []byte{0x26, 0x13, 0x01, 0x12, 0x00, 0x00}},
		{name: "hour_twentyfour", body: []byte{0x26, 0x08, 0x18, 0x24, 0x00, 0x00}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := codec.NewReader(tt.body, nil)
			got := r.Field("time").BCDTime(time.UTC)
			if !got.IsZero() {
				t.Errorf("BCDTime = %v, want the zero time", got)
			}
			if !errors.Is(r.Err(), codec.ErrInvalidBCDTime) {
				t.Fatalf("Err = %v, want ErrInvalidBCDTime", r.Err())
			}
			var de *codec.DecodeError
			if !errors.As(r.Err(), &de) {
				t.Fatalf("Err is %T, want *codec.DecodeError", r.Err())
			}
			if de.Offset != 0 {
				t.Errorf("DecodeError.Offset = %d, want 0 (the start of the timestamp)", de.Offset)
			}
			if de.Field != "time" {
				t.Errorf("DecodeError.Field = %q, want %q", de.Field, "time")
			}
		})
	}
}

// TestBCDTimeNonBCDAndShort pins the two other ways a timestamp field fails:
// a nibble outside 0-9, and a body that ends inside the field.
func TestBCDTimeNonBCDAndShort(t *testing.T) {
	t.Parallel()

	t.Run("non_bcd_nibble", func(t *testing.T) {
		t.Parallel()
		r := codec.NewReader([]byte{0x26, 0x08, 0x18, 0x1A, 0x30, 0x00}, nil)
		if got := r.BCDTime(time.UTC); !got.IsZero() {
			t.Errorf("BCDTime = %v, want the zero time", got)
		}
		if !errors.Is(r.Err(), codec.ErrInvalidBCD) {
			t.Errorf("Err = %v, want ErrInvalidBCD", r.Err())
		}
	})

	t.Run("truncated", func(t *testing.T) {
		t.Parallel()
		r := codec.NewReader([]byte{0x26, 0x08}, nil)
		if got := r.BCDTime(time.UTC); !got.IsZero() {
			t.Errorf("BCDTime = %v, want the zero time", got)
		}
		if !errors.Is(r.Err(), codec.ErrShortBuffer) {
			t.Errorf("Err = %v, want ErrShortBuffer", r.Err())
		}
	})

	t.Run("nil_location_defaults_to_utc", func(t *testing.T) {
		t.Parallel()
		// A nil location is exactly what a profile with no timezone yields, and
		// the reader must default rather than panic.
		got := codec.NewReader([]byte{0x26, 0x08, 0x18, 0x14, 0x30, 0x00}, nil).BCDTime(nil)
		want := time.Date(2026, 8, 18, 14, 30, 0, 0, time.UTC)
		if !got.Equal(want) {
			t.Errorf("BCDTime(nil) = %v, want %v", got, want)
		}
	})
}

// TestParseBCDTime is the calendar table. Every rejected row is a date a device
// can physically emit and that time.Date would silently normalise into a
// different, plausible-looking instant — which is how a deviation becomes an
// invisible wrong timestamp on an archived trip.
func TestParseBCDTime(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		digits  string
		wantErr error
		want    time.Time
	}{
		{name: "valid", digits: "260818143000", want: time.Date(2026, 8, 18, 14, 30, 0, 0, time.UTC)},
		{name: "epoch_of_the_two_digit_window", digits: "000101000000", want: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)},
		{name: "end_of_the_two_digit_window", digits: "991231235959", want: time.Date(2099, 12, 31, 23, 59, 59, 0, time.UTC)},
		{name: "leap_day_in_a_leap_year", digits: "280229120000", want: time.Date(2028, 2, 29, 12, 0, 0, 0, time.UTC)},

		{name: "month_zero", digits: "260018143000", wantErr: codec.ErrInvalidBCDTime},
		{name: "month_thirteen", digits: "261318143000", wantErr: codec.ErrInvalidBCDTime},
		{name: "day_zero", digits: "260800143000", wantErr: codec.ErrInvalidBCDTime},
		{name: "day_thirtytwo", digits: "260832143000", wantErr: codec.ErrInvalidBCDTime},
		{name: "hour_twentyfour", digits: "260818243000", wantErr: codec.ErrInvalidBCDTime},
		{name: "minute_sixty", digits: "260818146000", wantErr: codec.ErrInvalidBCDTime},
		{name: "second_sixty", digits: "260818143060", wantErr: codec.ErrInvalidBCDTime},
		{name: "thirty_february", digits: "260230120000", wantErr: codec.ErrInvalidBCDTime},
		// 2026 is not a leap year, so 29 February passes the range check and is
		// caught only by the component comparison after time.Date.
		{name: "leap_day_in_a_common_year", digits: "260229120000", wantErr: codec.ErrInvalidBCDTime},
		{name: "thirty_first_of_april", digits: "260431120000", wantErr: codec.ErrInvalidBCDTime},

		{name: "non_digit", digits: "26081814300a", wantErr: codec.ErrInvalidBCD},
		{name: "non_digit_high_nibble", digits: "2608181430z0", wantErr: codec.ErrInvalidBCD},
		{name: "too_short", digits: "2608", wantErr: codec.ErrInvalidBCDTime},
		{name: "too_long", digits: "2608181430001", wantErr: codec.ErrInvalidBCDTime},
		{name: "empty", digits: "", wantErr: codec.ErrInvalidBCDTime},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := codec.ParseBCDTime(tt.digits, time.UTC)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("ParseBCDTime(%q) err = %v, want %v", tt.digits, err, tt.wantErr)
				}
				if !got.IsZero() {
					t.Errorf("ParseBCDTime(%q) = %v on error, want the zero time", tt.digits, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseBCDTime(%q): %v", tt.digits, err)
			}
			if !got.Equal(tt.want) {
				t.Errorf("ParseBCDTime(%q) = %v, want %v", tt.digits, got, tt.want)
			}
			if got.Location() != time.UTC {
				t.Errorf("ParseBCDTime returned location %v, want UTC", got.Location())
			}
		})
	}
}

// TestParseBCDTimeNilLocation pins the nil-location default. A profile that has
// not yet had its timezone measured yields nil, and defaulting to UTC keeps an
// unconverted timestamp obviously unconverted rather than plausibly wrong.
func TestParseBCDTimeNilLocation(t *testing.T) {
	t.Parallel()

	got, err := codec.ParseBCDTime("260818143000", nil)
	if err != nil {
		t.Fatalf("ParseBCDTime: %v", err)
	}
	if want := time.Date(2026, 8, 18, 14, 30, 0, 0, time.UTC); !got.Equal(want) {
		t.Errorf("ParseBCDTime(nil loc) = %v, want %v", got, want)
	}
}

// TestDecodeErrorFormatting pins both rendering branches and the unwrap chain.
// The console renders this string verbatim, and the conformance harness groups
// vendor deviations by errors.Is on the sentinel.
func TestDecodeErrorFormatting(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  *codec.DecodeError
		want string
	}{
		{
			name: "with_field",
			err:  &codec.DecodeError{Offset: 12, Field: "speed", Want: 2, Got: 1, Reason: codec.ErrShortBuffer},
			want: `codec: field "speed" at offset 12: want 2 bytes, have 1: codec: short buffer`,
		},
		{
			name: "without_field",
			err:  &codec.DecodeError{Offset: 3, Want: 4, Got: 0, Reason: codec.ErrInvalidBCD},
			want: "codec: offset 3: want 4 bytes, have 0: codec: invalid BCD digit",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
			if got := errors.Unwrap(tt.err); !errors.Is(got, tt.err.Reason) {
				t.Errorf("Unwrap() = %v, want %v", got, tt.err.Reason)
			}
		})
	}
}

// TestEncodeErrorFormatting is the encode-side mirror of the decode error.
func TestEncodeErrorFormatting(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  *codec.EncodeError
		want string
	}{
		{
			name: "with_field",
			err:  &codec.EncodeError{Field: "terminal", Reason: codec.ErrInvalidLength, Detail: "15 digits into 6 BCD bytes"},
			want: `codec: encode field "terminal": codec: value does not fit field: 15 digits into 6 BCD bytes`,
		},
		{
			name: "without_field",
			err:  &codec.EncodeError{Reason: codec.ErrInvalidBCD, Detail: `non-digit in "12x"`},
			want: `codec: encode: codec: invalid BCD digit: non-digit in "12x"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
			if got := errors.Unwrap(tt.err); !errors.Is(got, tt.err.Reason) {
				t.Errorf("Unwrap() = %v, want %v", got, tt.err.Reason)
			}
		})
	}
}

// TestWriterEveryWriteMethod pins each write method's exact byte output. The
// round-trip property the whole protocol layer rests on is only meaningful if
// the writer is the exact inverse of the reader, byte for byte.
func TestWriterEveryWriteMethod(t *testing.T) {
	t.Parallel()

	zone := time.FixedZone("UTC+8", 8*3600)

	tests := []struct {
		name  string
		write func(*codec.Writer)
		want  []byte
	}{
		{name: "u8", write: func(w *codec.Writer) { w.Field("f").U8(0x2A) }, want: []byte{0x2A}},
		{name: "u16", write: func(w *codec.Writer) { w.Field("f").U16(0x0102) }, want: []byte{0x01, 0x02}},
		{name: "u32", write: func(w *codec.Writer) { w.Field("f").U32(0xDEADBEEF) }, want: []byte{0xDE, 0xAD, 0xBE, 0xEF}},
		{
			name:  "u64",
			write: func(w *codec.Writer) { w.Field("f").U64(0x0102030405060708) },
			want:  []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
		},
		{
			name:  "u64_all_ones",
			write: func(w *codec.Writer) { w.U64(0xFFFFFFFFFFFFFFFF) },
			want:  bytes.Repeat([]byte{0xFF}, 8),
		},
		{name: "raw", write: func(w *codec.Writer) { w.Field("f").Raw([]byte{0xAA, 0xBB}) }, want: []byte{0xAA, 0xBB}},
		{name: "raw_nil", write: func(w *codec.Writer) { w.Raw(nil) }, want: []byte{}},
		{name: "bcd_exact", write: func(w *codec.Writer) { w.BCD("123456", 3) }, want: []byte{0x12, 0x34, 0x56}},
		// Left-padding is what lets a 15-digit IMEI occupy the 20-digit
		// JT/T 808-2019 terminal field.
		{name: "bcd_left_padded", write: func(w *codec.Writer) { w.BCD("123", 3) }, want: []byte{0x00, 0x01, 0x23}},
		{name: "bcd_empty_is_all_zeros", write: func(w *codec.Writer) { w.BCD("", 2) }, want: []byte{0x00, 0x00}},
		{
			name:  "bcdtime",
			write: func(w *codec.Writer) { w.BCDTime(time.Date(2026, 8, 18, 6, 30, 0, 0, time.UTC), zone) },
			want:  []byte{0x26, 0x08, 0x18, 0x14, 0x30, 0x00},
		},
		{
			// A nil location means UTC, matching the reader.
			name:  "bcdtime_nil_location",
			write: func(w *codec.Writer) { w.BCDTime(time.Date(2026, 8, 18, 6, 30, 0, 0, time.UTC), nil) },
			want:  []byte{0x26, 0x08, 0x18, 0x06, 0x30, 0x00},
		},
		{name: "text_variable", write: func(w *codec.Writer) { w.Text("hi", -1) }, want: []byte{'h', 'i'}},
		{
			name:  "text_zero_padded",
			write: func(w *codec.Writer) { w.Field("name").Text("hi", 4) },
			want:  []byte{'h', 'i', 0x00, 0x00},
		},
		{name: "text_exact_fit", write: func(w *codec.Writer) { w.Text("abcd", 4) }, want: []byte{'a', 'b', 'c', 'd'}},
		{name: "text_empty_padded", write: func(w *codec.Writer) { w.Text("", 3) }, want: []byte{0x00, 0x00, 0x00}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := codec.NewWriter(nil, nil)
			tt.write(w)
			if err := w.Err(); err != nil {
				t.Fatalf("Err = %v, want nil", err)
			}
			if !bytes.Equal(w.Bytes(), tt.want) {
				t.Errorf("Bytes = %x, want %x", w.Bytes(), tt.want)
			}
			if w.Len() != len(tt.want) {
				t.Errorf("Len = %d, want %d", w.Len(), len(tt.want))
			}
		})
	}
}

// TestWriterAppendsToExistingBuffer pins that NewWriter appends rather than
// overwrites, which is how a frame is assembled header-first without a copy.
func TestWriterAppendsToExistingBuffer(t *testing.T) {
	t.Parallel()

	w := codec.NewWriter([]byte{0x7E, 0x02, 0x00}, nil)
	if w.Len() != 3 {
		t.Fatalf("Len of a pre-seeded writer = %d, want 3", w.Len())
	}
	w.U16(0x0001)
	if want := []byte{0x7E, 0x02, 0x00, 0x00, 0x01}; !bytes.Equal(w.Bytes(), want) {
		t.Errorf("Bytes = %x, want %x", w.Bytes(), want)
	}
}

// TestWriterErrors pins each way a write is refused. Every one is a case where
// silently coercing the value would put bytes on the wire that no conforming
// device can interpret.
func TestWriterErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		enc     codec.StringEncoder
		write   func(*codec.Writer)
		wantErr error
		field   string
	}{
		{
			// The 2013-versus-2019 trap: 15 digits cannot fit 12.
			name:    "bcd_overflow",
			write:   func(w *codec.Writer) { w.Field("terminal").BCD("861234567890123", 6) },
			wantErr: codec.ErrInvalidLength,
			field:   "terminal",
		},
		{
			name:    "bcd_non_digit",
			write:   func(w *codec.Writer) { w.Field("terminal").BCD("12345x", 3) },
			wantErr: codec.ErrInvalidBCD,
			field:   "terminal",
		},
		{
			name:    "bcd_non_digit_in_padding_region",
			write:   func(w *codec.Writer) { w.BCD("a", 1) },
			wantErr: codec.ErrInvalidBCD,
		},
		{
			// Truncation would put a half-written GBK sequence on the wire, so
			// an over-long text field is refused instead.
			name:    "text_too_long_for_fixed_field",
			write:   func(w *codec.Writer) { w.Field("name").Text("abcdef", 4) },
			wantErr: codec.ErrInvalidLength,
			field:   "name",
		},
		{
			name:    "text_encoder_failure",
			enc:     upperCodec{encErr: errShellbackEncoding},
			write:   func(w *codec.Writer) { w.Field("name").Text("unencodable", -1) },
			wantErr: errShellbackEncoding,
			field:   "name",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := codec.NewWriter(nil, tt.enc)
			tt.write(w)
			if !errors.Is(w.Err(), tt.wantErr) {
				t.Fatalf("Err = %v, want %v", w.Err(), tt.wantErr)
			}
			var ee *codec.EncodeError
			if !errors.As(w.Err(), &ee) {
				t.Fatalf("Err is %T, want *codec.EncodeError", w.Err())
			}
			if ee.Field != tt.field {
				t.Errorf("EncodeError.Field = %q, want %q", ee.Field, tt.field)
			}
		})
	}
}

// errShellbackEncoding stands in for a GBK encoder refusing a rune outside the
// target charset.
var errShellbackEncoding = errors.New("test: rune not representable")

// TestWriterStickyError is the encode-side mirror of the reader's contract:
// after the first failure every write is a no-op and the buffer stops growing,
// so a caller checking Err once at the end cannot ship a half-formed frame.
func TestWriterStickyError(t *testing.T) {
	t.Parallel()

	w := codec.NewWriter(nil, upperCodec{})
	w.U8(0x01)
	w.Field("terminal").BCD("861234567890123", 6) // fails
	first := w.Err()
	if first == nil {
		t.Fatal("Err = nil after an overflowing BCD write")
	}
	lenAfterFailure := w.Len()

	w.U8(0x02)
	w.U16(0x0304)
	w.U32(0x05060708)
	w.U64(0x090A0B0C0D0E0F10)
	w.Raw([]byte{0x11, 0x12})
	w.BCD("99", 1)
	w.BCDTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.UTC)
	w.Text("more", 8)

	if w.Len() != lenAfterFailure {
		t.Errorf("buffer grew from %d to %d after the sticky error latched", lenAfterFailure, w.Len())
	}
	if !errors.Is(w.Err(), first) {
		t.Errorf("Err = %v, want the first failure %v", w.Err(), first)
	}
	if !errors.Is(w.Err(), codec.ErrInvalidLength) {
		t.Errorf("Err = %v, want ErrInvalidLength", w.Err())
	}
}

// TestWriterInjectedEncoder proves Text routes through the injected
// [codec.StringEncoder], and that the padding is applied to the encoded bytes
// rather than to the UTF-8 input — the two differ for every multi-byte string.
func TestWriterInjectedEncoder(t *testing.T) {
	t.Parallel()

	w := codec.NewWriter(nil, upperCodec{})
	w.Text("hi", 4)
	if err := w.Err(); err != nil {
		t.Fatalf("Err = %v", err)
	}
	if want := []byte{'H', 'I', 0x00, 0x00}; !bytes.Equal(w.Bytes(), want) {
		t.Errorf("Bytes = %x, want %x", w.Bytes(), want)
	}
}

// TestRoundTripThroughInjectedCodecs closes the loop: text written through an
// encoder and read back through the matching decoder must survive. This is the
// property the golden corpus checks for all 41 message bodies.
func TestRoundTripThroughInjectedCodecs(t *testing.T) {
	t.Parallel()

	w := codec.NewWriter(nil, upperCodec{})
	w.Field("plate").Text("ka01ab1234", -1)
	if err := w.Err(); err != nil {
		t.Fatalf("Writer.Err = %v", err)
	}

	r := codec.NewReader(w.Bytes(), upperCodec{})
	if got := r.Text(-1); got != "<KA01AB1234>" {
		t.Errorf("round-tripped text = %q, want %q", got, "<KA01AB1234>")
	}
	if err := r.Err(); err != nil {
		t.Fatalf("Reader.Err = %v", err)
	}
}

// FuzzParseBCDTime asserts that no twelve characters can make the parser panic
// or accept a date that does not round-trip. A device on a shared APN can put
// anything in a timestamp field, and an accepted-but-normalised date would
// break the archive-and-replay property the protocol layer rests on.
func FuzzParseBCDTime(f *testing.F) {
	f.Add("260818143000")
	f.Add("280229120000")
	f.Add("260229120000")
	f.Add("000000000000")
	f.Add("999999999999")
	f.Add("")
	f.Add("26081814300a")

	zone := time.FixedZone("UTC+8", 8*3600)

	f.Fuzz(func(t *testing.T, digits string) {
		for _, loc := range []*time.Location{time.UTC, zone, nil} {
			got, err := codec.ParseBCDTime(digits, loc)
			if err != nil {
				if !got.IsZero() {
					t.Fatalf("ParseBCDTime(%q) returned %v alongside error %v", digits, got, err)
				}
				continue
			}
			// An accepted timestamp must re-render to exactly the digits it was
			// parsed from: that is the round-trip property, and it is what
			// catches a silently normalised impossible date.
			zoned := loc
			if zoned == nil {
				zoned = time.UTC
			}
			lt := got.In(zoned)
			back := codec.NewWriter(nil, nil)
			back.BCDTime(got, zoned)
			if back.Err() != nil {
				t.Fatalf("re-encoding %v failed: %v", got, back.Err())
			}
			rt := codec.NewReader(back.Bytes(), nil).BCD(6)
			if rt != digits {
				t.Fatalf("ParseBCDTime(%q) = %v, which re-encodes to %q", digits, lt, rt)
			}
		}
	})
}
