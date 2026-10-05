// Package codec provides sticky-error binary readers and writers for JT/T 808
// message bodies.
//
// Every JT/T 808 field is big-endian, and bodies are dense sequences of fixed
// and variable fields with no self-description. Written naively, each of the
// roughly twenty-five message decoders becomes a wall of bounds checks and
// error returns, which is both tedious and easy to get subtly wrong.
//
// [Reader] instead accumulates the first error and turns every subsequent read
// into a no-op returning a zero value. A decoder is therefore straight-line
// code with a single error check at the end:
//
//	func (m *Location) DecodeBody(r *codec.Reader) {
//	    m.Alarm     = r.Field("alarm").U32()
//	    m.Status    = r.Field("status").U32()
//	    m.Latitude  = r.Field("latitude").U32()
//	    m.Longitude = r.Field("longitude").U32()
//	    m.Altitude  = r.Field("altitude").U16()
//	    m.Speed     = r.Field("speed").U16()
//	    m.Direction = r.Field("direction").U16()
//	    m.Time      = r.Field("time").BCDTime(loc)
//	}
//	// caller checks r.Err() once
//
// This is what makes the message bodies safely parallelisable across
// independent authors: the shape is fixed and there is nothing to get wrong
// except the field order, which the golden corpus verifies.
//
// A Reader is not safe for concurrent use. Construct one per frame.
package codec

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// ErrShortBuffer indicates a read ran past the end of the body. It is the
// sentinel wrapped by every [DecodeError] whose cause is truncation.
var ErrShortBuffer = errors.New("codec: short buffer")

// ErrInvalidBCD indicates a nibble outside the range 0-9 in a BCD field.
var ErrInvalidBCD = errors.New("codec: invalid BCD digit")

// ErrInvalidBCDTime indicates a BCD timestamp naming a date that does not
// exist, such as month 13 or the 32nd of a month.
//
// It is a decode failure rather than something to normalise. [time.Date]
// silently rolls 30 February into 1 March, which would turn a device deviation
// into a plausible-looking wrong timestamp and break the archive-and-replay
// property the whole protocol layer rests on: the bytes would no longer
// round-trip. A device emitting an impossible date is deviating, and that must
// surface as a finding.
var ErrInvalidBCDTime = errors.New("codec: BCD timestamp is not a real date")

// DecodeError locates a decode failure precisely enough to render it.
//
// Offset and Field are not diagnostics padding: the console's packet inspector
// highlights the failing bytes from them, and the conformance harness groups
// vendor deviations by them. "Which byte did this vendor deviate on" is a
// question that gets asked constantly, so the answer is carried in the type.
type DecodeError struct {
	// Offset is the byte offset within the body where the read began.
	Offset int
	// Field is the annotated field name, empty when the read was not annotated.
	Field string
	// Want is the number of bytes the read required.
	Want int
	// Got is the number of bytes actually remaining.
	Got int
	// Reason is the underlying sentinel.
	Reason error
}

// Error implements error.
func (e *DecodeError) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("codec: field %q at offset %d: want %d bytes, have %d: %v",
			e.Field, e.Offset, e.Want, e.Got, e.Reason)
	}
	return fmt.Sprintf("codec: offset %d: want %d bytes, have %d: %v",
		e.Offset, e.Want, e.Got, e.Reason)
}

// Unwrap returns the underlying sentinel so callers can test with errors.Is.
func (e *DecodeError) Unwrap() error { return e.Reason }

// StringDecoder converts protocol-encoded text to UTF-8.
//
// It is injected rather than imported so that this package depends only on the
// standard library. JT/T 808 specifies GBK; the implementation lives in a
// sibling package and is supplied by the caller from the device profile, since
// some vendor firmware ships UTF-8 despite the specification.
type StringDecoder interface {
	// DecodeString converts b to UTF-8. It must never fail: bytes that are not
	// valid in the source encoding are escaped rather than replaced, so that a
	// mis-encoded vendor string stays round-trippable and diagnosable instead
	// of collapsing into replacement characters.
	DecodeString(b []byte) string
}

// Reader reads big-endian JT/T 808 fields with a sticky error.
type Reader struct {
	buf []byte
	off int
	err error

	dec StringDecoder

	// field annotates the next read, consumed by it.
	field string

	// trace, when non-nil, accumulates decoded fields for the packet inspector.
	trace *[]TraceField
}

// TraceField is one decoded field located within the body.
type TraceField struct {
	Name   string
	Offset int
	Length int
	Raw    string
	Value  string
}

// NewReader returns a Reader over body. dec may be nil if no text fields are
// read.
func NewReader(body []byte, dec StringDecoder) *Reader {
	return &Reader{buf: body, dec: dec}
}

// Trace enables field tracing, accumulating into dst.
func (r *Reader) Trace(dst *[]TraceField) *Reader {
	r.trace = dst
	return r
}

// Field annotates the next read with a name, for error messages and tracing.
// It returns r so reads chain: r.Field("speed").U16().
func (r *Reader) Field(name string) *Reader {
	r.field = name
	return r
}

// Err returns the first error encountered, or nil.
func (r *Reader) Err() error { return r.err }

// Remaining returns the number of unread bytes.
func (r *Reader) Remaining() int {
	if r.err != nil {
		return 0
	}
	return len(r.buf) - r.off
}

// Offset returns the current read position.
func (r *Reader) Offset() int { return r.off }

// fail records the first error. Subsequent calls are ignored so that the
// original failure, not a cascade of consequences, is what surfaces.
func (r *Reader) fail(want int, reason error) {
	if r.err != nil {
		return
	}
	r.err = &DecodeError{
		Offset: r.off,
		Field:  r.field,
		Want:   want,
		Got:    len(r.buf) - r.off,
		Reason: reason,
	}
	r.field = ""
}

// take advances by n bytes, returning nil if unavailable.
func (r *Reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || len(r.buf)-r.off < n {
		r.fail(n, ErrShortBuffer)
		return nil
	}
	b := r.buf[r.off : r.off+n]
	r.off += n
	return b
}

// record appends a trace entry for a completed read.
func (r *Reader) record(name string, off, n int, value string) {
	if r.trace == nil || r.err != nil {
		return
	}
	end := off + n
	if end > len(r.buf) {
		end = len(r.buf)
	}
	*r.trace = append(*r.trace, TraceField{
		Name:   name,
		Offset: off,
		Length: n,
		Raw:    hex.EncodeToString(r.buf[off:end]),
		Value:  value,
	})
}

// U8 reads one byte.
func (r *Reader) U8() uint8 {
	name, off := r.field, r.off
	b := r.take(1)
	if b == nil {
		return 0
	}
	v := b[0]
	r.field = ""
	r.record(name, off, 1, strconv.FormatUint(uint64(v), 10))
	return v
}

// U16 reads a big-endian uint16.
func (r *Reader) U16() uint16 {
	name, off := r.field, r.off
	b := r.take(2)
	if b == nil {
		return 0
	}
	v := uint16(b[0])<<8 | uint16(b[1])
	r.field = ""
	r.record(name, off, 2, strconv.FormatUint(uint64(v), 10))
	return v
}

// U32 reads a big-endian uint32.
func (r *Reader) U32() uint32 {
	name, off := r.field, r.off
	b := r.take(4)
	if b == nil {
		return 0
	}
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	r.field = ""
	r.record(name, off, 4, strconv.FormatUint(uint64(v), 10))
	return v
}

// U64 reads a big-endian uint64.
func (r *Reader) U64() uint64 {
	name, off := r.field, r.off
	b := r.take(8)
	if b == nil {
		return 0
	}
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	r.field = ""
	r.record(name, off, 8, strconv.FormatUint(v, 10))
	return v
}

// Bytes reads n bytes.
//
// The returned slice aliases the underlying body. Callers that retain it beyond
// the lifetime of the frame buffer must copy; see [Reader.BytesCopy].
func (r *Reader) Bytes(n int) []byte {
	name, off := r.field, r.off
	b := r.take(n)
	if b == nil {
		return nil
	}
	r.field = ""
	r.record(name, off, n, hex.EncodeToString(b))
	return b
}

// BytesCopy reads n bytes into a fresh slice.
func (r *Reader) BytesCopy(n int) []byte {
	b := r.Bytes(n)
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// Rest reads all remaining bytes.
func (r *Reader) Rest() []byte {
	return r.Bytes(r.Remaining())
}

// BCD reads n bytes as 2n binary-coded-decimal digits.
//
// Digits outside 0-9 are a decode failure rather than a silent coercion:
// a device emitting 0xAB in a BCD field is deviating, and that must surface as
// a finding rather than as a plausible-looking wrong number.
func (r *Reader) BCD(n int) string {
	name, off := r.field, r.off
	b := r.take(n)
	if b == nil {
		return ""
	}
	out := make([]byte, 0, n*2)
	for _, c := range b {
		hi, lo := c>>4, c&0x0F
		if hi > 9 || lo > 9 {
			r.off = off
			r.field = name
			r.fail(n, ErrInvalidBCD)
			return ""
		}
		out = append(out, '0'+hi, '0'+lo)
	}
	s := string(out)
	r.field = ""
	r.record(name, off, n, s)
	return s
}

// BCDTime reads a six-byte BCD timestamp, YYMMDDhhmmss, interpreted in loc and
// returned in UTC.
//
// The protocol carries no timezone. loc comes from the device profile, and
// getting it wrong shifts every trip and every alarm by hours; the vendor
// default is UTC+8 regardless of where the vehicle is. Two-digit years are
// mapped into 2000-2099, which outlives the product.
func (r *Reader) BCDTime(loc *time.Location) time.Time {
	name, off := r.field, r.off

	// Suppress the inner BCD read's trace entry. One field on the wire must
	// produce exactly one trace row: the packet inspector renders the trace
	// directly, and anything indexing it by position would skew after the
	// first timestamp otherwise.
	trace := r.trace
	r.trace = nil
	r.field = name
	s := r.BCD(6)
	r.trace = trace

	if s == "" {
		return time.Time{}
	}
	t, err := ParseBCDTime(s, loc)
	if err != nil {
		r.off = off
		r.field = name
		r.fail(6, ErrInvalidBCDTime)
		return time.Time{}
	}
	r.record(name, off, 6, t.Format(time.RFC3339))
	return t
}

// ParseBCDTime converts twelve BCD digits, YYMMDDhhmmss, into a UTC time,
// interpreting them in loc.
//
// It is exported so that every decoder shares one implementation. The
// validation is the point: [time.Date] normalises rather than rejects, silently
// rolling 30 February into 1 March, which would turn a device deviation into a
// plausible-looking wrong timestamp and break the archive-and-replay property
// the protocol layer rests on — the bytes would no longer round-trip.
//
// Two-digit years map into 2000-2099, which outlives the product.
func ParseBCDTime(digits string, loc *time.Location) (time.Time, error) {
	if len(digits) != 12 {
		return time.Time{}, fmt.Errorf("%w: %d digits, want 12", ErrInvalidBCDTime, len(digits))
	}
	var p [6]int
	for i := range 6 {
		hi, lo := digits[i*2], digits[i*2+1]
		if hi < '0' || hi > '9' || lo < '0' || lo > '9' {
			return time.Time{}, fmt.Errorf("%w: non-digit in %q", ErrInvalidBCD, digits)
		}
		p[i] = int(hi-'0')*10 + int(lo-'0')
	}
	if loc == nil {
		loc = time.UTC
	}

	year := 2000 + p[0]
	if p[1] < 1 || p[1] > 12 || p[2] < 1 || p[2] > 31 ||
		p[3] > 23 || p[4] > 59 || p[5] > 59 {
		return time.Time{}, fmt.Errorf("%w: %q", ErrInvalidBCDTime, digits)
	}

	t := time.Date(year, time.Month(p[1]), p[2], p[3], p[4], p[5], 0, loc)
	// A day that does not exist in its month — 31 April, 29 February in a
	// common year — survives the range check but is rolled forward by
	// time.Date. Comparing the components back is the cheapest exact test.
	if t.Year() != year || int(t.Month()) != p[1] || t.Day() != p[2] {
		return time.Time{}, fmt.Errorf("%w: %q", ErrInvalidBCDTime, digits)
	}
	return t.UTC(), nil
}

// Text reads n bytes as protocol-encoded text, converted to UTF-8. A negative n
// reads all remaining bytes.
//
// JT/T 808 specifies GBK. The conversion is supplied by the [StringDecoder]
// given at construction, taken from the device profile.
func (r *Reader) Text(n int) string {
	if n < 0 {
		n = r.Remaining()
	}
	name, off := r.field, r.off
	b := r.take(n)
	if b == nil {
		return ""
	}
	var s string
	if r.dec != nil {
		s = r.dec.DecodeString(b)
	} else {
		s = string(b)
	}
	r.field = ""
	r.record(name, off, n, s)
	return s
}

// Skip advances past n bytes without decoding them.
func (r *Reader) Skip(n int) {
	name, off := r.field, r.off
	if b := r.take(n); b != nil {
		r.field = ""
		r.record(name, off, n, "(skipped)")
	}
}
