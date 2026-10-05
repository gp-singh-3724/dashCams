package codec

import (
	"errors"
	"fmt"
	"time"
)

// ErrInvalidLength indicates a value that cannot be encoded in the requested
// width, such as a BCD string longer than the field it must fit.
var ErrInvalidLength = errors.New("codec: value does not fit field")

// EncodeError describes an encode failure.
type EncodeError struct {
	Field  string
	Reason error
	Detail string
}

// Error implements error.
func (e *EncodeError) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("codec: encode field %q: %v: %s", e.Field, e.Reason, e.Detail)
	}
	return fmt.Sprintf("codec: encode: %v: %s", e.Reason, e.Detail)
}

// Unwrap returns the underlying sentinel.
func (e *EncodeError) Unwrap() error { return e.Reason }

// StringEncoder converts UTF-8 to protocol-encoded text. It mirrors
// [StringDecoder] and is injected for the same reason.
type StringEncoder interface {
	// EncodeString converts s from UTF-8 to the protocol encoding.
	EncodeString(s string) ([]byte, error)
}

// Writer appends big-endian JT/T 808 fields with a sticky error.
//
// It mirrors [Reader] so that a message type's encode and decode methods read
// as inverses of one another, which is what makes the round-trip property test
// meaningful: encode(decode(b)) must reproduce b byte for byte.
type Writer struct {
	buf   []byte
	err   error
	enc   StringEncoder
	field string
}

// NewWriter returns a Writer appending to dst, which may be nil. enc may be nil
// if no text fields are written.
func NewWriter(dst []byte, enc StringEncoder) *Writer {
	return &Writer{buf: dst, enc: enc}
}

// Field annotates the next write for error reporting.
func (w *Writer) Field(name string) *Writer {
	w.field = name
	return w
}

// Err returns the first error encountered, or nil.
func (w *Writer) Err() error { return w.err }

// Bytes returns the accumulated buffer. It is only valid when Err returns nil.
func (w *Writer) Bytes() []byte { return w.buf }

// Len returns the number of bytes written so far.
func (w *Writer) Len() int { return len(w.buf) }

func (w *Writer) fail(reason error, detail string) {
	if w.err != nil {
		return
	}
	w.err = &EncodeError{Field: w.field, Reason: reason, Detail: detail}
	w.field = ""
}

// U8 appends one byte.
func (w *Writer) U8(v uint8) *Writer {
	if w.err == nil {
		w.buf = append(w.buf, v)
		w.field = ""
	}
	return w
}

// U16 appends a big-endian uint16.
func (w *Writer) U16(v uint16) *Writer {
	if w.err == nil {
		w.buf = append(w.buf, byte(v>>8), byte(v))
		w.field = ""
	}
	return w
}

// U32 appends a big-endian uint32.
func (w *Writer) U32(v uint32) *Writer {
	if w.err == nil {
		w.buf = append(w.buf, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
		w.field = ""
	}
	return w
}

// U64 appends a big-endian uint64.
func (w *Writer) U64(v uint64) *Writer {
	if w.err == nil {
		for s := 56; s >= 0; s -= 8 {
			w.buf = append(w.buf, byte(v>>uint(s)))
		}
		w.field = ""
	}
	return w
}

// Bytes appends b verbatim.
func (w *Writer) Raw(b []byte) *Writer {
	if w.err == nil {
		w.buf = append(w.buf, b...)
		w.field = ""
	}
	return w
}

// BCD appends s as n bytes of binary-coded decimal, left-padding with zeros.
//
// Left-padding is what lets a fifteen-digit IMEI occupy a ten-byte field: the
// JT/T 808-2019 terminal identifier holds twenty digits, so an IMEI is written
// with five leading zeros. The 2013 six-byte field holds only twelve digits and
// therefore cannot represent an IMEI at all, which is why the requirement
// documents mandate the 2019 edition.
func (w *Writer) BCD(s string, n int) *Writer {
	if w.err != nil {
		return w
	}
	if len(s) > n*2 {
		w.fail(ErrInvalidLength, fmt.Sprintf("%d digits into %d BCD bytes", len(s), n))
		return w
	}
	padded := make([]byte, n*2)
	pad := n*2 - len(s)
	for i := range pad {
		padded[i] = '0'
	}
	copy(padded[pad:], s)
	for i := range n {
		hi, lo := padded[i*2], padded[i*2+1]
		if hi < '0' || hi > '9' || lo < '0' || lo > '9' {
			w.fail(ErrInvalidBCD, fmt.Sprintf("non-digit in %q", s))
			return w
		}
		w.buf = append(w.buf, (hi-'0')<<4|(lo-'0'))
	}
	w.field = ""
	return w
}

// BCDTime appends t as a six-byte BCD timestamp, YYMMDDhhmmss, expressed in loc.
func (w *Writer) BCDTime(t time.Time, loc *time.Location) *Writer {
	if w.err != nil {
		return w
	}
	if loc == nil {
		loc = time.UTC
	}
	lt := t.In(loc)
	return w.BCD(fmt.Sprintf("%02d%02d%02d%02d%02d%02d",
		lt.Year()%100, int(lt.Month()), lt.Day(), lt.Hour(), lt.Minute(), lt.Second()), 6)
}

// Text appends s in the protocol encoding. When n is non-negative the result is
// zero-padded to exactly n bytes.
//
// A value whose encoded form exceeds n is REFUSED with [ErrInvalidLength]
// rather than truncated. Truncating could cut a GBK sequence in half, emitting
// a field no decoder can read, and a silently shortened plate number or
// firmware version is worse than a loud failure.
func (w *Writer) Text(s string, n int) *Writer {
	if w.err != nil {
		return w
	}
	var b []byte
	if w.enc != nil {
		var err error
		if b, err = w.enc.EncodeString(s); err != nil {
			w.fail(err, s)
			return w
		}
	} else {
		b = []byte(s)
	}
	if n >= 0 {
		if len(b) > n {
			w.fail(ErrInvalidLength, fmt.Sprintf("%d bytes into %d", len(b), n))
			return w
		}
		padded := make([]byte, n)
		copy(padded, b)
		b = padded
	}
	w.buf = append(w.buf, b...)
	w.field = ""
	return w
}
