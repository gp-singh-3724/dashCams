package refdec

import (
	"errors"
	"strconv"
)

// Sentinel errors reported by [OracleDecodeFrame]. Every error returned by this
// package wraps exactly one of these, so callers test with errors.Is and never
// by comparing message text.
//
// Only framing and header faults are fatal. Anything wrong inside a message
// body is recorded as a finding on the decoded frame instead (see
// [OracleFrame].Findings), because a body that does not match the
// specification is still evidence worth comparing field by field.
var (
	// ErrMissingStartFlag reports that the input does not begin with 0x7E.
	ErrMissingStartFlag = errors.New("refdec: input does not start with the 0x7E frame delimiter")

	// ErrMissingEndFlag reports that no closing 0x7E delimiter was found.
	ErrMissingEndFlag = errors.New("refdec: no closing 0x7E frame delimiter")

	// ErrShortFrame reports that the frame holds fewer bytes than the layout
	// it declares requires.
	ErrShortFrame = errors.New("refdec: frame is shorter than its declared layout")

	// ErrBadEscape reports an invalid escape sequence. Only 0x7D 0x01 and
	// 0x7D 0x02 are defined, and 0x7D may not be the final payload byte.
	ErrBadEscape = errors.New("refdec: invalid 0x7D escape sequence")

	// ErrChecksumMismatch reports that the trailing checksum byte does not
	// equal the XOR of the header and body bytes.
	ErrChecksumMismatch = errors.New("refdec: checksum mismatch")

	// ErrBodyLengthMismatch reports that the body length declared in the body
	// properties word runs past the end of the frame.
	ErrBodyLengthMismatch = errors.New("refdec: declared body length exceeds the frame")

	// ErrBadDialect reports an unrecognised [OracleOptions].Dialect value.
	ErrBadDialect = errors.New("refdec: unrecognised header dialect")
)

// OracleError is the concrete error type returned by [OracleDecodeFrame]. It
// carries the decoding step and the byte offset at which the fault was
// detected, and unwraps to one of this package's sentinel errors.
//
// Offset is measured from the first header byte of the unescaped payload
// wherever that is meaningful, and from the start of the caller's input while
// the frame is still being delimited. Op names the step, for example "frame",
// "unescape", "checksum" or "header".
type OracleError struct {
	// Op is the decoding step that failed.
	Op string
	// Offset is the byte offset at which the fault was detected.
	Offset int
	// Err is the wrapped sentinel error.
	Err error
}

// Error implements the error interface.
func (e *OracleError) Error() string {
	if e == nil {
		return "refdec: <nil error>"
	}
	msg := "refdec: " + e.Op + " at offset " + strconv.Itoa(e.Offset)
	if e.Err != nil {
		return msg + ": " + e.Err.Error()
	}
	return msg
}

// Unwrap returns the wrapped sentinel error so that errors.Is works.
func (e *OracleError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// newError builds an OracleError. It exists so that every failure site in this
// package reads identically.
func newError(op string, offset int, err error) *OracleError {
	return &OracleError{Op: op, Offset: offset, Err: err}
}
