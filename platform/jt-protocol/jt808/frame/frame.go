// Package frame implements the JT/T 808 link layer: delimiting, byte
// stuffing and the XOR checksum that wrap every message on the wire.
//
// A frame is
//
//	0x7E | header | body | checksum | 0x7E
//
// where the checksum is the XOR of every byte from the first header byte
// through the last body byte, and the whole of header+body+checksum — but not
// the delimiters — is byte stuffed so that 0x7E cannot occur inside a frame:
//
//	0x7D -> 0x7D 0x01
//	0x7E -> 0x7D 0x02
//
// Keeping this layer separate from message parsing is what makes the rest of
// the protocol stack testable. Everything above operates on a flat payload
// with no delimiters and no stuffing, so message decoders never have to think
// about the wire, and this package can be fuzzed to exhaustion on its own.
//
// Two properties here are load bearing rather than cosmetic:
//
// Deviations are reported, not repaired. A 0x7D followed by anything other
// than 0x01 or 0x02 is a firmware bug that several vendors ship; unescaping it
// leniently produces a frame whose checksum happens to pass and whose body is
// silently wrong. [ErrBadEscape] makes it a finding instead.
//
// Scanning is bounded. [SplitFrames] refuses to accumulate more than maxLen
// bytes while waiting for a closing delimiter. Every device on a shared APN
// can open a socket and send 0x7E followed by an endless stream of bytes; a
// split function that answers "give me a bigger buffer" turns that into
// memory exhaustion of the whole gateway. Refusing the frame drops one
// connection instead.
//
// The functions here are pure and allocation-frugal: each takes an optional
// destination buffer so a per-connection scratch slice can be reused across
// frames. None of them retain their arguments.
package frame

import (
	"errors"
	"fmt"
	"strconv"
)

// Delimiter marks both ends of a frame. It never occurs inside one, which is
// the entire purpose of the byte stuffing.
const Delimiter byte = 0x7E

const (
	// escapeByte introduces a two-byte stuffing sequence.
	escapeByte byte = 0x7D
	// escapeEscape is the second byte of the sequence standing for 0x7D.
	escapeEscape byte = 0x01
	// escapeDelimiter is the second byte of the sequence standing for 0x7E.
	escapeDelimiter byte = 0x02

	// minFrameLen is the shortest thing that can be a frame once unescaped:
	// at least one payload byte plus the checksum. Whether the payload is long
	// enough to hold a header is the message layer's question, not this one's.
	minFrameLen = 2
)

// DefaultMaxFrameLen bounds a frame when [SplitFrames] is given a
// non-positive limit.
//
// JT/T 808 caps a body at 1023 bytes (the length field is ten bits), which
// with the 2019 header and checksum is 1041 bytes, or 2082 in the pathological
// case where every byte needs stuffing. 4096 leaves room for vendors that
// overrun the length field slightly while staying far below anything that
// threatens the gateway.
const DefaultMaxFrameLen = 4096

// Sentinel errors. Every error returned by this package wraps one of these, so
// callers classify with errors.Is and render with errors.As on [FrameError].
var (
	// ErrBadEscape indicates a 0x7D not followed by 0x01 or 0x02. It is a
	// vendor deviation, not a transport error.
	ErrBadEscape = errors.New("frame: invalid escape sequence")

	// ErrBadChecksum indicates the trailing XOR byte does not match the
	// payload it covers.
	ErrBadChecksum = errors.New("frame: checksum mismatch")

	// ErrShortFrame indicates a frame too short to carry a payload and a
	// checksum.
	ErrShortFrame = errors.New("frame: short frame")

	// ErrFrameTooLarge indicates more than maxLen bytes accumulated without a
	// closing delimiter. See the package documentation for why this is an
	// error rather than a request for more buffer.
	ErrFrameTooLarge = errors.New("frame: frame exceeds maximum length")
)

// FrameError locates a framing failure precisely enough to render it.
//
// Offset is not diagnostic padding: the console's packet inspector highlights
// the offending bytes from it, and the conformance harness groups vendor
// deviations by it. "Which byte did this device get wrong" is asked constantly,
// so the answer is carried in the type.
type FrameError struct {
	// Offset is the byte offset at which the failure was detected, measured in
	// the buffer that was passed in.
	Offset int
	// Detail describes the specifics, such as the two checksum values.
	Detail string
	// Reason is the underlying sentinel.
	Reason error
}

// Error implements error.
func (e *FrameError) Error() string {
	return fmt.Sprintf("frame: offset %d: %v: %s", e.Offset, e.Reason, e.Detail)
}

// Unwrap returns the underlying sentinel so callers can test with errors.Is.
func (e *FrameError) Unwrap() error { return e.Reason }

// Checksum returns the XOR of every byte of b, which is the JT/T 808 frame
// check byte. It is computed over the unescaped header and body, and appended
// before escaping.
func Checksum(b []byte) byte {
	var sum byte
	for _, c := range b {
		sum ^= c
	}
	return sum
}

// Unescape reverses the byte stuffing of src into dst, returning the result.
//
// dst may be nil, in which case a buffer is allocated. Otherwise its capacity
// is reused and its existing contents are discarded, so a connection can keep
// one scratch buffer for the life of the socket. The result never aliases src.
//
// A 0x7D followed by anything other than 0x01 or 0x02 — including the end of
// the frame — returns [ErrBadEscape] wrapped in a [FrameError] locating it.
func Unescape(dst, src []byte) ([]byte, error) {
	out := grow(dst, len(src))
	for i := 0; i < len(src); i++ {
		c := src[i]
		if c != escapeByte {
			out = append(out, c)
			continue
		}
		if i+1 == len(src) {
			return nil, &FrameError{
				Offset: i,
				Detail: "escape byte at end of frame",
				Reason: ErrBadEscape,
			}
		}
		i++
		switch src[i] {
		case escapeEscape:
			out = append(out, escapeByte)
		case escapeDelimiter:
			out = append(out, Delimiter)
		default:
			return nil, &FrameError{
				Offset: i - 1,
				Detail: fmt.Sprintf("0x7D 0x%02X", src[i]),
				Reason: ErrBadEscape,
			}
		}
	}
	return out, nil
}

// Escape applies the byte stuffing of src into dst, returning the result.
//
// dst follows the same convention as [Unescape]: nil to allocate, otherwise
// reused capacity with the previous contents discarded. Delimiters are not
// added; see [Encode] for a complete frame.
func Escape(dst, src []byte) []byte {
	return appendEscaped(grow(dst, len(src)), src)
}

// Decode validates the bytes between two delimiters and returns the payload.
//
// raw must not include the delimiters themselves. The bytes are unescaped, the
// trailing checksum is verified and stripped, and the remaining header+body is
// returned in a freshly allocated slice that does not alias raw.
//
// The error is a [FrameError] wrapping [ErrBadEscape], [ErrShortFrame] or
// [ErrBadChecksum]. Each is a distinct finding: a bad escape is a firmware
// bug, a bad checksum is usually corruption or a mis-framed stream, and a
// short frame is generally a doubled delimiter that the splitter let through.
func Decode(raw []byte) ([]byte, error) {
	buf, err := Unescape(nil, raw)
	if err != nil {
		return nil, err
	}
	if len(buf) < minFrameLen {
		return nil, &FrameError{
			Offset: 0,
			Detail: strconv.Itoa(len(buf)) + " unescaped bytes",
			Reason: ErrShortFrame,
		}
	}
	payload, want := buf[:len(buf)-1], buf[len(buf)-1]
	if got := Checksum(payload); got != want {
		return nil, &FrameError{
			Offset: len(payload),
			Detail: fmt.Sprintf("frame carries 0x%02X, computed 0x%02X", want, got),
			Reason: ErrBadChecksum,
		}
	}
	return payload, nil
}

// Encode wraps payload into a complete frame: checksum appended, byte stuffing
// applied, delimiters at both ends.
//
// payload is the unescaped header and body. dst follows the same convention as
// [Unescape]: nil to allocate, otherwise reused capacity with the previous
// contents discarded.
//
// Encode is the exact inverse of [Decode] for well-formed frames, which is
// what the round-trip property test asserts: a frame that decodes cleanly
// re-encodes byte for byte.
func Encode(dst, payload []byte) []byte {
	// Delimiters plus checksum are three bytes; stuffing may add more.
	out := grow(dst, len(payload)+3)
	out = append(out, Delimiter)
	out = appendEscaped(out, payload)
	out = appendEscapedByte(out, Checksum(payload))
	return append(out, Delimiter)
}

// grow returns an empty slice backed by dst when dst has room for n bytes,
// and a fresh allocation otherwise. It is what makes the dst arguments a
// genuine reuse path rather than a decoration.
func grow(dst []byte, n int) []byte {
	if cap(dst) >= n {
		return dst[:0]
	}
	// The eighth of headroom absorbs typical stuffing without a second
	// allocation; bodies carrying many 0x7D or 0x7E bytes are rare.
	return make([]byte, 0, n+n/8+1)
}

// appendEscaped appends src to dst with byte stuffing applied.
func appendEscaped(dst, src []byte) []byte {
	for _, c := range src {
		dst = appendEscapedByte(dst, c)
	}
	return dst
}

// appendEscapedByte appends one byte to dst with byte stuffing applied.
func appendEscapedByte(dst []byte, c byte) []byte {
	switch c {
	case escapeByte:
		return append(dst, escapeByte, escapeEscape)
	case Delimiter:
		return append(dst, escapeByte, escapeDelimiter)
	default:
		return append(dst, c)
	}
}
