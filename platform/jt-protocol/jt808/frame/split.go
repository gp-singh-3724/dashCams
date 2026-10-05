package frame

import (
	"bufio"
	"bytes"
	"strconv"
)

// SplitFrames returns a [bufio.SplitFunc] that cuts a TCP stream into frames.
//
// Each token is the escaped content between two delimiters, ready to hand to
// [Decode]; the delimiters themselves are not included. As with every
// bufio.Scanner token, it aliases the scanner's buffer and is only valid until
// the next call to Scan — Decode copies, so decoding immediately is safe.
//
// maxLen bounds the token: a frame whose content exceeds it fails with
// [ErrFrameTooLarge] rather than growing the buffer, because an unbounded
// buffer here is a memory-exhaustion vector reachable by any device on the
// shared APN. A non-positive maxLen means [DefaultMaxFrameLen]. Give the
// scanner a buffer of at least maxLen+2 bytes with [bufio.Scanner.Buffer], or
// the scanner's own 64 KiB ceiling becomes the real limit and reports
// bufio.ErrTooLong instead.
//
// Real device streams are messier than the specification, so three cases are
// tolerated silently:
//
//   - Bytes before the first delimiter — a reconnect that resumed mid-frame,
//     or a probe from something that is not a JT/T 808 device at all — are
//     discarded.
//   - Empty frames are skipped rather than emitted. Devices send frames
//     back-to-back, and whether a trailing delimiter is shared with the next
//     frame's leading one or doubled into 7E7E varies by firmware. The closing
//     delimiter is therefore left in the stream to serve as the next frame's
//     opener, and the empty run that produces in the doubled case is dropped.
//   - A partial frame at end of stream is discarded; the connection was cut
//     mid-frame, which is not a protocol deviation.
func SplitFrames(maxLen int) bufio.SplitFunc {
	if maxLen <= 0 {
		maxLen = DefaultMaxFrameLen
	}
	return func(data []byte, atEOF bool) (advance int, token []byte, err error) {
		for pos := 0; ; {
			start := bytes.IndexByte(data[pos:], Delimiter)
			if start < 0 {
				// Nothing in the remainder can begin a frame. Discarding it is
				// what keeps leading garbage from ever accumulating.
				return len(data), nil, nil
			}
			pos += start

			end := bytes.IndexByte(data[pos+1:], Delimiter)
			if end < 0 {
				if atEOF {
					return len(data), nil, nil
				}
				if n := len(data) - pos - 1; n > maxLen {
					return 0, nil, &FrameError{
						Offset: pos,
						Detail: strconv.Itoa(n) + " bytes and no closing delimiter, limit " + strconv.Itoa(maxLen),
						Reason: ErrFrameTooLarge,
					}
				}
				// Drop whatever preceded the opening delimiter and wait.
				return pos, nil, nil
			}
			if end == 0 {
				// Doubled or shared delimiter: no frame here, step over it.
				pos++
				continue
			}
			if end > maxLen {
				return 0, nil, &FrameError{
					Offset: pos,
					Detail: strconv.Itoa(end) + " bytes, limit " + strconv.Itoa(maxLen),
					Reason: ErrFrameTooLarge,
				}
			}
			// The closing delimiter is deliberately left unconsumed so that it
			// can open the next frame.
			return pos + 1 + end, data[pos+1 : pos+1+end], nil
		}
	}
}
