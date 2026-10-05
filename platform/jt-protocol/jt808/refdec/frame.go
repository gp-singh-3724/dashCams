package refdec

import (
	"encoding/binary"
	"time"

	"github.com/dashcams/platform/jt-protocol/profile"
)

// Wire constants of the JT/T 808 framing layer.
const (
	// flagByte delimits a frame. It never appears inside an escaped frame.
	flagByte = 0x7E
	// escapeByte introduces a two-byte escape sequence.
	escapeByte = 0x7D
	// escapeOfEscape is the second byte standing for a literal 0x7D.
	escapeOfEscape = 0x01
	// escapeOfFlag is the second byte standing for a literal 0x7E.
	escapeOfFlag = 0x02
)

// Header layout sizes, in bytes.
const (
	sizeMessageID    = 2
	sizeBodyProps    = 2
	sizeSerialNo     = 2
	sizeVersion      = 1
	sizeTerminalID13 = 6
	sizeTerminalID19 = 10
	sizePackaging    = 4
	sizeChecksum     = 1
)

// bodyLenMask selects bits 0 to 9 of the body properties word. The ten bits
// bound a body at 1023 bytes, which is the specification maximum.
const bodyLenMask = 0x03FF

// OracleDecodeFrame decodes exactly one JT/T 808 frame from the front of in and
// reports how many input bytes it consumed.
//
// This is the entry point a differential test drives. Decode the same bytes
// with the production decoder, compare acceptance (both must succeed or both
// must fail; error text is never compared), then project both results onto
// []OracleNormField with [OracleNormalise] and an adapter of your own and diff
// them with [OracleDiff]. The package documentation shows the whole wiring.
//
// The input must begin with the 0x7E delimiter; a run of delimiters at the
// front is treated as padding between frames and skipped. The frame ends at the
// next 0x7E. The bytes between are unescaped (0x7D 0x01 to 0x7D, 0x7D 0x02 to
// 0x7E), the final unescaped byte is taken as the checksum, and the XOR of
// everything before it must equal it.
//
// Framing, checksum and header faults are returned as errors wrapping this
// package's sentinels. Faults inside a message body never fail the decode; they
// are recorded in [OracleFrame].Findings, so that a malformed body can still be
// compared field by field. The returned frame is nil if and only if the error
// is non-nil.
//
// OracleDecodeFrame never panics, whatever the input, and never retains or
// mutates in: every byte it reports is copied.
func OracleDecodeFrame(in []byte, opts OracleOptions) (*OracleFrame, error) {
	loc := opts.Location
	if loc == nil {
		loc = time.UTC
	}

	escaped, consumed, err := delimit(in)
	if err != nil {
		return nil, err
	}

	payload, err := unescape(escaped)
	if err != nil {
		return nil, err
	}

	// The payload must hold at least a checksum byte.
	if len(payload) < sizeChecksum {
		return nil, newError("checksum", 0, ErrShortFrame)
	}

	frame := &OracleFrame{
		Consumed: consumed,
		Raw:      copyBytes(in[:consumed]),
		Payload:  payload,
	}

	checksumOffset := len(payload) - sizeChecksum
	frame.Checksum = payload[checksumOffset]
	frame.ComputedChecksum = xorOf(payload[:checksumOffset])
	if frame.Checksum != frame.ComputedChecksum {
		return nil, newError("checksum", checksumOffset, ErrChecksumMismatch)
	}

	headerAndBody := payload[:checksumOffset]
	if err := decodeHeader(frame, headerAndBody, opts.Dialect); err != nil {
		return nil, err
	}

	bodyStart := frame.Header.Len
	bodyEnd := bodyStart + frame.Header.BodyLen
	if bodyEnd > len(headerAndBody) {
		return nil, newError("body", bodyStart, ErrBodyLengthMismatch)
	}
	frame.Body = copyBytes(headerAndBody[bodyStart:bodyEnd])
	frame.Trailing = copyBytes(headerAndBody[bodyEnd:])
	if len(frame.Trailing) > 0 {
		frame.addFinding("frame: " + itoa(len(frame.Trailing)) +
			" byte(s) between the declared body and the checksum")
		frame.addField("frame.trailing", bodyEnd, len(frame.Trailing), headerAndBody[bodyEnd:], copyBytes(frame.Trailing))
	}

	decodeBody(frame, bodyStart, loc)

	frame.addField("frame.checksum", checksumOffset, sizeChecksum, payload[checksumOffset:], frame.Checksum)
	return frame, nil
}

// delimit finds the extent of one frame in in and returns the still-escaped
// bytes between the delimiters together with the number of input bytes the
// frame occupied.
func delimit(in []byte) (escaped []byte, consumed int, err error) {
	if len(in) == 0 {
		return nil, 0, newError("frame", 0, ErrShortFrame)
	}
	if in[0] != flagByte {
		return nil, 0, newError("frame", 0, ErrMissingStartFlag)
	}

	// Skip a run of delimiters. Devices commonly share one 0x7E between two
	// frames, or pad an idle link with them.
	start := 0
	for start < len(in) && in[start] == flagByte {
		start++
	}
	if start >= len(in) {
		return nil, 0, newError("frame", start, ErrMissingEndFlag)
	}

	end := -1
	for i := start; i < len(in); i++ {
		if in[i] == flagByte {
			end = i
			break
		}
	}
	if end < 0 {
		return nil, 0, newError("frame", len(in), ErrMissingEndFlag)
	}
	return in[start:end], end + 1, nil
}

// unescape reverses the 0x7D transparency encoding. It allocates a fresh slice
// and never aliases its input.
func unescape(escaped []byte) ([]byte, error) {
	out := make([]byte, 0, len(escaped))
	for i := 0; i < len(escaped); i++ {
		b := escaped[i]
		if b != escapeByte {
			out = append(out, b)
			continue
		}
		if i+1 >= len(escaped) {
			return nil, newError("unescape", i, ErrBadEscape)
		}
		switch escaped[i+1] {
		case escapeOfEscape:
			out = append(out, escapeByte)
		case escapeOfFlag:
			out = append(out, flagByte)
		default:
			return nil, newError("unescape", i, ErrBadEscape)
		}
		i++
	}
	return out, nil
}

// xorOf returns the exclusive-or of every byte in b, which is the JT/T 808
// checksum over the header and body before escaping.
func xorOf(b []byte) uint8 {
	var sum uint8
	for i := 0; i < len(b); i++ {
		sum ^= b[i]
	}
	return sum
}

// decodeHeader fills frame.Header and appends the header fields. headerAndBody
// is the unescaped payload with the checksum byte already removed.
func decodeHeader(frame *OracleFrame, headerAndBody []byte, dialect profile.Dialect) error {
	versionPresent, forced, err := resolveDialect(dialect)
	if err != nil {
		return err
	}

	// Fixed prefix: message identifier and body properties.
	if len(headerAndBody) < sizeMessageID+sizeBodyProps {
		return newError("header", 0, ErrShortFrame)
	}
	h := &frame.Header
	h.MessageID = binary.BigEndian.Uint16(headerAndBody[0:2])
	h.BodyProps = binary.BigEndian.Uint16(headerAndBody[2:4])
	h.BodyLen = int(h.BodyProps & bodyLenMask)
	h.Encryption = uint8((h.BodyProps >> 10) & 0x07)
	h.Subpackage = h.BodyProps&(1<<13) != 0
	h.VersionFlag = h.BodyProps&(1<<14) != 0

	// In auto mode the frame decides; otherwise the caller's choice stands
	// whatever the version flag says.
	if !forced {
		versionPresent = h.VersionFlag
	}
	h.VersionPresent = versionPresent
	if versionPresent {
		h.Dialect = profile.Dialect2019
	} else {
		h.Dialect = profile.Dialect2013
	}

	terminalIDLen := sizeTerminalID13
	if versionPresent {
		terminalIDLen = sizeTerminalID19
	}

	// Work out the total header length up front, then bounds-check once.
	headerLen := sizeMessageID + sizeBodyProps + terminalIDLen + sizeSerialNo
	if versionPresent {
		headerLen += sizeVersion
	}
	if h.Subpackage {
		headerLen += sizePackaging
	}
	if len(headerAndBody) < headerLen {
		return newError("header", len(headerAndBody), ErrShortFrame)
	}
	h.Len = headerLen

	frame.addField("header.msg_id", 0, sizeMessageID, headerAndBody[0:2], h.MessageID)
	frame.addField("header.body_props", 2, sizeBodyProps, headerAndBody[2:4], h.BodyProps)
	frame.addField("header.body_len", 2, sizeBodyProps, headerAndBody[2:4], h.BodyLen)
	frame.addField("header.encryption", 2, sizeBodyProps, headerAndBody[2:4], h.Encryption)
	frame.addField("header.subpackage", 2, sizeBodyProps, headerAndBody[2:4], h.Subpackage)
	frame.addField("header.version_flag", 2, sizeBodyProps, headerAndBody[2:4], h.VersionFlag)

	// h.BodyLen cannot exceed 1023: bodyLenMask guarantees it, which is why
	// there is no range check here.
	pos := sizeMessageID + sizeBodyProps
	if versionPresent {
		h.Version = headerAndBody[pos]
		frame.addField("header.protocol_version", pos, sizeVersion, headerAndBody[pos:pos+1], h.Version)
		pos += sizeVersion
	}

	h.TerminalIDBytes = copyBytes(headerAndBody[pos : pos+terminalIDLen])
	digits, ok := bcdDigits(h.TerminalIDBytes)
	h.TerminalIDDigits = digits
	h.TerminalID = trimLeadingZeros(digits)
	if !ok {
		frame.addFinding("header.terminal_id: value is not valid BCD")
	}
	frame.addField("header.terminal_id", pos, terminalIDLen, headerAndBody[pos:pos+terminalIDLen], h.TerminalID)
	pos += terminalIDLen

	h.SerialNo = binary.BigEndian.Uint16(headerAndBody[pos : pos+sizeSerialNo])
	frame.addField("header.serial_no", pos, sizeSerialNo, headerAndBody[pos:pos+sizeSerialNo], h.SerialNo)
	pos += sizeSerialNo

	if h.Subpackage {
		h.PackageTotal = binary.BigEndian.Uint16(headerAndBody[pos : pos+2])
		frame.addField("header.package_total", pos, 2, headerAndBody[pos:pos+2], h.PackageTotal)
		pos += 2
		h.PackageIndex = binary.BigEndian.Uint16(headerAndBody[pos : pos+2])
		frame.addField("header.package_index", pos, 2, headerAndBody[pos:pos+2], h.PackageIndex)
		pos += 2
	}

	// pos must now equal the computed header length; if it does not, the two
	// pieces of arithmetic above have diverged.
	if pos != headerLen {
		return newError("header", pos, ErrShortFrame)
	}
	return nil
}

// resolveDialect maps the caller's dialect choice onto whether a protocol
// version byte is present. forced reports that the caller overrode the version
// flag rather than letting the frame decide.
func resolveDialect(dialect profile.Dialect) (versionPresent, forced bool, err error) {
	switch dialect {
	case profile.DialectAuto, profile.Dialect(""):
		return false, false, nil
	case profile.Dialect2013:
		return false, true, nil
	case profile.Dialect2019:
		return true, true, nil
	}
	return false, false, newError("header", 0, ErrBadDialect)
}

// addField appends one field, copying the bytes it reports.
func (f *OracleFrame) addField(name string, offset, length int, raw []byte, value any) {
	f.Fields = append(f.Fields, OracleField{
		Name:   name,
		Offset: offset,
		Len:    length,
		Bytes:  copyBytes(raw),
		Value:  value,
	})
}

// addFinding records a non-fatal anomaly.
func (f *OracleFrame) addFinding(text string) {
	f.Findings = append(f.Findings, text)
}

// copyBytes returns a fresh copy of b. A nil or empty input gives an empty,
// non-nil slice so that comparisons never have to special-case nil.
func copyBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
