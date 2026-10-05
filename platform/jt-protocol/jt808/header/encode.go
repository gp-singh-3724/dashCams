package header

import (
	"fmt"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// AppendTo appends the encoded header to dst under dialect d and returns the
// extended slice. It is the exact inverse of [Parse]: the properties word is
// written back verbatim, including its version flag and reserved bit, so a
// frame whose flag disagreed with its layout is reproduced byte for byte rather
// than quietly corrected.
//
// A forced dialect selects the layout outright. Under [profile.DialectAuto] the
// header's own resolved Version is used, falling back to the version flag for a
// header that was constructed rather than parsed.
//
// A header that cannot be encoded — a terminal identifier that is not all
// digits or is wider than the dialect's BCD field, a body length above
// [MaxBodyLen], or an unimplemented dialect — appends nothing and returns dst
// unchanged. Use [Header.Write] when that distinction matters, or
// [Header.Validate] to check ahead of time.
func (h Header) AppendTo(dst []byte, d profile.Dialect) []byte {
	out, err := h.Write(dst, d)
	if err != nil {
		return dst
	}
	return out
}

// Write is [Header.AppendTo] with the encoding failure reported rather than
// swallowed. On error dst is returned unchanged.
func (h Header) Write(dst []byte, d profile.Dialect) ([]byte, error) {
	v, err := h.encodeVersion(d)
	if err != nil {
		return dst, err
	}
	if verr := h.validate(v); verr != nil {
		return dst, verr
	}

	w := codec.NewWriter(dst, nil)
	w.Field("msg_id").U16(h.MsgID)
	w.Field("body_props").U16(h.Props.Raw())
	if v == message.V2019 {
		w.Field("protocol_version").U8(h.ProtocolVersion)
	}
	w.Field("terminal_id").BCD(h.TerminalID, terminalIDBytes(v))
	w.Field("serial_no").U16(h.SerialNo)
	if h.Props.Subpackage {
		w.Field("package_total").U16(h.PackageTotal)
		w.Field("package_index").U16(h.PackageIndex)
	}
	if err = w.Err(); err != nil {
		return dst, fmt.Errorf("%w: %s layout: %w", ErrTerminalID, versionDialect(v), err)
	}
	return w.Bytes(), nil
}

// Validate reports whether the header can be encoded under dialect d.
func (h Header) Validate(d profile.Dialect) error {
	v, err := h.encodeVersion(d)
	if err != nil {
		return err
	}
	return h.validate(v)
}

// validate checks the header against a resolved edition.
func (h Header) validate(v message.Version) error {
	if h.Props.BodyLen > MaxBodyLen {
		return fmt.Errorf("%w: %d exceeds %d", ErrBodyLenRange, h.Props.BodyLen, MaxBodyLen)
	}
	width := terminalIDBytes(v) * 2
	if width == 0 {
		return fmt.Errorf("%w: version %s", ErrUnknownDialect, v)
	}
	if len(h.TerminalID) > width {
		return fmt.Errorf("%w: %d digits do not fit the %s field of %d digits",
			ErrTerminalID, len(h.TerminalID), versionDialect(v), width)
	}
	for i := range len(h.TerminalID) {
		if h.TerminalID[i] < '0' || h.TerminalID[i] > '9' {
			return fmt.Errorf("%w: %q contains a non-digit at index %d", ErrTerminalID, h.TerminalID, i)
		}
	}
	return nil
}
