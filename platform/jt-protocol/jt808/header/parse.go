package header

import (
	"errors"
	"fmt"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// Detection records how the header's protocol edition was decided.
//
// It exists so a caller can turn a vendor's mislabelled frame into a recorded
// finding rather than into silently mis-attributed telemetry. A device that
// clears the version flag on a 2019-shaped frame is a real and common
// deviation, and the fact that the parse succeeded anyway is exactly the
// information that must not be thrown away.
type Detection struct {
	// Requested is the dialect the caller asked for.
	Requested profile.Dialect
	// Resolved is the dialect actually used. It is [profile.DialectAuto] only
	// when detection failed, in which case Ambiguous is set.
	Resolved profile.Dialect
	// Version is Resolved as a [message.Version], for the decode context.
	Version message.Version
	// VersionFlag is bit 14 as it appeared on the wire.
	VersionFlag bool
	// FlagAgrees reports whether Resolved matches what VersionFlag claimed.
	// False means the structural cross-check overrode the flag.
	FlagAgrees bool
	// CrossChecked reports whether the structural cross-check ran, which it
	// does only under [profile.DialectAuto]. Under a forced dialect the flag is
	// not consulted and FlagAgrees is informational only.
	CrossChecked bool
	// Ambiguous reports that neither layout accounted for the frame, or that
	// both did. Nothing was guessed and the parse returned
	// [ErrAmbiguousDialect].
	Ambiguous bool
}

// Deviation reports whether the frame's version flag disagreed with the layout
// the frame actually turned out to have. It is true only for a completed
// automatic detection, and is the condition worth recording as a finding.
func (d Detection) Deviation() bool {
	return d.CrossChecked && !d.Ambiguous && !d.FlagAgrees
}

// FindingKey returns a stable grouping key for a finding raised from this
// detection, or the empty string when there is nothing to report.
func (d Detection) FindingKey() string {
	switch {
	case d.Ambiguous:
		return "header:ambiguous_dialect"
	case d.Deviation():
		return "header:dialect_flag_mismatch:" + string(d.Resolved)
	default:
		return ""
	}
}

// FindingDetail returns a human-readable explanation for a finding raised from
// this detection, or the empty string when there is nothing to report.
func (d Detection) FindingDetail() string {
	switch {
	case d.Ambiguous:
		return "neither the 2013 nor the 2019 header layout accounts for the frame length; " +
			"the frame was not decoded"
	case d.Deviation():
		return fmt.Sprintf(
			"version flag claims %s but the frame length only fits the %s layout; parsed as %s",
			flagDialect(d.VersionFlag), d.Resolved, d.Resolved)
	default:
		return ""
	}
}

// flagDialect names the dialect a version flag claims.
func flagDialect(flag bool) profile.Dialect {
	if flag {
		return profile.Dialect2019
	}
	return profile.Dialect2013
}

// Parse decodes a JT/T 808 header from the start of b under dialect d.
//
// b must be the unescaped frame contents — the bytes after the leading 0x7E
// delimiter, with the trailing checksum byte and delimiter removed. The second
// result is the number of header bytes consumed, so the body is
// b[n : n+int(h.Props.BodyLen)].
//
// Under [profile.Dialect2013] or [profile.Dialect2019] the layout is forced. If
// the header decodes but the declared body length does not account for the rest
// of b, the header is returned along with [ErrBodyLengthMismatch] so the caller
// can record a finding and continue rather than lose the frame.
//
// Under [profile.DialectAuto] the edition is detected; see [ParseDetect], which
// this function wraps, for how ties are resolved and for the reporting the
// detection carries.
func Parse(b []byte, d profile.Dialect) (Header, int, error) {
	h, _, n, err := ParseDetect(b, d)
	return h, n, err
}

// ParseDetect is [Parse] plus the record of how the protocol edition was
// decided. The [Detection] is valid even when an error is returned, and in the
// ambiguous case it is the only useful result.
func ParseDetect(b []byte, d profile.Dialect) (Header, Detection, int, error) {
	det := Detection{Requested: d, Resolved: profile.DialectAuto}

	if len(b) < minPrefixLen {
		return Header{}, det, 0, fmt.Errorf("%w: %d bytes, need at least %d for the properties word",
			ErrShortHeader, len(b), minPrefixLen)
	}
	props := DecodeProperties(uint16(b[2])<<8 | uint16(b[3]))
	det.VersionFlag = props.VersionFlag

	if v, forced := dialectVersion(d); forced {
		return parseForced(b, v, det)
	}
	if d != profile.DialectAuto {
		return Header{}, det, 0, fmt.Errorf("%w: %q", ErrUnknownDialect, string(d))
	}
	return parseAuto(b, props, det)
}

// parseForced decodes under an explicitly selected edition, cross-checking the
// declared body length but never overriding the caller.
func parseForced(b []byte, v message.Version, det Detection) (Header, Detection, int, error) {
	h, n, err := parseLayout(b, v)
	if err != nil {
		return Header{}, det, 0, err
	}
	det.Resolved = versionDialect(v)
	det.Version = v
	det.FlagAgrees = det.VersionFlag == (v == message.V2019)
	if want := n + int(h.Props.BodyLen); want != len(b) {
		return h, det, n, fmt.Errorf("%w: %s header plus %d body bytes is %d, frame is %d",
			ErrBodyLengthMismatch, det.Resolved, h.Props.BodyLen, want, len(b))
	}
	return h, det, n, nil
}

// parseAuto decides between the two layouts.
//
// The version flag is the primary signal, but it is only a claim. The frame
// length is a fact, so each layout is scored by whether its own header width
// plus the declared body length reproduces exactly the number of bytes
// supplied. The two header widths differ by five bytes for the same properties
// word, so at most one layout can satisfy that arithmetic: agreement between
// the two scores therefore means neither fits, and the frame is not guessed at.
// The both-fit case is handled by the same branch so that a future change to
// the fit predicate cannot turn a tie into a coin flip.
func parseAuto(b []byte, props Properties, det Detection) (Header, Detection, int, error) {
	det.CrossChecked = true

	h13, n13, err13 := parseLayout(b, message.V2013)
	h19, n19, err19 := parseLayout(b, message.V2019)

	// Exact fit is the discriminator: the declared body must account for the
	// frame precisely under exactly one layout.
	//
	// When it does not, this refuses to choose. That is deliberate and it is
	// NOT a silent drop — the caller records an ambiguous-dialect finding and
	// preserves the frame. The alternative, falling back to whichever layout
	// could merely contain the body, would decode a truncated 2019 frame as a
	// 2013 frame with trailing bytes: plausible, wrong, and indistinguishable
	// from correct data downstream. A recorded refusal is recoverable; a
	// confident misparse is not.
	fit13 := err13 == nil && n13+int(props.BodyLen) == len(b)
	fit19 := err19 == nil && n19+int(props.BodyLen) == len(b)

	if fit13 == fit19 {
		det.Ambiguous = true
		return Header{}, det, 0, fmt.Errorf(
			"%w: %d bytes with a declared body of %d fits neither the %d-byte 2013 header nor the %d-byte 2019 header (version flag %t)",
			ErrAmbiguousDialect, len(b), props.BodyLen,
			layoutLen(message.V2013, props.Subpackage), layoutLen(message.V2019, props.Subpackage),
			props.VersionFlag)
	}

	h, n, v := h13, n13, message.V2013
	if fit19 {
		h, n, v = h19, n19, message.V2019
	}
	det.Resolved = versionDialect(v)
	det.Version = v
	det.FlagAgrees = props.VersionFlag == (v == message.V2019)
	return h, det, n, nil
}

// parseLayout decodes b under one specific edition, without any length
// cross-check. It uses the sticky-error reader, so the field reads are
// straight-line code and the first failure short-circuits the rest.
func parseLayout(b []byte, v message.Version) (Header, int, error) {
	idBytes := terminalIDBytes(v)
	if idBytes == 0 {
		return Header{}, 0, fmt.Errorf("%w: version %s", ErrUnknownDialect, v)
	}

	r := codec.NewReader(b, nil)
	h := Header{Version: v}
	h.MsgID = r.Field("msg_id").U16()
	h.Props = DecodeProperties(r.Field("body_props").U16())
	if v == message.V2019 {
		h.ProtocolVersion = r.Field("protocol_version").U8()
	}
	h.TerminalID = r.Field("terminal_id").BCD(idBytes)
	h.SerialNo = r.Field("serial_no").U16()
	if h.Props.Subpackage {
		h.PackageTotal = r.Field("package_total").U16()
		h.PackageIndex = r.Field("package_index").U16()
	}

	if err := r.Err(); err != nil {
		if errors.Is(err, codec.ErrShortBuffer) {
			return Header{}, 0, fmt.Errorf("%w: %s layout: %w", ErrShortHeader, versionDialect(v), err)
		}
		return Header{}, 0, fmt.Errorf("%w: %s layout: %w", ErrTerminalID, versionDialect(v), err)
	}
	return h, r.Offset(), nil
}
