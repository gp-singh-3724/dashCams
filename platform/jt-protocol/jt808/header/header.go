// Package header parses and builds the JT/T 808 message header, in both the
// 2013 and the 2019 edition of the standard, and decides which of the two a
// frame is written in when the profile does not say.
//
// # The two editions
//
// Every JT/T 808 frame opens with a fixed header, big-endian throughout, laid
// out immediately after the leading 0x7E delimiter and after unescaping:
//
//	message identifier   2 bytes
//	body properties      2 bytes   bitfield, see [Properties]
//	protocol version     1 byte    2019 only, present iff the version flag is set
//	terminal identifier  BCD[10] in 2019, BCD[6] in 2013
//	serial number        2 bytes
//	package total        2 bytes   only when the subpackage flag is set
//	package index        2 bytes   only when the subpackage flag is set
//
// The 2019 edition therefore adds a protocol-version byte and widens the
// terminal identifier from six BCD bytes to ten. Bit 14 of the body properties
// is what marks a frame as 2019; the two layouts are otherwise indistinguishable
// by inspection, since nothing else in the header is self-describing.
//
// # Why the identifier width decides the product
//
// The terminal identifier is BCD, right-aligned and zero-padded. Ten BCD bytes
// hold twenty digits, so a fifteen-digit IMEI is carried as "00000" followed by
// the IMEI. Six BCD bytes hold only twelve digits, which is three short: under
// the 2013 edition an IMEI simply cannot be represented in the header, and the
// device must be identified by some shorter vendor-assigned number instead.
// That is the reason the requirement documents mandate the 2019 edition, and
// the reason a frame silently parsed under the wrong edition does not merely
// produce a garbled field but attributes telemetry to the wrong vehicle.
//
// # Dialect detection
//
// Vendors ship both editions and mislabel them, so [profile.DialectAuto] does
// not trust bit 14 on its own. It reads the flag as the primary signal and then
// cross-checks it structurally: the frame length is known, so the correct layout
// is the one where the header length plus the declared body length equals the
// number of bytes actually supplied. When the flag's layout fails that
// arithmetic and the other layout passes, the other layout is used and the
// disagreement is reported through [Detection] so the caller can record it as a
// finding. When neither layout adds up — or, defensively, when both do — the
// result is [ErrAmbiguousDialect] and nothing is guessed.
//
// # Input contract
//
// Parse operates on the unescaped frame contents: the bytes between the leading
// and trailing 0x7E delimiters, with the trailing checksum byte removed. The
// structural cross-check is exact arithmetic against len(b), so a buffer
// carrying a stray checksum byte, or the tail of the stream, will not add up.
//
// Nothing in this package performs I/O, allocates beyond the decoded terminal
// identifier string, or panics on any input.
package header

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// Sentinel errors returned by this package. Every returned error wraps one of
// them, so callers classify with [errors.Is] rather than by string.
var (
	// ErrShortHeader indicates the supplied bytes ran out before the header was
	// complete. It wraps codec.ErrShortBuffer, which carries the field name and
	// byte offset at which the read failed.
	ErrShortHeader = errors.New("jt808/header: truncated header")

	// ErrAmbiguousDialect indicates automatic detection could not decide
	// between the 2013 and 2019 layouts: neither layout's declared body length
	// accounts for the frame, or both do. The frame is not guessed at; the
	// caller should record a finding and preserve the bytes.
	ErrAmbiguousDialect = errors.New("jt808/header: ambiguous protocol dialect")

	// ErrBodyLengthMismatch indicates that, under an explicitly forced dialect,
	// the header length plus the declared body length does not equal the number
	// of bytes supplied. The parsed header is still returned alongside this
	// error so the caller can record a finding and continue.
	ErrBodyLengthMismatch = errors.New("jt808/header: declared body length does not match frame")

	// ErrUnknownDialect indicates a [profile.Dialect] value this package does
	// not implement.
	ErrUnknownDialect = errors.New("jt808/header: unknown dialect")

	// ErrTerminalID indicates a terminal identifier that cannot be encoded in
	// the dialect's BCD field: too many digits, or a character outside 0-9.
	ErrTerminalID = errors.New("jt808/header: invalid terminal identifier")

	// ErrBodyLenRange indicates a body length above the ten-bit maximum the
	// properties word can carry.
	ErrBodyLenRange = errors.New("jt808/header: body length exceeds ten-bit field")
)

// MaxBodyLen is the largest body length the ten-bit properties field can
// express.
const MaxBodyLen = 1023

// Terminal identifier widths, in BCD bytes and in decimal digits.
const (
	// TerminalIDBytes2013 is the six-byte BCD identifier of the 2013 edition.
	TerminalIDBytes2013 = 6
	// TerminalIDBytes2019 is the ten-byte BCD identifier of the 2019 edition.
	TerminalIDBytes2019 = 10
	// TerminalIDDigits2013 is twelve, three digits short of an IMEI.
	TerminalIDDigits2013 = TerminalIDBytes2013 * 2
	// TerminalIDDigits2019 is twenty, wide enough for a zero-padded IMEI.
	TerminalIDDigits2019 = TerminalIDBytes2019 * 2
)

// Header lengths for each layout, in bytes.
const (
	// Len2013 is the 2013 header without subpackage fields.
	Len2013 = 2 + 2 + TerminalIDBytes2013 + 2
	// Len2019 is the 2019 header without subpackage fields, including the
	// protocol-version byte.
	Len2019 = 2 + 2 + 1 + TerminalIDBytes2019 + 2
	// SubpackageLen is the additional width of the package total and index.
	SubpackageLen = 4
	// minPrefixLen is the message identifier plus the properties word, the
	// least that must be present before any layout decision can be made.
	minPrefixLen = 4
)

// Encryption is the body encryption selected by bits 10 to 12 of the properties
// word.
type Encryption uint8

// Body encryption modes. The standard defines only bit 10; the remaining two
// bits are reserved and any value they produce is preserved verbatim rather
// than normalised away, because a non-zero reserved value is evidence of a
// vendor deviation.
const (
	// EncryptionNone means the body is plaintext.
	EncryptionNone Encryption = 0
	// EncryptionRSA is bit 10: the body is RSA encrypted.
	EncryptionRSA Encryption = 1
)

// String implements [fmt.Stringer].
func (e Encryption) String() string {
	switch e {
	case EncryptionNone:
		return "none"
	case EncryptionRSA:
		return "rsa"
	default:
		return "reserved(" + strconv.FormatUint(uint64(e), 10) + ")"
	}
}

// Properties is the decoded body-properties word.
//
// The word is a bitfield:
//
//	bits 0-9    body length, at most [MaxBodyLen]
//	bits 10-12  encryption, see [Encryption]
//	bit 13      subpackage flag
//	bit 14      version flag: set marks a 2019 frame
//	bit 15      reserved
type Properties struct {
	// BodyLen is the declared body length, bits 0 to 9.
	BodyLen uint16
	// Encryption is bits 10 to 12.
	Encryption Encryption
	// Subpackage is bit 13: the message is split across several frames and the
	// header carries a package total and index.
	Subpackage bool
	// VersionFlag is bit 14: the frame claims the 2019 layout. It is a claim,
	// not a fact; see [Detection].
	VersionFlag bool
	// Reserved is bit 15, preserved so that encoding reproduces the original
	// bytes exactly.
	Reserved bool
}

// DecodeProperties splits a raw properties word into its fields.
func DecodeProperties(raw uint16) Properties {
	return Properties{
		BodyLen:     raw & 0x03FF,
		Encryption:  Encryption((raw >> 10) & 0x07),
		Subpackage:  raw&(1<<13) != 0,
		VersionFlag: raw&(1<<14) != 0,
		Reserved:    raw&(1<<15) != 0,
	}
}

// Raw rebuilds the on-wire properties word. It is the exact inverse of
// [DecodeProperties] for every one of the 65536 possible words.
func (p Properties) Raw() uint16 {
	raw := p.BodyLen & 0x03FF
	raw |= (uint16(p.Encryption) & 0x07) << 10
	if p.Subpackage {
		raw |= 1 << 13
	}
	if p.VersionFlag {
		raw |= 1 << 14
	}
	if p.Reserved {
		raw |= 1 << 15
	}
	return raw
}

// PackageInfo locates one frame within a subpackaged message.
type PackageInfo struct {
	// Total is the number of frames the message was split into.
	Total uint16
	// Index is this frame's position, numbered from one.
	Index uint16
}

// Header is a decoded JT/T 808 message header.
//
// It is a comparable value type with no pointer fields, so a round trip through
// [Parse] and [Header.AppendTo] can be asserted with ==.
type Header struct {
	// MsgID is the message identifier.
	MsgID uint16
	// Props is the decoded body-properties word.
	Props Properties
	// Version is the layout the header was parsed under, or is to be written
	// in. It is the resolved edition, which under [profile.DialectAuto] is not
	// necessarily what Props.VersionFlag claimed.
	Version message.Version
	// ProtocolVersion is the 2019 protocol-version byte. It is zero under the
	// 2013 layout, which has no such field.
	ProtocolVersion uint8
	// TerminalID is the terminal identifier as a decimal digit string, with the
	// BCD field's leading zero padding preserved: twelve digits under 2013,
	// twenty under 2019. A fifteen-digit IMEI appears here as five zeros
	// followed by the IMEI.
	TerminalID string
	// SerialNo is the message serial number.
	SerialNo uint16
	// PackageTotal and PackageIndex are meaningful only when
	// Props.Subpackage is set; see [Header.Package].
	PackageTotal uint16
	// PackageIndex is this frame's one-based position within the message.
	PackageIndex uint16
}

// Package returns the subpackage fields and whether they are present.
func (h Header) Package() (PackageInfo, bool) {
	if !h.Props.Subpackage {
		return PackageInfo{}, false
	}
	return PackageInfo{Total: h.PackageTotal, Index: h.PackageIndex}, true
}

// IMEI returns the terminal identifier with its BCD zero padding stripped, and
// whether the result is plausibly a fifteen-digit IMEI.
//
// Under the 2013 layout the second result is always false: twelve digits cannot
// hold an IMEI, so a 2013 frame never carries one however it is trimmed.
func (h Header) IMEI() (string, bool) {
	trimmed := h.TerminalID
	for len(trimmed) > 1 && trimmed[0] == '0' {
		trimmed = trimmed[1:]
	}
	return trimmed, h.Version == message.V2019 && len(trimmed) == 15
}

// Len returns the encoded width of the header under dialect d, in bytes.
//
// Under [profile.DialectAuto] with no resolved Version — a header built by hand
// rather than parsed — the width follows Props.VersionFlag, matching what
// [Header.Write] would emit. It returns zero only when d names an edition that
// does not exist, since there is then nothing to measure.
func (h Header) Len(d profile.Dialect) int {
	v, err := h.encodeVersion(d)
	if err != nil {
		return 0
	}
	return layoutLen(v, h.Props.Subpackage)
}

// layoutLen returns the header width for a resolved edition.
func layoutLen(v message.Version, subpackage bool) int {
	n := 0
	switch v {
	case message.V2013:
		n = Len2013
	case message.V2019:
		n = Len2019
	case message.VersionUnspecified:
		return 0
	default:
		return 0
	}
	if subpackage {
		n += SubpackageLen
	}
	return n
}

// terminalIDBytes returns the BCD width of the terminal identifier field.
func terminalIDBytes(v message.Version) int {
	switch v {
	case message.V2013:
		return TerminalIDBytes2013
	case message.V2019:
		return TerminalIDBytes2019
	case message.VersionUnspecified:
		return 0
	default:
		return 0
	}
}

// dialectVersion maps a forced dialect to the edition it selects. It reports
// false for [profile.DialectAuto], which selects no edition on its own, and for
// any value this package does not implement.
func dialectVersion(d profile.Dialect) (message.Version, bool) {
	switch d {
	case profile.Dialect2013:
		return message.V2013, true
	case profile.Dialect2019:
		return message.V2019, true
	case profile.DialectAuto:
		return message.VersionUnspecified, false
	default:
		return message.VersionUnspecified, false
	}
}

// versionDialect maps an edition back to its dialect name, for reporting.
func versionDialect(v message.Version) profile.Dialect {
	switch v {
	case message.V2013:
		return profile.Dialect2013
	case message.V2019:
		return profile.Dialect2019
	case message.VersionUnspecified:
		return profile.DialectAuto
	default:
		return profile.DialectAuto
	}
}

// encodeVersion resolves which edition to encode this header in.
//
// A forced dialect wins outright, so that a header can be deliberately
// re-emitted in the other edition. Under [profile.DialectAuto] the header's own
// resolved Version is used, falling back to the version flag when the header
// was built by hand and never parsed.
func (h Header) encodeVersion(d profile.Dialect) (message.Version, error) {
	if v, ok := dialectVersion(d); ok {
		return v, nil
	}
	if d != profile.DialectAuto {
		return message.VersionUnspecified, fmt.Errorf("%w: %q", ErrUnknownDialect, string(d))
	}
	switch h.Version {
	case message.V2013, message.V2019:
		return h.Version, nil
	case message.VersionUnspecified:
		if h.Props.VersionFlag {
			return message.V2019, nil
		}
		return message.V2013, nil
	default:
		return message.VersionUnspecified, fmt.Errorf("%w: version %s", ErrUnknownDialect, h.Version)
	}
}
