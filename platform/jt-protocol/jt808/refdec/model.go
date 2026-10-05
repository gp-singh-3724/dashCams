package refdec

import (
	"time"

	"github.com/dashcams/platform/jt-protocol/profile"
)

// OracleOptions configures one decode. The zero value is valid: it decodes with
// [profile.DialectAuto] and interprets BCD timestamps as UTC.
type OracleOptions struct {
	// Location is the zone in which BCD timestamps are interpreted. JT/T 808
	// carries no zone at all, so this must come from the caller. A nil value
	// means time.UTC.
	Location *time.Location

	// Dialect selects the header layout. [profile.DialectAuto] trusts the
	// version flag in the body properties word, which is what the
	// specification intends. [profile.Dialect2013] forces the short layout
	// with a six-byte terminal identifier and no protocol version byte, and
	// [profile.Dialect2019] forces the long layout with a protocol version
	// byte and a ten-byte terminal identifier, in both cases regardless of
	// what the version flag says. The empty string is treated as auto.
	Dialect profile.Dialect
}

// OracleField is one decoded field, in wire order.
//
// Offset and Len are measured in bytes from the first header byte of the
// UNESCAPED frame payload; that is, offset zero is the high byte of the message
// identifier, and the checksum byte sits at the final offset. Measuring against
// the unescaped payload makes offsets comparable between implementations that
// buffer the escaped wire bytes differently.
//
// Bytes is a copy of the unescaped bytes the field was decoded from. Several
// fields may share the same span: the body length, encryption mode, subpackage
// flag and version flag are all bit slices of the two-byte body properties
// word, so all four report that word's offset, length and bytes.
//
// Value is the decoded value. Its dynamic type is one of: bool, uint8, uint16,
// uint32, int, float64, string, []byte or time.Time. Text fields whose encoding
// the specification leaves as GBK are reported as []byte and never as string,
// so that no character set assumption is baked into the oracle.
type OracleField struct {
	// Name is the dotted path of the field, for example "header.msg_id" or
	// "body.latitude".
	Name string
	// Offset is the byte offset of the field within the unescaped payload.
	Offset int
	// Len is the length in bytes of the span the field was decoded from.
	Len int
	// Bytes is a copy of that span.
	Bytes []byte
	// Value is the decoded value.
	Value any
}

// OracleHeader is the decoded JT/T 808 message header.
type OracleHeader struct {
	// MessageID is the two-byte message identifier.
	MessageID uint16
	// BodyProps is the raw two-byte body properties word.
	BodyProps uint16
	// BodyLen is bits 0 to 9 of BodyProps, the declared body length.
	BodyLen int
	// Encryption is bits 10 to 12 of BodyProps. Zero means no encryption.
	Encryption uint8
	// Subpackage is bit 13 of BodyProps.
	Subpackage bool
	// VersionFlag is bit 14 of BodyProps, set by the 2019 edition.
	VersionFlag bool
	// Version is the protocol version byte, valid only when VersionPresent.
	Version uint8
	// VersionPresent reports whether a protocol version byte was actually
	// read, which depends on both VersionFlag and [OracleOptions].Dialect.
	VersionPresent bool
	// Dialect is the layout that was actually applied, always
	// [profile.Dialect2013] or [profile.Dialect2019] and never auto.
	Dialect profile.Dialect
	// TerminalIDBytes is the raw BCD terminal identifier, six or ten bytes.
	TerminalIDBytes []byte
	// TerminalIDDigits is TerminalIDBytes expanded to one character per
	// nibble, zero padding included, twelve or twenty characters long. A
	// nibble outside 0 to 9 is not valid BCD; it is rendered as a lower-case
	// hexadecimal digit and recorded as a finding.
	TerminalIDDigits string
	// TerminalID is TerminalIDDigits with leading zeros removed, which is the
	// identifier as a human would write it. An all-zero identifier gives "0".
	TerminalID string
	// SerialNo is the message serial number.
	SerialNo uint16
	// PackageTotal is the total number of packages, valid only when
	// Subpackage is set.
	PackageTotal uint16
	// PackageIndex is the one-based package index, valid only when Subpackage
	// is set.
	PackageIndex uint16
	// Len is the total header length in bytes.
	Len int
}

// OracleTLV is one entry of the extra-information list that trails a location
// report body.
type OracleTLV struct {
	// ID is the one-byte extra information identifier.
	ID uint8
	// Len is the declared value length in bytes.
	Len int
	// Offset is the offset of the identifier byte within the unescaped
	// payload.
	Offset int
	// Value is a copy of the value bytes.
	Value []byte
	// Known reports whether this decoder recognised the identifier AND the
	// declared length matched what the specification gives for it.
	Known bool
	// Decoded is the interpreted value for a known entry, and nil otherwise.
	Decoded any
}

// OraclePosition is a fully decoded 0x0200 location report.
type OraclePosition struct {
	// Alarm is the raw alarm bitfield.
	Alarm uint32
	// Status is the raw status bitfield.
	Status uint32
	// ACCOn is status bit 0.
	ACCOn bool
	// Fixed is status bit 1, set when the position is GNSS fixed.
	Fixed bool
	// SouthLatitude is status bit 2.
	SouthLatitude bool
	// WestLongitude is status bit 3.
	WestLongitude bool
	// LatitudeRaw is the unsigned on-wire latitude in millionths of a degree.
	LatitudeRaw uint32
	// LongitudeRaw is the unsigned on-wire longitude in millionths of a
	// degree.
	LongitudeRaw uint32
	// Latitude is LatitudeRaw divided by one million, negated when
	// SouthLatitude is set.
	Latitude float64
	// Longitude is LongitudeRaw divided by one million, negated when
	// WestLongitude is set.
	Longitude float64
	// Altitude is the altitude in metres.
	Altitude uint16
	// SpeedRaw is the on-wire speed in tenths of a kilometre per hour.
	SpeedRaw uint16
	// SpeedKPH is SpeedRaw divided by ten.
	SpeedKPH float64
	// Direction is the heading in degrees, zero being true north.
	Direction uint16
	// TimeBCD is the raw six-byte BCD timestamp.
	TimeBCD []byte
	// TimeDigits is TimeBCD as twelve characters, YYMMDDhhmmss.
	TimeDigits string
	// Time is the timestamp resolved in the caller's location. It is the zero
	// time when TimeBCD did not hold valid BCD digits or named an impossible
	// calendar field, in which case a finding is recorded.
	Time time.Time
	// TimeValid reports whether Time was resolved.
	TimeValid bool
	// Extras is the extra information list, in wire order.
	Extras []OracleTLV
}

// OracleFrame is one decoded JT/T 808 frame.
type OracleFrame struct {
	// Consumed is the number of bytes of the caller's input that this frame
	// occupied, including both delimiters. It never exceeds the length of the
	// input, so a caller can decode a stream by reslicing.
	Consumed int
	// Raw is a copy of those consumed input bytes, still escaped.
	Raw []byte
	// Payload is the unescaped header, body and checksum. All field offsets
	// are measured against it.
	Payload []byte
	// Header is the decoded header.
	Header OracleHeader
	// Body is a copy of the declared body bytes.
	Body []byte
	// Trailing is any payload left between the end of the declared body and
	// the checksum byte. It is normally empty; when it is not, a finding is
	// recorded.
	Trailing []byte
	// Checksum is the checksum byte carried by the frame.
	Checksum uint8
	// ComputedChecksum is the XOR this decoder computed over the header and
	// body. A decoded frame always has ComputedChecksum equal to Checksum,
	// because a mismatch is a fatal error.
	ComputedChecksum uint8
	// BodyKind names the body decoder that was applied, for example
	// "location_report", or "unknown" when the message identifier has no
	// decoder here.
	BodyKind string
	// Position is the decoded location report, non-nil only for message
	// 0x0200.
	Position *OraclePosition
	// Fields is every decoded field in wire order.
	Fields []OracleField
	// Findings records non-fatal anomalies: a body that did not match its
	// specified layout, a truncated extra information entry, a non-BCD
	// nibble, trailing bytes after the declared body. Findings never stop the
	// decode; they are compared like any other output.
	Findings []string
}
