// Package body implements the JT/T 808 message bodies.
//
// Every body is a plain struct with a DecodeBody/EncodeBody pair written
// against the sticky-error reader and writer in the codec package, so the two
// methods read as exact inverses of one another and decode-then-encode
// reproduces the original bytes. That property is what the round-trip tests
// assert, and it is what lets an archived frame be replayed later under a
// corrected device profile without losing a single byte.
//
// Bodies never interpret vendor-specific payloads. Parameter values, extra
// TLVs and pass-through content are carried as raw bytes, because their meaning
// comes from the compiled device profile rather than from the specification.
package body

import (
	"math"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

// upMsgIDs lists every uplink message identifier implemented in this file set.
//
// It exists so the fuzz target and the registration test can iterate the set
// without depending on messages owned by other files, which may or may not be
// present in a given build of the package.
// nameUnknown is the rendered form of an enum value the standard does not
// define. Devices do emit these, so it must be diagnosable rather than empty.
const nameUnknown = "unknown"

var upMsgIDs = []uint16{
	0x0001, 0x0002, 0x0003,
	0x0100, 0x0102,
	0x0104, 0x0107, 0x0108,
	0x0200, 0x0704,
	0x0800, 0x0801, 0x0900,
}

// upTimezone returns the location that BCD timestamps in this session are
// expressed in.
//
// The protocol carries no timezone, so the zone comes from the compiled device
// profile; getting it wrong shifts every trip and every alarm by hours. A
// session decoded without a profile (the fuzzer, the packet inspector) falls
// back to UTC rather than to a vendor default, so that an unconfigured decode
// is obviously unconverted instead of plausibly wrong.
func upTimezone(ctx message.Context) *time.Location {
	if ctx.Profile == nil || ctx.Profile.Timezone == nil {
		return time.UTC
	}
	return ctx.Profile.Timezone
}

// upManufacturerIDLen returns the width of the manufacturer identifier field.
//
// JT/T 808-2019 widened the terminal description fields because the 2013 widths
// could not hold the identifiers manufacturers were actually issuing: five
// bytes of manufacturer identifier became eleven. The width is therefore a
// property of the header dialect the frame was parsed under, not of the device.
func upManufacturerIDLen(v message.Version) int {
	switch v {
	case message.V2019:
		return 11
	case message.V2013, message.VersionUnspecified:
		// An unspecified edition is decoded as 2013: it is the narrower and
		// older dialect, so mis-guessing it truncates a registration rather
		// than swallowing the fields that follow.
		return 5
	default:
		return 5
	}
}

// upTerminalModelLen returns the width of the terminal model field: twenty
// bytes in the 2013 edition, thirty in 2019.
func upTerminalModelLen(v message.Version) int {
	switch v {
	case message.V2019:
		return 30
	case message.V2013, message.VersionUnspecified:
		return 20
	default:
		return 20
	}
}

// upTerminalIDLen returns the width of the terminal identifier field: seven
// bytes in the 2013 edition, thirty in 2019.
func upTerminalIDLen(v message.Version) int {
	switch v {
	case message.V2019:
		return 30
	case message.V2013, message.VersionUnspecified:
		return 7
	default:
		return 7
	}
}

// upFailReader forces the reader's sticky error when a nested decode failed.
//
// Sub-bodies (the location records inside a 0x0704 batch) are decoded through
// their own Reader so that a declared record length bounds the read. That
// nested failure has to surface on the outer Reader, which exposes no way to
// set an error directly, so the outer read is made to fail on purpose. The
// caller checks Err() once, exactly as for any other truncation.
func upFailReader(r *codec.Reader, field string) {
	if r.Err() != nil {
		return
	}
	r.Field(field).Bytes(r.Remaining() + 1)
}

// upFailWriter forces the writer's sticky error when a value cannot be
// represented in the width the wire format allocates for it, such as more than
// 255 parameters behind a one-byte count.
//
// A body decoded from the wire can never overflow: the counts were read from
// the same widths they are written back into. Only a hand-constructed body can,
// and it must fail loudly instead of emitting a silently truncated count.
func upFailWriter(w *codec.Writer, field, detail string) {
	w.Field(field).Text(detail, 0)
}

// upWriteLenPrefixed writes a one-byte length followed by that many bytes of
// protocol-encoded text.
//
// The length counts ENCODED bytes, not the UTF-8 length of the Go string. JT/T
// 808 specifies GBK, where one rune commonly occupies two bytes, so counting
// the string would emit a prefix that disagrees with the payload behind it and
// the frame could never be re-parsed. The encoded count is only known after
// encoding, so a placeholder is written first and patched in place.
func upWriteLenPrefixed(w *codec.Writer, name, s string) {
	start := w.Len()
	w.Field(name + "_len").U8(0)
	w.Field(name).Text(s, -1)
	if w.Err() != nil {
		return
	}
	n := w.Len() - start - 1
	if n > math.MaxUint8 {
		// Re-encoding into a byte-wide field is how an over-long value
		// becomes the writer's sticky error without reaching into its
		// internals.
		w.Field(name).Text(s, math.MaxUint8)
		return
	}
	w.Bytes()[start] = byte(n)
}
