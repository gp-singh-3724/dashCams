// Package gbk converts between Go's UTF-8 strings and JT/T 808 protocol text.
//
// JT/T 808 specifies GBK for every string a device sends: manufacturer
// identifier, terminal model, plate number, driver name, text message bodies.
// It is not UTF-8, and it is not Unicode-complete. Some vendor firmware ships
// UTF-8 anyway despite the specification, so which codec applies is a device
// profile decision ([profile.StringEncoding]) rather than a constant, and the
// codec is injected into [codec.Reader] and [codec.Writer].
//
// # Decoding never fails
//
// The usual way to decode text of uncertain encoding is to replace anything
// undecodable with U+FFFD. That is exactly wrong here.
//
// A byte that is not valid GBK is not noise to be tidied away: it is the
// evidence that a vendor deviated from the specification, which is the single
// most valuable thing this platform extracts from a packet capture. Collapsing
// 0xAA 0xA1 into "<?>" destroys the deviation while leaving a plausible-looking
// string behind, so the finding is never filed, the profile is never corrected,
// and the archived frame can never be replayed.
//
// So [Codec.DecodeString] never fails and never emits U+FFFD. Any byte that
// cannot be decoded is rendered in a reversible escape form instead:
//
//	\x{A1}    one undecodable byte, two uppercase hex digits
//	\\        a literal backslash, so the escape form is unambiguous
//
// The escape character is itself escaped, so an escaped string parses back to
// exactly one byte sequence. That gives the property the archive depends on,
// asserted by FuzzRoundTrip over arbitrary bytes:
//
//	EncodeString(DecodeString(b)) == b    for every b
//
// The round trip is guaranteed by construction rather than by trusting the GBK
// tables: every candidate decode is re-encoded and compared against the source
// bytes before it is accepted, and anything that does not reproduce them
// exactly is escaped instead. A GBK sequence that maps to a Unicode code point
// with no way back therefore degrades to an escape rather than to silent
// corruption.
//
// The escaped form is the canonical representation of protocol text on this
// platform. A caller handing text to [Codec.EncodeString] must escape a literal
// backslash as "\\"; an unescaped one is an error rather than a guess, because
// guessing would break the round trip.
//
// # Padding is not decoding
//
// JT/T 808 fixed-width string fields are zero-padded or space-padded to their
// declared width. Trimming that padding is a presentation decision and is kept
// out of the codec: [Codec.DecodeString] returns the padded form so the packet
// inspector can show the field exactly as it arrived, and [TrimPadding] and
// [TrimPaddingBytes] are applied by callers that want the logical value.
package gbk
