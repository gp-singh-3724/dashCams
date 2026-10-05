// Package packet implements the JT/T 1078 media stream packet: the header and
// body carried on the separate TCP connection a device dials out for audio and
// video, distinct from the JT/T 808 control link.
//
// The format is RTP-derived but it is not RTP. It borrows the first two bytes
// of the RTP fixed header (the V/P/X/CC byte and the M+PT byte) and then
// diverges completely: a four byte magic precedes them, the SSRC is replaced by
// a BCD terminal identifier, and the tail carries 1078-specific framing fields.
// A JT/T 1078 packet must never be handed to an RTP stack; it will be parsed as
// something else entirely.
//
// The wire layout, big-endian throughout:
//
//	magic               4  0x30 0x31 0x63 0x64, ASCII "01cd"
//	V/P/X/CC            1  RTP style, 0x81 in practice
//	M + PT              1  bit 7 marker, bits 0-6 payload type
//	sequence            2
//	terminal id         6 or 10  BCD, see below
//	logical channel     1
//	dataType+fragment   1  high nibble data type, low nibble fragment
//	timestamp           8  ms since the Unix epoch; ABSENT when dataType is 4
//	lastIFrameInterval  2  ms; video only (dataType 0, 1, 2)
//	lastFrameInterval   2  ms; video only
//	bodyLength          2
//	body                <= 950 bytes
//
// # The terminal identifier ambiguity
//
// JT/T 1078-2016 was written against JT/T 808-2013, whose terminal identifier
// is BCD[6], twelve digits. Devices in this fleet are mandated to speak JT/T
// 808-2019, whose identifier is BCD[10], twenty digits, because a fifteen digit
// IMEI does not fit in twelve. Pairing a 2016 media specification with a 2019
// control specification leaves the media header width genuinely ambiguous, and
// vendors resolve it inconsistently: some widen the field to match 808-2019,
// some keep the 2016 width and truncate or zero-pad the identifier.
//
// Nothing in a single packet says which was chosen. Choosing wrong shifts every
// field after the identifier by four bytes, so bodyLength is read from the
// wrong place and the parser desynchronises on the very first packet, producing
// a stream of plausible looking garbage rather than an error.
//
// This package therefore never assumes a width. [Parse] takes an explicit
// [Layout], and [Probe] resolves the width empirically from a sample of the
// connection by scoring both candidates and, decisively, by checking whether
// each candidate re-synchronises on the magic at every packet boundary. When
// the evidence does not separate the two, [Probe] reports
// [ConfidenceAmbiguous] rather than picking one. Silently defaulting is the
// exact failure this package exists to prevent.
//
// Everything here is a pure function over byte slices: no I/O, no clock, no
// logging, so the whole package can be fuzzed to exhaustion.
package packet

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"
)

// MagicLen is the length of the packet magic in bytes.
const MagicLen = 4

// MaxBodyLen is the largest body JT/T 1078 permits in one packet.
const MaxBodyLen = 950

// Magic is the four byte packet marker, ASCII "01cd". Every packet begins with
// it, which is what makes re-synchronisation after a desync possible at all.
var Magic = [MagicLen]byte{0x30, 0x31, 0x63, 0x64}

// Terminal identifier widths, in bytes of BCD.
const (
	// TerminalIDWidth2013 is the BCD[6] identifier of JT/T 808-2013, which is
	// what JT/T 1078-2016 was written against. Twelve digits.
	TerminalIDWidth2013 = 6
	// TerminalIDWidth2019 is the BCD[10] identifier of JT/T 808-2019, wide
	// enough for a fifteen digit IMEI. Twenty digits.
	TerminalIDWidth2019 = 10
)

// Layout describes the parts of the header that the specification does not
// pin down. Today that is only the terminal identifier width; the type exists
// so that resolving it stays an explicit, inspectable decision at every call
// site instead of a constant buried in the parser.
type Layout struct {
	// TerminalIDWidth is the width of the BCD terminal identifier in bytes,
	// either [TerminalIDWidth2013] or [TerminalIDWidth2019].
	TerminalIDWidth int
}

// Predefined layouts for the two candidate terminal identifier widths.
var (
	// Layout2013 is the BCD[6] header of JT/T 1078-2016 paired with JT/T
	// 808-2013.
	Layout2013 = Layout{TerminalIDWidth: TerminalIDWidth2013}
	// Layout2019 is the BCD[10] header used by vendors that widened the field
	// to match JT/T 808-2019.
	Layout2019 = Layout{TerminalIDWidth: TerminalIDWidth2019}
)

// CandidateLayouts are the two layouts [Probe] scores against each other, in a
// stable order.
var CandidateLayouts = [2]Layout{Layout2013, Layout2019}

// Valid reports whether the layout names a terminal identifier width this
// package can parse.
func (l Layout) Valid() bool {
	return l.TerminalIDWidth == TerminalIDWidth2013 || l.TerminalIDWidth == TerminalIDWidth2019
}

// String renders the layout for diagnostics.
func (l Layout) String() string {
	return "BCD[" + strconv.Itoa(l.TerminalIDWidth) + "]"
}

// HeaderLen returns the header length in bytes for a packet of the given data
// type under this layout, or zero when either the layout or the data type is
// not one this package parses.
//
// The length depends on the data type because two groups of fields are
// conditional: pass-through packets carry no timestamp, and only video packets
// carry the two frame interval fields.
func (l Layout) HeaderLen(dt DataType) int {
	if !l.Valid() || !dt.Valid() {
		return 0
	}
	// magic + V/P/X/CC + M/PT + sequence + terminal id + channel + type/frag.
	n := MagicLen + 1 + 1 + 2 + l.TerminalIDWidth + 1 + 1
	if dt.HasTimestamp() {
		n += 8
	}
	if dt.HasFrameIntervals() {
		n += 4
	}
	return n + 2 // bodyLength
}

// DataType is the high nibble of the combined dataType/fragment byte. It
// selects which conditional header fields are present, so a value this package
// does not know is a hard error rather than a tolerated unknown: guessing the
// header width from an unknown type is how a stream silently desynchronises.
type DataType uint8

// Data types defined by JT/T 1078.
const (
	// DataTypeIFrame is a video I-frame.
	DataTypeIFrame DataType = 0
	// DataTypePFrame is a video P-frame.
	DataTypePFrame DataType = 1
	// DataTypeBFrame is a video B-frame.
	DataTypeBFrame DataType = 2
	// DataTypeAudio is an audio frame. It carries a timestamp but no frame
	// intervals.
	DataTypeAudio DataType = 3
	// DataTypePassThrough is transparently forwarded data. It carries neither a
	// timestamp nor frame intervals, making its header the shortest of all.
	DataTypePassThrough DataType = 4
)

// MaxDataType is the largest data type value this package recognises.
const MaxDataType = DataTypePassThrough

// Valid reports whether d is a data type defined by JT/T 1078.
func (d DataType) Valid() bool { return d <= MaxDataType }

// IsVideo reports whether d denotes a video frame.
func (d DataType) IsVideo() bool {
	switch d {
	case DataTypeIFrame, DataTypePFrame, DataTypeBFrame:
		return true
	case DataTypeAudio, DataTypePassThrough:
		return false
	default:
		return false
	}
}

// HasTimestamp reports whether a packet of this data type carries the eight
// byte timestamp. Every type except pass-through does.
func (d DataType) HasTimestamp() bool {
	switch d {
	case DataTypeIFrame, DataTypePFrame, DataTypeBFrame, DataTypeAudio:
		return true
	case DataTypePassThrough:
		return false
	default:
		return false
	}
}

// HasFrameIntervals reports whether a packet of this data type carries the two
// interval fields. Only video does.
func (d DataType) HasFrameIntervals() bool { return d.IsVideo() }

// String implements fmt.Stringer.
func (d DataType) String() string {
	switch d {
	case DataTypeIFrame:
		return "i-frame"
	case DataTypePFrame:
		return "p-frame"
	case DataTypeBFrame:
		return "b-frame"
	case DataTypeAudio:
		return "audio"
	case DataTypePassThrough:
		return "pass-through"
	default:
		return "data type " + strconv.Itoa(int(d))
	}
}

// Fragment is the low nibble of the combined dataType/fragment byte. It places
// the packet within a frame that was split across several packets because the
// body is capped at [MaxBodyLen].
type Fragment uint8

// Fragment positions defined by JT/T 1078.
const (
	// FragmentAtomic means the packet holds a complete frame.
	FragmentAtomic Fragment = 0
	// FragmentFirst means the packet holds the first part of a frame.
	FragmentFirst Fragment = 1
	// FragmentLast means the packet holds the last part of a frame.
	FragmentLast Fragment = 2
	// FragmentMiddle means the packet holds a middle part of a frame.
	FragmentMiddle Fragment = 3
)

// MaxFragment is the largest fragment value this package recognises.
const MaxFragment = FragmentMiddle

// Valid reports whether f is a fragment position defined by JT/T 1078.
func (f Fragment) Valid() bool { return f <= MaxFragment }

// String implements fmt.Stringer.
func (f Fragment) String() string {
	switch f {
	case FragmentAtomic:
		return "atomic"
	case FragmentFirst:
		return "first"
	case FragmentLast:
		return "last"
	case FragmentMiddle:
		return "middle"
	default:
		return "fragment " + strconv.Itoa(int(f))
	}
}

// PayloadType is the low seven bits of the M+PT byte, identifying the codec.
type PayloadType uint8

// Payload types assigned by JT/T 1078.
const (
	// PayloadTypeG711A is G.711 A-law audio.
	PayloadTypeG711A PayloadType = 6
	// PayloadTypeG711U is G.711 mu-law audio.
	PayloadTypeG711U PayloadType = 7
	// PayloadTypeG726 is G.726 audio.
	PayloadTypeG726 PayloadType = 8
	// PayloadTypeJPEG is Motion JPEG video.
	PayloadTypeJPEG PayloadType = 26
	// PayloadTypeH264 is H.264 video.
	PayloadTypeH264 PayloadType = 98
	// PayloadTypeH265 is H.265 video.
	PayloadTypeH265 PayloadType = 99
)

// String implements fmt.Stringer.
func (p PayloadType) String() string {
	switch p {
	case PayloadTypeG711A:
		return "G.711A"
	case PayloadTypeG711U:
		return "G.711U"
	case PayloadTypeG726:
		return "G.726"
	case PayloadTypeJPEG:
		return "JPEG"
	case PayloadTypeH264:
		return "H.264"
	case PayloadTypeH265:
		return "H.265"
	default:
		return "payload type " + strconv.Itoa(int(p))
	}
}

// Packet is one decoded JT/T 1078 media packet.
//
// Body aliases the buffer passed to [Parse] rather than copying it, so a
// gateway can hand a frame assembler a slice without an allocation per packet.
// Callers that retain a packet beyond the lifetime of that buffer must use
// [Packet.Clone].
type Packet struct {
	// Version is the raw V/P/X/CC byte, 0x81 in practice. It is kept whole
	// because its RTP meaning does not apply here and vendors vary.
	Version uint8
	// Marker is bit 7 of the M+PT byte. For video it marks the last packet of
	// a frame.
	Marker bool
	// PayloadType is the codec, bits 0-6 of the M+PT byte.
	PayloadType PayloadType
	// Sequence increments by one per packet on this connection and wraps.
	Sequence uint16
	// TerminalID is the decoded BCD identifier, twelve or twenty digits
	// depending on the [Layout] used to parse it. Leading zeroes are preserved,
	// so it is a string rather than a number.
	TerminalID string
	// LogicalChannel is the camera or microphone channel number.
	LogicalChannel uint8
	// DataType selects which conditional fields the packet carried.
	DataType DataType
	// Fragment places the packet within a fragmented frame.
	Fragment Fragment
	// Timestamp is milliseconds since the Unix epoch, zero when the data type
	// carries no timestamp. Check [DataType.HasTimestamp] before reading it.
	Timestamp uint64
	// LastIFrameInterval is milliseconds since the previous I-frame, zero when
	// the data type carries no intervals.
	LastIFrameInterval uint16
	// LastFrameInterval is milliseconds since the previous frame of any kind,
	// zero when the data type carries no intervals.
	LastFrameInterval uint16
	// Body is the media payload, at most [MaxBodyLen] bytes. It aliases the
	// buffer passed to [Parse].
	Body []byte
}

// MaxTimestampMS is the largest [Packet.Timestamp] this package converts to a
// time without wrapping.
//
// A time.Time and a time.Duration both count in an int64, so a millisecond
// value above this converts to an instant BEFORE the epoch: uint64 to int64
// wraps negative, and the nanosecond multiplication overflows. The field is
// eight unsigned bytes straight off the wire from a device whose clock this
// package already assumes may be badly wrong, so the value is not hypothetical.
const MaxTimestampMS = uint64(math.MaxInt64) / uint64(time.Millisecond)

// Time returns the packet timestamp as a UTC time, or the zero time when the
// data type carries no timestamp.
//
// A timestamp above [MaxTimestampMS] saturates there rather than wrapping into
// the past. Silently returning a pre-epoch instant is the worst outcome
// available: it looks like an ordinary time, so it propagates into a recording
// index or a container header and nothing downstream can tell it from a real
// one. A saturated timestamp is obviously absurd, which is what an operator
// needs to see when a device's clock is broken.
func (p Packet) Time() time.Time {
	if !p.DataType.HasTimestamp() {
		return time.Time{}
	}
	ms := p.Timestamp
	if ms > MaxTimestampMS {
		ms = MaxTimestampMS
	}
	return time.UnixMilli(int64(ms)).UTC()
}

// Clone returns a copy of p whose Body owns its bytes, so the packet outlives
// the buffer it was parsed from.
func (p Packet) Clone() Packet {
	out := p
	if p.Body != nil {
		out.Body = make([]byte, len(p.Body))
		copy(out.Body, p.Body)
	}
	return out
}

// Sentinel errors. Every error returned by this package wraps one of these, so
// callers classify with errors.Is and render with errors.As on [PacketError].
var (
	// ErrBadMagic indicates the four bytes at the start of the packet are not
	// [Magic]. On a media connection this normally means the stream is
	// desynchronised, which in turn usually means the [Layout] is wrong.
	ErrBadMagic = errors.New("packet: bad magic")

	// ErrShortPacket indicates the buffer ended inside the header or the body.
	// On a stream this is the ordinary "need more bytes" condition; on a
	// complete datagram it is a malformed packet.
	ErrShortPacket = errors.New("packet: short packet")

	// ErrBodyTooLarge indicates a bodyLength above [MaxBodyLen]. It is a strong
	// hint that the length was read from the wrong offset, which is what a
	// wrong terminal identifier width does.
	ErrBodyTooLarge = errors.New("packet: body exceeds maximum length")

	// ErrAmbiguousLayout indicates the terminal identifier width could not be
	// resolved. See the package documentation.
	ErrAmbiguousLayout = errors.New("packet: ambiguous terminal id width")

	// ErrInvalidLayout indicates a [Layout] naming a terminal identifier width
	// other than [TerminalIDWidth2013] or [TerminalIDWidth2019].
	ErrInvalidLayout = errors.New("packet: invalid layout")

	// ErrInvalidTerminalID indicates a terminal identifier that is not valid
	// BCD, or that does not fit the layout's width. Like [ErrBodyTooLarge] this
	// is reported rather than repaired, because the usual cause is a wrong
	// width rather than a wrong device.
	ErrInvalidTerminalID = errors.New("packet: invalid terminal id")

	// ErrUnknownDataType indicates a data type nibble above [MaxDataType]. The
	// data type decides which conditional fields follow, so parsing cannot
	// continue past one this package does not know.
	ErrUnknownDataType = errors.New("packet: unknown data type")

	// ErrUnknownFragment indicates a fragment nibble above [MaxFragment]. It
	// shares a byte with the data type, so like [ErrUnknownDataType] it is a
	// symptom of parsing with the wrong terminal identifier width rather than
	// of a device that merely mislabelled one packet.
	ErrUnknownFragment = errors.New("packet: unknown fragment position")
)

// PacketError locates a packet failure precisely enough to render it.
//
// Offset is not diagnostic padding: the console's packet inspector highlights
// the offending bytes from it, and the conformance harness groups vendor
// deviations by it. "Which byte did this device get wrong" is asked constantly,
// so the answer is carried in the type.
type PacketError struct {
	// Offset is the byte offset at which the failure was detected, measured in
	// the buffer that was passed in.
	Offset int
	// Detail describes the specifics, such as the field name and the value it
	// carried.
	Detail string
	// Reason is the underlying sentinel.
	Reason error
}

// Error implements error.
func (e *PacketError) Error() string {
	return fmt.Sprintf("packet: offset %d: %v: %s", e.Offset, e.Reason, e.Detail)
}

// Unwrap returns the underlying sentinel so callers can test with errors.Is.
func (e *PacketError) Unwrap() error { return e.Reason }
