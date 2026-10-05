// Package body implements the JT/T 808 and JT/T 1078 message bodies.
//
// JT/T 1078 is an extension of JT/T 808, not a separate protocol. Its
// signalling messages ride the same control link with identical framing and
// headers, so they are ordinary [message.Body] implementations registered into
// the same registry. Only the media stream itself, a second TCP connection
// carrying its own "01cd" magic, lives elsewhere.
package body

import (
	"fmt"
	"math"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

// JT/T 1078 signalling message identifiers.
//
// Note that 1078 breaks the JT/T 808 convention that uplink identifiers are
// below 0x8000 and downlink identifiers at or above it: 0x1003 and 0x1205 are
// device-to-platform despite their low identifiers. The direction is therefore
// carried by the body type, never inferred from the identifier.
const (
	// MsgAVAttributes is 0x1003, upload of audio/video attributes (uplink).
	MsgAVAttributes uint16 = 0x1003
	// MsgResourceList is 0x1205, upload of the stored resource list (uplink).
	MsgResourceList uint16 = 0x1205
	// MsgFileUploadComplete is 0x1206, file upload completion notice (uplink).
	MsgFileUploadComplete uint16 = 0x1206
	// MsgRealtimeAVRequest is 0x9101, the real-time audio/video request
	// (downlink).
	MsgRealtimeAVRequest uint16 = 0x9101
	// MsgRealtimeAVControl is 0x9102, real-time transmission control
	// (downlink).
	MsgRealtimeAVControl uint16 = 0x9102
	// MsgRealtimeAVStatus is 0x9105, the transmission status notification
	// (uplink).
	MsgRealtimeAVStatus uint16 = 0x9105
	// MsgPlaybackRequest is 0x9201, the remote playback request (downlink).
	MsgPlaybackRequest uint16 = 0x9201
	// MsgPlaybackControl is 0x9202, remote playback control (downlink).
	MsgPlaybackControl uint16 = 0x9202
	// MsgResourceQuery is 0x9205, query of the stored resource list
	// (downlink).
	MsgResourceQuery uint16 = 0x9205
	// MsgFileUploadCommand is 0x9206, the file upload command (downlink).
	MsgFileUploadCommand uint16 = 0x9206
	// MsgFileUploadControl is 0x9207, file upload control (downlink).
	MsgFileUploadControl uint16 = 0x9207
)

// DataType selects what the device streams in a 0x9101 real-time request.
//
// The values are not a bitmask: a request asks for exactly one mode, and
// intercom, listen-in and broadcast are half-duplex variants that reuse the
// same stream connection in one or both directions.
type DataType uint8

// Real-time data types.
const (
	// DataTypeAudioVideo streams audio and video together.
	DataTypeAudioVideo DataType = 0
	// DataTypeVideoOnly streams video with no audio track.
	DataTypeVideoOnly DataType = 1
	// DataTypeTwoWayIntercom is bidirectional audio between cab and operator.
	DataTypeTwoWayIntercom DataType = 2
	// DataTypeListenIn is one-way audio from the vehicle, with no return path
	// and no indication in the cab.
	DataTypeListenIn DataType = 3
	// DataTypeBroadcast is one-way audio to the vehicle's speaker.
	DataTypeBroadcast DataType = 4
	// DataTypePassThrough carries vendor-defined transparent data.
	DataTypePassThrough DataType = 5
)

// String implements [fmt.Stringer].
func (d DataType) String() string {
	switch d {
	case DataTypeAudioVideo:
		return "audio+video"
	case DataTypeVideoOnly:
		return "video"
	case DataTypeTwoWayIntercom:
		return "two-way intercom"
	case DataTypeListenIn:
		return "listen-in"
	case DataTypeBroadcast:
		return "broadcast"
	case DataTypePassThrough:
		return "pass-through"
	default:
		return fmt.Sprintf("DataType(%d)", uint8(d))
	}
}

// StreamType selects the main or sub stream of a channel for live viewing.
//
// This is an operational cost control, not a quality preference. A main stream
// is typically 1080p at two to four megabits; a sub stream is typically CIF or
// D1 at a few hundred kilobits. Over a metered mobile link the difference is
// roughly an order of magnitude in data spend per viewing minute, so live view
// defaults to [StreamTypeSub] and only escalates to the main stream when an
// operator explicitly asks for detail.
type StreamType uint8

// Stream selection for 0x9101 and 0x9102.
const (
	// StreamTypeMain is the full-resolution encoder output.
	StreamTypeMain StreamType = 0
	// StreamTypeSub is the low-bitrate encoder output, and the correct default
	// for live viewing over a mobile network.
	StreamTypeSub StreamType = 1
)

// String implements [fmt.Stringer].
func (s StreamType) String() string {
	switch s {
	case StreamTypeMain:
		return "main"
	case StreamTypeSub:
		return "sub"
	default:
		return fmt.Sprintf("StreamType(%d)", uint8(s))
	}
}

// MediaType selects which tracks a playback, query or upload applies to.
//
// It is a different enumeration from [DataType] even though both occupy one
// byte and both describe "what media": 0x9101 asks for a live mode, whereas
// 0x9201, 0x9205 and 0x9206 filter stored material.
type MediaType uint8

// Stored media types.
const (
	// MediaTypeAudioVideo matches recordings holding both tracks.
	MediaTypeAudioVideo MediaType = 0
	// MediaTypeAudio matches audio-only recordings.
	MediaTypeAudio MediaType = 1
	// MediaTypeVideo matches video-only recordings.
	MediaTypeVideo MediaType = 2
	// MediaTypeAudioOrVideo matches recordings holding either track, that is,
	// it applies no filter.
	MediaTypeAudioOrVideo MediaType = 3
)

// StreamFilter selects which streams a stored-media operation applies to.
//
// It is deliberately distinct from [StreamType]: in 0x9201, 0x9205 and 0x9206
// the value zero means "no filter" rather than "main stream", so reusing
// [StreamType] here would silently turn an unfiltered query into a main-stream
// query. The specification gives the two bytes the same name, which is the
// single most confusing point in the 1078 signalling set.
type StreamFilter uint8

// Stored stream filters.
const (
	// StreamFilterAll applies no stream filter.
	StreamFilterAll StreamFilter = 0
	// StreamFilterMain matches main-stream recordings.
	StreamFilterMain StreamFilter = 1
	// StreamFilterSub matches sub-stream recordings.
	StreamFilterSub StreamFilter = 2
)

// StorageType selects which of the device's storage media to consult.
//
// Dashcams commonly carry a primary SD card plus a mirrored backup card, so
// that a card pulled by a driver after an incident does not take the only copy
// with it.
type StorageType uint8

// Storage selections.
const (
	// StorageTypeAll applies no storage filter.
	StorageTypeAll StorageType = 0
	// StorageTypeMain is the primary storage medium.
	StorageTypeMain StorageType = 1
	// StorageTypeBackup is the mirrored backup medium.
	StorageTypeBackup StorageType = 2
)

// mdUnboundedBCD is the all-zero BCD timestamp.
//
// JT/T 1078 uses it as a sentinel in the resource query and file upload
// bodies: an all-zero start means "from the earliest recording held" and an
// all-zero end means "up to the newest". It is not a date, so it decodes to
// the zero [time.Time] rather than to the year 2000.
const mdUnboundedBCD = "000000000000"

// mdLoc resolves the timezone a device's BCD timestamps are expressed in.
//
// The protocol carries no zone. Getting this wrong does not fail loudly; it
// shifts every recording index and every playback seek by whole hours, which
// surfaces as "the video for the crash is missing" long after the fact.
func mdLoc(ctx message.Context) *time.Location {
	if ctx.Profile == nil || ctx.Profile.Timezone == nil {
		return time.UTC
	}
	return ctx.Profile.Timezone
}

// mdReadTime reads a six-byte BCD timestamp, mapping the all-zero sentinel to
// the zero [time.Time]. A non-decimal nibble is a decode failure recorded on
// the reader, never a coerced value.
func mdReadTime(r *codec.Reader, name string, loc *time.Location) time.Time {
	s := r.Field(name).BCD(6)
	if s == "" || s == mdUnboundedBCD {
		return time.Time{}
	}
	t, err := codec.ParseBCDTime(s, loc)
	if err != nil {
		// An impossible date is a device deviation, not something to
		// normalise: rolling 30 February into 1 March would silently move a
		// playback seek and break the frame's round-trip. Poison the reader so
		// the caller's single Err() check sees it.
		r.Field(name).Bytes(r.Remaining() + 1)
		return time.Time{}
	}
	return t
}

// mdWriteTime mirrors [mdReadTime], writing the all-zero sentinel for a zero
// time so that an unbounded query round-trips byte for byte.
func mdWriteTime(w *codec.Writer, name string, t time.Time, loc *time.Location) {
	if t.IsZero() {
		w.Field(name).BCD(mdUnboundedBCD, 6)
		return
	}
	w.Field(name).BCDTime(t, loc)
}

// mdReadLenPrefixed reads a one-byte length followed by that many bytes of
// protocol-encoded text.
//
// A declared length longer than the remaining body is the classic hostile
// input in this protocol family, and it is exactly how a malformed 0x9206 from
// a cheap firmware would take down a fleet's gateway. The sticky reader turns
// it into a recorded [codec.DecodeError] and an empty string, so the caller
// sees a finding rather than a panic.
func mdReadLenPrefixed(r *codec.Reader, name string) string {
	n := r.Field(name + "_len").U8()
	return r.Field(name).Text(int(n))
}

// mdWriteLenPrefixed mirrors [mdReadLenPrefixed].
//
// The length is the length of the encoded bytes, not of the UTF-8 string: the
// profile may bind GBK, where one rune can occupy two bytes. Since that count
// is only known after encoding, a placeholder byte is written first and
// patched in place afterwards.
func mdWriteLenPrefixed(w *codec.Writer, name, s string) {
	start := w.Len()
	w.Field(name + "_len").U8(0)
	w.Field(name).Text(s, -1)
	if w.Err() != nil {
		return
	}
	n := w.Len() - start - 1
	if n > math.MaxUint8 {
		// Re-encoding into a byte-wide field is how an over-long value is
		// turned into the writer's sticky error without this package needing
		// access to the writer's internals.
		w.Field(name).Text(s, math.MaxUint8)
		return
	}
	w.Bytes()[start] = byte(n)
}
