package packet

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strconv"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
)

// Parse decodes one packet from the front of b under layout l, returning the
// packet and the number of bytes consumed.
//
// b may hold more than one packet: the return value is the consumed length, so
// a stream reader advances by it and calls Parse again. The returned
// [Packet.Body] aliases b; see [Packet.Clone].
//
// The error is a [*PacketError] wrapping one of [ErrBadMagic],
// [ErrShortPacket], [ErrBodyTooLarge], [ErrInvalidTerminalID],
// [ErrUnknownDataType], [ErrUnknownFragment] or [ErrInvalidLayout]. Each is a
// distinct finding:
// short is the ordinary "more bytes needed" on a stream, whereas bad magic, an
// oversized body and an invalid terminal identifier are the three symptoms of
// parsing with the wrong terminal identifier width. Seeing them at the start of
// a connection means the [Layout] should be re-resolved with [Probe] rather
// than the packet retried.
func Parse(b []byte, l Layout) (Packet, int, error) {
	var p Packet
	if !l.Valid() {
		return p, 0, &PacketError{
			Offset: 0,
			Detail: "terminal id width " + strconv.Itoa(l.TerminalIDWidth) + " is neither 6 nor 10",
			Reason: ErrInvalidLayout,
		}
	}

	r := codec.NewReader(b, nil)

	magic := r.Field("magic").Bytes(MagicLen)
	if err := readerError(r); err != nil {
		return p, 0, err
	}
	if !bytes.Equal(magic, Magic[:]) {
		return p, 0, &PacketError{
			Offset: 0,
			Detail: "magic 0x" + hex.EncodeToString(magic),
			Reason: ErrBadMagic,
		}
	}

	p.Version = r.Field("v/p/x/cc").U8()
	mpt := r.Field("m+pt").U8()
	p.Marker = mpt&0x80 != 0
	p.PayloadType = PayloadType(mpt & 0x7F)
	p.Sequence = r.Field("sequence").U16()
	p.TerminalID = r.Field("terminal id").BCD(l.TerminalIDWidth)

	p.LogicalChannel = r.Field("logical channel").U8()
	typeOffset := r.Offset()
	df := r.Field("datatype+fragment").U8()
	if err := readerError(r); err != nil {
		return Packet{}, 0, err
	}
	p.DataType = DataType(df >> 4)
	p.Fragment = Fragment(df & 0x0F)
	if !p.DataType.Valid() {
		return Packet{}, 0, &PacketError{
			Offset: typeOffset,
			Detail: "data type nibble " + strconv.Itoa(int(p.DataType)),
			Reason: ErrUnknownDataType,
		}
	}
	// The fragment nibble is validated for the same reason as the data type
	// beside it: both share one byte, so a value outside 0-3 is evidence that
	// this byte is not the byte it was taken for — which is what a wrong
	// terminal identifier width produces. Passing an undefined position on to
	// the reassembler leaves it choosing between silently discarding the packet
	// and guessing which end of a frame it belongs to, and both lose bytes with
	// nothing recorded. Rejecting here keeps that decision where the evidence
	// is.
	if !p.Fragment.Valid() {
		return Packet{}, 0, &PacketError{
			Offset: typeOffset,
			Detail: "fragment nibble " + strconv.Itoa(int(p.Fragment)),
			Reason: ErrUnknownFragment,
		}
	}

	if p.DataType.HasTimestamp() {
		p.Timestamp = r.Field("timestamp").U64()
	}
	if p.DataType.HasFrameIntervals() {
		p.LastIFrameInterval = r.Field("last i-frame interval").U16()
		p.LastFrameInterval = r.Field("last frame interval").U16()
	}

	lengthOffset := r.Offset()
	bodyLen := r.Field("body length").U16()
	if err := readerError(r); err != nil {
		return Packet{}, 0, err
	}
	if int(bodyLen) > MaxBodyLen {
		return Packet{}, 0, &PacketError{
			Offset: lengthOffset,
			Detail: "body length " + strconv.Itoa(int(bodyLen)) + " exceeds " + strconv.Itoa(MaxBodyLen),
			Reason: ErrBodyTooLarge,
		}
	}

	p.Body = r.Field("body").Bytes(int(bodyLen))
	if err := readerError(r); err != nil {
		return Packet{}, 0, err
	}
	return p, r.Offset(), nil
}

// Append encodes p under layout l and appends it to dst, returning the extended
// slice. It is the inverse of [Parse] and exists for the simulator and the
// conformance corpus, which have to emit both candidate layouts on demand.
//
// The terminal identifier must be decimal digits and must fit the layout's
// width; it is left-padded with zeroes, matching how devices pad a short
// identifier.
func (p Packet) Append(dst []byte, l Layout) ([]byte, error) {
	if !l.Valid() {
		return nil, &PacketError{
			Offset: 0,
			Detail: "terminal id width " + strconv.Itoa(l.TerminalIDWidth) + " is neither 6 nor 10",
			Reason: ErrInvalidLayout,
		}
	}
	if !p.DataType.Valid() {
		return nil, &PacketError{
			Offset: 0,
			Detail: "data type " + strconv.Itoa(int(p.DataType)),
			Reason: ErrUnknownDataType,
		}
	}
	if !p.Fragment.Valid() {
		return nil, &PacketError{
			Offset: 0,
			Detail: "fragment " + strconv.Itoa(int(p.Fragment)),
			Reason: ErrUnknownFragment,
		}
	}
	if len(p.Body) > MaxBodyLen {
		return nil, &PacketError{
			Offset: 0,
			Detail: "body length " + strconv.Itoa(len(p.Body)) + " exceeds " + strconv.Itoa(MaxBodyLen),
			Reason: ErrBodyTooLarge,
		}
	}
	id, err := encodeBCD(p.TerminalID, l.TerminalIDWidth)
	if err != nil {
		return nil, err
	}

	out := dst
	out = append(out, Magic[:]...)
	out = append(out, p.Version)
	mpt := byte(p.PayloadType) & 0x7F
	if p.Marker {
		mpt |= 0x80
	}
	out = append(out, mpt)
	out = appendU16(out, p.Sequence)
	out = append(out, id...)
	out = append(out, p.LogicalChannel, byte(p.DataType)<<4|byte(p.Fragment)&0x0F)
	if p.DataType.HasTimestamp() {
		out = appendU64(out, p.Timestamp)
	}
	if p.DataType.HasFrameIntervals() {
		out = appendU16(out, p.LastIFrameInterval)
		out = appendU16(out, p.LastFrameInterval)
	}
	out = appendU16(out, uint16(len(p.Body)))
	return append(out, p.Body...), nil
}

// encodeBCD packs decimal digits into width bytes, left-padded with zeroes.
func encodeBCD(digits string, width int) ([]byte, error) {
	if len(digits) > width*2 {
		return nil, &PacketError{
			Offset: 0,
			Detail: strconv.Itoa(len(digits)) + " digits do not fit BCD[" + strconv.Itoa(width) + "]",
			Reason: ErrInvalidTerminalID,
		}
	}
	padded := make([]byte, width*2)
	pad := width*2 - len(digits)
	for i := range pad {
		padded[i] = '0'
	}
	for i := range len(digits) {
		c := digits[i]
		if c < '0' || c > '9' {
			return nil, &PacketError{
				Offset: 0,
				Detail: "terminal id contains " + strconv.QuoteRune(rune(c)),
				Reason: ErrInvalidTerminalID,
			}
		}
		padded[pad+i] = c
	}
	out := make([]byte, width)
	for i := range width {
		out[i] = (padded[i*2]-'0')<<4 | (padded[i*2+1] - '0')
	}
	return out, nil
}

// appendU16 appends v big-endian.
func appendU16(dst []byte, v uint16) []byte {
	return append(dst, byte(v>>8), byte(v))
}

// appendU64 appends v big-endian.
func appendU64(dst []byte, v uint64) []byte {
	return append(dst,
		byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32),
		byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// readerError translates the sticky error of a [codec.Reader] into this
// package's vocabulary, preserving the offset and field the codec recorded.
//
// The 808 codec's sentinels are about buffers; this package's are about
// packets, and callers on a media connection classify on the latter.
func readerError(r *codec.Reader) error {
	err := r.Err()
	if err == nil {
		return nil
	}
	reason := ErrShortPacket
	if errors.Is(err, codec.ErrInvalidBCD) {
		reason = ErrInvalidTerminalID
	}
	var de *codec.DecodeError
	if errors.As(err, &de) {
		detail := "field " + strconv.Quote(de.Field) +
			": want " + strconv.Itoa(de.Want) + " bytes, have " + strconv.Itoa(de.Got)
		if errors.Is(reason, ErrInvalidTerminalID) {
			detail = "field " + strconv.Quote(de.Field) + ": not BCD"
		}
		return &PacketError{Offset: de.Offset, Detail: detail, Reason: reason}
	}
	return &PacketError{Offset: r.Offset(), Detail: err.Error(), Reason: reason}
}
