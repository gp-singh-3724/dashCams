package body

import (
	"math"
	"strconv"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

// dnBCDZeroTime is the all-zero six-byte BCD timestamp. Several downlink
// queries use it as "unbounded" rather than as a date, so it must survive a
// decode/encode cycle unchanged instead of normalising into 1999-11-30.
const dnBCDZeroTime = "000000000000"

// dnUnknownEnum renders an out-of-range enum value.
//
// Unknown values are rendered rather than folded into a catch-all name: the
// number is the evidence a conformance report needs to name the deviation.
func dnUnknownEnum(name string, v uint64) string {
	return name + "(" + strconv.FormatUint(v, 10) + ")"
}

// dnTimeLoc resolves the timezone BCD timestamps are expressed in, falling back
// to UTC when the session carries no compiled profile.
func dnTimeLoc(ctx message.Context) *time.Location {
	if ctx.Profile == nil || ctx.Profile.Timezone == nil {
		return time.UTC
	}
	return ctx.Profile.Timezone
}

// dnDecodeTime reads a six-byte BCD timestamp, mapping the all-zero form to the
// zero [time.Time] so that "unbounded" round-trips exactly.
func dnDecodeTime(r *codec.Reader, field string, loc *time.Location) time.Time {
	s := r.Field(field).BCD(6)
	if s == "" || s == dnBCDZeroTime {
		return time.Time{}
	}
	t, err := codec.ParseBCDTime(s, loc)
	if err != nil {
		// An impossible date is a device deviation, not something to
		// normalise. time.Date rolls 30 February into 1 March and hour 99 into
		// four days later, which silently moves a scheduled upload or a
		// playback window and breaks the frame's round-trip — the decoded value
		// re-encodes to different bytes than arrived. Poison the reader so the
		// caller's single Err() check sees it, exactly as mdReadTime does.
		r.Field(field).Bytes(r.Remaining() + 1)
		return time.Time{}
	}
	return t
}

// dnEncodeTime mirrors [dnDecodeTime].
func dnEncodeTime(w *codec.Writer, field string, t time.Time, loc *time.Location) {
	if t.IsZero() {
		w.Field(field).BCD(dnBCDZeroTime, 6)
		return
	}
	w.Field(field).BCDTime(t, loc)
}

// dnDecodeU16List reads n big-endian uint16 values.
func dnDecodeU16List(r *codec.Reader, field string, n int) []uint16 {
	if n <= 0 {
		return nil
	}
	out := make([]uint16, 0, n)
	for range n {
		out = append(out, r.Field(field).U16())
	}
	return out
}

// dnEncodeU16List writes a uint8 count followed by the list, mirroring
// [dnDecodeU16List].
//
// A list longer than the count byte can hold REFUSES to encode, exactly as the
// uplink encoders refuse an over-wide count. Truncating uint8(len(list)) is
// silent and catastrophic: 300 retransmit indexes emit a count byte of 44 and
// then 512 bytes that no decoder consumes, so the receiving terminal reads the
// tail as the next message and the session desynchronises. Nothing decoded from
// the wire can reach this — the count came from the same byte it is written
// back into — so only a body the platform built itself can, and the gateway
// builds exactly these lists from the set of subpackage indexes it is missing.
func dnEncodeU16List(w *codec.Writer, countField, field string, list []uint16) {
	if len(list) > math.MaxUint8 {
		// The writer's fail method is unexported, so the only way to poison it
		// from here is a write that cannot succeed. It reports the offending
		// field, which is what names the fault for the operator.
		w.Field(countField).BCD("overlong", 0)
		return
	}
	w.Field(countField).U8(uint8(len(list)))
	for _, v := range list {
		w.Field(field).U16(v)
	}
}

// dnPatchU8Len back-fills the one-byte length placeholder at off with the
// number of bytes written after it. off must be the offset of a placeholder
// this same encoder wrote.
//
// The length of a text field is the length of its *encoded* bytes, which for
// GBK is not the length of the Go string, and the writer offers no way to ask
// how long a string will encode to. Writing a placeholder and patching it once
// the field is on the buffer is what keeps a non-ASCII firmware version string
// round-trippable.
func dnPatchU8Len(w *codec.Writer, field string, off int) {
	if w.Err() != nil {
		return
	}
	buf := w.Bytes()
	n := len(buf) - off - 1
	if n > 0xFF {
		// A value too long for its length byte must fail the encode, not
		// silently ship a frame whose length byte disagrees with its payload.
		// The writer's fail method is unexported, so the only way to poison it
		// from here is a write that cannot succeed; it reports the offending
		// field, which is what the operator needs.
		w.Field(field).BCD("overlong", 0)
		return
	}
	buf[off] = uint8(n)
}
