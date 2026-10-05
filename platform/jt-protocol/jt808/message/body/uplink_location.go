package body

import (
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

func init() {
	message.Default.Register(0x0200, func() message.Body { return &UpLocation{} })
	message.Default.Register(0x0704, func() message.Body { return &UpLocationBatch{} })
}

// Location report constants.
const (
	// LocationFixedLen is the width of the fixed portion of a location report,
	// before the variable TLV list. Other messages embed exactly this many
	// bytes, so it is named rather than repeated.
	LocationFixedLen = 28

	// coordinateScale converts the protocol's integer coordinates to degrees.
	coordinateScale = 1e6
	// speedScale converts the protocol's tenth-kilometre-per-hour speed.
	speedScale = 10.0
)

// Status bits of a location report that change how the fixed fields are read.
//
// Only the bits that affect decoding are named here. The remainder are
// interpreted through the device profile, because vendors reuse the upper bits
// for their own purposes and no requirement document states which.
const (
	// StatusACCOn is bit 0: the ignition line is live.
	StatusACCOn uint32 = 1 << 0
	// StatusFixed is bit 1: the device had a positioning fix. When clear, the
	// coordinates are the last known values and must not be trusted.
	StatusFixed uint32 = 1 << 1
	// StatusSouthLatitude is bit 2. The protocol stores an unsigned magnitude
	// and puts the hemisphere in a status bit, so latitude must be negated
	// when this is set.
	StatusSouthLatitude uint32 = 1 << 2
	// StatusWestLongitude is bit 3, the longitude equivalent.
	StatusWestLongitude uint32 = 1 << 3
)

// TLV is a type-length-value item appended to a location report.
//
// Unknown items are preserved verbatim rather than discarded. Silently
// dropping them is how a vendor extension stays invisible for a quarter; kept,
// they become protocol findings that a human promotes into a device profile.
type TLV struct {
	ID    uint8
	Value []byte
}

// UpLocation is the 0x0200 location report.
//
// This is the message that carries essentially all routine traffic, and the
// one whose misdecoding is most costly. Three of its properties are easy to get
// wrong and are handled explicitly here:
//
//   - Coordinates are unsigned magnitudes; the hemisphere lives in the status
//     word, so the sign has to be reapplied.
//   - The timestamp carries no timezone. It is interpreted in the profile's
//     zone and normalised to UTC once, here at the edge.
//   - The TLV list is open-ended and vendor-extensible. Unrecognised items are
//     kept rather than dropped.
type UpLocation struct {
	// Alarm is the raw 32-bit alarm bitfield. It is deliberately not decoded
	// into canonical alarms here: the bit-to-alarm mapping is vendor-defined
	// and lives in the device profile.
	Alarm uint32
	// Status is the raw 32-bit status bitfield.
	Status uint32

	// LatitudeRaw and LongitudeRaw are the on-wire unsigned magnitudes, in
	// millionths of a degree. Use [UpLocation.Latitude] and
	// [UpLocation.Longitude] for sign-corrected decimal degrees.
	LatitudeRaw  uint32
	LongitudeRaw uint32

	// AltitudeM is metres above sea level.
	AltitudeM uint16
	// SpeedRaw is tenths of a kilometre per hour; see [UpLocation.SpeedKPH].
	SpeedRaw uint16
	// HeadingDeg is degrees clockwise from true north, 0 to 359. It is not
	// named Direction because that would collide with the Direction method
	// every message body carries.
	HeadingDeg uint16
	// Time is the report time, normalised to UTC.
	Time time.Time

	// Extras holds every TLV in the order it appeared, known and unknown
	// alike. Interpretation is the profile's job, not this decoder's.
	Extras []TLV
}

// MsgID implements [message.Body].
func (m *UpLocation) MsgID() uint16 { return 0x0200 }

// Direction implements [message.Body].
func (m *UpLocation) Direction() message.Direction { return message.Uplink }

// Latitude returns the sign-corrected latitude in decimal degrees.
func (m *UpLocation) Latitude() float64 {
	v := float64(m.LatitudeRaw) / coordinateScale
	if m.Status&StatusSouthLatitude != 0 {
		return -v
	}
	return v
}

// Longitude returns the sign-corrected longitude in decimal degrees.
func (m *UpLocation) Longitude() float64 {
	v := float64(m.LongitudeRaw) / coordinateScale
	if m.Status&StatusWestLongitude != 0 {
		return -v
	}
	return v
}

// SpeedKPH returns ground speed in kilometres per hour.
func (m *UpLocation) SpeedKPH() float64 { return float64(m.SpeedRaw) / speedScale }

// Fixed reports whether the device had a positioning fix.
func (m *UpLocation) Fixed() bool { return m.Status&StatusFixed != 0 }

// ACCOn reports whether the ignition line was live.
//
// Note that a false result does not imply the vehicle is idle: all three device
// variants are required to keep recording with the ignition off.
func (m *UpLocation) ACCOn() bool { return m.Status&StatusACCOn != 0 }

// DecodeBody implements [message.Decodable].
func (m *UpLocation) DecodeBody(r *codec.Reader, ctx message.Context) {
	m.decodeFixed(r, ctx)
	m.Extras = upDecodeTLVs(r)
}

// decodeFixed reads the 28-byte fixed portion shared with other messages.
func (m *UpLocation) decodeFixed(r *codec.Reader, ctx message.Context) {
	m.Alarm = r.Field("alarm").U32()
	m.Status = r.Field("status").U32()
	m.LatitudeRaw = r.Field("latitude").U32()
	m.LongitudeRaw = r.Field("longitude").U32()
	m.AltitudeM = r.Field("altitude").U16()
	m.SpeedRaw = r.Field("speed").U16()
	m.HeadingDeg = r.Field("direction").U16()
	m.Time = r.Field("time").BCDTime(upTimezone(ctx))
}

// EncodeBody implements [message.Encodable].
func (m *UpLocation) EncodeBody(w *codec.Writer, ctx message.Context) {
	m.encodeFixed(w, ctx)
	upEncodeTLVs(w, m.Extras)
}

func (m *UpLocation) encodeFixed(w *codec.Writer, ctx message.Context) {
	w.Field("alarm").U32(m.Alarm)
	w.Field("status").U32(m.Status)
	w.Field("latitude").U32(m.LatitudeRaw)
	w.Field("longitude").U32(m.LongitudeRaw)
	w.Field("altitude").U16(m.AltitudeM)
	w.Field("speed").U16(m.SpeedRaw)
	w.Field("direction").U16(m.HeadingDeg)
	w.Field("time").BCDTime(m.Time, upTimezone(ctx))
}

// upDecodeTLVs reads the variable extras that follow a location report's fixed
// portion, to the end of the body.
//
// A declared length longer than the remaining body is a decode failure, not a
// panic and not a silent truncation: it means the device is not framing its
// extras the way the standard describes, which is a finding worth surfacing.
func upDecodeTLVs(r *codec.Reader) []TLV {
	var out []TLV
	for r.Remaining() >= 2 {
		id := r.Field("tlv_id").U8()
		n := int(r.Field("tlv_len").U8())
		v := r.Field("tlv_value").BytesCopy(n)
		if r.Err() != nil {
			return out
		}
		out = append(out, TLV{ID: id, Value: v})
	}
	// A single trailing byte cannot be a TLV header. Consuming it as a failure
	// keeps a malformed tail visible rather than silently ignored.
	if r.Remaining() == 1 {
		r.Field("tlv_id").Bytes(2)
	}
	return out
}

// upEncodeTLVs writes extras back in the order they were decoded, which is what
// makes a location report round-trip byte for byte.
func upEncodeTLVs(w *codec.Writer, extras []TLV) {
	for _, e := range extras {
		if len(e.Value) > 0xFF {
			upFailWriter(w, "tlv_len", "value exceeds the one-byte length field")
			return
		}
		w.Field("tlv_id").U8(e.ID)
		w.Field("tlv_len").U8(uint8(len(e.Value)))
		w.Field("tlv_value").Raw(e.Value)
	}
}

// BatchType classifies why a batch of locations was uploaded.
type BatchType uint8

// Batch types.
const (
	// BatchTypeNormal is a routine bulk upload.
	BatchTypeNormal BatchType = 0
	// BatchTypeBlindSpot is buffered data replayed after a coverage gap. It is
	// the mechanism by which a vehicle that drove through a tunnel or a dead
	// zone still reports its track, so these reports are historical by
	// definition and their timestamps will lag wall-clock badly.
	BatchTypeBlindSpot BatchType = 1
)

// String implements [fmt.Stringer].
func (b BatchType) String() string {
	switch b {
	case BatchTypeNormal:
		return "normal"
	case BatchTypeBlindSpot:
		return "blind_spot"
	default:
		return nameUnknown
	}
}

// UpLocationBatch is the 0x0704 batch location upload.
//
// Each record is length-prefixed and holds a complete location report body, so
// records are decoded through their own bounded reader. That bound is what
// stops a lying length inside one record from consuming the records after it.
type UpLocationBatch struct {
	Type  BatchType
	Items []UpLocation
}

// MsgID implements [message.Body].
func (m *UpLocationBatch) MsgID() uint16 { return 0x0704 }

// Direction implements [message.Body].
func (m *UpLocationBatch) Direction() message.Direction { return message.Uplink }

// DecodeBody implements [message.Decodable].
func (m *UpLocationBatch) DecodeBody(r *codec.Reader, ctx message.Context) {
	count := int(r.Field("count").U16())
	m.Type = BatchType(r.Field("type").U8())
	if r.Err() != nil {
		return
	}

	m.Items = make([]UpLocation, 0, min(count, 1024))
	for range count {
		n := int(r.Field("item_len").U16())
		raw := r.Field("item").Bytes(n)
		if r.Err() != nil {
			return
		}

		var item UpLocation
		sub := codec.NewReader(raw, nil)
		item.DecodeBody(sub, ctx)
		if sub.Err() != nil {
			// Surface the nested failure on the outer reader so the caller's
			// single Err() check still sees it.
			upFailReader(r, "item")
			return
		}
		m.Items = append(m.Items, item)
	}
}

// EncodeBody implements [message.Encodable].
func (m *UpLocationBatch) EncodeBody(w *codec.Writer, ctx message.Context) {
	if len(m.Items) > 0xFFFF {
		upFailWriter(w, "count", "more items than the two-byte count can express")
		return
	}
	w.Field("count").U16(uint16(len(m.Items)))
	w.Field("type").U8(uint8(m.Type))

	for i := range m.Items {
		sub := codec.NewWriter(nil, nil)
		m.Items[i].EncodeBody(sub, ctx)
		if sub.Err() != nil {
			upFailWriter(w, "item", "nested location failed to encode")
			return
		}
		b := sub.Bytes()
		if len(b) > 0xFFFF {
			upFailWriter(w, "item_len", "record exceeds the two-byte length field")
			return
		}
		w.Field("item_len").U16(uint16(len(b)))
		w.Field("item").Raw(b)
	}
}
