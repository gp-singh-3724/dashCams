package body

import (
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

func init() {
	message.Default.Register(0x0800, func() message.Body { return &UpMediaEvent{} })
	message.Default.Register(0x0801, func() message.Body { return &UpMediaData{} })
	message.Default.Register(0x0900, func() message.Body { return &UpPassThrough{} })
}

// MediaFormat is the encoding of a stored media item.
type MediaFormat uint8

// Media formats.
const (
	MediaFormatJPEG MediaFormat = 0
	MediaFormatTIF  MediaFormat = 1
	MediaFormatMP3  MediaFormat = 2
	MediaFormatWAV  MediaFormat = 3
	MediaFormatWMV  MediaFormat = 4
)

// MediaEventCode is why a media item was captured.
type MediaEventCode uint8

// Media event codes.
//
// Note what is missing: the requirement documents mandate that a device lock
// clips on a collision or G-sensor trigger to protect them from loop
// overwrite, but none of them requires the device to tell the platform that it
// did. Without that signal the platform cannot know a clip is retrievable, and
// locked clips accumulating on a card will eventually block loop recording
// with nothing to indicate why. This is an open question for the vendor.
const (
	// MediaEventPlatformCommand is a capture the platform asked for.
	MediaEventPlatformCommand MediaEventCode = 0
	// MediaEventTimed is a periodic capture.
	MediaEventTimed MediaEventCode = 1
	// MediaEventRobberyAlarm is a duress capture.
	MediaEventRobberyAlarm MediaEventCode = 2
	// MediaEventCollisionRollover is the capture triggered by the G-sensor.
	MediaEventCollisionRollover MediaEventCode = 3
)

// UpMediaEvent is the 0x0800 multimedia event notification.
//
// The device announces that media exists; the data itself follows separately.
// The identifier ties the two together and is what a later retrieval request
// refers to.
type UpMediaEvent struct {
	MediaID   uint32
	Format    MediaFormat
	Codec     uint8
	EventCode MediaEventCode
	// LogicalChannel is the raw wire channel number. Mapping it to a camera
	// role is the profile's job: no requirement document states which number
	// is which camera.
	LogicalChannel uint8
}

// MsgID implements [message.Body].
func (m *UpMediaEvent) MsgID() uint16 { return 0x0800 }

// Direction implements [message.Body].
func (m *UpMediaEvent) Direction() message.Direction { return message.Uplink }

// DecodeBody implements [message.Decodable].
func (m *UpMediaEvent) DecodeBody(r *codec.Reader, _ message.Context) {
	m.MediaID = r.Field("media_id").U32()
	m.Format = MediaFormat(r.Field("format").U8())
	m.Codec = r.Field("codec").U8()
	m.EventCode = MediaEventCode(r.Field("event_code").U8())
	m.LogicalChannel = r.Field("channel").U8()
}

// EncodeBody implements [message.Encodable].
func (m *UpMediaEvent) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("media_id").U32(m.MediaID)
	w.Field("format").U8(uint8(m.Format))
	w.Field("codec").U8(m.Codec)
	w.Field("event_code").U8(uint8(m.EventCode))
	w.Field("channel").U8(m.LogicalChannel)
}

// UpMediaData is the 0x0801 multimedia data upload.
//
// It embeds the fixed 28-byte portion of a location report, so a photograph
// arrives with the position and time it was taken at rather than the position
// the vehicle has reached by the time it finished uploading. Over a congested
// 4G link those can be kilometres apart.
type UpMediaData struct {
	MediaID        uint32
	Format         MediaFormat
	Codec          uint8
	EventCode      MediaEventCode
	LogicalChannel uint8

	// Location is the fixed portion of a location report. Its TLV list is
	// always empty: this message carries only the 28 fixed bytes.
	Location UpLocation

	// Data is the media payload. Large items arrive split across frames and
	// are reassembled by the subpackage layer before this decoder sees them.
	Data []byte
}

// MsgID implements [message.Body].
func (m *UpMediaData) MsgID() uint16 { return 0x0801 }

// Direction implements [message.Body].
func (m *UpMediaData) Direction() message.Direction { return message.Uplink }

// DecodeBody implements [message.Decodable].
func (m *UpMediaData) DecodeBody(r *codec.Reader, ctx message.Context) {
	m.MediaID = r.Field("media_id").U32()
	m.Format = MediaFormat(r.Field("format").U8())
	m.Codec = r.Field("codec").U8()
	m.EventCode = MediaEventCode(r.Field("event_code").U8())
	m.LogicalChannel = r.Field("channel").U8()

	// The embedded location is exactly the fixed portion, with no TLV list, so
	// it is decoded through a bounded sub-reader rather than the outer one.
	raw := r.Field("location").Bytes(LocationFixedLen)
	if r.Err() != nil {
		return
	}
	sub := codec.NewReader(raw, nil)
	m.Location.DecodeBody(sub, ctx)
	if sub.Err() != nil {
		upFailReader(r, "location")
		return
	}

	m.Data = r.Field("data").BytesCopy(r.Remaining())
}

// EncodeBody implements [message.Encodable].
func (m *UpMediaData) EncodeBody(w *codec.Writer, ctx message.Context) {
	w.Field("media_id").U32(m.MediaID)
	w.Field("format").U8(uint8(m.Format))
	w.Field("codec").U8(m.Codec)
	w.Field("event_code").U8(uint8(m.EventCode))
	w.Field("channel").U8(m.LogicalChannel)

	sub := codec.NewWriter(nil, nil)
	loc := m.Location
	loc.Extras = nil // this message carries no TLV list
	loc.EncodeBody(sub, ctx)
	if sub.Err() != nil || len(sub.Bytes()) != LocationFixedLen {
		upFailWriter(w, "location", "embedded location is not exactly the fixed portion")
		return
	}
	w.Field("location").Raw(sub.Bytes())
	w.Field("data").Raw(m.Data)
}

// UpPassThrough is the 0x0900 data pass-through.
//
// This is the protocol's escape hatch and, in practice, where vendor
// behaviour that nobody documented actually lives: driver-monitoring events,
// storage health, proprietary diagnostics. The content stays raw here and is
// interpreted only if the device profile binds the type; an unbound type is
// preserved and filed as a finding rather than discarded.
type UpPassThrough struct {
	Type    uint8
	Content []byte
}

// MsgID implements [message.Body].
func (m *UpPassThrough) MsgID() uint16 { return 0x0900 }

// Direction implements [message.Body].
func (m *UpPassThrough) Direction() message.Direction { return message.Uplink }

// DecodeBody implements [message.Decodable].
func (m *UpPassThrough) DecodeBody(r *codec.Reader, _ message.Context) {
	m.Type = r.Field("type").U8()
	m.Content = r.Field("content").BytesCopy(r.Remaining())
}

// EncodeBody implements [message.Encodable].
func (m *UpPassThrough) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("type").U8(m.Type)
	w.Field("content").Raw(m.Content)
}
