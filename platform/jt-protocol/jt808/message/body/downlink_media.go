package body

import (
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

func init() {
	message.Default.Register(0x8800, func() message.Body { return new(MediaUploadResponse) })
	message.Default.Register(0x8801, func() message.Body { return new(CameraShootCommand) })
	message.Default.Register(0x8802, func() message.Body { return new(StoredMediaQuery) })
	message.Default.Register(0x8803, func() message.Body { return new(StoredMediaUpload) })
	message.Default.Register(0x8900, func() message.Body { return new(DataDownlinkPassThrough) })
}

// MediaUploadResponse is message 0x8800, acknowledging a multi-packet media
// upload (0x0801) and optionally asking for the packets that went missing.
//
// The retransmission tail is absent, not empty, when every packet arrived: the
// body is then four bytes and stops. A zero count byte is a different frame
// from an absent tail, and firmware disagrees about what a zero count means -
// some units treat it as "resend nothing", others as a malformed body and go
// quiet waiting for a well-formed acknowledgement. Which of the two forms
// arrived is therefore preserved in RequestRetransmit rather than inferred from
// len(PacketIndexes), so that a captured frame re-encodes byte for byte and a
// vendor's choice stays visible in the archive.
type MediaUploadResponse struct {
	// MediaID is the identifier of the media item being acknowledged.
	MediaID uint32
	// RequestRetransmit reports whether the retransmission tail is present on
	// the wire. When false the body ends after MediaID and PacketIndexes is
	// ignored; when true the count byte and the index list are written even if
	// the list is empty.
	RequestRetransmit bool
	// PacketIndexes lists the one-based packet indexes to resend. Its length
	// is written as the on-wire count byte, so it must not exceed 255 entries;
	// [MediaUploadResponse.EncodeBody] refuses a longer list rather than
	// truncating the count and emitting a body no decoder can consume.
	PacketIndexes []uint16
}

// MsgID implements [message.Body].
func (m *MediaUploadResponse) MsgID() uint16 { return 0x8800 }

// Direction implements [message.Body].
func (m *MediaUploadResponse) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *MediaUploadResponse) DecodeBody(r *codec.Reader, _ message.Context) {
	m.MediaID = r.Field("mediaID").U32()
	m.RequestRetransmit = false
	m.PacketIndexes = nil
	// Remaining reports zero once the reader has failed, so a truncated
	// MediaID cannot be mistaken for the short form of the body.
	if r.Remaining() == 0 {
		return
	}
	m.RequestRetransmit = true
	count := int(r.Field("retransmitCount").U8())
	m.PacketIndexes = dnDecodeU16List(r, "packetIndex", count)
}

// EncodeBody implements [message.Encodable].
func (m *MediaUploadResponse) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("mediaID").U32(m.MediaID)
	if !m.RequestRetransmit {
		return
	}
	dnEncodeU16List(w, "retransmitCount", "packetIndex", m.PacketIndexes)
}

// Camera shoot commands, as carried in [CameraShootCommand.Command].
const (
	// CameraCommandStopRecording stops an in-progress recording.
	CameraCommandStopRecording uint16 = 0x0000
	// CameraCommandRecord starts recording rather than taking stills.
	CameraCommandRecord uint16 = 0xFFFF
)

// CameraShootCommand is message 0x8801, taking a photograph or starting a
// recording on one camera channel.
//
// The command field is overloaded: two sentinel values control recording and
// every other value is a count of stills to capture. A caller that treats it as
// a plain count and passes 0xFFFF because "that means as many as possible"
// starts an unbounded recording instead.
type CameraShootCommand struct {
	// ChannelID is the camera channel, numbered from one.
	ChannelID uint8
	// Command is [CameraCommandStopRecording] to stop recording,
	// [CameraCommandRecord] to record, and otherwise the number of still
	// photographs to take.
	Command uint16
	// IntervalSec is the interval between stills, or the recording duration,
	// in seconds. Zero means take the shots as fast as the camera allows.
	IntervalSec uint16
	// SaveFlag is 1 to store the media on the terminal, 0 to upload it in real
	// time.
	SaveFlag uint8
	// Resolution selects the frame size, from 0x01 (320x240) through 0x08
	// (1280x720) and 0x09 (1920x1080).
	Resolution uint8
	// Quality is the image quality from 1 (best) to 10 (worst).
	Quality uint8
	// Brightness is 0 to 255.
	Brightness uint8
	// Contrast is 0 to 127.
	Contrast uint8
	// Saturation is 0 to 127.
	Saturation uint8
	// Chroma is 0 to 255.
	Chroma uint8
}

// MsgID implements [message.Body].
func (m *CameraShootCommand) MsgID() uint16 { return 0x8801 }

// Direction implements [message.Body].
func (m *CameraShootCommand) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *CameraShootCommand) DecodeBody(r *codec.Reader, _ message.Context) {
	m.ChannelID = r.Field("channelID").U8()
	m.Command = r.Field("command").U16()
	m.IntervalSec = r.Field("intervalSec").U16()
	m.SaveFlag = r.Field("saveFlag").U8()
	m.Resolution = r.Field("resolution").U8()
	m.Quality = r.Field("quality").U8()
	m.Brightness = r.Field("brightness").U8()
	m.Contrast = r.Field("contrast").U8()
	m.Saturation = r.Field("saturation").U8()
	m.Chroma = r.Field("chroma").U8()
}

// EncodeBody implements [message.Encodable].
func (m *CameraShootCommand) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("channelID").U8(m.ChannelID)
	w.Field("command").U16(m.Command)
	w.Field("intervalSec").U16(m.IntervalSec)
	w.Field("saveFlag").U8(m.SaveFlag)
	w.Field("resolution").U8(m.Resolution)
	w.Field("quality").U8(m.Quality)
	w.Field("brightness").U8(m.Brightness)
	w.Field("contrast").U8(m.Contrast)
	w.Field("saturation").U8(m.Saturation)
	w.Field("chroma").U8(m.Chroma)
}

// Stored media selectors, shared by messages 0x8802 and 0x8803.
const (
	// StoredMediaTypeImage selects still images.
	StoredMediaTypeImage uint8 = 0
	// StoredMediaTypeAudio selects audio.
	StoredMediaTypeAudio uint8 = 1
	// StoredMediaTypeVideo selects video.
	StoredMediaTypeVideo uint8 = 2
	// StoredMediaTypeAll selects every media type.
	StoredMediaTypeAll uint8 = 0xFF

	// StoredMediaChannelAll selects every channel.
	StoredMediaChannelAll uint8 = 0
	// StoredMediaEventAll selects media captured by any event.
	StoredMediaEventAll uint8 = 0xFF
)

// StoredMediaQuery is message 0x8802, listing the media a terminal holds.
//
// A zero StartTime or EndTime is the wire's all-zero BCD timestamp, which the
// specification uses to mean "unbounded" rather than "the year 2000". Both
// forms round-trip: the zero [time.Time] is written back as twelve zero digits
// instead of being normalised into a real date.
type StoredMediaQuery struct {
	// MediaType selects the media kind; see the StoredMediaType constants.
	MediaType uint8
	// ChannelID selects the channel, or [StoredMediaChannelAll] for all.
	ChannelID uint8
	// EventCode selects the triggering event: 0 platform command, 1 timed,
	// 2 robbery alarm, 3 collision rollover alarm, or [StoredMediaEventAll].
	EventCode uint8
	// StartTime bounds the search below. The zero value means unbounded.
	StartTime time.Time
	// EndTime bounds the search above. The zero value means unbounded.
	EndTime time.Time
}

// MsgID implements [message.Body].
func (m *StoredMediaQuery) MsgID() uint16 { return 0x8802 }

// Direction implements [message.Body].
func (m *StoredMediaQuery) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *StoredMediaQuery) DecodeBody(r *codec.Reader, ctx message.Context) {
	loc := dnTimeLoc(ctx)
	m.MediaType = r.Field("mediaType").U8()
	m.ChannelID = r.Field("channelID").U8()
	m.EventCode = r.Field("eventCode").U8()
	m.StartTime = dnDecodeTime(r, "startTime", loc)
	m.EndTime = dnDecodeTime(r, "endTime", loc)
}

// EncodeBody implements [message.Encodable].
func (m *StoredMediaQuery) EncodeBody(w *codec.Writer, ctx message.Context) {
	loc := dnTimeLoc(ctx)
	w.Field("mediaType").U8(m.MediaType)
	w.Field("channelID").U8(m.ChannelID)
	w.Field("eventCode").U8(m.EventCode)
	dnEncodeTime(w, "startTime", m.StartTime, loc)
	dnEncodeTime(w, "endTime", m.EndTime, loc)
}

// StoredMediaUpload is message 0x8803, asking the terminal to upload the media
// matching a query.
//
// It is 0x8802's body plus a delete flag. The flag is the dangerous part: with
// DeleteFlag set the terminal erases each item once it has uploaded it, so a
// failed or truncated upload destroys the only copy of the evidence the query
// was asked for. Keep it clear unless storage pressure genuinely requires
// otherwise.
type StoredMediaUpload struct {
	// MediaType selects the media kind; see the StoredMediaType constants.
	MediaType uint8
	// ChannelID selects the channel, or [StoredMediaChannelAll] for all.
	ChannelID uint8
	// EventCode selects the triggering event; see [StoredMediaQuery.EventCode].
	EventCode uint8
	// StartTime bounds the selection below. The zero value means unbounded.
	StartTime time.Time
	// EndTime bounds the selection above. The zero value means unbounded.
	EndTime time.Time
	// DeleteFlag is 0 to keep the media after upload and 1 to delete it.
	DeleteFlag uint8
}

// MsgID implements [message.Body].
func (m *StoredMediaUpload) MsgID() uint16 { return 0x8803 }

// Direction implements [message.Body].
func (m *StoredMediaUpload) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *StoredMediaUpload) DecodeBody(r *codec.Reader, ctx message.Context) {
	loc := dnTimeLoc(ctx)
	m.MediaType = r.Field("mediaType").U8()
	m.ChannelID = r.Field("channelID").U8()
	m.EventCode = r.Field("eventCode").U8()
	m.StartTime = dnDecodeTime(r, "startTime", loc)
	m.EndTime = dnDecodeTime(r, "endTime", loc)
	m.DeleteFlag = r.Field("deleteFlag").U8()
}

// EncodeBody implements [message.Encodable].
func (m *StoredMediaUpload) EncodeBody(w *codec.Writer, ctx message.Context) {
	loc := dnTimeLoc(ctx)
	w.Field("mediaType").U8(m.MediaType)
	w.Field("channelID").U8(m.ChannelID)
	w.Field("eventCode").U8(m.EventCode)
	dnEncodeTime(w, "startTime", m.StartTime, loc)
	dnEncodeTime(w, "endTime", m.EndTime, loc)
	w.Field("deleteFlag").U8(m.DeleteFlag)
}

// DataDownlinkPassThrough is message 0x8900, carrying vendor-defined bytes to
// the terminal.
//
// The content is deliberately opaque. This is the escape hatch every vendor
// uses for the features the standard does not cover, and interpreting it would
// mean encoding one vendor's private layout into the shared decoder. The bytes
// are preserved verbatim so that a driver above this layer can interpret them
// against the device profile.
type DataDownlinkPassThrough struct {
	// Type is the pass-through type: 0x00 GNSS module detail, 0x0B road
	// transport IC card information, 0x41 serial port 1, 0x42 serial port 2,
	// 0xF0 to 0xFF vendor-defined.
	Type uint8
	// Content is the pass-through payload, taken as raw bytes.
	Content []byte
}

// MsgID implements [message.Body].
func (m *DataDownlinkPassThrough) MsgID() uint16 { return 0x8900 }

// Direction implements [message.Body].
func (m *DataDownlinkPassThrough) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *DataDownlinkPassThrough) DecodeBody(r *codec.Reader, _ message.Context) {
	m.Type = r.Field("type").U8()
	m.Content = r.Field("content").BytesCopy(r.Remaining())
}

// EncodeBody implements [message.Encodable].
func (m *DataDownlinkPassThrough) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("type").U8(m.Type)
	w.Field("content").Raw(m.Content)
}
