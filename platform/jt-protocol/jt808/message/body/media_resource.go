package body

import (
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

func init() {
	message.Default.Register(0x9205, func() message.Body { return &MediaResourceQuery{} })
	message.Default.Register(0x1205, func() message.Body { return &MediaResourceList{} })
	message.Default.Register(0x9206, func() message.Body { return &MediaFileUpload{} })
	message.Default.Register(0x1206, func() message.Body { return &MediaFileUploadComplete{} })
	message.Default.Register(0x9207, func() message.Body { return &MediaFileUploadControl{} })
}

// MediaResourceQuery is the 0x9205 recorded-resource list query.
//
// It is how the platform learns what footage a device is actually holding,
// which is the prerequisite for retrieving any of it. The alarm filter is a
// 64-bit mask over the same alarm space as a location report, so it is
// vendor-mapped in the same way and is left raw here.
type MediaResourceQuery struct {
	LogicalChannel uint8
	StartTime      time.Time
	EndTime        time.Time
	// AlarmFlag filters by alarm condition. Zero means no filter.
	AlarmFlag    uint64
	MediaType    MediaType
	StreamFilter StreamFilter
	StorageType  StorageType
}

// MsgID implements [message.Body].
func (m *MediaResourceQuery) MsgID() uint16 { return 0x9205 }

// Direction implements [message.Body].
func (m *MediaResourceQuery) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *MediaResourceQuery) DecodeBody(r *codec.Reader, ctx message.Context) {
	loc := mdLoc(ctx)
	m.LogicalChannel = r.Field("channel").U8()
	m.StartTime = mdReadTime(r, "start_time", loc)
	m.EndTime = mdReadTime(r, "end_time", loc)
	m.AlarmFlag = r.Field("alarm_flag").U64()
	m.MediaType = MediaType(r.Field("media_type").U8())
	m.StreamFilter = StreamFilter(r.Field("stream_filter").U8())
	m.StorageType = StorageType(r.Field("storage_type").U8())
}

// EncodeBody implements [message.Encodable].
func (m *MediaResourceQuery) EncodeBody(w *codec.Writer, ctx message.Context) {
	loc := mdLoc(ctx)
	w.Field("channel").U8(m.LogicalChannel)
	mdWriteTime(w, "start_time", m.StartTime, loc)
	mdWriteTime(w, "end_time", m.EndTime, loc)
	w.Field("alarm_flag").U64(m.AlarmFlag)
	w.Field("media_type").U8(uint8(m.MediaType))
	w.Field("stream_filter").U8(uint8(m.StreamFilter))
	w.Field("storage_type").U8(uint8(m.StorageType))
}

// ResourceItem is one recorded item held on a device.
type ResourceItem struct {
	LogicalChannel uint8
	StartTime      time.Time
	EndTime        time.Time
	AlarmFlag      uint64
	MediaType      MediaType
	StreamFilter   StreamFilter
	StorageType    StorageType
	// SizeBytes is what the device reports, and is the number to plan a
	// retrieval against: pulling it over 4G is metered.
	SizeBytes uint32
}

// MediaResourceList is the 0x1205 resource list a device uploads in reply.
//
// The count is a 32-bit field, so a device with a large card can legitimately
// announce a very long list. The decoder therefore does not preallocate from
// the declared count; a lying count would otherwise be an allocation attack
// reachable by any device on the shared APN.
type MediaResourceList struct {
	ReplySerialNo uint16
	Items         []ResourceItem
}

// MsgID implements [message.Body].
func (m *MediaResourceList) MsgID() uint16 { return 0x1205 }

// Direction implements [message.Body].
func (m *MediaResourceList) Direction() message.Direction { return message.Uplink }

// resourceItemLen is the fixed width of one resource record.
const resourceItemLen = 1 + 6 + 6 + 8 + 1 + 1 + 1 + 4

// DecodeBody implements [message.Decodable].
func (m *MediaResourceList) DecodeBody(r *codec.Reader, ctx message.Context) {
	loc := mdLoc(ctx)
	m.ReplySerialNo = r.Field("reply_serial_no").U16()
	count := r.Field("item_count").U32()
	if r.Err() != nil {
		return
	}

	// Cap the preallocation by what the body could actually hold, not by what
	// the device claims.
	capHint := min(int(min(count, 1<<20)), r.Remaining()/resourceItemLen+1)
	m.Items = make([]ResourceItem, 0, max(capHint, 0))

	for range count {
		var it ResourceItem
		it.LogicalChannel = r.Field("channel").U8()
		it.StartTime = mdReadTime(r, "start_time", loc)
		it.EndTime = mdReadTime(r, "end_time", loc)
		it.AlarmFlag = r.Field("alarm_flag").U64()
		it.MediaType = MediaType(r.Field("media_type").U8())
		it.StreamFilter = StreamFilter(r.Field("stream_filter").U8())
		it.StorageType = StorageType(r.Field("storage_type").U8())
		it.SizeBytes = r.Field("size").U32()
		if r.Err() != nil {
			return
		}
		m.Items = append(m.Items, it)
	}
}

// EncodeBody implements [message.Encodable].
func (m *MediaResourceList) EncodeBody(w *codec.Writer, ctx message.Context) {
	loc := mdLoc(ctx)
	w.Field("reply_serial_no").U16(m.ReplySerialNo)
	w.Field("item_count").U32(uint32(len(m.Items)))

	for i := range m.Items {
		it := &m.Items[i]
		w.Field("channel").U8(it.LogicalChannel)
		mdWriteTime(w, "start_time", it.StartTime, loc)
		mdWriteTime(w, "end_time", it.EndTime, loc)
		w.Field("alarm_flag").U64(it.AlarmFlag)
		w.Field("media_type").U8(uint8(it.MediaType))
		w.Field("stream_filter").U8(uint8(it.StreamFilter))
		w.Field("storage_type").U8(uint8(it.StorageType))
		w.Field("size").U32(it.SizeBytes)
	}
}

// MediaFileUpload is the 0x9206 file upload command.
//
// The device pushes footage to an FTP server the platform names. Note that the
// credentials travel in the clear over a protocol with no transport security,
// which is one more reason the private APN is doing the real security work
// here: anyone who can observe this frame can read the fleet's archive.
type MediaFileUpload struct {
	FTPHost  string
	Port     uint16
	Username string
	Password string
	Path     string

	LogicalChannel uint8
	StartTime      time.Time
	EndTime        time.Time
	AlarmFlag      uint64
	MediaType      MediaType
	StreamFilter   StreamFilter
	StorageType    StorageType
	// Condition selects what to do when the upload cannot complete.
	Condition uint8
}

// MsgID implements [message.Body].
func (m *MediaFileUpload) MsgID() uint16 { return 0x9206 }

// Direction implements [message.Body].
func (m *MediaFileUpload) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *MediaFileUpload) DecodeBody(r *codec.Reader, ctx message.Context) {
	loc := mdLoc(ctx)
	m.FTPHost = mdReadLenPrefixed(r, "ftp_host")
	m.Port = r.Field("port").U16()
	m.Username = mdReadLenPrefixed(r, "username")
	m.Password = mdReadLenPrefixed(r, "password")
	m.Path = mdReadLenPrefixed(r, "path")

	m.LogicalChannel = r.Field("channel").U8()
	m.StartTime = mdReadTime(r, "start_time", loc)
	m.EndTime = mdReadTime(r, "end_time", loc)
	m.AlarmFlag = r.Field("alarm_flag").U64()
	m.MediaType = MediaType(r.Field("media_type").U8())
	m.StreamFilter = StreamFilter(r.Field("stream_filter").U8())
	m.StorageType = StorageType(r.Field("storage_type").U8())
	m.Condition = r.Field("condition").U8()
}

// EncodeBody implements [message.Encodable].
func (m *MediaFileUpload) EncodeBody(w *codec.Writer, ctx message.Context) {
	loc := mdLoc(ctx)
	mdWriteLenPrefixed(w, "ftp_host", m.FTPHost)
	w.Field("port").U16(m.Port)
	mdWriteLenPrefixed(w, "username", m.Username)
	mdWriteLenPrefixed(w, "password", m.Password)
	mdWriteLenPrefixed(w, "path", m.Path)

	w.Field("channel").U8(m.LogicalChannel)
	mdWriteTime(w, "start_time", m.StartTime, loc)
	mdWriteTime(w, "end_time", m.EndTime, loc)
	w.Field("alarm_flag").U64(m.AlarmFlag)
	w.Field("media_type").U8(uint8(m.MediaType))
	w.Field("stream_filter").U8(uint8(m.StreamFilter))
	w.Field("storage_type").U8(uint8(m.StorageType))
	w.Field("condition").U8(m.Condition)
}

// MediaFileUploadComplete is the 0x1206 upload completion notification.
type MediaFileUploadComplete struct {
	ReplySerialNo uint16
	// Result is zero on success.
	Result uint8
}

// MsgID implements [message.Body].
func (m *MediaFileUploadComplete) MsgID() uint16 { return 0x1206 }

// Direction implements [message.Body].
func (m *MediaFileUploadComplete) Direction() message.Direction { return message.Uplink }

// DecodeBody implements [message.Decodable].
func (m *MediaFileUploadComplete) DecodeBody(r *codec.Reader, _ message.Context) {
	m.ReplySerialNo = r.Field("reply_serial_no").U16()
	m.Result = r.Field("result").U8()
}

// EncodeBody implements [message.Encodable].
func (m *MediaFileUploadComplete) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("reply_serial_no").U16(m.ReplySerialNo)
	w.Field("result").U8(m.Result)
}

// UploadControl selects what [MediaFileUploadControl] does to a transfer.
type UploadControl uint8

// Upload controls.
const (
	UploadControlPause  UploadControl = 0
	UploadControlResume UploadControl = 1
	UploadControlCancel UploadControl = 2
)

// MediaFileUploadControl is the 0x9207 upload control.
//
// Pausing matters operationally: an upload competes with live telemetry for a
// metered link, so a fleet retrieving evidence in bulk needs to be able to
// back off without losing the transfer.
type MediaFileUploadControl struct {
	ReplySerialNo uint16
	Control       UploadControl
}

// MsgID implements [message.Body].
func (m *MediaFileUploadControl) MsgID() uint16 { return 0x9207 }

// Direction implements [message.Body].
func (m *MediaFileUploadControl) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *MediaFileUploadControl) DecodeBody(r *codec.Reader, _ message.Context) {
	m.ReplySerialNo = r.Field("reply_serial_no").U16()
	m.Control = UploadControl(r.Field("control").U8())
}

// EncodeBody implements [message.Encodable].
func (m *MediaFileUploadControl) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("reply_serial_no").U16(m.ReplySerialNo)
	w.Field("control").U8(uint8(m.Control))
}
