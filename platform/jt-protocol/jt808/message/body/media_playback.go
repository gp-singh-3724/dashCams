package body

import (
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

func init() {
	message.Default.Register(0x9201, func() message.Body { return &MediaPlaybackRequest{} })
	message.Default.Register(0x9202, func() message.Body { return &MediaPlaybackControl{} })
}

// PlaybackMode selects how recorded media is replayed.
type PlaybackMode uint8

// Playback modes.
const (
	// PlaybackModeNormal replays at recorded speed.
	PlaybackModeNormal PlaybackMode = 0
	// PlaybackModeFastForward replays faster, at [PlaybackSpeed].
	PlaybackModeFastForward PlaybackMode = 1
	// PlaybackModeKeyframeRewind replays backwards over key frames only.
	PlaybackModeKeyframeRewind PlaybackMode = 2
	// PlaybackModeKeyframePlay sends key frames only, which is how a reviewer
	// scans an hour of footage over a link that could not carry it in full.
	PlaybackModeKeyframePlay PlaybackMode = 3
	// PlaybackModeSingleFrame sends one frame and stops.
	PlaybackModeSingleFrame PlaybackMode = 4
)

// PlaybackSpeed is the rate multiplier for fast-forward and rewind modes.
type PlaybackSpeed uint8

// Playback speeds. Zero is defined by the standard as "invalid", meaning the
// field does not apply to the selected mode.
const (
	PlaybackSpeedInvalid PlaybackSpeed = 0
	PlaybackSpeed1x      PlaybackSpeed = 1
	PlaybackSpeed2x      PlaybackSpeed = 2
	PlaybackSpeed4x      PlaybackSpeed = 3
	PlaybackSpeed8x      PlaybackSpeed = 4
	PlaybackSpeed16x     PlaybackSpeed = 5
)

// String implements [fmt.Stringer].
func (s PlaybackSpeed) String() string {
	switch s {
	case PlaybackSpeedInvalid:
		return "invalid"
	case PlaybackSpeed1x:
		return "1x"
	case PlaybackSpeed2x:
		return "2x"
	case PlaybackSpeed4x:
		return "4x"
	case PlaybackSpeed8x:
		return "8x"
	case PlaybackSpeed16x:
		return "16x"
	default:
		return nameUnknown
	}
}

// MediaPlaybackRequest is the 0x9201 remote playback request.
//
// Like a live-view request, the platform names an address and the device dials
// out to it; see [MediaLiveRequest] for why that inversion exists.
//
// The time range is where the profile's timezone matters most. A seek is
// expressed in the device's local zone, so a wrong zone does not fail — it
// quietly returns footage from hours away from the incident, which surfaces as
// "the video for the crash is missing".
type MediaPlaybackRequest struct {
	ServerIP       string
	TCPPort        uint16
	UDPPort        uint16
	LogicalChannel uint8
	MediaType      MediaType
	StreamFilter   StreamFilter
	StorageType    StorageType
	Mode           PlaybackMode
	Speed          PlaybackSpeed
	// StartTime and EndTime bound the range. A zero time is the standard's
	// all-zero sentinel, meaning unbounded on that side.
	StartTime time.Time
	EndTime   time.Time
}

// MsgID implements [message.Body].
func (m *MediaPlaybackRequest) MsgID() uint16 { return 0x9201 }

// Direction implements [message.Body].
func (m *MediaPlaybackRequest) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *MediaPlaybackRequest) DecodeBody(r *codec.Reader, ctx message.Context) {
	loc := mdLoc(ctx)
	m.ServerIP = mdReadLenPrefixed(r, "server_ip")
	m.TCPPort = r.Field("tcp_port").U16()
	m.UDPPort = r.Field("udp_port").U16()
	m.LogicalChannel = r.Field("channel").U8()
	m.MediaType = MediaType(r.Field("media_type").U8())
	m.StreamFilter = StreamFilter(r.Field("stream_filter").U8())
	m.StorageType = StorageType(r.Field("storage_type").U8())
	m.Mode = PlaybackMode(r.Field("playback_mode").U8())
	m.Speed = PlaybackSpeed(r.Field("speed").U8())
	m.StartTime = mdReadTime(r, "start_time", loc)
	m.EndTime = mdReadTime(r, "end_time", loc)
}

// EncodeBody implements [message.Encodable].
func (m *MediaPlaybackRequest) EncodeBody(w *codec.Writer, ctx message.Context) {
	loc := mdLoc(ctx)
	mdWriteLenPrefixed(w, "server_ip", m.ServerIP)
	w.Field("tcp_port").U16(m.TCPPort)
	w.Field("udp_port").U16(m.UDPPort)
	w.Field("channel").U8(m.LogicalChannel)
	w.Field("media_type").U8(uint8(m.MediaType))
	w.Field("stream_filter").U8(uint8(m.StreamFilter))
	w.Field("storage_type").U8(uint8(m.StorageType))
	w.Field("playback_mode").U8(uint8(m.Mode))
	w.Field("speed").U8(uint8(m.Speed))
	mdWriteTime(w, "start_time", m.StartTime, loc)
	mdWriteTime(w, "end_time", m.EndTime, loc)
}

// PlaybackCommand selects what [MediaPlaybackControl] does.
type PlaybackCommand uint8

// Playback control commands.
const (
	PlaybackCommandStart          PlaybackCommand = 0
	PlaybackCommandPause          PlaybackCommand = 1
	PlaybackCommandStop           PlaybackCommand = 2
	PlaybackCommandFastForward    PlaybackCommand = 3
	PlaybackCommandKeyframeRewind PlaybackCommand = 4
	// PlaybackCommandDragToTime seeks; DragTime carries the target.
	PlaybackCommandDragToTime   PlaybackCommand = 5
	PlaybackCommandKeyframePlay PlaybackCommand = 6
)

// MediaPlaybackControl is the 0x9202 playback control.
type MediaPlaybackControl struct {
	LogicalChannel uint8
	Command        PlaybackCommand
	Speed          PlaybackSpeed
	// DragTime is the seek target, meaningful only for
	// [PlaybackCommandDragToTime]. It is always transmitted, so a zero value
	// round-trips as the all-zero sentinel.
	DragTime time.Time
}

// MsgID implements [message.Body].
func (m *MediaPlaybackControl) MsgID() uint16 { return 0x9202 }

// Direction implements [message.Body].
func (m *MediaPlaybackControl) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *MediaPlaybackControl) DecodeBody(r *codec.Reader, ctx message.Context) {
	m.LogicalChannel = r.Field("channel").U8()
	m.Command = PlaybackCommand(r.Field("command").U8())
	m.Speed = PlaybackSpeed(r.Field("speed").U8())
	m.DragTime = mdReadTime(r, "drag_time", mdLoc(ctx))
}

// EncodeBody implements [message.Encodable].
func (m *MediaPlaybackControl) EncodeBody(w *codec.Writer, ctx message.Context) {
	w.Field("channel").U8(m.LogicalChannel)
	w.Field("command").U8(uint8(m.Command))
	w.Field("speed").U8(uint8(m.Speed))
	mdWriteTime(w, "drag_time", m.DragTime, mdLoc(ctx))
}
