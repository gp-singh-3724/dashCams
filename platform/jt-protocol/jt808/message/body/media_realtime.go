package body

import (
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

func init() {
	message.Default.Register(0x9101, func() message.Body { return &MediaLiveRequest{} })
	message.Default.Register(0x9102, func() message.Body { return &MediaLiveControl{} })
	message.Default.Register(0x9105, func() message.Body { return &MediaLiveStatus{} })
	message.Default.Register(0x1003, func() message.Body { return &MediaAVAttributes{} })
}

// MediaLiveRequest is the 0x9101 real-time audio/video transmission request.
//
// This one message is why live view works at all on a mobile network. The
// platform never dials the camera: a device behind carrier-grade NAT has no
// reachable address. Instead the platform sends this over the control link the
// device already holds open, naming an address, and the DEVICE dials out to it.
// Everything about the media plane's architecture follows from that inversion —
// the media server must be reachable at a stable address, and it receives
// anonymous inbound connections it has to correlate back to the request that
// caused them.
//
// Note also [StreamTypeSub]. Live view should default to the sub-stream:
// main-stream 1080p over 4G will exhaust a fleet's data allowance in days.
type MediaLiveRequest struct {
	// ServerIP is the address the device should connect to. It is carried as
	// text, so it may be a hostname — but much firmware resolves only dotted
	// quads, which is why the platform's media address is effectively
	// permanent once devices are in the field.
	ServerIP       string
	TCPPort        uint16
	UDPPort        uint16
	LogicalChannel uint8
	DataType       DataType
	StreamType     StreamType
}

// MsgID implements [message.Body].
func (m *MediaLiveRequest) MsgID() uint16 { return 0x9101 }

// Direction implements [message.Body].
func (m *MediaLiveRequest) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *MediaLiveRequest) DecodeBody(r *codec.Reader, _ message.Context) {
	m.ServerIP = mdReadLenPrefixed(r, "server_ip")
	m.TCPPort = r.Field("tcp_port").U16()
	m.UDPPort = r.Field("udp_port").U16()
	m.LogicalChannel = r.Field("channel").U8()
	m.DataType = DataType(r.Field("data_type").U8())
	m.StreamType = StreamType(r.Field("stream_type").U8())
}

// EncodeBody implements [message.Encodable].
func (m *MediaLiveRequest) EncodeBody(w *codec.Writer, _ message.Context) {
	mdWriteLenPrefixed(w, "server_ip", m.ServerIP)
	w.Field("tcp_port").U16(m.TCPPort)
	w.Field("udp_port").U16(m.UDPPort)
	w.Field("channel").U8(m.LogicalChannel)
	w.Field("data_type").U8(uint8(m.DataType))
	w.Field("stream_type").U8(uint8(m.StreamType))
}

// LiveCommand selects what [MediaLiveControl] does to a stream.
type LiveCommand uint8

// Live stream control commands.
const (
	// LiveCommandClose stops the stream entirely.
	LiveCommandClose LiveCommand = 0
	// LiveCommandSwitchStream moves between the main and sub streams, which is
	// how a viewer escalates to full resolution without tearing down the
	// connection.
	LiveCommandSwitchStream LiveCommand = 1
	// LiveCommandPause suspends transmission while holding the connection.
	LiveCommandPause LiveCommand = 2
	// LiveCommandResume restarts a paused stream.
	LiveCommandResume LiveCommand = 3
	// LiveCommandCloseIntercom ends two-way audio.
	LiveCommandCloseIntercom LiveCommand = 4
)

// CloseType selects which tracks a close affects.
type CloseType uint8

// Close types.
const (
	CloseTypeAudioVideo CloseType = 0
	CloseTypeVideoOnly  CloseType = 1
	CloseTypeAudioOnly  CloseType = 2
)

// MediaLiveControl is the 0x9102 audio/video transmission control.
type MediaLiveControl struct {
	LogicalChannel uint8
	Command        LiveCommand
	CloseType      CloseType
	StreamType     StreamType
}

// MsgID implements [message.Body].
func (m *MediaLiveControl) MsgID() uint16 { return 0x9102 }

// Direction implements [message.Body].
func (m *MediaLiveControl) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *MediaLiveControl) DecodeBody(r *codec.Reader, _ message.Context) {
	m.LogicalChannel = r.Field("channel").U8()
	m.Command = LiveCommand(r.Field("command").U8())
	m.CloseType = CloseType(r.Field("close_type").U8())
	m.StreamType = StreamType(r.Field("stream_type").U8())
}

// EncodeBody implements [message.Encodable].
func (m *MediaLiveControl) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("channel").U8(m.LogicalChannel)
	w.Field("command").U8(uint8(m.Command))
	w.Field("close_type").U8(uint8(m.CloseType))
	w.Field("stream_type").U8(uint8(m.StreamType))
}

// MediaLiveStatus is the 0x9105 transmission status notification.
//
// The device reports its own view of packet loss. It is the only in-band
// signal of a degrading cellular link, and worth recording per stream: a
// climbing loss rate is what distinguishes "the video looks bad" from "the
// vehicle drove into a tunnel".
type MediaLiveStatus struct {
	LogicalChannel uint8
	// PacketLossPercent is the device's own estimate, 0 to 100.
	PacketLossPercent uint8
}

// MsgID implements [message.Body].
func (m *MediaLiveStatus) MsgID() uint16 { return 0x9105 }

// Direction implements [message.Body].
func (m *MediaLiveStatus) Direction() message.Direction { return message.Uplink }

// DecodeBody implements [message.Decodable].
func (m *MediaLiveStatus) DecodeBody(r *codec.Reader, _ message.Context) {
	m.LogicalChannel = r.Field("channel").U8()
	m.PacketLossPercent = r.Field("packet_loss").U8()
}

// EncodeBody implements [message.Encodable].
func (m *MediaLiveStatus) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("channel").U8(m.LogicalChannel)
	w.Field("packet_loss").U8(m.PacketLossPercent)
}

// MediaAVAttributes is the 0x1003 audio/video attribute upload.
//
// It is how a device states what it can actually do, and it is worth trusting
// over a datasheet: the requirement documents specify G.711A audio and
// H.264/H.265 video, but what a given firmware build negotiates is a separate
// question that only this message answers.
type MediaAVAttributes struct {
	AudioCodec       uint8
	AudioChannels    uint8
	AudioSampleRate  uint8
	AudioBitDepth    uint8
	AudioFrameLength uint16
	// AudioOutputSupported reports whether the device can play audio back,
	// which is what two-way intercom and vehicle broadcast depend on.
	AudioOutputSupported uint8
	VideoCodec           uint8
	MaxAudioChannels     uint8
	MaxVideoChannels     uint8
}

// MsgID implements [message.Body].
func (m *MediaAVAttributes) MsgID() uint16 { return 0x1003 }

// Direction implements [message.Body].
func (m *MediaAVAttributes) Direction() message.Direction { return message.Uplink }

// DecodeBody implements [message.Decodable].
func (m *MediaAVAttributes) DecodeBody(r *codec.Reader, _ message.Context) {
	m.AudioCodec = r.Field("audio_codec").U8()
	m.AudioChannels = r.Field("audio_channels").U8()
	m.AudioSampleRate = r.Field("audio_sample_rate").U8()
	m.AudioBitDepth = r.Field("audio_bit_depth").U8()
	m.AudioFrameLength = r.Field("audio_frame_length").U16()
	m.AudioOutputSupported = r.Field("audio_output_supported").U8()
	m.VideoCodec = r.Field("video_codec").U8()
	m.MaxAudioChannels = r.Field("max_audio_channels").U8()
	m.MaxVideoChannels = r.Field("max_video_channels").U8()
}

// EncodeBody implements [message.Encodable].
func (m *MediaAVAttributes) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("audio_codec").U8(m.AudioCodec)
	w.Field("audio_channels").U8(m.AudioChannels)
	w.Field("audio_sample_rate").U8(m.AudioSampleRate)
	w.Field("audio_bit_depth").U8(m.AudioBitDepth)
	w.Field("audio_frame_length").U16(m.AudioFrameLength)
	w.Field("audio_output_supported").U8(m.AudioOutputSupported)
	w.Field("video_codec").U8(m.VideoCodec)
	w.Field("max_audio_channels").U8(m.MaxAudioChannels)
	w.Field("max_video_channels").U8(m.MaxVideoChannels)
}
