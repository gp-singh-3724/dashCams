package body

import (
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

// Terminal general response results (0x0001).
const (
	// UpResultSuccess reports the platform command was accepted and executed.
	UpResultSuccess uint8 = 0
	// UpResultFailure reports the terminal understood the command and could
	// not carry it out.
	UpResultFailure uint8 = 1
	// UpResultWrongMessage reports the command was malformed.
	UpResultWrongMessage uint8 = 2
	// UpResultUnsupported reports the terminal does not implement the command.
	UpResultUnsupported uint8 = 3
	// UpResultAlarmConfirmed acknowledges an alarm handled by the driver.
	UpResultAlarmConfirmed uint8 = 4
)

func init() {
	message.Default.Register(0x0001, func() message.Body { return &UpGeneralResponse{} })
	message.Default.Register(0x0002, func() message.Body { return &UpHeartbeat{} })
	message.Default.Register(0x0003, func() message.Body { return &UpLogout{} })
}

// UpGeneralResponse is the terminal general response, message 0x0001.
//
// It is the terminal's acknowledgement of a platform command, and the pair
// (ReplySerialNo, ReplyMsgID) is what the dispatcher correlates against its
// outstanding request table: the serial number alone is not unique across
// message types on every vendor's firmware.
type UpGeneralResponse struct {
	// ReplySerialNo is the header serial number of the platform message being
	// answered.
	ReplySerialNo uint16
	// ReplyMsgID is the identifier of the platform message being answered.
	ReplyMsgID uint16
	// Result is one of the UpResult constants.
	Result uint8
}

// MsgID implements [message.Body].
func (m *UpGeneralResponse) MsgID() uint16 { return 0x0001 }

// Direction implements [message.Body].
func (m *UpGeneralResponse) Direction() message.Direction { return message.Uplink }

// DecodeBody implements [message.Decodable].
func (m *UpGeneralResponse) DecodeBody(r *codec.Reader, _ message.Context) {
	m.ReplySerialNo = r.Field("replySerialNo").U16()
	m.ReplyMsgID = r.Field("replyMsgID").U16()
	m.Result = r.Field("result").U8()
}

// EncodeBody implements [message.Encodable].
func (m *UpGeneralResponse) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("replySerialNo").U16(m.ReplySerialNo)
	w.Field("replyMsgID").U16(m.ReplyMsgID)
	w.Field("result").U8(m.Result)
}

// UpHeartbeat is the terminal heartbeat, message 0x0002.
//
// The body is empty; the frame's arrival is the entire signal. It is kept as a
// distinct type rather than folded into a generic empty body so that the
// session layer's liveness handling is dispatched by type like every other
// message.
type UpHeartbeat struct{}

// MsgID implements [message.Body].
func (m *UpHeartbeat) MsgID() uint16 { return 0x0002 }

// Direction implements [message.Body].
func (m *UpHeartbeat) Direction() message.Direction { return message.Uplink }

// DecodeBody implements [message.Decodable]. The body carries no fields, so
// trailing bytes are left unread for the caller to record as a finding rather
// than treated as a failure.
func (m *UpHeartbeat) DecodeBody(_ *codec.Reader, _ message.Context) {}

// EncodeBody implements [message.Encodable].
func (m *UpHeartbeat) EncodeBody(_ *codec.Writer, _ message.Context) {}

// UpLogout is the terminal logout, message 0x0003, whose body is empty.
type UpLogout struct{}

// MsgID implements [message.Body].
func (m *UpLogout) MsgID() uint16 { return 0x0003 }

// Direction implements [message.Body].
func (m *UpLogout) Direction() message.Direction { return message.Uplink }

// DecodeBody implements [message.Decodable].
func (m *UpLogout) DecodeBody(_ *codec.Reader, _ message.Context) {}

// EncodeBody implements [message.Encodable].
func (m *UpLogout) EncodeBody(_ *codec.Writer, _ message.Context) {}
