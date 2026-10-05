// Package body implements the JT/T 808 message bodies.
//
// Every body is a plain struct with a DecodeBody/EncodeBody pair written
// against the sticky-error reader and writer in the codec package, and
// registers itself with [message.Default] from an init function. Decoding is
// straight-line: the reader accumulates the first failure and turns every
// later read into a zero value, so a decoder never checks an error between
// fields and never panics on hostile input. Encoding mirrors the decoder field
// for field, which is what makes the round-trip property test meaningful.
//
// Files are grouped by direction and subject: downlink_* holds the
// platform-to-device commands, uplink_* the device-to-platform reports, and
// media_* the JT/T 1078 streaming and audio-video extensions.
package body

import (
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

func init() {
	message.Default.Register(0x8001, func() message.Body { return new(PlatformGeneralResponse) })
	message.Default.Register(0x8003, func() message.Body { return new(RetransmissionRequest) })
	message.Default.Register(0x8100, func() message.Body { return new(RegistrationResponse) })
}

// GeneralResult is the outcome carried by the platform general response
// (0x8001).
type GeneralResult uint8

// General response outcomes.
const (
	// GeneralResultOK reports the request succeeded.
	GeneralResultOK GeneralResult = 0
	// GeneralResultFail reports the request was understood but could not be
	// carried out.
	GeneralResultFail GeneralResult = 1
	// GeneralResultMessageError reports the message itself was malformed.
	GeneralResultMessageError GeneralResult = 2
	// GeneralResultUnsupported reports the platform does not implement the
	// acknowledged message identifier.
	GeneralResultUnsupported GeneralResult = 3
)

// String implements [fmt.Stringer].
func (g GeneralResult) String() string {
	switch g {
	case GeneralResultOK:
		return "ok"
	case GeneralResultFail:
		return "fail"
	case GeneralResultMessageError:
		return "message error"
	case GeneralResultUnsupported:
		return "unsupported"
	default:
		return dnUnknownEnum("GeneralResult", uint64(g))
	}
}

// PlatformGeneralResponse is message 0x8001, the platform's acknowledgement of
// a terminal message.
//
// It is the only acknowledgement most uplink messages ever receive, so a
// terminal that does not see one within its retry window retransmits the whole
// frame. Encoding it wrongly therefore shows up as duplicate positions rather
// than as an obvious protocol error.
type PlatformGeneralResponse struct {
	// ReplySerialNo is the serial number of the terminal message being
	// acknowledged.
	ReplySerialNo uint16
	// ReplyMsgID is the message identifier of the terminal message being
	// acknowledged.
	ReplyMsgID uint16
	// Result is the outcome.
	Result GeneralResult
}

// MsgID implements [message.Body].
func (m *PlatformGeneralResponse) MsgID() uint16 { return 0x8001 }

// Direction implements [message.Body].
func (m *PlatformGeneralResponse) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *PlatformGeneralResponse) DecodeBody(r *codec.Reader, _ message.Context) {
	m.ReplySerialNo = r.Field("replySerialNo").U16()
	m.ReplyMsgID = r.Field("replyMsgID").U16()
	m.Result = GeneralResult(r.Field("result").U8())
}

// EncodeBody implements [message.Encodable].
func (m *PlatformGeneralResponse) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("replySerialNo").U16(m.ReplySerialNo)
	w.Field("replyMsgID").U16(m.ReplyMsgID)
	w.Field("result").U8(uint8(m.Result))
}

// RetransmissionRequest is message 0x8003, asking the terminal to resend
// individual packets of a multi-packet message.
//
// Only the listed packets are resent, not the whole message: a media upload
// split into several hundred packets would otherwise restart from the
// beginning on a single lost fragment, which over a metered cellular link is
// the difference between a few kilobytes and a few megabytes.
type RetransmissionRequest struct {
	// OriginalSerialNo is the serial number of the first packet of the
	// multi-packet message being repaired.
	OriginalSerialNo uint16
	// PacketIndexes lists the one-based packet indexes to resend. Its length
	// is written as the on-wire count byte, so it must not exceed 255 entries;
	// [RetransmissionRequest.EncodeBody] refuses a longer list rather than
	// truncating the count and emitting a body no decoder can consume.
	PacketIndexes []uint16
}

// MsgID implements [message.Body].
func (m *RetransmissionRequest) MsgID() uint16 { return 0x8003 }

// Direction implements [message.Body].
func (m *RetransmissionRequest) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *RetransmissionRequest) DecodeBody(r *codec.Reader, _ message.Context) {
	m.OriginalSerialNo = r.Field("originalSerialNo").U16()
	count := int(r.Field("count").U8())
	m.PacketIndexes = dnDecodeU16List(r, "packetIndex", count)
}

// EncodeBody implements [message.Encodable].
func (m *RetransmissionRequest) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("originalSerialNo").U16(m.OriginalSerialNo)
	dnEncodeU16List(w, "count", "packetIndex", m.PacketIndexes)
}

// RegistrationResult is the outcome carried by the registration response
// (0x8100).
type RegistrationResult uint8

// Registration outcomes.
const (
	// RegistrationResultOK reports the terminal was registered and an
	// authentication code follows.
	RegistrationResultOK RegistrationResult = 0
	// RegistrationResultVehicleRegistered reports the vehicle is already bound
	// to another terminal.
	RegistrationResultVehicleRegistered RegistrationResult = 1
	// RegistrationResultNoSuchVehicle reports the vehicle is not in the
	// platform's database.
	RegistrationResultNoSuchVehicle RegistrationResult = 2
	// RegistrationResultTerminalRegistered reports the terminal is already
	// registered.
	RegistrationResultTerminalRegistered RegistrationResult = 3
	// RegistrationResultNoSuchTerminal reports the terminal is not in the
	// platform's database.
	RegistrationResultNoSuchTerminal RegistrationResult = 4
)

// String implements [fmt.Stringer].
func (g RegistrationResult) String() string {
	switch g {
	case RegistrationResultOK:
		return "ok"
	case RegistrationResultVehicleRegistered:
		return "vehicle already registered"
	case RegistrationResultNoSuchVehicle:
		return "no such vehicle"
	case RegistrationResultTerminalRegistered:
		return "terminal already registered"
	case RegistrationResultNoSuchTerminal:
		return "no such terminal"
	default:
		return dnUnknownEnum("RegistrationResult", uint64(g))
	}
}

// RegistrationResponse is message 0x8100, the reply to a terminal registration
// (0x0100).
//
// The authentication code is present only when Result is
// [RegistrationResultOK]; on any failure the body ends after the result byte.
// The tail is not an empty string but genuinely absent, so decoding must be
// conditional or a rejected registration reads one byte past the body.
type RegistrationResponse struct {
	// ReplySerialNo is the serial number of the 0x0100 being answered.
	ReplySerialNo uint16
	// Result is the registration outcome.
	Result RegistrationResult
	// AuthCode is the token the terminal must present in its subsequent 0x0102
	// authentication. It is meaningful only when Result is
	// [RegistrationResultOK] and is not written otherwise.
	AuthCode string
}

// MsgID implements [message.Body].
func (m *RegistrationResponse) MsgID() uint16 { return 0x8100 }

// Direction implements [message.Body].
func (m *RegistrationResponse) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *RegistrationResponse) DecodeBody(r *codec.Reader, _ message.Context) {
	m.ReplySerialNo = r.Field("replySerialNo").U16()
	m.Result = RegistrationResult(r.Field("result").U8())
	m.AuthCode = ""
	if m.Result == RegistrationResultOK {
		m.AuthCode = r.Field("authCode").Text(-1)
	}
}

// EncodeBody implements [message.Encodable].
func (m *RegistrationResponse) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("replySerialNo").U16(m.ReplySerialNo)
	w.Field("result").U8(uint8(m.Result))
	if m.Result == RegistrationResultOK {
		w.Field("authCode").Text(m.AuthCode, -1)
	}
}
