package body

import (
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

func init() {
	message.Default.Register(0x8300, func() message.Body { return new(TextMessage) })
}

// Text message flag bits, as carried in [TextMessage.Flag].
const (
	// TextFlagEmergency marks the message as urgent.
	TextFlagEmergency uint8 = 1 << 0
	// TextFlagDisplayOnScreen requests display on the terminal screen.
	TextFlagDisplayOnScreen uint8 = 1 << 2
	// TextFlagTTS requests text-to-speech playback.
	TextFlagTTS uint8 = 1 << 3
	// TextFlagAdvertScreen routes the text to the advertising screen.
	TextFlagAdvertScreen uint8 = 1 << 4
	// TextFlagCAN marks the text as CAN bus derived rather than centre
	// navigation information.
	TextFlagCAN uint8 = 1 << 5
)

// Text message kinds, as carried in [TextMessage.TextType] under the 2019
// edition.
const (
	// TextTypeNotice is a service notice.
	TextTypeNotice uint8 = 1
	// TextTypeService is a service message.
	TextTypeService uint8 = 2
)

// TextMessage is message 0x8300, pushing text to the driver.
//
// The 2019 edition inserted a one-byte text kind between the flag and the text
// itself. There is nothing in the body to distinguish the two layouts: read a
// 2019 frame as 2013 and the kind byte is silently swallowed as the first
// character of the text, which renders as a stray glyph rather than as an
// error. The edition therefore has to come from the session, never from a
// guess about the body's shape.
type TextMessage struct {
	// Flag is the display and playback bitfield; see the TextFlag constants.
	Flag uint8
	// TextType is the message kind. It exists only under the 2019 edition and
	// is neither read nor written under 2013.
	TextType uint8
	// Text is the message content, occupying the rest of the body.
	Text string
}

// MsgID implements [message.Body].
func (m *TextMessage) MsgID() uint16 { return 0x8300 }

// Direction implements [message.Body].
func (m *TextMessage) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *TextMessage) DecodeBody(r *codec.Reader, ctx message.Context) {
	m.Flag = r.Field("flag").U8()
	m.TextType = 0
	if ctx.Version == message.V2019 {
		m.TextType = r.Field("textType").U8()
	}
	m.Text = r.Field("text").Text(-1)
}

// EncodeBody implements [message.Encodable].
func (m *TextMessage) EncodeBody(w *codec.Writer, ctx message.Context) {
	w.Field("flag").U8(m.Flag)
	if ctx.Version == message.V2019 {
		w.Field("textType").U8(m.TextType)
	}
	w.Field("text").Text(m.Text, -1)
}
