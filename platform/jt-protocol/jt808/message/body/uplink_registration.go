package body

import (
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

func init() {
	message.Default.Register(0x0100, func() message.Body { return &UpRegistration{} })
	message.Default.Register(0x0102, func() message.Body { return &UpAuthentication{} })
}

// UpRegistration is the 0x0100 terminal registration.
//
// Registration happens once in a device's life. The platform answers with an
// authentication code that the device stores in flash and replays on every
// later reconnect, so the platform's record of that code is the one piece of
// session state that must never be lost: without it, every device in the field
// becomes unauthenticatable.
//
// The descriptive field widths differ between protocol editions — the 2013
// widths could not hold the identifiers manufacturers were actually issuing —
// so they are taken from the header dialect the frame was parsed under.
type UpRegistration struct {
	// ProvinceID and CityID are Chinese administrative codes. They are
	// meaningless for an Indian fleet but are still transmitted, so they are
	// preserved for exact round-tripping rather than discarded.
	ProvinceID uint16
	CityID     uint16

	ManufacturerID string
	TerminalModel  string
	TerminalID     string

	// PlateColour follows the Chinese convention; zero means the vehicle is
	// unregistered, in which case Plate carries the VIN instead.
	PlateColour uint8
	// Plate is the registration mark, or the VIN when PlateColour is zero.
	Plate string
}

// MsgID implements [message.Body].
func (m *UpRegistration) MsgID() uint16 { return 0x0100 }

// Direction implements [message.Body].
func (m *UpRegistration) Direction() message.Direction { return message.Uplink }

// DecodeBody implements [message.Decodable].
func (m *UpRegistration) DecodeBody(r *codec.Reader, ctx message.Context) {
	m.ProvinceID = r.Field("province_id").U16()
	m.CityID = r.Field("city_id").U16()
	m.ManufacturerID = r.Field("manufacturer_id").Text(upManufacturerIDLen(ctx.Version))
	m.TerminalModel = r.Field("terminal_model").Text(upTerminalModelLen(ctx.Version))
	m.TerminalID = r.Field("terminal_id").Text(upTerminalIDLen(ctx.Version))
	m.PlateColour = r.Field("plate_colour").U8()
	m.Plate = r.Field("plate").Text(-1)
}

// EncodeBody implements [message.Encodable].
func (m *UpRegistration) EncodeBody(w *codec.Writer, ctx message.Context) {
	w.Field("province_id").U16(m.ProvinceID)
	w.Field("city_id").U16(m.CityID)
	w.Field("manufacturer_id").Text(m.ManufacturerID, upManufacturerIDLen(ctx.Version))
	w.Field("terminal_model").Text(m.TerminalModel, upTerminalModelLen(ctx.Version))
	w.Field("terminal_id").Text(m.TerminalID, upTerminalIDLen(ctx.Version))
	w.Field("plate_colour").U8(m.PlateColour)
	w.Field("plate").Text(m.Plate, -1)
}

// UpAuthentication is the 0x0102 terminal authentication.
//
// The device replays the authentication code it was issued at registration.
// Note what this is: an unrotatable bearer token, sent in the clear, over a
// protocol with no transport security. It proves only that the sender once
// completed registration, and an observer who sees it once can impersonate the
// device indefinitely. The private APN is what actually secures this path;
// treat the code as an identifier, not a credential.
//
// The 2019 edition additionally carries the IMEI and a software version, which
// is the first point in a session where a device states its IMEI in a field
// wide enough to hold one.
type UpAuthentication struct {
	AuthCode string
	// IMEI and SoftwareVersion are present only in the 2019 edition.
	IMEI            string
	SoftwareVersion string
}

// MsgID implements [message.Body].
func (m *UpAuthentication) MsgID() uint16 { return 0x0102 }

// Direction implements [message.Body].
func (m *UpAuthentication) Direction() message.Direction { return message.Uplink }

// Authentication field widths, fixed by the 2019 edition.
const (
	authIMEILen            = 15
	authSoftwareVersionLen = 20
)

// DecodeBody implements [message.Decodable].
func (m *UpAuthentication) DecodeBody(r *codec.Reader, ctx message.Context) {
	if ctx.Version != message.V2019 {
		// The 2013 body is the code alone, running to the end of the body.
		m.AuthCode = r.Field("auth_code").Text(-1)
		return
	}
	n := int(r.Field("auth_code_len").U8())
	m.AuthCode = r.Field("auth_code").Text(n)
	m.IMEI = r.Field("imei").Text(authIMEILen)
	m.SoftwareVersion = r.Field("software_version").Text(authSoftwareVersionLen)
}

// EncodeBody implements [message.Encodable].
func (m *UpAuthentication) EncodeBody(w *codec.Writer, ctx message.Context) {
	if ctx.Version != message.V2019 {
		w.Field("auth_code").Text(m.AuthCode, -1)
		return
	}
	upWriteLenPrefixed(w, "auth_code", m.AuthCode)
	w.Field("imei").Text(m.IMEI, authIMEILen)
	w.Field("software_version").Text(m.SoftwareVersion, authSoftwareVersionLen)
}
