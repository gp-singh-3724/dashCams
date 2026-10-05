package refdec

import (
	"time"

	"github.com/dashcams/platform/jt-protocol/profile"
)

// Message identifiers this decoder understands.
const (
	// OracleMsgTerminalGeneralResponse is 0x0001.
	OracleMsgTerminalGeneralResponse = 0x0001
	// OracleMsgTerminalHeartbeat is 0x0002.
	OracleMsgTerminalHeartbeat = 0x0002
	// OracleMsgTerminalLogout is 0x0003.
	OracleMsgTerminalLogout = 0x0003
	// OracleMsgTerminalRegistration is 0x0100.
	OracleMsgTerminalRegistration = 0x0100
	// OracleMsgTerminalAuthentication is 0x0102.
	OracleMsgTerminalAuthentication = 0x0102
	// OracleMsgLocationReport is 0x0200.
	OracleMsgLocationReport = 0x0200
	// OracleMsgPlatformGeneralResponse is 0x8001.
	OracleMsgPlatformGeneralResponse = 0x8001
	// OracleMsgRegistrationResponse is 0x8100.
	OracleMsgRegistrationResponse = 0x8100
	// OracleMsgSetTerminalParameters is 0x8103.
	OracleMsgSetTerminalParameters = 0x8103
	// OracleMsgTerminalControl is 0x8105.
	OracleMsgTerminalControl = 0x8105
)

// Body kind names reported in [OracleFrame].BodyKind.
const (
	kindGeneralResponse  = "general_response"
	kindHeartbeat        = "heartbeat"
	kindLogout           = "logout"
	kindRegistration     = "registration"
	kindAuthentication   = "authentication"
	kindLocationReport   = "location_report"
	kindRegistrationResp = "registration_response"
	kindSetParameters    = "set_terminal_parameters"
	kindTerminalControl  = "terminal_control"
	kindUnknown          = "unknown"
)

// decodeBody dispatches on the message identifier and fills the body fields.
// It never fails: an unrecognised identifier keeps the body raw, and a body
// that does not match its specified layout records a finding and keeps the
// remainder raw.
func decodeBody(frame *OracleFrame, bodyStart int, loc *time.Location) {
	c := newBodyCursor(frame, bodyStart)

	switch frame.Header.MessageID {
	case OracleMsgTerminalGeneralResponse:
		frame.BodyKind = kindGeneralResponse
		decodeGeneralResponse(c)
	case OracleMsgPlatformGeneralResponse:
		frame.BodyKind = kindGeneralResponse
		decodeGeneralResponse(c)
	case OracleMsgTerminalHeartbeat:
		frame.BodyKind = kindHeartbeat
	case OracleMsgTerminalLogout:
		frame.BodyKind = kindLogout
	case OracleMsgTerminalRegistration:
		frame.BodyKind = kindRegistration
		decodeRegistration(c, frame.Header.Dialect)
	case OracleMsgTerminalAuthentication:
		frame.BodyKind = kindAuthentication
		decodeAuthentication(c, frame.Header.Dialect)
	case OracleMsgLocationReport:
		frame.BodyKind = kindLocationReport
		decodeLocationReport(frame, c, loc)
	case OracleMsgRegistrationResponse:
		frame.BodyKind = kindRegistrationResp
		decodeRegistrationResponse(c)
	case OracleMsgSetTerminalParameters:
		frame.BodyKind = kindSetParameters
		decodeSetParameters(c)
	case OracleMsgTerminalControl:
		frame.BodyKind = kindTerminalControl
		decodeTerminalControl(c)
	default:
		frame.BodyKind = kindUnknown
		c.rest("body.raw")
		return
	}

	// Anything a decoder did not consume is reported verbatim, so that a
	// vendor extension is visible rather than silently dropped.
	if c.remaining() > 0 {
		c.rest("body.remainder")
	}
}

// decodeGeneralResponse decodes 0x0001 and 0x8001, which share a layout:
// the serial number being answered, the message identifier being answered, and
// a one-byte result.
func decodeGeneralResponse(c *bodyCursor) {
	if _, ok := c.u16("body.reply_serial_no"); !ok {
		return
	}
	if _, ok := c.u16("body.reply_msg_id"); !ok {
		return
	}
	c.u8("body.result")
}

// decodeRegistration decodes 0x0100. The fixed fields widen in the 2019
// edition; the plate number runs to the end of the body in both.
func decodeRegistration(c *bodyCursor, dialect profile.Dialect) {
	manufacturerLen, modelLen, deviceLen := 5, 20, 7
	if dialect == profile.Dialect2019 {
		manufacturerLen, modelLen, deviceLen = 11, 30, 30
	}
	if _, ok := c.u16("body.province_id"); !ok {
		return
	}
	if _, ok := c.u16("body.city_id"); !ok {
		return
	}
	if _, ok := c.blob("body.manufacturer_id", manufacturerLen); !ok {
		return
	}
	if _, ok := c.blob("body.terminal_model", modelLen); !ok {
		return
	}
	if _, ok := c.blob("body.terminal_id", deviceLen); !ok {
		return
	}
	if _, ok := c.u8("body.plate_colour"); !ok {
		return
	}
	c.rest("body.plate_number")
}

// decodeAuthentication decodes 0x0102. The 2013 edition carries a bare
// authentication code; the 2019 edition length-prefixes it and appends the IMEI
// and the software version.
func decodeAuthentication(c *bodyCursor, dialect profile.Dialect) {
	if dialect != profile.Dialect2019 {
		c.rest("body.auth_code")
		return
	}
	codeLen, ok := c.u8("body.auth_code_len")
	if !ok {
		return
	}
	if _, ok := c.blob("body.auth_code", int(codeLen)); !ok {
		return
	}
	if _, ok := c.blob("body.imei", 15); !ok {
		return
	}
	c.blob("body.software_version", 20)
}

// decodeRegistrationResponse decodes 0x8100: the serial number being answered,
// a result byte, and an authentication code that is present only when the
// result is zero.
func decodeRegistrationResponse(c *bodyCursor) {
	if _, ok := c.u16("body.reply_serial_no"); !ok {
		return
	}
	result, ok := c.u8("body.result")
	if !ok {
		return
	}
	if result == 0 {
		c.rest("body.auth_code")
	}
}

// decodeSetParameters decodes 0x8103: a count, then that many parameter
// entries of a four-byte identifier, a one-byte length and a value.
func decodeSetParameters(c *bodyCursor) {
	count, ok := c.u8("body.param_count")
	if !ok {
		return
	}
	for i := 0; i < int(count); i++ {
		prefix := "body.param[" + itoa(i) + "]"
		if _, ok := c.u32(prefix + ".id"); !ok {
			return
		}
		valueLen, ok := c.u8(prefix + ".len")
		if !ok {
			return
		}
		if _, ok := c.blob(prefix+".value", int(valueLen)); !ok {
			return
		}
	}
}

// decodeTerminalControl decodes 0x8105: a command byte followed by
// command-specific text.
func decodeTerminalControl(c *bodyCursor) {
	if _, ok := c.u8("body.command"); !ok {
		return
	}
	c.rest("body.command_params")
}
