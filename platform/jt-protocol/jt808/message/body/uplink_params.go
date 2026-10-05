package body

import (
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

func init() {
	message.Default.Register(0x0104, func() message.Body { return &UpQueryParamsResponse{} })
	message.Default.Register(0x0107, func() message.Body { return &UpAttributes{} })
	message.Default.Register(0x0108, func() message.Body { return &UpUpgradeResult{} })
}

// ParamItem is one terminal parameter as it appears on the wire.
//
// The value stays raw. The parameter identifier space is open and vendors use
// different widths for the same identifier, so interpreting it here would bake
// one vendor's convention into the codec. Interpretation belongs above, driven
// by the device profile.
type ParamItem struct {
	ID    uint32
	Value []byte
}

// UpQueryParamsResponse is the 0x0104 response to a parameter query.
type UpQueryParamsResponse struct {
	ReplySerialNo uint16
	Params        []ParamItem
}

// MsgID implements [message.Body].
func (m *UpQueryParamsResponse) MsgID() uint16 { return 0x0104 }

// Direction implements [message.Body].
func (m *UpQueryParamsResponse) Direction() message.Direction { return message.Uplink }

// DecodeBody implements [message.Decodable].
func (m *UpQueryParamsResponse) DecodeBody(r *codec.Reader, _ message.Context) {
	m.ReplySerialNo = r.Field("reply_serial_no").U16()
	count := int(r.Field("count").U8())
	if r.Err() != nil {
		return
	}

	m.Params = make([]ParamItem, 0, count)
	for range count {
		id := r.Field("param_id").U32()
		n := int(r.Field("param_len").U8())
		v := r.Field("param_value").BytesCopy(n)
		if r.Err() != nil {
			return
		}
		m.Params = append(m.Params, ParamItem{ID: id, Value: v})
	}
}

// EncodeBody implements [message.Encodable].
func (m *UpQueryParamsResponse) EncodeBody(w *codec.Writer, _ message.Context) {
	if len(m.Params) > 0xFF {
		upFailWriter(w, "count", "more parameters than the one-byte count can express")
		return
	}
	w.Field("reply_serial_no").U16(m.ReplySerialNo)
	w.Field("count").U8(uint8(len(m.Params)))

	for _, p := range m.Params {
		if len(p.Value) > 0xFF {
			upFailWriter(w, "param_len", "value exceeds the one-byte length field")
			return
		}
		w.Field("param_id").U32(p.ID)
		w.Field("param_len").U8(uint8(len(p.Value)))
		w.Field("param_value").Raw(p.Value)
	}
}

// UpAttributes is the 0x0107 terminal attributes response.
//
// This is where a device reports its SIM ICCID, which the requirement
// documents make mandatory. It matters beyond inventory: binding a device's
// authentication to its ICCID as well as its IMEI is what turns a spoofable
// public identifier into something closer to a credential.
type UpAttributes struct {
	TerminalType   uint16
	ManufacturerID string
	TerminalModel  string
	TerminalID     string
	// ICCID is the SIM identifier, BCD-encoded on the wire.
	ICCID           string
	HardwareVersion string
	FirmwareVersion string
	GNSSProperty    uint8
	CommProperty    uint8
}

// MsgID implements [message.Body].
func (m *UpAttributes) MsgID() uint16 { return 0x0107 }

// Direction implements [message.Body].
func (m *UpAttributes) Direction() message.Direction { return message.Uplink }

// Attribute field widths. Unlike registration, these do not vary by edition.
const (
	attrManufacturerIDLen = 5
	attrTerminalModelLen  = 20
	attrTerminalIDLen     = 7
	attrICCIDLen          = 10
)

// DecodeBody implements [message.Decodable].
func (m *UpAttributes) DecodeBody(r *codec.Reader, _ message.Context) {
	m.TerminalType = r.Field("terminal_type").U16()
	m.ManufacturerID = r.Field("manufacturer_id").Text(attrManufacturerIDLen)
	m.TerminalModel = r.Field("terminal_model").Text(attrTerminalModelLen)
	m.TerminalID = r.Field("terminal_id").Text(attrTerminalIDLen)
	m.ICCID = r.Field("iccid").BCD(attrICCIDLen)

	hw := int(r.Field("hardware_version_len").U8())
	m.HardwareVersion = r.Field("hardware_version").Text(hw)
	fw := int(r.Field("firmware_version_len").U8())
	m.FirmwareVersion = r.Field("firmware_version").Text(fw)

	m.GNSSProperty = r.Field("gnss_property").U8()
	m.CommProperty = r.Field("comm_property").U8()
}

// EncodeBody implements [message.Encodable].
func (m *UpAttributes) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("terminal_type").U16(m.TerminalType)
	w.Field("manufacturer_id").Text(m.ManufacturerID, attrManufacturerIDLen)
	w.Field("terminal_model").Text(m.TerminalModel, attrTerminalModelLen)
	w.Field("terminal_id").Text(m.TerminalID, attrTerminalIDLen)
	w.Field("iccid").BCD(m.ICCID, attrICCIDLen)

	upWriteLenPrefixed(w, "hardware_version", m.HardwareVersion)
	upWriteLenPrefixed(w, "firmware_version", m.FirmwareVersion)

	w.Field("gnss_property").U8(m.GNSSProperty)
	w.Field("comm_property").U8(m.CommProperty)
}

// UpgradeType classifies what an upgrade targeted.
type UpgradeType uint8

// Upgrade types.
const (
	// UpgradeTypeTerminal is the main application firmware.
	UpgradeTypeTerminal UpgradeType = 0
	// UpgradeTypeICCardReader is the card reader module.
	UpgradeTypeICCardReader UpgradeType = 12
	// UpgradeTypeBeidou is the positioning module.
	UpgradeTypeBeidou UpgradeType = 52
)

// UpgradeResult reports how an upgrade ended.
type UpgradeResult uint8

// Upgrade results.
const (
	UpgradeResultSuccess UpgradeResult = 0
	UpgradeResultFailure UpgradeResult = 1
	UpgradeResultCancel  UpgradeResult = 2
)

// String implements [fmt.Stringer].
func (r UpgradeResult) String() string {
	switch r {
	case UpgradeResultSuccess:
		return "success"
	case UpgradeResultFailure:
		return "failure"
	case UpgradeResultCancel:
		return "cancel"
	default:
		return nameUnknown
	}
}

// UpUpgradeResult is the 0x0108 upgrade result report.
//
// It is the only signal that a staged rollout succeeded, so it is what an OTA
// system must gate promotion on. A device that never sends it has not
// necessarily failed — it may simply never have come back.
type UpUpgradeResult struct {
	Type   UpgradeType
	Result UpgradeResult
}

// MsgID implements [message.Body].
func (m *UpUpgradeResult) MsgID() uint16 { return 0x0108 }

// Direction implements [message.Body].
func (m *UpUpgradeResult) Direction() message.Direction { return message.Uplink }

// DecodeBody implements [message.Decodable].
func (m *UpUpgradeResult) DecodeBody(r *codec.Reader, _ message.Context) {
	m.Type = UpgradeType(r.Field("upgrade_type").U8())
	m.Result = UpgradeResult(r.Field("result").U8())
}

// EncodeBody implements [message.Encodable].
func (m *UpUpgradeResult) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("upgrade_type").U8(uint8(m.Type))
	w.Field("result").U8(uint8(m.Result))
}
