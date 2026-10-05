package body

import (
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

func init() {
	message.Default.Register(0x8103, func() message.Body { return new(SetParameters) })
	message.Default.Register(0x8104, func() message.Body { return new(QueryAllParameters) })
	message.Default.Register(0x8106, func() message.Body { return new(QuerySpecifiedParameters) })
	message.Default.Register(0x8107, func() message.Body { return new(QueryAttributes) })
}

// Terminal parameter identifiers that the platform sets often enough to earn a
// typed constructor. The full set runs to well over a hundred identifiers, many
// of them vendor-specific, which is why [SetParamItem] keeps its value as raw
// bytes rather than modelling a union.
const (
	// SetParamIDHeartbeatInterval is 0x0001, the terminal heartbeat interval
	// in seconds (uint32).
	SetParamIDHeartbeatInterval uint32 = 0x0001
	// SetParamIDMainServerAddr is 0x0013, the main server address as text:
	// either a hostname or a dotted-quad, without a port.
	SetParamIDMainServerAddr uint32 = 0x0013
	// SetParamIDBackupServerAddr is 0x0017, the backup server address as text.
	SetParamIDBackupServerAddr uint32 = 0x0017
	// SetParamIDServerTCPPort is 0x0018, the server TCP port (uint32, despite
	// a port needing only sixteen bits).
	SetParamIDServerTCPPort uint32 = 0x0018
	// SetParamIDSleepReportInterval is 0x0029, the position reporting interval
	// while the vehicle is asleep, in seconds (uint32).
	SetParamIDSleepReportInterval uint32 = 0x0029
	// SetParamIDMaxSpeed is 0x0055, the overspeed threshold in km/h (uint32).
	SetParamIDMaxSpeed uint32 = 0x0055
	// SetParamIDOverspeedDuration is 0x0056, how long the threshold must be
	// exceeded before an alarm is raised, in seconds (uint32).
	SetParamIDOverspeedDuration uint32 = 0x0056
)

// SetParamItem is one identifier/value pair inside a set-parameters command.
type SetParamItem struct {
	// ID is the parameter identifier.
	ID uint32
	// Value is the parameter value, kept exactly as it appears on the wire.
	//
	// The width and meaning of a value are a property of the identifier, and
	// the identifier space is open: vendors ship private parameters, and the
	// same identifier is one byte wide on some firmware and four on others.
	// Decoding by identifier would turn every such deviation into a decode
	// failure; keeping the bytes raw lets the caller interpret what it knows
	// and archive the rest. Its length is written as the on-wire length byte,
	// so it must not exceed 255 bytes.
	Value []byte
}

// SetParamU32 builds a four-byte big-endian parameter.
func SetParamU32(id, v uint32) SetParamItem {
	return SetParamItem{ID: id, Value: []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}}
}

// SetParamText builds a text parameter.
//
// The value is taken as the UTF-8 bytes of s. Every parameter with a typed
// constructor here is an address, a hostname, or a port, all of which are
// ASCII in practice; a parameter carrying Chinese text must be built with
// [SetParamItem] directly from bytes the caller has already encoded in the
// device's charset.
func SetParamText(id uint32, s string) SetParamItem {
	return SetParamItem{ID: id, Value: []byte(s)}
}

// SetParamHeartbeatInterval builds parameter 0x0001, the heartbeat interval in
// seconds.
func SetParamHeartbeatInterval(seconds uint32) SetParamItem {
	return SetParamU32(SetParamIDHeartbeatInterval, seconds)
}

// SetParamMainServerAddr builds parameter 0x0013, the main server address.
func SetParamMainServerAddr(addr string) SetParamItem {
	return SetParamText(SetParamIDMainServerAddr, addr)
}

// SetParamBackupServerAddr builds parameter 0x0017, the backup server address.
func SetParamBackupServerAddr(addr string) SetParamItem {
	return SetParamText(SetParamIDBackupServerAddr, addr)
}

// SetParamServerTCPPort builds parameter 0x0018, the server TCP port.
func SetParamServerTCPPort(port uint32) SetParamItem {
	return SetParamU32(SetParamIDServerTCPPort, port)
}

// SetParamSleepReportInterval builds parameter 0x0029, the sleep-mode
// reporting interval in seconds.
func SetParamSleepReportInterval(seconds uint32) SetParamItem {
	return SetParamU32(SetParamIDSleepReportInterval, seconds)
}

// SetParamMaxSpeed builds parameter 0x0055, the overspeed threshold in km/h.
func SetParamMaxSpeed(kmh uint32) SetParamItem {
	return SetParamU32(SetParamIDMaxSpeed, kmh)
}

// SetParamOverspeedDuration builds parameter 0x0056, the overspeed duration
// threshold in seconds.
func SetParamOverspeedDuration(seconds uint32) SetParamItem {
	return SetParamU32(SetParamIDOverspeedDuration, seconds)
}

// SetParameters is message 0x8103, writing terminal configuration.
//
// Changing 0x0013 or 0x0018 re-points the device at a different platform. If
// the new address is wrong the device is gone: it will keep dialling an
// endpoint that never answers, and no downlink command can reach it to undo
// the change. Treat a server-address change as a field operation, not a
// configuration edit.
type SetParameters struct {
	// Items are the parameters to write, in wire order. Its length is written
	// as the on-wire count byte, so it must not exceed 255 entries.
	Items []SetParamItem
}

// MsgID implements [message.Body].
func (m *SetParameters) MsgID() uint16 { return 0x8103 }

// Direction implements [message.Body].
func (m *SetParameters) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *SetParameters) DecodeBody(r *codec.Reader, _ message.Context) {
	n := int(r.Field("count").U8())
	m.Items = nil
	if n <= 0 {
		return
	}
	items := make([]SetParamItem, 0, n)
	for range n {
		var it SetParamItem
		it.ID = r.Field("paramID").U32()
		// The length is read into a local first: the reader's field annotation
		// is consumed by the next read, so nesting the two calls would label
		// the value read with the length's name.
		length := int(r.Field("paramLen").U8())
		it.Value = r.Field("paramValue").BytesCopy(length)
		items = append(items, it)
	}
	m.Items = items
}

// EncodeBody implements [message.Encodable].
func (m *SetParameters) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("count").U8(uint8(len(m.Items)))
	for _, it := range m.Items {
		w.Field("paramID").U32(it.ID)
		w.Field("paramLen").U8(uint8(len(it.Value)))
		w.Field("paramValue").Raw(it.Value)
	}
}

// QueryAllParameters is message 0x8104, asking the terminal to report every
// parameter it holds. The body is empty.
type QueryAllParameters struct{}

// MsgID implements [message.Body].
func (m *QueryAllParameters) MsgID() uint16 { return 0x8104 }

// Direction implements [message.Body].
func (m *QueryAllParameters) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable]. The body is empty, so it reads
// nothing; trailing bytes are left for the caller to report as a deviation.
func (m *QueryAllParameters) DecodeBody(_ *codec.Reader, _ message.Context) {}

// EncodeBody implements [message.Encodable]. The body is empty.
func (m *QueryAllParameters) EncodeBody(_ *codec.Writer, _ message.Context) {}

// QuerySpecifiedParameters is message 0x8106, asking the terminal to report
// only the listed parameters.
type QuerySpecifiedParameters struct {
	// ParamIDs are the parameter identifiers to report. Its length is written
	// as the on-wire count byte, so it must not exceed 255 entries.
	ParamIDs []uint32
}

// MsgID implements [message.Body].
func (m *QuerySpecifiedParameters) MsgID() uint16 { return 0x8106 }

// Direction implements [message.Body].
func (m *QuerySpecifiedParameters) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *QuerySpecifiedParameters) DecodeBody(r *codec.Reader, _ message.Context) {
	n := int(r.Field("count").U8())
	m.ParamIDs = nil
	if n <= 0 {
		return
	}
	ids := make([]uint32, 0, n)
	for range n {
		ids = append(ids, r.Field("paramID").U32())
	}
	m.ParamIDs = ids
}

// EncodeBody implements [message.Encodable].
func (m *QuerySpecifiedParameters) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("count").U8(uint8(len(m.ParamIDs)))
	for _, id := range m.ParamIDs {
		w.Field("paramID").U32(id)
	}
}

// QueryAttributes is message 0x8107, asking the terminal for its hardware and
// firmware attributes. The body is empty.
type QueryAttributes struct{}

// MsgID implements [message.Body].
func (m *QueryAttributes) MsgID() uint16 { return 0x8107 }

// Direction implements [message.Body].
func (m *QueryAttributes) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable]. The body is empty.
func (m *QueryAttributes) DecodeBody(_ *codec.Reader, _ message.Context) {}

// EncodeBody implements [message.Encodable]. The body is empty.
func (m *QueryAttributes) EncodeBody(_ *codec.Writer, _ message.Context) {}
