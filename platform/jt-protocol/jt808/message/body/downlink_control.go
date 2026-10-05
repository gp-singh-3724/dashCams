package body

import (
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

func init() {
	message.Default.Register(0x8105, func() message.Body { return new(TerminalControl) })
	message.Default.Register(0x8108, func() message.Body { return new(IssueUpgradePackage) })
	message.Default.Register(0x8201, func() message.Body { return new(QueryLocation) })
	message.Default.Register(0x8202, func() message.Body { return new(TemporaryTracking) })
}

// TerminalCommand is the command byte of a terminal control message (0x8105).
//
// Four of the seven commands take the device off the air. Three of those are
// unrecoverable over the data link, because the only channel that could undo
// them is the one they close:
//
//   - [TerminalCommandShutdown] powers the unit down. Nothing short of the
//     ignition or a physical visit brings it back.
//   - [TerminalCommandReset] reboots it. It returns only if its stored
//     configuration is still able to reach a platform.
//   - [TerminalCommandRestoreFactory] discards that stored configuration,
//     including the server address and the authentication code, so a unit
//     provisioned for a private platform comes back pointed at the vendor
//     default, or at nothing.
//
// [TerminalCommandCloseDataComms] and [TerminalCommandCloseAllWireless] are
// equally terminal in practice: they close the link the platform would need to
// reopen it. Only the SMS fallback channel, if the SIM has one and the firmware
// honours it, can recover a unit in that state.
//
// The gateway must therefore treat 3, 4, 5, 6 and 7 as privileged operations
// with an explicit human confirmation, never as something a retry loop or an
// automated remediation can issue.
type TerminalCommand uint8

// Terminal control commands.
const (
	// TerminalCommandWirelessUpgrade starts an over-the-air upgrade. Param
	// carries the semicolon-separated connection details.
	TerminalCommandWirelessUpgrade TerminalCommand = 1
	// TerminalCommandConnectServer redirects the terminal to the server
	// described by Param, usually temporarily.
	TerminalCommandConnectServer TerminalCommand = 2
	// TerminalCommandShutdown powers the terminal down. Destructive: the
	// platform cannot power it back up.
	TerminalCommandShutdown TerminalCommand = 3
	// TerminalCommandReset reboots the terminal. Destructive: it returns only
	// if its stored configuration still reaches a platform.
	TerminalCommandReset TerminalCommand = 4
	// TerminalCommandRestoreFactory restores factory settings, discarding the
	// server address and authentication code. Destructive and unrecoverable
	// over the data link.
	TerminalCommandRestoreFactory TerminalCommand = 5
	// TerminalCommandCloseDataComms closes data communication. The platform
	// cannot reopen it over the link it just closed.
	TerminalCommandCloseDataComms TerminalCommand = 6
	// TerminalCommandCloseAllWireless closes all wireless communication,
	// including SMS. Recoverable only by a physical visit.
	TerminalCommandCloseAllWireless TerminalCommand = 7
)

// String implements [fmt.Stringer].
func (c TerminalCommand) String() string {
	switch c {
	case TerminalCommandWirelessUpgrade:
		return "wireless upgrade"
	case TerminalCommandConnectServer:
		return "connect to specified server"
	case TerminalCommandShutdown:
		return "shutdown"
	case TerminalCommandReset:
		return "reset"
	case TerminalCommandRestoreFactory:
		return "restore factory settings"
	case TerminalCommandCloseDataComms:
		return "close data communication"
	case TerminalCommandCloseAllWireless:
		return "close all wireless communication"
	default:
		return dnUnknownEnum("TerminalCommand", uint64(c))
	}
}

// Destructive reports whether the command cannot be undone over the data link.
//
// It exists so that the gateway's authorisation check is one call rather than a
// literal list of command numbers copied into every call site, where the copy
// that forgot 5 is the one that wipes a fleet's server address.
func (c TerminalCommand) Destructive() bool {
	switch c {
	case TerminalCommandShutdown, TerminalCommandReset, TerminalCommandRestoreFactory,
		TerminalCommandCloseDataComms, TerminalCommandCloseAllWireless:
		return true
	case TerminalCommandWirelessUpgrade, TerminalCommandConnectServer:
		return false
	default:
		return false
	}
}

// TerminalControl is message 0x8105, instructing the terminal to upgrade,
// redirect, reboot, or shut down.
//
// See [TerminalCommand]: commands 3 to 7 are destructive, and 3, 4 and 5 in
// particular are unrecoverable over the data link.
type TerminalControl struct {
	// Command selects the operation.
	Command TerminalCommand
	// Param is the command argument, occupying the rest of the body. It is
	// empty for the commands that take none, and semicolon-separated for the
	// upgrade and redirect commands.
	Param string
}

// MsgID implements [message.Body].
func (m *TerminalControl) MsgID() uint16 { return 0x8105 }

// Direction implements [message.Body].
func (m *TerminalControl) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *TerminalControl) DecodeBody(r *codec.Reader, _ message.Context) {
	m.Command = TerminalCommand(r.Field("command").U8())
	m.Param = r.Field("param").Text(-1)
}

// EncodeBody implements [message.Encodable].
func (m *TerminalControl) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("command").U8(uint8(m.Command))
	w.Field("param").Text(m.Param, -1)
}

// dnManufacturerIDLen returns the width of the manufacturer identifier field,
// which the 2019 edition widened from five bytes to eleven.
//
// A frame parsed under the wrong edition therefore misreads every field after
// it, which is why the width comes from the session's negotiated version and
// never from a constant.
func dnManufacturerIDLen(v message.Version) int {
	switch v {
	case message.V2019:
		return 11
	case message.V2013, message.VersionUnspecified:
		return 5
	default:
		return 5
	}
}

// IssueUpgradePackage is message 0x8108, delivering firmware to the terminal.
//
// The package is normally far larger than one frame, so this body is what the
// transport layer splits into a multi-packet message; PackageData holds the
// whole payload of this frame, already reassembled.
type IssueUpgradePackage struct {
	// UpgradeType selects what is being upgraded: 0 terminal firmware,
	// 12 road transport certificate IC card reader, 52 beidou module. The
	// value space is open, so it is kept as a number.
	UpgradeType uint8
	// ManufacturerID is the manufacturer identifier: five bytes under the 2013
	// edition, eleven under 2019.
	ManufacturerID string
	// Version is the firmware version string, preceded on the wire by a
	// one-byte length.
	Version string
	// PackageData is the firmware image carried by this message, preceded on
	// the wire by a four-byte length.
	PackageData []byte
}

// MsgID implements [message.Body].
func (m *IssueUpgradePackage) MsgID() uint16 { return 0x8108 }

// Direction implements [message.Body].
func (m *IssueUpgradePackage) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *IssueUpgradePackage) DecodeBody(r *codec.Reader, ctx message.Context) {
	m.UpgradeType = r.Field("upgradeType").U8()
	m.ManufacturerID = r.Field("manufacturerID").Text(dnManufacturerIDLen(ctx.Version))
	versionLen := int(r.Field("versionLen").U8())
	m.Version = r.Field("version").Text(versionLen)
	packageLen := int(r.Field("packageLen").U32())
	m.PackageData = r.Field("packageData").BytesCopy(packageLen)
}

// EncodeBody implements [message.Encodable].
func (m *IssueUpgradePackage) EncodeBody(w *codec.Writer, ctx message.Context) {
	w.Field("upgradeType").U8(m.UpgradeType)
	w.Field("manufacturerID").Text(m.ManufacturerID, dnManufacturerIDLen(ctx.Version))
	// The length byte is a placeholder patched once the encoded version string
	// is on the buffer; see dnPatchU8Len for why it cannot be computed first.
	w.Field("versionLen").U8(0)
	off := w.Len() - 1
	w.Field("version").Text(m.Version, -1)
	dnPatchU8Len(w, "versionLen", off)
	w.Field("packageLen").U32(uint32(len(m.PackageData)))
	w.Field("packageData").Raw(m.PackageData)
}

// QueryLocation is message 0x8201, asking the terminal for one position report.
// The body is empty.
type QueryLocation struct{}

// MsgID implements [message.Body].
func (m *QueryLocation) MsgID() uint16 { return 0x8201 }

// Direction implements [message.Body].
func (m *QueryLocation) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable]. The body is empty.
func (m *QueryLocation) DecodeBody(_ *codec.Reader, _ message.Context) {}

// EncodeBody implements [message.Encodable]. The body is empty.
func (m *QueryLocation) EncodeBody(_ *codec.Writer, _ message.Context) {}

// TemporaryTracking is message 0x8202, raising the position reporting rate for
// a bounded window.
//
// The window is what makes it safe: a tracking command that never expires would
// keep a vehicle reporting every few seconds until someone remembered to turn
// it off, which on a metered SIM is a bill and on a parked vehicle is a flat
// battery. Setting IntervalSec to zero cancels tracking and makes ValidForSec
// meaningless.
type TemporaryTracking struct {
	// IntervalSec is the reporting interval in seconds. Zero stops tracking.
	IntervalSec uint16
	// ValidForSec is how long the raised rate stays in effect, in seconds,
	// after which the terminal reverts to its configured interval on its own.
	ValidForSec uint32
}

// MsgID implements [message.Body].
func (m *TemporaryTracking) MsgID() uint16 { return 0x8202 }

// Direction implements [message.Body].
func (m *TemporaryTracking) Direction() message.Direction { return message.Downlink }

// DecodeBody implements [message.Decodable].
func (m *TemporaryTracking) DecodeBody(r *codec.Reader, _ message.Context) {
	m.IntervalSec = r.Field("intervalSec").U16()
	m.ValidForSec = r.Field("validForSec").U32()
}

// EncodeBody implements [message.Encodable].
func (m *TemporaryTracking) EncodeBody(w *codec.Writer, _ message.Context) {
	w.Field("intervalSec").U16(m.IntervalSec)
	w.Field("validForSec").U32(m.ValidForSec)
}
