// Package capture retains the most recent frames a device exchanged with the
// gateway, so the console can offer a packet inspector.
//
// The program plan is explicit that packet capture teaches more about a vendor
// than the specification does. That only holds if the bytes survive long enough
// to be looked at, and the gateway is otherwise a pure pipeline: a frame is
// decoded into a canonical event and the wire form is gone. This package is the
// short window in which it still exists.
//
// Three constraints shape everything here, and each one is a failure mode that
// has to be designed out rather than tested for:
//
//   - Memory is bounded by construction. The ring is per device and fixed size,
//     the number of devices tracked is capped with LRU eviction, and one frame's
//     bytes are capped at the largest frame the transport will accept. A
//     hundred-thousand-device fleet therefore costs the same as a ten-device
//     one. Nothing a device can send grows any of those numbers.
//
//   - The caller is a device connection goroutine. Recording is O(1), copies the
//     frame bytes exactly once, and takes only a shard lock, so one device's
//     capture never waits on another's. Rendering — hex, masking, JSON — happens
//     on the HTTP goroutine that asked for it, never on the read loop.
//
//   - Capture is off by default. Retaining raw frames costs memory and, more
//     importantly, retains credentials and positions that the gateway otherwise
//     only handles in flight. Turning it on is an explicit act, per device or
//     globally, and is logged by the caller that does it.
//
// Frames are stored decoded but unrendered: the wire bytes, the trace rows the
// decoder produced, and the offsets of anything sensitive. [Frame.Render] turns
// that into the JSON the console consumes, applying masking at that point rather
// than at capture time — see [Frame.Render] for why the masking is deliberately
// not applied earlier.
package capture

import (
	"strconv"
	"strings"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
)

// Direction reports which way a captured frame travelled.
type Direction string

// Frame directions, rendered verbatim into JSON.
const (
	// DirectionIn is device to platform.
	DirectionIn Direction = "in"
	// DirectionOut is platform to device.
	DirectionOut Direction = "out"
)

// MaskedValue replaces a sensitive field's decoded value when it is not
// revealed. It is a fixed string rather than a length-preserving run of stars
// because the length of an authentication code is itself a hint worth denying.
const MaskedValue = "[redacted]"

// maskedByte replaces one sensitive byte in the rendered hex.
//
// Two characters, so every later byte keeps the character offset it would have
// had. The inspector highlights fields in the hex by byte offset, and a mask
// that shortened the string would silently misalign every field after the
// authentication code — a packet inspector that lies about offsets is worse
// than one that shows nothing.
const maskedByte = ".."

// delimiterHex is the 0x7E frame delimiter as rendered hex. Stored frames hold
// the escaped bytes between the delimiters, which is what both the transport's
// splitter and the frame encoder work in; the delimiters are put back at render
// time so that inbound and outbound frames render identically.
const delimiterHex = "7e"

const hexDigits = "0123456789abcdef"

// sensitiveFieldNames are the trace field names whose value must not reach a
// browser by default.
//
// This is keyed on the field name rather than on the message identifier on
// purpose. The authentication code appears in message 0x0102 when the device
// replays it and again in message 0x8100 when the platform issues it, and the
// two message bodies happen to spell the field differently. Keying on the name
// catches both, and catches any future message that carries the same secret,
// which keying on 0x0102 alone would not.
//
// Why this matters more than it looks: the authentication code is the single
// unrotatable credential for the life of a device. A device registers once,
// stores the code in flash and replays it forever — see the internal/store
// package documentation. Rendering it into a console page puts it into
// screenshots, browser history, screen shares and support tickets, and there is
// no rotation to recover from that.
var sensitiveFieldNames = map[string]bool{
	FieldNameAuthCode:   true, // 0x0102 terminal authentication
	fieldNameAuthCodeLD: true, // 0x8100 registration response
}

// Field names carrying the device credential.
const (
	// FieldNameAuthCode is the uplink spelling, and is exported because the
	// handler's tests assert on the field the credential arrives in.
	FieldNameAuthCode = "auth_code"
	// fieldNameAuthCodeLD is the downlink spelling. That the two differ is a
	// wart in the message bodies rather than a decision here.
	fieldNameAuthCodeLD = "authCode"
)

// Field is one decoded wire field, as the packet inspector renders it.
//
// Offsets are measured in the UNESCAPED PAYLOAD, with offset zero the high byte
// of the message identifier — the same coordinate space the protocol packages
// document for codec.DecodeError and refdec.OracleField. The codec's trace rows
// are body-relative, so the header length is added on the way in; see
// [Builder.Commit].
//
// This is not a detail. The console highlights bytes in the hex dump from these
// numbers, and a body-relative offset would put every highlight exactly one
// header — seventeen bytes for a 2019 long header — to the left of the field it
// names. That looks plausible rather than broken, which is the worst way for a
// diagnostic tool to be wrong.
type Field struct {
	// Name is the decoder's field name, as annotated with codec.Reader.Field.
	Name string
	// Offset is the byte offset of the field within the unescaped payload.
	Offset int
	// Length is the field's width in bytes.
	Length int
	// Type is the inferred wire type; see [inferType] for why it is inferred.
	Type string
	// Value is the decoded value as the codec rendered it.
	Value string
	// Raw is the field's bytes as lower-case hex.
	Raw string
	// Sensitive marks a field whose value is masked unless explicitly revealed.
	Sensitive bool
}

// Finding is a protocol finding attributed to one frame.
//
// Findings are carried on the frame rather than looked up alongside it because
// the question the inspector answers is "what was wrong with this frame", and
// correlating two separate feeds by timestamp is how that answer gets subtly
// wrong under load.
type Finding struct {
	// Key groups the finding across devices, for example "msgid:0x0704".
	Key string
	// Detail is the human-readable specifics.
	Detail string
	// Offset is in the same coordinate space as [Field.Offset] — the unescaped
	// payload, zero being the message-id high byte — or negative when the
	// finding is not locatable to a byte at all. The two spaces have to agree:
	// a field list and a finding list rendered against one hex dump that
	// disagree about where byte zero is will highlight different bytes for the
	// same offset.
	Offset int
}

// Span is a half-open byte range within a frame's stored wire bytes.
type Span struct {
	Start int
	End   int
}

// Frame is one captured frame, stored decoded but unrendered.
//
// Wire holds the escaped bytes between the delimiters — one copy, capped at the
// configured maximum — and everything else is derived from the decode that the
// handler performed anyway. A Frame is immutable once committed, which is what
// makes it safe to hand the same value to an HTTP response and to every SSE
// subscriber without copying it again.
type Frame struct {
	// Seq is a gateway-wide monotonic capture sequence number. It orders frames
	// across devices, which timestamps cannot do at sub-microsecond resolution.
	Seq int64
	// DeviceKey is the ring this frame belongs to: the authenticated IMEI when
	// there is one, and a session-scoped key before identity is established.
	DeviceKey string
	// SessionID is the connection the frame belongs to, which is what
	// distinguishes a reconnect from a continuation.
	SessionID string
	// Direction is "in" or "out".
	Direction Direction
	// At is when the frame was captured, on the injected clock.
	At time.Time
	// MsgID is the JT/T 808 message identifier, zero when the header did not
	// parse.
	MsgID uint16
	// Serial is the message serial number from the header.
	Serial uint16
	// TerminalID is the header's terminal identifier, zero padding included.
	TerminalID string
	// Version is 2013 or 2019, or zero when the edition is not known.
	Version int
	// Wire is the escaped on-wire bytes, delimiters excluded.
	Wire []byte
	// Truncated reports that Wire was capped and does not hold the whole frame.
	Truncated bool
	// DecodeError is the decoder's complaint, empty when the frame decoded
	// cleanly. A frame the decoder rejected is the single most valuable thing an
	// inspector can show, so it is captured with this populated rather than
	// dropped.
	DecodeError string
	// Fields is one row per wire field, in wire order, at payload-relative
	// offsets. It currently holds body fields only: the header is parsed
	// elsewhere and produces no trace. Because the offsets are already in the
	// payload space, header and checksum rows can be added later without moving
	// a single existing row.
	Fields []Field
	// Findings is what the handler could not explain about this frame.
	Findings []Finding
	// Sensitive locates sensitive bytes within Wire, so that the rendered hex
	// can be masked without disturbing any offset.
	Sensitive []Span
}

// FieldJSON is the console's view of a [Field].
type FieldJSON struct {
	Name      string `json:"name"`
	Offset    int    `json:"offset"`
	Length    int    `json:"length"`
	Type      string `json:"type"`
	Value     string `json:"value"`
	Raw       string `json:"raw"`
	Sensitive bool   `json:"sensitive"`
}

// FindingJSON is the console's view of a [Finding].
type FindingJSON struct {
	Key    string `json:"key"`
	Detail string `json:"detail"`
	Offset int    `json:"offset"`
}

// FrameJSON is the console's view of a [Frame].
//
// The field names are camel-case rather than the snake-case the older event
// feed uses. That is the packet inspector's contract as specified, and it is
// consumed by one client; changing it to match the event feed would be a
// breaking change to a shipped console for no gain.
type FrameJSON struct {
	Seq         int64         `json:"seq"`
	DeviceID    string        `json:"deviceId"`
	SessionID   string        `json:"sessionId"`
	Direction   string        `json:"direction"`
	At          time.Time     `json:"at"`
	MsgID       uint16        `json:"msgId"`
	MsgName     string        `json:"msgName"`
	Serial      uint16        `json:"serial"`
	TerminalID  string        `json:"terminalId"`
	Version     int           `json:"version"`
	LengthBytes int           `json:"lengthBytes"`
	Hex         string        `json:"hex"`
	DecodeError string        `json:"decodeError"`
	Fields      []FieldJSON   `json:"fields"`
	Findings    []FindingJSON `json:"findings"`
	// Truncated reports that the frame exceeded the capture byte cap, so Hex is
	// a prefix. It is omitted when false, which is the overwhelming majority.
	Truncated bool `json:"truncated,omitempty"`
	// Redacted reports that at least one value in this rendering was masked, so
	// the console can say so rather than showing a plausible-looking value.
	Redacted bool `json:"redacted,omitempty"`
}

// MsgName returns the frame's message name, or [NameUnknown].
func (f Frame) MsgName() string { return MessageName(f.MsgID) }

// Render converts a stored frame into the JSON the console consumes.
//
// Masking is applied here, not at capture time, for one reason: the operator who
// is entitled to see an authentication code must be able to, and a value that
// was destroyed on the way into the ring cannot be shown to them later. Storing
// the truth and deciding at render time also keeps exactly one place where the
// reveal decision is made, which is the place that can audit it.
//
// reveal false — the default for every path, including the live stream — masks
// the decoded value of every sensitive field and replaces the corresponding
// bytes of the hex dump with "..". The hex substitution is byte for byte so
// that every offset in the frame stays exactly where it was; see [maskedByte].
func (f Frame) Render(reveal bool) FrameJSON {
	out := FrameJSON{
		Seq:         f.Seq,
		DeviceID:    f.DeviceKey,
		SessionID:   f.SessionID,
		Direction:   string(f.Direction),
		At:          f.At,
		MsgID:       f.MsgID,
		MsgName:     f.MsgName(),
		Serial:      f.Serial,
		TerminalID:  f.TerminalID,
		Version:     f.Version,
		LengthBytes: len(f.Wire) + 2, // the two delimiters are part of the frame
		Hex:         f.hexString(reveal),
		DecodeError: f.DecodeError,
		Fields:      make([]FieldJSON, 0, len(f.Fields)),
		Findings:    make([]FindingJSON, 0, len(f.Findings)),
		Truncated:   f.Truncated,
	}
	for _, fl := range f.Fields {
		// The two structs are the same shape by design: FieldJSON exists to
		// carry the tags, not to reorder anything.
		row := FieldJSON(fl)
		if fl.Sensitive && !reveal {
			row.Value = MaskedValue
			row.Raw = strings.Repeat(maskedByte, fl.Length)
			out.Redacted = true
		}
		out.Fields = append(out.Fields, row)
	}
	for _, fi := range f.Findings {
		out.Findings = append(out.Findings, FindingJSON(fi))
	}
	if len(f.Sensitive) > 0 && !reveal {
		out.Redacted = true
	}
	return out
}

// hexString renders the complete on-wire frame, delimiters included, as
// lower-case hex with no separators.
func (f Frame) hexString(reveal bool) string {
	var sb strings.Builder
	sb.Grow((len(f.Wire) + 2) * 2)
	sb.WriteString(delimiterHex)
	for i, c := range f.Wire {
		if !reveal && f.masked(i) {
			sb.WriteString(maskedByte)
			continue
		}
		sb.WriteByte(hexDigits[c>>4])
		sb.WriteByte(hexDigits[c&0x0F])
	}
	sb.WriteString(delimiterHex)
	return sb.String()
}

// masked reports whether byte i of the wire form is sensitive. A frame carries
// at most one or two spans, so the linear scan is cheaper than any index.
func (f Frame) masked(i int) bool {
	for _, s := range f.Sensitive {
		if i >= s.Start && i < s.End {
			return true
		}
	}
	return false
}

// messageNames maps JT/T 808 message identifiers to the names the console and
// the reference decoder use.
//
// It is a table rather than a lookup into the message registry because the
// registry stores constructors, not names, and because a frame whose identifier
// is not registered still needs rendering — that frame is precisely the one an
// operator opened the inspector to look at.
var messageNames = map[uint16]string{
	0x0001: "terminal_general_response",
	0x0002: "heartbeat",
	0x0003: "logout",
	0x0100: "registration",
	0x0102: "authentication",
	0x0104: "query_params_response",
	0x0107: "attributes",
	0x0108: "upgrade_result",
	0x0200: "location_report",
	0x0704: "location_batch",
	0x0800: "media_event",
	0x0801: "media_data",
	0x0900: "pass_through",
	0x1003: "media_av_attributes",
	0x1205: "media_resource_list",
	0x1206: "media_file_upload_complete",
	0x8001: "platform_general_response",
	0x8003: "retransmission_request",
	0x8100: "registration_response",
	0x8103: "set_parameters",
	0x8104: "query_all_parameters",
	0x8105: "terminal_control",
	0x8106: "query_specified_parameters",
	0x8107: "query_attributes",
	0x8108: "issue_upgrade_package",
	0x8201: "query_location",
	0x8202: "temporary_tracking",
	0x8300: "text_message",
	0x8800: "media_upload_response",
	0x8801: "camera_shoot",
	0x8802: "stored_media_query",
	0x8803: "stored_media_upload",
	0x8900: "pass_through_downlink",
	0x9101: "media_live_request",
	0x9102: "media_live_control",
	0x9105: "media_live_status",
	0x9201: "media_playback_request",
	0x9202: "media_playback_control",
	0x9205: "media_resource_query",
	0x9206: "media_file_upload",
	0x9207: "media_file_upload_control",
}

// NameUnknown is the rendered name of a message identifier with no known name.
const NameUnknown = "unknown"

// MessageName returns the name of a JT/T 808 message identifier.
func MessageName(id uint16) string {
	if n, ok := messageNames[id]; ok {
		return n
	}
	return NameUnknown
}

// Wire types reported in [Field.Type].
const (
	TypeU8    = "u8"
	TypeU16   = "u16"
	TypeU32   = "u32"
	TypeU64   = "u64"
	TypeBCD   = "bcd"
	TypeTime  = "time"
	TypeBytes = "bytes"
	TypeText  = "text"
	TypeSkip  = "skip"
)

// skippedValue is what codec.Reader records for a skipped span.
const skippedValue = "(skipped)"

// inferType classifies a trace row.
//
// codec.TraceField carries no type tag — it holds the name, the span, the raw
// bytes and the rendered value — so the type shown in the inspector is inferred
// from the shape of what the codec produced. The inference is exact for the
// integer widths, because an integer row's value is by construction the decimal
// rendering of its own big-endian bytes, and a BCD row of the same width renders
// its digits instead. Only text and opaque bytes are distinguished
// heuristically, and confusing those two costs nothing: the raw hex is shown
// beside the value either way.
//
// Adding a Kind to codec.TraceField upstream would make this exact; it is
// deliberately not done here because that package is owned elsewhere.
func inferType(f codec.TraceField) string {
	if f.Value == skippedValue {
		return TypeSkip
	}
	switch f.Length {
	case 1, 2, 4, 8:
		if f.Value == decimalOfHex(f.Raw) {
			return intTypeFor(f.Length)
		}
	default:
	}
	if isDigits(f.Value) && len(f.Value) == f.Length*2 {
		return TypeBCD
	}
	if _, err := time.Parse(time.RFC3339, f.Value); err == nil {
		return TypeTime
	}
	if f.Value == f.Raw {
		return TypeBytes
	}
	return TypeText
}

func intTypeFor(length int) string {
	switch length {
	case 1:
		return TypeU8
	case 2:
		return TypeU16
	case 4:
		return TypeU32
	case 8:
		return TypeU64
	default:
		return TypeBytes
	}
}

// decimalOfHex renders the big-endian integer held in a hex string, or "" when
// the string is not a plausible fixed-width integer.
func decimalOfHex(raw string) string {
	if raw == "" || len(raw) > 16 {
		return ""
	}
	v, err := strconv.ParseUint(raw, 16, 64)
	if err != nil {
		return ""
	}
	return strconv.FormatUint(v, 10)
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
