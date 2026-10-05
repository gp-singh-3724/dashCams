// Package profile turns undocumented vendor behaviour into versioned,
// testable configuration.
//
// The three requirement documents specify JT/T 808-2019 and JT/T 1078-2016 by
// name and then define none of the bindings: no message identifiers for the
// eleven SMS commands, no SMS syntax, no logical channel numbering, no media
// port, no bitrate range, no alarm bit assignments, no timestamp timezone, and
// no statement of whether the 1078 media header carries a six- or ten-byte
// terminal identifier. The program plan is explicit about the consequence:
// "You will learn more about their protocol deviations in one week of [packet
// capture] than from any specification."
//
// So none of it is a constant in Go. Every vendor-variable binding is a field
// in a [Profile], loaded from YAML, validated on load, versioned, and evidenced
// by a packet capture. When the vendor finally answers a question, the answer
// is a profile edit and a test fixture rather than a code change. When a second
// vendor appears, it is a new profile.
//
// A [Profile] is the authored document. A [Compiled] is its immutable runtime
// form with lookup tables pre-built, so nothing allocates on the decode path.
package profile

import (
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

// SchemaVersion is the profile document schema this package understands.
const SchemaVersion = "profile.dashcams.in/v1"

// Status is a profile's lifecycle stage.
type Status string

// Profile statuses. Only Published profiles may be bound to production traffic.
const (
	// StatusDraft is under authoring; not loadable in production.
	StatusDraft Status = "draft"
	// StatusCandidate is under validation against captures.
	StatusCandidate Status = "candidate"
	// StatusPublished is immutable. A change means a new Version.
	StatusPublished Status = "published"
)

// Profile is an authored device profile document.
//
// Profiles form an inheritance chain via Extends, rooted at a baseline profile
// that encodes the JT/T standards with no vendor guesses whatsoever. The diff
// between a vendor profile and the baseline is therefore an exact, generated
// list of everything the vendor never documented, which is as useful
// commercially as it is technically.
type Profile struct {
	APIVersion string `yaml:"apiVersion"`

	// ID is stable across versions, for example "acme-fc200".
	ID string `yaml:"id"`
	// Version is monotonic and immutable once published. Stamped onto every
	// event and every archived frame so history can be re-decoded when a
	// profile is later corrected.
	Version int `yaml:"version"`
	// Extends names the parent profile, for example "baseline/jt808-2019".
	Extends string `yaml:"extends,omitempty"`
	Status  Status `yaml:"status"`

	// Variant is the device model family this profile describes.
	Variant canonical.Variant `yaml:"variant"`

	Match        Match           `yaml:"match"`
	Transport    Transport       `yaml:"transport"`
	Media        Media           `yaml:"media"`
	Messages     Messages        `yaml:"messages"`
	Alarms       Alarms          `yaml:"alarms"`
	Extras       map[uint8]Extra `yaml:"extras"`
	Capabilities Capabilities    `yaml:"capabilities"`
	SMS          SMS             `yaml:"sms"`
	Quirks       []Quirk         `yaml:"quirks,omitempty"`

	// UnknownPolicy governs what happens when a device sends something this
	// profile does not describe. It never permits silently dropping a frame.
	UnknownPolicy UnknownPolicy `yaml:"unknownPolicy"`
}

// Match declares how an unbound session resolves to this profile. The most
// specific match wins; a tie is a load-time error rather than a coin flip.
type Match struct {
	IMEIPrefix      []string `yaml:"imeiPrefix,omitempty"`
	ManufacturerID  []string `yaml:"manufacturerID,omitempty"`
	TerminalModel   []string `yaml:"terminalModel,omitempty"`
	FirmwarePattern string   `yaml:"firmwarePattern,omitempty"`
}

// Transport describes the control-plane wire behaviour.
type Transport struct {
	// HeaderDialect selects the JT/T 808 header layout. "auto" detects from
	// the version flag and cross-checks the declared body length against the
	// frame, which is the only reliable way to tell 2013 from 2019 in the wild.
	HeaderDialect Dialect `yaml:"headerDialect"`

	// TerminalIDWidth is the BCD width of the header terminal identifier: six
	// bytes for 2013 (twelve digits, too narrow for an IMEI) or ten for 2019
	// (twenty digits). Ignored when HeaderDialect is auto.
	TerminalIDWidth int `yaml:"terminalIdWidth"`

	// Timezone is the zone the device's BCD timestamps are expressed in.
	//
	// The protocol carries no zone and Chinese firmware commonly emits UTC+8
	// wherever the vehicle is, so this is a per-vendor measurement and never a
	// standard. It is REQUIRED on a published profile and must not be inherited
	// from a baseline: a wrongly-converted timestamp is plausible where an
	// unconverted one is obvious, so a profile bound to real traffic has to
	// state its own zone rather than accept somebody else's guess. "Local" is
	// refused, because it means a different thing on every host.
	//
	// UNRESOLVED per vendor until measured against a capture; see
	// [Compiled.GapReport], which reports it as a gap until then.
	Timezone string `yaml:"bcdTimezone"`

	// MaxBodyLen bounds a message body. The protocol's length field is ten
	// bits, so 1023 is the specification maximum.
	MaxBodyLen int `yaml:"maxBodyLen"`

	// Subpackage configures multi-frame message reassembly.
	Subpackage Subpackage `yaml:"subpackage"`

	// Strings is the text encoding for protocol strings. JT/T 808 specifies
	// GBK, not UTF-8.
	Strings StringEncoding `yaml:"strings"`

	// HeartbeatInterval is the expected device heartbeat period. Sessions idle
	// beyond a multiple of this are closed. Must sit below the shortest NAT
	// idle timer on the carrier path.
	HeartbeatInterval time.Duration `yaml:"heartbeatInterval"`

	// AuthRequired gates whether a session must authenticate before its
	// asserted identity is trusted.
	AuthRequired bool `yaml:"authRequired"`
}

// Dialect selects a header layout.
type Dialect string

// Header dialects.
const (
	DialectAuto Dialect = "auto"
	Dialect2013 Dialect = "v2013"
	Dialect2019 Dialect = "v2019"
)

// StringEncoding is a protocol text encoding.
type StringEncoding string

// String encodings.
const (
	// EncodingGBK is the JT/T 808 specified encoding.
	EncodingGBK StringEncoding = "gbk"
	// EncodingUTF8 appears in some vendor firmware despite the specification.
	EncodingUTF8 StringEncoding = "utf8"
)

// Subpackage configures reassembly of messages split across frames.
type Subpackage struct {
	// Key selects the grouping strategy. Vendors disagree: some group by
	// message identifier and total count, others by the first frame's serial
	// number.
	Key SubpackageKey `yaml:"key"`
	// TTL bounds how long an incomplete group is held before it is abandoned.
	TTL time.Duration `yaml:"ttl"`
	// Retransmit reports whether the device honours a retransmission request
	// for missing parts. When false, an incomplete group is abandoned and
	// recorded as a finding.
	Retransmit bool `yaml:"retransmit"`
	// MaxGroups bounds concurrent in-flight groups per device, and MaxBytes
	// bounds each group. Both exist because an unbounded reassembly buffer is
	// a memory-exhaustion vector reachable by any device on the APN.
	MaxGroups int `yaml:"maxGroups"`
	MaxBytes  int `yaml:"maxBytes"`
}

// SubpackageKey is a reassembly grouping strategy.
type SubpackageKey string

// Subpackage grouping strategies.
const (
	SubpackageKeyMsgIDTotal    SubpackageKey = "msgid_total"
	SubpackageKeyFirstSerialNo SubpackageKey = "first_serial"
)

// Media describes the JT/T 1078 media plane binding.
type Media struct {
	// Network is "tcp" or "udp". The specification permits both; most firmware
	// uses TCP.
	Network string `yaml:"network"`
	// Port is where the device is told to send media. It is carried in the
	// live-view request, so it is configuration rather than a fixed constant.
	Port uint16 `yaml:"port"`

	// TerminalIDWidth is the BCD width of the terminal identifier in the media
	// packet header, which is a separate question from the control-plane
	// width. JT/T 1078-2016 was written against 808-2013 and specifies six
	// bytes; pairing it with 808-2019 leaves the width genuinely ambiguous.
	// "probe" resolves it empirically by scoring both layouts against
	// structural invariants and then latching the result.
	TerminalIDWidth MediaIDWidth `yaml:"terminalIdWidth"`

	// PayloadTypes maps the packet header payload type to a codec name.
	PayloadTypes map[uint8]string `yaml:"payloadTypes"`

	// Channels binds logical channel numbers to camera roles. No requirement
	// document states this mapping, and the Front+Rear document contradicts
	// itself about which camera faces which way.
	Channels []Channel `yaml:"channels"`

	// MaxBodyBytes bounds a media packet body. The specification maximum is
	// 950.
	MaxBodyBytes int `yaml:"maxBodyBytes"`
}

// MediaIDWidth selects the media header terminal identifier width.
type MediaIDWidth string

// Media identifier widths.
const (
	MediaIDWidth6     MediaIDWidth = "6"
	MediaIDWidth10    MediaIDWidth = "10"
	MediaIDWidthProbe MediaIDWidth = "probe"
)

// Channel binds a logical channel number to a camera role.
type Channel struct {
	// ID is the on-wire logical channel number.
	ID uint8 `yaml:"id"`
	// Role is what the camera actually looks at.
	Role canonical.ChannelRole `yaml:"role"`
	// Streams lists the encodings this channel offers.
	Streams []string `yaml:"streams"`
	// Audio reports whether the channel carries an audio track.
	Audio bool `yaml:"audio"`
	// PrivacyCapable reports whether this channel can be disabled for privacy.
	// Cabin channels must be, per the program plan's privacy-toggle
	// requirement.
	PrivacyCapable bool `yaml:"privacyCapable"`
	// MaxResolution bounds what may be requested for this channel.
	MaxResolution canonical.Resolution `yaml:"maxResolution"`
}

// Messages binds protocol message identifiers.
type Messages struct {
	// Replies maps an outbound message identifier to the inbound identifiers
	// that answer it. The dispatcher correlates on this table rather than on
	// hardcoded pairs, because vendors add and rename replies.
	Replies map[uint16][]uint16 `yaml:"replies"`

	// Commands binds a canonical command to the outbound message identifier
	// that carries it over the data link. A command absent from this map has
	// no over-IP form for this device and must use SMS.
	Commands map[canonical.CommandKind]uint16 `yaml:"commands"`

	// Vendor names non-standard message identifiers and the decoder to apply.
	Vendor map[uint16]VendorMessage `yaml:"vendor,omitempty"`
}

// VendorMessage describes a non-standard message.
type VendorMessage struct {
	Name    string `yaml:"name"`
	Decoder string `yaml:"decoder"`
}

// Alarms maps protocol alarm signals to canonical alarm kinds.
type Alarms struct {
	// StatusWord maps a bit position in the location report's alarm bitfield.
	StatusWord map[int]AlarmBinding `yaml:"statusWord"`
	// Extended maps alarms carried in TLVs or pass-through bodies, which is
	// where driver-monitoring and advanced-assistance events live.
	Extended []ExtendedAlarm `yaml:"extended,omitempty"`
}

// AlarmBinding maps one protocol signal to a canonical alarm.
type AlarmBinding struct {
	Code     canonical.AlarmKind `yaml:"code"`
	Severity canonical.Severity  `yaml:"severity"`
}

// ExtendedAlarm maps an alarm carried outside the fixed bitfield.
type ExtendedAlarm struct {
	// Source identifies the carrier, for example "tlv:0xE4".
	Source string `yaml:"source"`
	// Bit is the bit position within that source's value.
	Bit      int                 `yaml:"bit"`
	Code     canonical.AlarmKind `yaml:"code"`
	Severity canonical.Severity  `yaml:"severity"`
}

// Extra describes a TLV appended to a location report.
//
// Every field here is a promise to a consumer, and [Extra.Decode] is where the
// promises are kept. Declaring a type and a scale and then surfacing hex would
// be worse than declaring nothing: a consumer reading the profile would
// believe the number had been applied. Validation refuses the declarations
// that cannot be honoured, and decoding honours the rest.
type Extra struct {
	// Name is the canonical name this TLV surfaces under. Consumers see this,
	// never the numeric identifier. It must be unique within a profile,
	// because the decoded extras are keyed by it.
	Name string `yaml:"name"`
	// Type is the wire type: "u8", "u16", "u32", "bytes", "struct". Omitted,
	// it means the layout is not yet known and the value renders as hex.
	Type ExtraType `yaml:"type"`
	// Scale multiplies the raw value, for example 0.1 for tenth-kilometre
	// odometer units. Omitted — and therefore zero — it means unscaled; see
	// [Extra.Decode], which must never read it as a factor of zero.
	Scale float64 `yaml:"scale,omitempty"`
	// Unit names the physical unit of the scaled value, for example "km". It
	// annotates the value rather than joining it: see [Extra.Decode] for why
	// the decoded string stays a bare number.
	Unit string `yaml:"unit,omitempty"`
	// Decoder names a decoder registered with [RegisterExtraDecoder], and is
	// how a struct-typed extra acquires a meaning. Naming one this build does
	// not register is a finding, not a silent fallback to hex.
	Decoder string `yaml:"decoder,omitempty"`
}

// Capabilities declares what a device can do. Every field exists because the
// three variants genuinely differ; see the variant matrix in the build plan.
type Capabilities struct {
	Channels int `yaml:"channels"`
	// CabinPrivacy is Front+Cabin only.
	CabinPrivacy bool `yaml:"cabinPrivacy"`
	// WakeCommand is absent on Front+Cabin, which documents no sleep cycle.
	WakeCommand bool `yaml:"wakeCommand"`
	// SecondaryServer is Front+Rear only.
	SecondaryServer bool `yaml:"secondaryServer"`
	// SOSInput is Front+Rear only.
	SOSInput bool `yaml:"sosInput"`
	// SnapshotTrigger is Front+Cabin only.
	SnapshotTrigger bool `yaml:"snapshotTrigger"`
	// DMSStatus is Front+Cabin only.
	DMSStatus bool `yaml:"dmsStatus"`
	// StorageHealthUnsolicited reports whether the device pushes storage
	// health without being polled. Front+Rear permits this; the others require
	// a query.
	StorageHealthUnsolicited bool `yaml:"storageHealthUnsolicited"`
	// Codecs lists supported video codecs.
	Codecs []canonical.VideoCodec `yaml:"codecs"`
	// BitrateMinKbps and BitrateMaxKbps bound bitrate commands. No requirement
	// document states a range, so these start wide and narrow with evidence.
	BitrateMinKbps uint32 `yaml:"bitrateMinKbps"`
	BitrateMaxKbps uint32 `yaml:"bitrateMaxKbps"`
	// SnapshotIntervalMin and Max bound periodic capture. All three documents
	// cite five to thirty seconds.
	SnapshotIntervalMin time.Duration `yaml:"snapshotIntervalMin"`
	SnapshotIntervalMax time.Duration `yaml:"snapshotIntervalMax"`
}

// SMS describes the out-of-band command channel.
//
// None of this is in JT/T 808. It exists because it is the only way to recover
// a device that cannot reach the platform, which is precisely the situation
// after a bad server-endpoint change. Its authentication scheme matters: an
// unauthenticated format-storage command would let anyone who learns a device's
// number destroy evidence.
type SMS struct {
	// Provider names the delivery integration.
	Provider string `yaml:"provider"`
	// Syntax describes the vendor's command grammar.
	Syntax SMSSyntax `yaml:"syntax"`
	// Commands binds canonical commands to vendor SMS forms. A command marked
	// unsupported here, with a reason, is what generates the vendor gap report.
	Commands map[canonical.CommandKind]SMSCommand `yaml:"commands"`
	// RateLimit bounds messages per device per hour, guarding both cost and
	// abuse.
	RateLimit int `yaml:"rateLimit"`
}

// SMSSyntax is a vendor's SMS command grammar.
type SMSSyntax struct {
	// Template renders a command, for example "*{password}#{cmd}#{args}#".
	Template string `yaml:"template"`
	// ArgSeparator joins arguments.
	ArgSeparator string `yaml:"argSep"`
	// ResponsePattern is a regular expression with named groups extracting the
	// command and result from a device reply.
	ResponsePattern string `yaml:"responseMatch"`
	// RequiresPassword reports whether the vendor authenticates SMS commands
	// at all. A false value is a security finding, not a configuration detail.
	RequiresPassword bool `yaml:"requiresPassword"`
}

// SMSCommand binds one canonical command to its vendor SMS form.
type SMSCommand struct {
	// Cmd is the vendor's command token.
	Cmd string `yaml:"cmd"`
	// Args names the arguments in order.
	Args []string `yaml:"args,omitempty"`
	// Unsupported marks a command this device does not implement. Reason is
	// then mandatory, and the pair appears in the generated vendor gap report.
	Unsupported bool   `yaml:"unsupported,omitempty"`
	Reason      string `yaml:"reason,omitempty"`
}

// Quirk records an observed deviation from the standard.
//
// Every quirk must cite a capture that reproduces it. Profile validation
// replays that capture and fails if the quirk does not actually occur, which
// stops the profile from accumulating folklore.
type Quirk struct {
	ID          string `yaml:"id"`
	Description string `yaml:"description"`
	// Evidence is a repository-relative path to a capture file.
	Evidence string `yaml:"evidence"`
	// ObservedFirst dates the first sighting.
	ObservedFirst string `yaml:"observedFirst"`
}

// UnknownPolicy governs handling of undescribed device behaviour.
type UnknownPolicy string

// Unknown-behaviour policies. Note that none of them drop the frame.
const (
	// UnknownPolicyRecord preserves the input and files a finding.
	UnknownPolicyRecord UnknownPolicy = "record"
	// UnknownPolicyRecordAndAlert additionally raises an operator alert.
	UnknownPolicyRecordAndAlert UnknownPolicy = "record_and_alert"
)
