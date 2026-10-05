// Package canonical defines the protocol-agnostic domain model that every
// device protocol decodes into and every platform command encodes from.
//
// This package is the abstraction seam mandated by the program plan: "Design a
// protocol abstraction layer so AIS-140 devices can join later without a
// platform rewrite." Nothing upstream of a [Decoder] ever sees a JT/T 808 byte,
// a message ID, or a BCD field. When an AIS-140 decoder is added it implements
// [Decoder] and [Encoder] and the rest of the platform is unchanged.
//
// Invariants this package guarantees to its consumers:
//
//   - Timestamps are always UTC. Normalisation from the device's local zone
//     happens inside the decoder, once, at the edge.
//   - DeviceID is always the 15-digit IMEI. The requirement documents call it
//     "the sole identifier in the ecosystem"; no SIM, ICCID or vendor terminal
//     ID is ever used as a key.
//   - Events never carry raw frame bytes. [RawRef] points at the archived
//     frame instead, so the event bus stays cheap and packet dumps never reach
//     the log pipeline.
//
// This package has no dependencies outside the standard library.
package canonical

import (
	"fmt"
	"time"
)

// EventKind classifies an [Event]. It determines which of the Event's optional
// payload pointers is populated.
type EventKind uint8

// Event kinds. The zero value is invalid and indicates a programming error
// rather than an unknown device behaviour.
const (
	EventKindUnspecified EventKind = iota

	// EventKindPosition is a location report. Position is populated.
	EventKindPosition
	// EventKindAlarm is one or more alarm conditions asserting or clearing.
	// Alarms is populated and non-empty.
	EventKindAlarm
	// EventKindStatus is a change in device operating state (ignition,
	// recording, privacy toggle). Status is populated.
	EventKindStatus
	// EventKindMedia announces media that exists on the device or has been
	// uploaded. Media is populated.
	EventKindMedia
	// EventKindHealth is device self-reporting: storage, power, signal.
	// Health is populated.
	EventKindHealth
	// EventKindTamper is physical interference: lens covered, unit unplugged,
	// SD card removed. Alarms is populated. Split from EventKindAlarm because
	// the program plan requires tamper to drive a distinct operations process.
	EventKindTamper
	// EventKindLifecycle is a session transition: registered, authenticated,
	// connected, disconnected. No payload pointer is populated; see Lifecycle.
	EventKindLifecycle
)

var eventKindNames = [...]string{
	EventKindUnspecified: nameUnspecified,
	EventKindPosition:    "position",
	EventKindAlarm:       "alarm",
	EventKindStatus:      "status",
	EventKindMedia:       "media",
	EventKindHealth:      "health",
	EventKindTamper:      "tamper",
	EventKindLifecycle:   "lifecycle",
}

// String implements [fmt.Stringer].
func (k EventKind) String() string {
	if int(k) >= len(eventKindNames) {
		return fmt.Sprintf("EventKind(%d)", uint8(k))
	}
	return eventKindNames[k]
}

// Valid reports whether k is a defined, non-zero event kind.
func (k EventKind) Valid() bool {
	return k > EventKindUnspecified && int(k) < len(eventKindNames)
}

// Event is a single protocol-agnostic observation about a device.
//
// Exactly one payload pointer is populated, selected by Kind. Consumers must
// check Kind rather than testing pointers for nil, so that adding a kind is a
// compile-time concern in exhaustive switches.
type Event struct {
	// TenantID scopes the event to a fleet operator. Single-tenant in practice
	// today, but present from the first schema so that isolating tenants later
	// is not a migration across every table and query.
	TenantID TenantID

	// DeviceID is the 15-digit IMEI.
	DeviceID DeviceID

	// Kind selects which payload pointer below is populated.
	Kind EventKind

	// OccurredAt is when the device says the event happened, normalised to UTC.
	// For devices whose clock is untrustworthy, compare against ReceivedAt.
	OccurredAt time.Time

	// ReceivedAt is when the gateway read the frame off the socket, in UTC.
	// Always set by the transport, never by the decoder.
	ReceivedAt time.Time

	// ClockSkew is OccurredAt minus ReceivedAt. It is a first-class field
	// rather than something to compute later, because device clock drift is
	// expected rather than exceptional: the protocol carries no timezone, the
	// vendor default is UTC+8, and devices record with ignition off for long
	// periods without a fix. A large skew is data about the device, not a bug.
	ClockSkew time.Duration

	// Sequence is the protocol message serial number, retained for correlating
	// an event back to a specific frame during a packet-capture audit.
	Sequence uint16

	// ProfileID identifies the device profile used to decode this event, so a
	// stored event can be re-interpreted when a profile is corrected.
	ProfileID string

	Position  *Position  // set when Kind == EventKindPosition
	Status    *Status    // set when Kind == EventKindStatus
	Health    *Health    // set when Kind == EventKindHealth
	Media     *MediaRef  // set when Kind == EventKindMedia
	Lifecycle *Lifecycle // set when Kind == EventKindLifecycle

	// Alarms is populated for EventKindAlarm and EventKindTamper. It may also
	// be non-empty on a position report, because JT/T 808 carries the alarm
	// bitfield inside message 0x0200 rather than as a separate message.
	Alarms []Alarm

	// Raw references the archived frame this event was decoded from. It never
	// carries the bytes themselves.
	Raw RawRef
}

// Position is a location fix.
type Position struct {
	// Latitude and Longitude are in decimal degrees, WGS-84, sign-corrected
	// from the protocol's separate hemisphere status bits.
	Latitude  float64
	Longitude float64

	// AltitudeM is metres above sea level.
	AltitudeM int32

	// SpeedKPH is ground speed in kilometres per hour.
	SpeedKPH float64

	// HeadingDeg is 0-359, true north = 0, increasing clockwise.
	HeadingDeg uint16

	// Fixed reports whether the device had a positioning fix. When false,
	// Latitude and Longitude are the last known values and must not be trusted.
	Fixed bool

	// Constellations in use, when the device reports them.
	Constellations Constellations

	// Satellites is the satellite count, or zero when not reported.
	Satellites uint8

	// OdometerKM is the cumulative vehicle odometer, or zero when not reported.
	OdometerKM float64

	// Extras carries vendor-defined TLV values that the active device profile
	// recognised but that have no canonical field. Keyed by the profile's name
	// for the extra, not by the raw TLV id, so consumers never see protocol
	// numbering.
	Extras map[string]string

	// Unknown carries TLV items the active profile did not recognise. They are
	// preserved rather than dropped, persisted with the event, and surfaced as
	// protocol findings for promotion into the profile. This is what makes a
	// vendor deviation visible in a week instead of a quarter.
	Unknown []RawTLV
}

// Constellations is a bitmask of GNSS constellations contributing to a fix.
type Constellations uint8

// GNSS constellation bits.
const (
	ConstellationGPS Constellations = 1 << iota
	ConstellationBeiDou
	ConstellationGLONASS
	ConstellationGalileo
)

// Has reports whether all constellations in want are set.
func (c Constellations) Has(want Constellations) bool { return c&want == want }

// Status is device operating state at a point in time.
type Status struct {
	// IgnitionOn reflects the ACC line. Note that all three device variants
	// record with ignition off, so IgnitionOn == false does not imply idle.
	IgnitionOn bool

	// Recording reports whether the device is currently writing to storage.
	Recording bool

	// PrivacyEnabled reports whether the cabin camera has been disabled for
	// privacy. Front+Cabin variant only; always false elsewhere.
	PrivacyEnabled bool

	// Channels is per-camera state, keyed by canonical role rather than by
	// logical channel number, because channel numbering is vendor-defined.
	Channels map[ChannelRole]ChannelStatus
}

// ChannelStatus is the state of one camera channel.
type ChannelStatus struct {
	Present   bool
	Recording bool
	// SignalLost reports camera disconnection. Relevant for the Front+Rear
	// variant, whose rear camera sits on a 6-8 m detachable cable.
	SignalLost bool
}

// Health is device self-reported condition. Every field here exists because the
// program plan's risk register requires it, not because the protocol offers it.
type Health struct {
	// Storage is SD card condition. The risk register promotes SD health
	// reporting "from 'future enhancement' to mandatory".
	Storage *StorageHealth

	// Power supports the parking-mode battery-drain risk: low-voltage cutoff
	// and sleep-current behaviour must be validated over long idle periods.
	Power *PowerHealth

	// SignalStrength is the cellular RSSI in dBm, or zero when not reported.
	SignalStrength int8
}

// StorageHealth describes the removable storage card.
type StorageHealth struct {
	TotalBytes  uint64
	FreeBytes   uint64
	Healthy     bool
	Present     bool
	LockedBytes uint64 // storage consumed by collision-locked clips
}

// PowerHealth describes the device power state.
type PowerHealth struct {
	MainVoltageMV   uint32
	BackupVoltageMV uint32
	OnBackupPower   bool
}

// MediaRef announces media held on the device or already uploaded.
type MediaRef struct {
	Channel   ChannelRole
	Type      MediaType
	StartedAt time.Time
	EndedAt   time.Time
	SizeBytes uint64

	// Locked reports whether the device has protected this clip from loop
	// overwrite, typically after a collision or G-sensor trigger.
	Locked bool

	// StorageKey is the object-store key once uploaded, empty while the media
	// exists only on the device.
	StorageKey string
}

// MediaType classifies a [MediaRef].
type MediaType uint8

// Media types.
const (
	MediaTypeUnspecified MediaType = iota
	MediaTypeVideo
	MediaTypeAudio
	MediaTypeImage
)

// Lifecycle is a device session transition.
type Lifecycle struct {
	Transition LifecycleTransition
	// Reason carries detail for disconnects and rejections. Human-readable,
	// never parsed.
	Reason string
	// RemoteAddr is the device's address as seen by the gateway. Retained
	// because the program plan requires proving devices never contact
	// endpoints outside the private APN.
	RemoteAddr string
}

// LifecycleTransition enumerates device session transitions.
type LifecycleTransition uint8

// Lifecycle transitions.
const (
	LifecycleUnspecified LifecycleTransition = iota
	LifecycleConnected
	LifecycleRegistered
	LifecycleAuthenticated
	LifecycleAuthRejected
	LifecycleDisconnected
	LifecycleLoggedOut
)

var lifecycleNames = [...]string{
	LifecycleUnspecified:   nameUnspecified,
	LifecycleConnected:     "connected",
	LifecycleRegistered:    "registered",
	LifecycleAuthenticated: "authenticated",
	LifecycleAuthRejected:  "auth_rejected",
	LifecycleDisconnected:  "disconnected",
	LifecycleLoggedOut:     "logged_out",
}

// String implements [fmt.Stringer].
func (t LifecycleTransition) String() string {
	if int(t) >= len(lifecycleNames) {
		return fmt.Sprintf("LifecycleTransition(%d)", uint8(t))
	}
	return lifecycleNames[t]
}

// RawRef locates the archived frame an event was decoded from.
//
// Events reference frames rather than carrying them. This keeps the event bus
// cheap and, critically, keeps multi-megabyte packet dumps out of the log
// pipeline, where per-GB ingestion pricing would dominate the infrastructure
// budget.
type RawRef struct {
	// CaptureID is the object-store key of the capture segment.
	CaptureID string
	// Offset is the byte offset of the frame within that segment.
	Offset int64
	// Length is the frame length in bytes, post-unescaping.
	Length int32
}

// Zero reports whether r references nothing.
func (r RawRef) Zero() bool { return r.CaptureID == "" }
