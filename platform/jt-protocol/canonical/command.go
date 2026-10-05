package canonical

import (
	"fmt"
	"time"
)

// CommandKind is a protocol-agnostic platform-to-device instruction.
//
// The set below is the union of the three requirement documents' SMS command
// tables (eleven distinct commands once merged and deduplicated) plus the
// streaming, playback and parameter operations JT/T 808 and JT/T 1078 provide
// over the data link.
//
// A command's wire encoding is entirely profile-driven. Nothing here implies a
// message ID or an SMS string: no requirement document specifies either.
type CommandKind uint16

// Canonical command kinds.
const (
	CommandKindUnspecified CommandKind = iota

	// --- Configuration. All three variants support these over SMS; the
	// profile decides whether an over-IP equivalent also exists.
	CommandKindSetResolution
	CommandKindSetBitrate
	CommandKindSetCodec
	// CommandKindSetServerEndpoint updates the primary and, on variants that
	// support it, the secondary server address. Front+Rear is the only variant
	// whose requirements mention "primary/secondary server IP".
	CommandKindSetServerEndpoint

	// --- Lifecycle.
	CommandKindReboot
	// CommandKindWake exits sleep mode. Absent on Front+Cabin, which has no
	// documented sleep lifecycle; the profile gates it.
	CommandKindWake

	// --- Storage.
	// CommandKindFormatStorage erases the card. Destructive; every requirement
	// document demands an explicit confirmation step.
	CommandKindFormatStorage
	CommandKindQueryStorageHealth

	// --- Queries.
	CommandKindQueryDeviceInfo
	CommandKindQuerySIMInfo
	// CommandKindQueryDMSStatus fetches driver-monitoring alerts. Front+Cabin
	// only, and the alert taxonomy is undefined by the vendor.
	CommandKindQueryDMSStatus

	// --- Media, live and recorded.
	CommandKindStartLiveStream
	CommandKindStopLiveStream
	CommandKindStartPlayback
	CommandKindControlPlayback
	CommandKindQueryMediaList
	CommandKindUploadMedia
	CommandKindCaptureSnapshot
	// CommandKindSetSnapshotInterval configures periodic still capture with 4G
	// upload. All three variants require 5-30 s configurable intervals;
	// Front+Rear additionally requires that it be remotely activatable.
	CommandKindSetSnapshotInterval

	// --- Privacy. Front+Cabin only.
	// CommandKindSetCabinPrivacy disables the cabin camera. Note the source
	// documents disagree on whether this stops the live stream, local
	// recording, or both; the profile records which the firmware actually does.
	CommandKindSetCabinPrivacy

	// --- Firmware.
	CommandKindUpgradeFirmware
)

var commandKindNames = map[CommandKind]string{
	CommandKindUnspecified:         nameUnspecified,
	CommandKindSetResolution:       "set_resolution",
	CommandKindSetBitrate:          "set_bitrate",
	CommandKindSetCodec:            "set_codec",
	CommandKindSetServerEndpoint:   "set_server_endpoint",
	CommandKindReboot:              "reboot",
	CommandKindWake:                "wake",
	CommandKindFormatStorage:       "format_storage",
	CommandKindQueryStorageHealth:  "query_storage_health",
	CommandKindQueryDeviceInfo:     "query_device_info",
	CommandKindQuerySIMInfo:        "query_sim_info",
	CommandKindQueryDMSStatus:      "query_dms_status",
	CommandKindStartLiveStream:     "start_live_stream",
	CommandKindStopLiveStream:      "stop_live_stream",
	CommandKindStartPlayback:       "start_playback",
	CommandKindControlPlayback:     "control_playback",
	CommandKindQueryMediaList:      "query_media_list",
	CommandKindUploadMedia:         "upload_media",
	CommandKindCaptureSnapshot:     "capture_snapshot",
	CommandKindSetSnapshotInterval: "set_snapshot_interval",
	CommandKindSetCabinPrivacy:     "set_cabin_privacy",
	CommandKindUpgradeFirmware:     "upgrade_firmware",
}

// String implements [fmt.Stringer].
func (k CommandKind) String() string {
	if name, ok := commandKindNames[k]; ok {
		return name
	}
	return fmt.Sprintf("CommandKind(%d)", uint16(k))
}

// Valid reports whether k is a defined, non-zero command kind.
func (k CommandKind) Valid() bool {
	_, ok := commandKindNames[k]
	return ok && k != CommandKindUnspecified
}

// destructiveCommands are commands that lose data or interrupt service, and so
// require an explicit operator confirmation before dispatch.
// Deliberately sparse: this is a lookup table of the exceptions, not a
// classification of every command. Absence means non-destructive, which is the
// safe default, so exhaustiveness would add noise without adding safety.
//
//nolint:exhaustive // sparse exception table; absence is the safe default
var destructiveCommands = map[CommandKind]bool{
	CommandKindFormatStorage:     true,
	CommandKindReboot:            true,
	CommandKindSetServerEndpoint: true,
	CommandKindUpgradeFirmware:   true,
}

// Destructive reports whether k loses data or interrupts service and therefore
// requires a [Confirmation].
//
// CommandKindSetServerEndpoint is included because a wrong address is
// unrecoverable over the data link: the device connects to nothing, so the only
// way back in is an out-of-band SMS to every affected unit.
func (k CommandKind) Destructive() bool { return destructiveCommands[k] }

// Idempotent reports whether k may be safely retried after a timeout.
//
// This is the single most consequential predicate in the dispatcher. A timeout
// means the reply was lost, not that the command was: retrying a reboot or a
// server-endpoint change on a lost ACK is how a fleet is bricked. Non-idempotent
// commands are dispatched exactly once and their outcome is resolved by
// observing the device, never by resending.
func (k CommandKind) Idempotent() bool { return !destructiveCommands[k] }

// Transport selects the channel a command is delivered over.
type Transport uint8

// Command transports.
const (
	TransportUnspecified Transport = iota
	// TransportIP uses the device's established session on the data link.
	TransportIP
	// TransportSMS uses the out-of-band carrier SMS path. This exists because
	// it is the only way to recover a device that cannot reach the platform,
	// most importantly after a bad server-endpoint change.
	TransportSMS
)

// Command is a platform instruction to a device.
//
// Exactly one payload pointer is populated, selected by Kind. Commands with no
// parameters (reboot, wake, queries) populate none.
type Command struct {
	// ID is the platform's identifier for this command, stable across retries
	// and used to correlate the audit log with the device reply.
	ID string

	TenantID TenantID
	DeviceID DeviceID
	Kind     CommandKind

	IssuedAt time.Time
	// IssuedBy identifies the operator or service account. Required: every
	// command is written to the CERT-In audit log with its actor.
	IssuedBy string
	// Reason is the operator's stated justification. Mandatory for destructive
	// commands, where it is the audit record's substance.
	Reason string

	Transport Transport

	// Confirm must be present and valid for any command whose Kind reports
	// Destructive. Dispatch rejects the command otherwise.
	Confirm *Confirmation

	SetResolution  *SetResolutionParams  // Kind == CommandKindSetResolution
	SetBitrate     *SetBitrateParams     // Kind == CommandKindSetBitrate
	SetCodec       *SetCodecParams       // Kind == CommandKindSetCodec
	SetServer      *SetServerParams      // Kind == CommandKindSetServerEndpoint
	LiveStream     *LiveStreamParams     // Kind == CommandKindStartLiveStream
	Playback       *PlaybackParams       // Kind == CommandKindStartPlayback
	MediaQuery     *MediaQueryParams     // Kind == CommandKindQueryMediaList
	Snapshot       *SnapshotParams       // Kind == CommandKindCaptureSnapshot
	SnapshotConfig *SnapshotConfigParams // Kind == CommandKindSetSnapshotInterval
	CabinPrivacy   *CabinPrivacyParams   // Kind == CommandKindSetCabinPrivacy
	Upgrade        *UpgradeParams        // Kind == CommandKindUpgradeFirmware
}

// Confirmation is the second phase of a two-phase destructive command.
//
// The platform issues a short-lived token when an operator requests a
// destructive action; the command is only dispatched when it carries that token
// back within its lifetime. This prevents a mis-click, a replayed API call, or
// a retry loop from formatting a card or repointing a fleet.
type Confirmation struct {
	Token     string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// Expired reports whether c is outside its validity window at time now.
func (c *Confirmation) Expired(now time.Time) bool {
	return c == nil || !now.Before(c.ExpiresAt)
}

// SetResolutionParams switches a channel between the supported resolutions.
type SetResolutionParams struct {
	Channel    ChannelRole
	Resolution Resolution
}

// Resolution is a video frame size.
type Resolution uint8

// Supported resolutions. The requirement documents name only these two.
const (
	ResolutionUnspecified Resolution = iota
	Resolution720p
	Resolution1080p
)

var resolutionNames = [...]string{
	ResolutionUnspecified: nameUnspecified,
	Resolution720p:        "720p",
	Resolution1080p:       "1080p",
}

// String implements [fmt.Stringer].
func (r Resolution) String() string {
	if int(r) >= len(resolutionNames) {
		return fmt.Sprintf("Resolution(%d)", uint8(r))
	}
	return resolutionNames[r]
}

// SetBitrateParams adjusts encoding bitrate.
//
// No requirement document states a valid range or a bitrate ladder, so the
// platform validates only against the profile's declared bounds.
type SetBitrateParams struct {
	Channel ChannelRole
	Stream  StreamKind
	Kbps    uint32
}

// SetCodecParams switches a channel between H.264 and H.265.
type SetCodecParams struct {
	Channel ChannelRole
	Codec   VideoCodec
}

// VideoCodec is a video compression format.
type VideoCodec uint8

// Video codecs. Both are mandatory device capabilities on all three variants.
const (
	VideoCodecUnspecified VideoCodec = iota
	VideoCodecH264
	VideoCodecH265
)

var videoCodecNames = [...]string{
	VideoCodecUnspecified: nameUnspecified,
	VideoCodecH264:        "h264",
	VideoCodecH265:        "h265",
}

// String implements [fmt.Stringer].
func (c VideoCodec) String() string {
	if int(c) >= len(videoCodecNames) {
		return fmt.Sprintf("VideoCodec(%d)", uint8(c))
	}
	return videoCodecNames[c]
}

// SetServerParams repoints the device at a platform endpoint.
//
// Destructive and unrecoverable over IP: get this wrong and the fleet is
// reachable only by SMS. Secondary is honoured only on variants whose profile
// declares support.
type SetServerParams struct {
	PrimaryHost   string
	PrimaryPort   uint16
	SecondaryHost string
	SecondaryPort uint16
}

// StreamKind selects between the high- and low-bitrate encodings of a channel.
type StreamKind uint8

// Stream kinds.
const (
	StreamKindUnspecified StreamKind = iota
	// StreamKindMain is the full-resolution recording stream.
	StreamKindMain
	// StreamKindSub is the reduced-bitrate stream. Live view should default to
	// this: main-stream live view over 4G exhausts a fleet's data allowance.
	StreamKindSub
)

// LiveStreamParams requests real-time media from a channel.
type LiveStreamParams struct {
	Channel ChannelRole
	Stream  StreamKind
	Media   MediaSelection
}

// MediaSelection chooses which media tracks a stream carries.
type MediaSelection uint8

// Media selections.
const (
	MediaSelectionUnspecified MediaSelection = iota
	MediaSelectionAudioVideo
	MediaSelectionVideoOnly
	MediaSelectionAudioOnly
	// MediaSelectionIntercom is bidirectional audio, served by the built-in
	// microphone and speaker present on all three variants.
	MediaSelectionIntercom
)

// PlaybackParams requests recorded media from device storage.
type PlaybackParams struct {
	Channel ChannelRole
	Stream  StreamKind
	From    time.Time
	To      time.Time
	Speed   PlaybackSpeed
}

// PlaybackSpeed is a playback rate multiplier.
type PlaybackSpeed uint8

// Playback speeds.
const (
	PlaybackSpeedNormal PlaybackSpeed = iota
	PlaybackSpeed2x
	PlaybackSpeed4x
	PlaybackSpeed8x
	PlaybackSpeed16x
)

// MediaQueryParams lists media held on device storage.
type MediaQueryParams struct {
	Channel   ChannelRole
	From      time.Time
	To        time.Time
	AlarmOnly bool
	// LockedOnly restricts results to collision-locked clips. Worth surfacing
	// because locked clips are exempt from loop overwrite and will eventually
	// fill the card if never retrieved.
	LockedOnly bool
}

// SnapshotParams triggers an immediate still capture.
type SnapshotParams struct {
	Channel ChannelRole
	Count   uint8
}

// SnapshotConfigParams configures periodic still capture with upload.
type SnapshotConfigParams struct {
	Channel  ChannelRole
	Interval time.Duration
	Enabled  bool
}

// CabinPrivacyParams enables or disables the cabin camera.
//
// Required by the program plan's driver-and-union-resistance mitigation, which
// calls for "privacy toggle as a shipped feature".
type CabinPrivacyParams struct {
	// Enabled true means privacy is on, i.e. the cabin camera is disabled.
	Enabled bool
}

// UpgradeParams initiates a firmware upgrade.
type UpgradeParams struct {
	Version string
	URL     string
	// SHA256 of the package. The program plan requires signed firmware and a
	// reproducible build pipeline; an unverified upgrade path is not acceptable.
	SHA256 string
}

// CommandResult is a device's response to a dispatched command.
type CommandResult uint8

// Command results.
const (
	CommandResultUnspecified CommandResult = iota
	CommandResultSuccess
	CommandResultFailure
	CommandResultUnsupported
	CommandResultBusy
	// CommandResultTimeout is asserted by the platform, not the device, when no
	// reply arrived within the dispatch deadline. For a non-idempotent command
	// this means the outcome is genuinely unknown and must be resolved by
	// observing the device rather than by resending.
	CommandResultTimeout
)

var commandResultNames = [...]string{
	CommandResultUnspecified: nameUnspecified,
	CommandResultSuccess:     "success",
	CommandResultFailure:     "failure",
	CommandResultUnsupported: "unsupported",
	CommandResultBusy:        "busy",
	CommandResultTimeout:     "timeout",
}

// String implements [fmt.Stringer].
func (r CommandResult) String() string {
	if int(r) >= len(commandResultNames) {
		return fmt.Sprintf("CommandResult(%d)", uint8(r))
	}
	return commandResultNames[r]
}
