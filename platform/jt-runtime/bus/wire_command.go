package bus

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

// CommandEnvelope is the JSON wire form of a [canonical.Command] addressed to a
// gateway node.
//
// NodeID is part of the payload as well as the subject. That looks redundant
// and is not: a node that receives a command whose NodeID is not its own has
// been handed a message by a misconfigured subscription or a wildcard nobody
// meant to create, and refusing it there is the last line of defence before a
// destructive command executes on the wrong node's sockets.
type CommandEnvelope struct {
	Version int `json:"v"`
	// NodeID is the gateway node expected to hold the device's session.
	NodeID string `json:"node_id"`
	// CommandID is stable across retries and is the correlation key joining the
	// audit log, the device's reply and the acknowledgement.
	CommandID string                `json:"command_id"`
	TenantID  string                `json:"tenant_id"`
	DeviceID  string                `json:"device_id"`
	Kind      canonical.CommandKind `json:"kind"`
	IssuedAt  time.Time             `json:"issued_at"`
	// IssuedBy is the operator or service account. Never empty: every command
	// is written to the audit log with its actor.
	IssuedBy string `json:"issued_by"`
	// Reason is the operator's justification, mandatory for destructive
	// commands where it is the audit record's substance.
	Reason string `json:"reason,omitempty"`
	// Transport selects the delivery channel: the device's IP session, or the
	// out-of-band SMS path that is the only way back to a device that cannot
	// reach the platform.
	Transport string `json:"transport"`
	// Confirm carries the second phase of a two-phase destructive command.
	Confirm *ConfirmationWire `json:"confirm,omitempty"`
	// Params carries the command's parameters. Exactly one field is populated,
	// selected by Kind; parameterless commands populate none.
	Params CommandParamsWire `json:"params"`
}

// ConfirmationWire is a destructive command's confirmation token.
type ConfirmationWire struct {
	Token     string    `json:"token"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// CommandParamsWire is the parameter union of a command.
//
// It is a struct of optional objects rather than an opaque blob so that the
// payload stays self-describing: an operator reading a command out of the audit
// log sees named fields, not a base64 string.
type CommandParamsWire struct {
	SetResolution  *SetResolutionWire  `json:"set_resolution,omitempty"`
	SetBitrate     *SetBitrateWire     `json:"set_bitrate,omitempty"`
	SetCodec       *SetCodecWire       `json:"set_codec,omitempty"`
	SetServer      *SetServerWire      `json:"set_server,omitempty"`
	LiveStream     *LiveStreamWire     `json:"live_stream,omitempty"`
	Playback       *PlaybackWire       `json:"playback,omitempty"`
	MediaQuery     *MediaQueryWire     `json:"media_query,omitempty"`
	Snapshot       *SnapshotWire       `json:"snapshot,omitempty"`
	SnapshotConfig *SnapshotConfigWire `json:"snapshot_config,omitempty"`
	CabinPrivacy   *CabinPrivacyWire   `json:"cabin_privacy,omitempty"`
	Upgrade        *UpgradeWire        `json:"upgrade,omitempty"`
}

// SetResolutionWire switches a channel's frame size.
type SetResolutionWire struct {
	Channel    canonical.ChannelRole `json:"channel"`
	Resolution canonical.Resolution  `json:"resolution"`
}

// SetBitrateWire adjusts encoding bitrate.
type SetBitrateWire struct {
	Channel canonical.ChannelRole `json:"channel"`
	Stream  string                `json:"stream"`
	Kbps    uint32                `json:"kbps"`
}

// SetCodecWire switches a channel's compression format.
type SetCodecWire struct {
	Channel canonical.ChannelRole `json:"channel"`
	Codec   canonical.VideoCodec  `json:"codec"`
}

// SetServerWire repoints a device at a platform endpoint. Destructive and
// unrecoverable over IP.
type SetServerWire struct {
	PrimaryHost   string `json:"primary_host"`
	PrimaryPort   uint16 `json:"primary_port"`
	SecondaryHost string `json:"secondary_host,omitempty"`
	SecondaryPort uint16 `json:"secondary_port,omitempty"`
}

// LiveStreamWire requests real-time media.
type LiveStreamWire struct {
	Channel canonical.ChannelRole `json:"channel"`
	Stream  string                `json:"stream"`
	Media   string                `json:"media"`
}

// PlaybackWire requests recorded media from device storage.
type PlaybackWire struct {
	Channel canonical.ChannelRole `json:"channel"`
	Stream  string                `json:"stream"`
	From    time.Time             `json:"from"`
	To      time.Time             `json:"to"`
	Speed   string                `json:"speed"`
}

// MediaQueryWire lists media held on device storage.
type MediaQueryWire struct {
	Channel   canonical.ChannelRole `json:"channel"`
	From      time.Time             `json:"from"`
	To        time.Time             `json:"to"`
	AlarmOnly bool                  `json:"alarm_only"`
	// LockedOnly restricts results to collision-locked clips, which are exempt
	// from loop overwrite and will fill the card if never retrieved.
	LockedOnly bool `json:"locked_only"`
}

// SnapshotWire triggers an immediate still capture.
type SnapshotWire struct {
	Channel canonical.ChannelRole `json:"channel"`
	Count   uint8                 `json:"count"`
}

// SnapshotConfigWire configures periodic still capture with upload.
type SnapshotConfigWire struct {
	Channel    canonical.ChannelRole `json:"channel"`
	IntervalMS int64                 `json:"interval_ms"`
	Enabled    bool                  `json:"enabled"`
}

// CabinPrivacyWire enables or disables the cabin camera.
type CabinPrivacyWire struct {
	// Enabled true means privacy is on, i.e. the cabin camera is disabled.
	Enabled bool `json:"enabled"`
}

// UpgradeWire initiates a firmware upgrade.
type UpgradeWire struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
}

// CommandAck is the outcome of a dispatched command.
//
// It is published by whichever node executed the command, on a subject keyed by
// device, so the issuer never needs to know which node that was.
type CommandAck struct {
	Version   int    `json:"v"`
	CommandID string `json:"command_id"`
	TenantID  string `json:"tenant_id"`
	DeviceID  string `json:"device_id"`
	// NodeID identifies the node that executed the command, for tracing a
	// failure back to one process.
	NodeID string `json:"node_id"`
	// Result is the device's answer, or "timeout" when the platform gave up.
	// A timeout means the reply was lost, not necessarily the command: for a
	// non-idempotent command the outcome is genuinely unknown and must be
	// resolved by observing the device rather than by resending.
	Result string `json:"result"`
	// Detail is human-readable context for a failure. Never parsed.
	Detail      string    `json:"detail,omitempty"`
	CompletedAt time.Time `json:"completed_at"`
}

// NewCommandEnvelope converts a command into its wire form for delivery to a
// node.
func NewCommandEnvelope(nodeID string, cmd canonical.Command) CommandEnvelope {
	env := CommandEnvelope{
		Version:   WireVersion,
		NodeID:    nodeID,
		CommandID: cmd.ID,
		TenantID:  string(cmd.TenantID),
		DeviceID:  string(cmd.DeviceID),
		Kind:      cmd.Kind,
		IssuedAt:  cmd.IssuedAt.UTC(),
		IssuedBy:  cmd.IssuedBy,
		Reason:    cmd.Reason,
		Transport: transportText.name(cmd.Transport),
	}
	if c := cmd.Confirm; c != nil {
		env.Confirm = &ConfirmationWire{
			Token:     c.Token,
			IssuedAt:  c.IssuedAt.UTC(),
			ExpiresAt: c.ExpiresAt.UTC(),
		}
	}

	p := &env.Params
	if v := cmd.SetResolution; v != nil {
		p.SetResolution = &SetResolutionWire{Channel: v.Channel, Resolution: v.Resolution}
	}
	if v := cmd.SetBitrate; v != nil {
		p.SetBitrate = &SetBitrateWire{Channel: v.Channel, Stream: streamKindText.name(v.Stream), Kbps: v.Kbps}
	}
	if v := cmd.SetCodec; v != nil {
		p.SetCodec = &SetCodecWire{Channel: v.Channel, Codec: v.Codec}
	}
	if v := cmd.SetServer; v != nil {
		p.SetServer = &SetServerWire{
			PrimaryHost:   v.PrimaryHost,
			PrimaryPort:   v.PrimaryPort,
			SecondaryHost: v.SecondaryHost,
			SecondaryPort: v.SecondaryPort,
		}
	}
	if v := cmd.LiveStream; v != nil {
		p.LiveStream = &LiveStreamWire{
			Channel: v.Channel,
			Stream:  streamKindText.name(v.Stream),
			Media:   mediaSelectionText.name(v.Media),
		}
	}
	if v := cmd.Playback; v != nil {
		p.Playback = &PlaybackWire{
			Channel: v.Channel,
			Stream:  streamKindText.name(v.Stream),
			From:    v.From.UTC(),
			To:      v.To.UTC(),
			Speed:   playbackSpeedText.name(v.Speed),
		}
	}
	if v := cmd.MediaQuery; v != nil {
		p.MediaQuery = &MediaQueryWire{
			Channel:    v.Channel,
			From:       v.From.UTC(),
			To:         v.To.UTC(),
			AlarmOnly:  v.AlarmOnly,
			LockedOnly: v.LockedOnly,
		}
	}
	if v := cmd.Snapshot; v != nil {
		p.Snapshot = &SnapshotWire{Channel: v.Channel, Count: v.Count}
	}
	if v := cmd.SnapshotConfig; v != nil {
		p.SnapshotConfig = &SnapshotConfigWire{
			Channel:    v.Channel,
			IntervalMS: v.Interval.Milliseconds(),
			Enabled:    v.Enabled,
		}
	}
	if v := cmd.CabinPrivacy; v != nil {
		p.CabinPrivacy = &CabinPrivacyWire{Enabled: v.Enabled}
	}
	if v := cmd.Upgrade; v != nil {
		p.Upgrade = &UpgradeWire{Version: v.Version, URL: v.URL, SHA256: v.SHA256}
	}
	return env
}

// EncodeCommand renders a command envelope as JSON.
func EncodeCommand(env CommandEnvelope) ([]byte, error) {
	b, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("%w: command: %w", ErrEncode, err)
	}
	return b, nil
}

// DecodeCommand parses a command payload.
func DecodeCommand(payload []byte) (CommandEnvelope, error) {
	var env CommandEnvelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return CommandEnvelope{}, fmt.Errorf("%w: command: %w", ErrDecode, err)
	}
	if env.Version != WireVersion {
		return CommandEnvelope{}, fmt.Errorf("%w: command wire version %d, want %d", ErrDecode, env.Version, WireVersion)
	}
	return env, nil
}

// Canonical converts an envelope back into a [canonical.Command].
func (e CommandEnvelope) Canonical() (canonical.Command, error) {
	id, err := canonical.ParseDeviceID(e.DeviceID)
	if err != nil {
		return canonical.Command{}, fmt.Errorf("%w: command device id: %w", ErrDecode, err)
	}
	tr, err := transportText.parse("transport", e.Transport)
	if err != nil {
		return canonical.Command{}, err
	}

	cmd := canonical.Command{
		ID:        e.CommandID,
		TenantID:  canonical.TenantID(e.TenantID),
		DeviceID:  id,
		Kind:      e.Kind,
		IssuedAt:  e.IssuedAt.UTC(),
		IssuedBy:  e.IssuedBy,
		Reason:    e.Reason,
		Transport: tr,
	}
	if c := e.Confirm; c != nil {
		cmd.Confirm = &canonical.Confirmation{
			Token:     c.Token,
			IssuedAt:  c.IssuedAt.UTC(),
			ExpiresAt: c.ExpiresAt.UTC(),
		}
	}

	p := e.Params
	if v := p.SetResolution; v != nil {
		cmd.SetResolution = &canonical.SetResolutionParams{Channel: v.Channel, Resolution: v.Resolution}
	}
	if v := p.SetBitrate; v != nil {
		sk, perr := streamKindText.parse("stream kind", v.Stream)
		if perr != nil {
			return canonical.Command{}, perr
		}
		cmd.SetBitrate = &canonical.SetBitrateParams{Channel: v.Channel, Stream: sk, Kbps: v.Kbps}
	}
	if v := p.SetCodec; v != nil {
		cmd.SetCodec = &canonical.SetCodecParams{Channel: v.Channel, Codec: v.Codec}
	}
	if v := p.SetServer; v != nil {
		cmd.SetServer = &canonical.SetServerParams{
			PrimaryHost:   v.PrimaryHost,
			PrimaryPort:   v.PrimaryPort,
			SecondaryHost: v.SecondaryHost,
			SecondaryPort: v.SecondaryPort,
		}
	}
	if v := p.LiveStream; v != nil {
		sk, perr := streamKindText.parse("stream kind", v.Stream)
		if perr != nil {
			return canonical.Command{}, perr
		}
		ms, perr := mediaSelectionText.parse("media selection", v.Media)
		if perr != nil {
			return canonical.Command{}, perr
		}
		cmd.LiveStream = &canonical.LiveStreamParams{Channel: v.Channel, Stream: sk, Media: ms}
	}
	if v := p.Playback; v != nil {
		sk, perr := streamKindText.parse("stream kind", v.Stream)
		if perr != nil {
			return canonical.Command{}, perr
		}
		sp, perr := playbackSpeedText.parse("playback speed", v.Speed)
		if perr != nil {
			return canonical.Command{}, perr
		}
		cmd.Playback = &canonical.PlaybackParams{
			Channel: v.Channel,
			Stream:  sk,
			From:    v.From.UTC(),
			To:      v.To.UTC(),
			Speed:   sp,
		}
	}
	if v := p.MediaQuery; v != nil {
		cmd.MediaQuery = &canonical.MediaQueryParams{
			Channel:    v.Channel,
			From:       v.From.UTC(),
			To:         v.To.UTC(),
			AlarmOnly:  v.AlarmOnly,
			LockedOnly: v.LockedOnly,
		}
	}
	if v := p.Snapshot; v != nil {
		cmd.Snapshot = &canonical.SnapshotParams{Channel: v.Channel, Count: v.Count}
	}
	if v := p.SnapshotConfig; v != nil {
		cmd.SnapshotConfig = &canonical.SnapshotConfigParams{
			Channel:  v.Channel,
			Interval: time.Duration(v.IntervalMS) * time.Millisecond,
			Enabled:  v.Enabled,
		}
	}
	if v := p.CabinPrivacy; v != nil {
		cmd.CabinPrivacy = &canonical.CabinPrivacyParams{Enabled: v.Enabled}
	}
	if v := p.Upgrade; v != nil {
		cmd.Upgrade = &canonical.UpgradeParams{Version: v.Version, URL: v.URL, SHA256: v.SHA256}
	}
	return cmd, nil
}

// NewCommandAck builds an acknowledgement for a command.
func NewCommandAck(nodeID, commandID string, cmd canonical.Command, result canonical.CommandResult, detail string, completedAt time.Time) CommandAck {
	return CommandAck{
		Version:     WireVersion,
		CommandID:   commandID,
		TenantID:    string(cmd.TenantID),
		DeviceID:    string(cmd.DeviceID),
		NodeID:      nodeID,
		Result:      commandResultText.name(result),
		Detail:      detail,
		CompletedAt: completedAt.UTC(),
	}
}

// EncodeAck renders a command acknowledgement as JSON.
func EncodeAck(ack CommandAck) ([]byte, error) {
	b, err := json.Marshal(ack)
	if err != nil {
		return nil, fmt.Errorf("%w: ack: %w", ErrEncode, err)
	}
	return b, nil
}

// DecodeAck parses a command acknowledgement payload.
func DecodeAck(payload []byte) (CommandAck, error) {
	var ack CommandAck
	if err := json.Unmarshal(payload, &ack); err != nil {
		return CommandAck{}, fmt.Errorf("%w: ack: %w", ErrDecode, err)
	}
	if ack.Version != WireVersion {
		return CommandAck{}, fmt.Errorf("%w: ack wire version %d, want %d", ErrDecode, ack.Version, WireVersion)
	}
	return ack, nil
}

// CommandResult resolves the acknowledgement's result name.
func (a CommandAck) CommandResult() (canonical.CommandResult, error) {
	return commandResultText.parse("command result", a.Result)
}
