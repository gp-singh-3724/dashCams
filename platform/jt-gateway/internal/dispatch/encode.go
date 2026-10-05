package dispatch

import (
	"fmt"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/gbk"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// Outbound message identifiers this dispatcher can encode.
//
// The switch is on the identifier the profile chose, not on the command kind,
// which is what lets a vendor bind an unusual command to a standard message —
// a SIM-info query answered by the parameter dump, say — without a code change.
const (
	msgSetParameters      uint16 = 0x8103
	msgQueryAllParameters uint16 = 0x8104
	msgTerminalControl    uint16 = 0x8105
	msgQueryAttributes    uint16 = 0x8107
	msgCameraShoot        uint16 = 0x8801
	msgLiveRequest        uint16 = 0x9101
	msgLiveControl        uint16 = 0x9102
	msgPlaybackRequest    uint16 = 0x9201
	msgResourceQuery      uint16 = 0x9205
)

// encode turns a command into the body bytes of its outbound message.
func (d *Dispatcher) encode(cmd canonical.Command, prof *profile.Compiled, msgID uint16) ([]byte, error) {
	b, err := d.bodyFor(cmd, prof, msgID)
	if err != nil {
		return nil, err
	}

	ver, _ := versionFor(prof)
	enc := stringEncoder(prof)
	w := codec.NewWriter(nil, enc)
	b.EncodeBody(w, message.Context{Profile: prof, Version: ver})
	if werr := w.Err(); werr != nil {
		return nil, fmt.Errorf("%w: 0x%04X: %w", ErrEncode, msgID, werr)
	}
	return w.Bytes(), nil
}

// stringEncoder returns the text encoder the profile calls for. JT/T 808
// specifies GBK, not UTF-8, and a profile declaring something unknown falls
// back to GBK rather than failing the command.
func stringEncoder(prof *profile.Compiled) codec.StringEncoder {
	e := profile.EncodingGBK
	if prof.Transport.Strings != "" {
		e = prof.Transport.Strings
	}
	c, err := gbk.New(e)
	if err != nil {
		return gbk.NewGBK()
	}
	return c
}

// bodyFor builds the message body for a command.
func (d *Dispatcher) bodyFor(cmd canonical.Command, prof *profile.Compiled, msgID uint16) (message.Encodable, error) {
	switch msgID {
	case msgSetParameters:
		return d.setParameters(cmd)
	case msgQueryAllParameters:
		return &body.QueryAllParameters{}, nil
	case msgTerminalControl:
		return terminalControl(cmd)
	case msgQueryAttributes:
		return &body.QueryAttributes{}, nil
	case msgCameraShoot:
		return cameraShoot(cmd, prof)
	case msgLiveRequest:
		return d.liveRequest(cmd, prof)
	case msgLiveControl:
		return liveControl(cmd, prof)
	case msgPlaybackRequest:
		return d.playbackRequest(cmd, prof)
	case msgResourceQuery:
		return resourceQuery(cmd, prof)
	default:
		// A profile may legitimately bind a command to a message this gateway
		// has no encoder for — a firmware package push, a vendor extension.
		// Refusing before the wire is the honest answer.
		return nil, fmt.Errorf("%w: no encoder for message 0x%04X (%s)", ErrUnsupported, msgID, cmd.Kind)
	}
}

// terminalControl builds 0x8105, whose command byte depends on the canonical
// kind. Every value it can produce is destructive or service-affecting, which
// is why the two-phase confirmation check sits upstream of here.
func terminalControl(cmd canonical.Command) (message.Encodable, error) {
	switch cmd.Kind { //nolint:exhaustive // sparse binding table; anything else has no 0x8105 form
	case canonical.CommandKindReboot:
		return &body.TerminalControl{Command: body.TerminalCommandReset}, nil
	case canonical.CommandKindSetServerEndpoint:
		if cmd.SetServer == nil {
			return nil, fmt.Errorf("%w: %s without server parameters", ErrInvalidCommand, cmd.Kind)
		}
		return &body.TerminalControl{
			Command: body.TerminalCommandConnectServer,
			Param:   fmt.Sprintf("%s;%d", cmd.SetServer.PrimaryHost, cmd.SetServer.PrimaryPort),
		}, nil
	case canonical.CommandKindUpgradeFirmware:
		if cmd.Upgrade == nil {
			return nil, fmt.Errorf("%w: %s without upgrade parameters", ErrInvalidCommand, cmd.Kind)
		}
		return &body.TerminalControl{
			Command: body.TerminalCommandWirelessUpgrade,
			Param:   fmt.Sprintf("%s;%s;%s", cmd.Upgrade.URL, cmd.Upgrade.Version, cmd.Upgrade.SHA256),
		}, nil
	default:
		return nil, fmt.Errorf("%w: %s has no terminal-control form", ErrUnsupported, cmd.Kind)
	}
}

// setParameters builds 0x8103.
func (d *Dispatcher) setParameters(cmd canonical.Command) (message.Encodable, error) {
	items, err := d.paramItems(cmd)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("%w: %s produced no parameters", ErrInvalidCommand, cmd.Kind)
	}
	return &body.SetParameters{Items: items}, nil
}

// paramItems maps a command onto terminal parameter writes.
func (d *Dispatcher) paramItems(cmd canonical.Command) ([]body.SetParamItem, error) {
	switch cmd.Kind { //nolint:exhaustive // sparse binding table; anything else has no 0x8103 form
	case canonical.CommandKindSetServerEndpoint:
		return d.serverParams(cmd)
	case canonical.CommandKindSetResolution:
		if cmd.SetResolution == nil {
			return nil, fmt.Errorf("%w: %s without resolution parameters", ErrInvalidCommand, cmd.Kind)
		}
		v, err := resolutionByte(cmd.SetResolution.Resolution)
		if err != nil {
			return nil, err
		}
		return d.oneParam(cmd.Kind, d.cfg.Params.Resolution, uint32(v))
	case canonical.CommandKindSetBitrate:
		if cmd.SetBitrate == nil {
			return nil, fmt.Errorf("%w: %s without bitrate parameters", ErrInvalidCommand, cmd.Kind)
		}
		return d.oneParam(cmd.Kind, d.cfg.Params.Bitrate, cmd.SetBitrate.Kbps)
	case canonical.CommandKindSetCodec:
		if cmd.SetCodec == nil {
			return nil, fmt.Errorf("%w: %s without codec parameters", ErrInvalidCommand, cmd.Kind)
		}
		v, err := codecValue(cmd.SetCodec.Codec)
		if err != nil {
			return nil, err
		}
		return d.oneParam(cmd.Kind, d.cfg.Params.Codec, v)
	case canonical.CommandKindSetSnapshotInterval:
		return d.snapshotConfigParams(cmd)
	default:
		return nil, fmt.Errorf("%w: %s has no set-parameters form", ErrUnsupported, cmd.Kind)
	}
}

// serverParams writes the standard server-address parameters. These are the
// only ones in this family whose identifiers the standard actually fixes.
func (d *Dispatcher) serverParams(cmd canonical.Command) ([]body.SetParamItem, error) {
	p := cmd.SetServer
	if p == nil || p.PrimaryHost == "" {
		return nil, fmt.Errorf("%w: %s without a primary host", ErrInvalidCommand, cmd.Kind)
	}
	items := []body.SetParamItem{
		body.SetParamMainServerAddr(p.PrimaryHost),
		body.SetParamServerTCPPort(uint32(p.PrimaryPort)),
	}
	if p.SecondaryHost != "" {
		items = append(items, body.SetParamBackupServerAddr(p.SecondaryHost))
	}
	return items, nil
}

// snapshotConfigParams writes the periodic-capture interval and enable flag.
func (d *Dispatcher) snapshotConfigParams(cmd canonical.Command) ([]body.SetParamItem, error) {
	p := cmd.SnapshotConfig
	if p == nil {
		return nil, fmt.Errorf("%w: %s without snapshot parameters", ErrInvalidCommand, cmd.Kind)
	}
	if d.cfg.Params.SnapshotInterval == 0 {
		return nil, fmt.Errorf("%w: %s has no configured parameter identifier", ErrUnsupported, cmd.Kind)
	}
	items := []body.SetParamItem{
		body.SetParamU32(d.cfg.Params.SnapshotInterval, uint32(p.Interval.Seconds())),
	}
	if d.cfg.Params.SnapshotEnabled != 0 {
		var on uint32
		if p.Enabled {
			on = 1
		}
		items = append(items, body.SetParamU32(d.cfg.Params.SnapshotEnabled, on))
	}
	return items, nil
}

// oneParam builds a single parameter write, refusing an unbound identifier.
func (d *Dispatcher) oneParam(k canonical.CommandKind, id, v uint32) ([]body.SetParamItem, error) {
	if id == 0 {
		// The vendor never documented this identifier, so the profile could
		// not bind it. Sending parameter zero would write something arbitrary.
		return nil, fmt.Errorf("%w: %s has no configured parameter identifier", ErrUnsupported, k)
	}
	return []body.SetParamItem{body.SetParamU32(id, v)}, nil
}

// cameraShoot builds 0x8801, the still capture.
func cameraShoot(cmd canonical.Command, prof *profile.Compiled) (message.Encodable, error) {
	p := cmd.Snapshot
	if p == nil {
		return nil, fmt.Errorf("%w: %s without snapshot parameters", ErrInvalidCommand, cmd.Kind)
	}
	ch, err := channelID(prof, p.Channel)
	if err != nil {
		return nil, err
	}
	count := p.Count
	if count == 0 {
		count = 1
	}
	// The command field is overloaded: 0x0000 stops recording and 0xFFFF
	// starts one. A caller asking for 65535 stills would otherwise begin an
	// unbounded recording instead.
	if uint16(count) >= body.CameraCommandRecord {
		return nil, fmt.Errorf("%w: snapshot count %d collides with the record sentinel", ErrInvalidCommand, count)
	}

	res, err := resolutionByte(maxResolution(prof, p.Channel))
	if err != nil {
		return nil, err
	}
	return &body.CameraShootCommand{
		ChannelID:  ch,
		Command:    uint16(count),
		SaveFlag:   0, // upload rather than store: a still nobody fetches is not evidence
		Resolution: res,
		Quality:    snapshotQuality,
	}, nil
}

// snapshotQuality is the requested still quality, 1 best to 10 worst. Mid-scale
// keeps an evidential still legible without spending a fleet's data allowance
// on every capture.
const snapshotQuality = 5

// maxResolution returns the best resolution a channel is declared to support,
// defaulting to 720p when the profile does not say.
func maxResolution(prof *profile.Compiled, role canonical.ChannelRole) canonical.Resolution {
	if ch, ok := prof.ChannelByRole(role); ok && ch.MaxResolution != canonical.ResolutionUnspecified {
		return ch.MaxResolution
	}
	return canonical.Resolution720p
}

// liveRequest builds 0x9101. The platform names an address and the device dials
// out to it, so a missing media endpoint is a hard failure rather than a
// default.
func (d *Dispatcher) liveRequest(cmd canonical.Command, prof *profile.Compiled) (message.Encodable, error) {
	p := cmd.LiveStream
	if p == nil {
		return nil, fmt.Errorf("%w: %s without live stream parameters", ErrInvalidCommand, cmd.Kind)
	}
	if d.cfg.MediaHost == "" {
		return nil, fmt.Errorf("%w: %s needs an address for the device to dial", ErrNoMediaEndpoint, cmd.Kind)
	}
	ch, err := channelID(prof, p.Channel)
	if err != nil {
		return nil, err
	}
	dt, err := dataType(p.Media)
	if err != nil {
		return nil, err
	}
	return &body.MediaLiveRequest{
		ServerIP:       d.cfg.MediaHost,
		TCPPort:        prof.Media.Port,
		LogicalChannel: ch,
		DataType:       dt,
		StreamType:     streamType(p.Stream),
	}, nil
}

// liveControl builds 0x9102, which stops or alters an established stream.
func liveControl(cmd canonical.Command, prof *profile.Compiled) (message.Encodable, error) {
	p := cmd.LiveStream
	if p == nil {
		return nil, fmt.Errorf("%w: %s without live stream parameters", ErrInvalidCommand, cmd.Kind)
	}
	ch, err := channelID(prof, p.Channel)
	if err != nil {
		return nil, err
	}
	return &body.MediaLiveControl{
		LogicalChannel: ch,
		Command:        body.LiveCommandClose,
		CloseType:      body.CloseTypeAudioVideo,
		StreamType:     streamType(p.Stream),
	}, nil
}

// playbackRequest builds 0x9201.
func (d *Dispatcher) playbackRequest(cmd canonical.Command, prof *profile.Compiled) (message.Encodable, error) {
	p := cmd.Playback
	if p == nil {
		return nil, fmt.Errorf("%w: %s without playback parameters", ErrInvalidCommand, cmd.Kind)
	}
	if d.cfg.MediaHost == "" {
		return nil, fmt.Errorf("%w: %s needs an address for the device to dial", ErrNoMediaEndpoint, cmd.Kind)
	}
	ch, err := channelID(prof, p.Channel)
	if err != nil {
		return nil, err
	}
	speed, err := playbackSpeed(p.Speed)
	if err != nil {
		return nil, err
	}
	mode := body.PlaybackModeNormal
	if speed != body.PlaybackSpeed1x {
		mode = body.PlaybackModeFastForward
	}
	return &body.MediaPlaybackRequest{
		ServerIP:       d.cfg.MediaHost,
		TCPPort:        prof.Media.Port,
		LogicalChannel: ch,
		MediaType:      body.MediaTypeAudioVideo,
		StreamFilter:   streamFilter(p.Stream),
		StorageType:    body.StorageTypeAll,
		Mode:           mode,
		Speed:          speed,
		StartTime:      p.From,
		EndTime:        p.To,
	}, nil
}

// resourceQuery builds 0x9205, the list of footage a device is holding.
func resourceQuery(cmd canonical.Command, prof *profile.Compiled) (message.Encodable, error) {
	p := cmd.MediaQuery
	if p == nil {
		return nil, fmt.Errorf("%w: %s without media query parameters", ErrInvalidCommand, cmd.Kind)
	}
	ch, err := channelID(prof, p.Channel)
	if err != nil {
		return nil, err
	}
	// The alarm mask is over the same vendor-mapped alarm space as a location
	// report, so "alarm only" is expressed as "any bit the profile knows"
	// rather than as a constant this package invents.
	var alarm uint64
	if p.AlarmOnly {
		alarm = alarmMask(prof)
	}
	return &body.MediaResourceQuery{
		LogicalChannel: ch,
		StartTime:      p.From,
		EndTime:        p.To,
		AlarmFlag:      alarm,
		MediaType:      body.MediaTypeAudioVideo,
		StreamFilter:   body.StreamFilterAll,
		StorageType:    body.StorageTypeAll,
	}, nil
}

// alarmMask is every alarm bit the profile maps.
func alarmMask(prof *profile.Compiled) uint64 {
	var mask uint64
	for bit := range 64 {
		if _, ok := prof.AlarmForBit(bit); ok {
			mask |= 1 << uint(bit)
		}
	}
	return mask
}

// channelID resolves a camera role to the device's logical channel number.
func channelID(prof *profile.Compiled, role canonical.ChannelRole) (uint8, error) {
	if !role.Valid() {
		return 0, fmt.Errorf("%w: channel role %s", ErrInvalidCommand, role)
	}
	ch, ok := prof.ChannelByRole(role)
	if !ok {
		// Not a protocol error: the Front+Cabin variant has no rear camera, and
		// asking it for one must fail loudly rather than address channel zero.
		return 0, fmt.Errorf("%w: profile %s has no %s channel", ErrUnsupported, prof.ID, role)
	}
	return ch.ID, nil
}

// resolutionByte maps a canonical resolution to the frame-size byte JT/T 808
// uses in 0x8801, which the profiles reuse for the vendor resolution parameter.
func resolutionByte(r canonical.Resolution) (uint8, error) {
	switch r {
	case canonical.Resolution720p:
		return resolution720p, nil
	case canonical.Resolution1080p:
		return resolution1080p, nil
	case canonical.ResolutionUnspecified:
		return 0, fmt.Errorf("%w: resolution unspecified", ErrInvalidCommand)
	default:
		return 0, fmt.Errorf("%w: resolution %s", ErrInvalidCommand, r)
	}
}

// Frame-size bytes from the JT/T 808 camera table.
const (
	resolution720p  uint8 = 0x08
	resolution1080p uint8 = 0x09
)

// codecValue maps a canonical codec to its parameter value.
//
// No requirement document states the encoding, so the canonical ordinal is used
// and recorded here: H.264 is 1 and H.265 is 2. A vendor that numbers them
// differently is a profile correction, not a code change.
func codecValue(c canonical.VideoCodec) (uint32, error) {
	switch c {
	case canonical.VideoCodecH264:
		return 1, nil
	case canonical.VideoCodecH265:
		return 2, nil
	case canonical.VideoCodecUnspecified:
		return 0, fmt.Errorf("%w: codec unspecified", ErrInvalidCommand)
	default:
		return 0, fmt.Errorf("%w: codec %s", ErrInvalidCommand, c)
	}
}

// dataType maps a canonical media selection to the 0x9101 data type.
func dataType(m canonical.MediaSelection) (body.DataType, error) {
	switch m {
	case canonical.MediaSelectionAudioVideo:
		return body.DataTypeAudioVideo, nil
	case canonical.MediaSelectionVideoOnly:
		return body.DataTypeVideoOnly, nil
	case canonical.MediaSelectionAudioOnly:
		return body.DataTypeListenIn, nil
	case canonical.MediaSelectionIntercom:
		return body.DataTypeTwoWayIntercom, nil
	case canonical.MediaSelectionUnspecified:
		// Video with no audio is the safe default: audio capture in a cab is a
		// privacy decision, so it is never implied by an unset field.
		return body.DataTypeVideoOnly, nil
	default:
		return 0, fmt.Errorf("%w: media selection %d", ErrInvalidCommand, uint8(m))
	}
}

// streamType maps a canonical stream to the live-view stream byte.
//
// The unspecified case resolves to the sub-stream, not the main one: main
// stream 1080p live view over 4G exhausts a fleet's data allowance in days, so
// the expensive option is only ever chosen explicitly.
func streamType(s canonical.StreamKind) body.StreamType {
	if s == canonical.StreamKindMain {
		return body.StreamTypeMain
	}
	return body.StreamTypeSub
}

// streamFilter maps a canonical stream to the stored-media filter, where zero
// means "no filter" rather than "main stream".
func streamFilter(s canonical.StreamKind) body.StreamFilter {
	switch s {
	case canonical.StreamKindMain:
		return body.StreamFilterMain
	case canonical.StreamKindSub:
		return body.StreamFilterSub
	case canonical.StreamKindUnspecified:
		return body.StreamFilterAll
	default:
		return body.StreamFilterAll
	}
}

// playbackSpeed maps a canonical speed to the wire multiplier.
func playbackSpeed(s canonical.PlaybackSpeed) (body.PlaybackSpeed, error) {
	switch s {
	case canonical.PlaybackSpeedNormal:
		return body.PlaybackSpeed1x, nil
	case canonical.PlaybackSpeed2x:
		return body.PlaybackSpeed2x, nil
	case canonical.PlaybackSpeed4x:
		return body.PlaybackSpeed4x, nil
	case canonical.PlaybackSpeed8x:
		return body.PlaybackSpeed8x, nil
	case canonical.PlaybackSpeed16x:
		return body.PlaybackSpeed16x, nil
	default:
		return 0, fmt.Errorf("%w: playback speed %d", ErrInvalidCommand, uint8(s))
	}
}
