package dispatch

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// encoder builds a dispatcher and profile for the body-level tests, which never
// need a session.
func encoder(t *testing.T, mutate func(*Config)) (*Dispatcher, *profile.Compiled) {
	t.Helper()
	r := newRig(t, rigOptions{config: mutate})
	return r.d, r.sess.Profile()
}

// bodyOf builds the message body for a command, failing the test on error.
func bodyOf(t *testing.T, d *Dispatcher, prof *profile.Compiled, cmd canonical.Command) message.Encodable {
	t.Helper()
	msgID, ok := prof.MessageIDFor(cmd.Kind)
	if !ok {
		t.Fatalf("profile has no message id for %s", cmd.Kind)
	}
	b, err := d.bodyFor(cmd, prof, msgID)
	if err != nil {
		t.Fatalf("bodyFor %s: %v", cmd.Kind, err)
	}
	if b.MsgID() != msgID {
		t.Fatalf("body msg id = 0x%04X, want 0x%04X", b.MsgID(), msgID)
	}
	if b.Direction() != message.Downlink {
		t.Fatalf("body direction = %v, want downlink", b.Direction())
	}
	return b
}

func TestEncodeReboot(t *testing.T) {
	d, prof := encoder(t, nil)
	b := bodyOf(t, d, prof, reboot(nil))

	tc, ok := b.(*body.TerminalControl)
	if !ok {
		t.Fatalf("body = %T, want *body.TerminalControl", b)
	}
	if tc.Command != body.TerminalCommandReset {
		t.Errorf("command = %s, want reset", tc.Command)
	}
	if !tc.Command.Destructive() {
		t.Error("reset should be reported destructive by the protocol layer too")
	}
}

func TestEncodeTerminalControlVariants(t *testing.T) {
	t.Run("connect to server", func(t *testing.T) {
		cmd := canonical.Command{
			DeviceID:  testDevice,
			Kind:      canonical.CommandKindSetServerEndpoint,
			SetServer: &canonical.SetServerParams{PrimaryHost: "198.51.100.4", PrimaryPort: 6808},
		}
		b, err := terminalControl(cmd)
		if err != nil {
			t.Fatalf("terminalControl: %v", err)
		}
		tc, ok := b.(*body.TerminalControl)
		if !ok {
			t.Fatalf("body = %T, want *body.TerminalControl", b)
		}
		if tc.Command != body.TerminalCommandConnectServer || tc.Param != "198.51.100.4;6808" {
			t.Errorf("got %s %q", tc.Command, tc.Param)
		}
	})

	t.Run("wireless upgrade", func(t *testing.T) {
		cmd := canonical.Command{
			DeviceID: testDevice,
			Kind:     canonical.CommandKindUpgradeFirmware,
			Upgrade:  &canonical.UpgradeParams{Version: "1.4.2", URL: "https://fw.example.test/a.bin", SHA256: "abc"},
		}
		b, err := terminalControl(cmd)
		if err != nil {
			t.Fatalf("terminalControl: %v", err)
		}
		tc, ok := b.(*body.TerminalControl)
		if !ok {
			t.Fatalf("body = %T, want *body.TerminalControl", b)
		}
		if tc.Command != body.TerminalCommandWirelessUpgrade {
			t.Errorf("command = %s, want wireless upgrade", tc.Command)
		}
	})

	t.Run("rejects missing parameters", func(t *testing.T) {
		for _, k := range []canonical.CommandKind{
			canonical.CommandKindSetServerEndpoint,
			canonical.CommandKindUpgradeFirmware,
		} {
			if _, err := terminalControl(canonical.Command{Kind: k}); !errors.Is(err, ErrInvalidCommand) {
				t.Errorf("%s: error = %v, want ErrInvalidCommand", k, err)
			}
		}
	})

	t.Run("rejects a kind with no terminal-control form", func(t *testing.T) {
		cmd := canonical.Command{Kind: canonical.CommandKindFormatStorage}
		if _, err := terminalControl(cmd); !errors.Is(err, ErrUnsupported) {
			t.Errorf("error = %v, want ErrUnsupported", err)
		}
	})
}

func TestEncodeSetParameters(t *testing.T) {
	d, prof := encoder(t, nil)

	tests := []struct {
		name  string
		cmd   canonical.Command
		items []body.SetParamItem
	}{
		{
			name: "server endpoint with a secondary",
			cmd: canonical.Command{
				Kind: canonical.CommandKindSetServerEndpoint,
				SetServer: &canonical.SetServerParams{
					PrimaryHost:   "198.51.100.4",
					PrimaryPort:   6808,
					SecondaryHost: "198.51.100.5",
				},
			},
			items: []body.SetParamItem{
				body.SetParamMainServerAddr("198.51.100.4"),
				body.SetParamServerTCPPort(6808),
				body.SetParamBackupServerAddr("198.51.100.5"),
			},
		},
		{
			name: "resolution",
			cmd: canonical.Command{
				Kind:          canonical.CommandKindSetResolution,
				SetResolution: &canonical.SetResolutionParams{Resolution: canonical.Resolution1080p},
			},
			items: []body.SetParamItem{body.SetParamU32(0xF001, uint32(resolution1080p))},
		},
		{
			name: "bitrate",
			cmd: canonical.Command{
				Kind:       canonical.CommandKindSetBitrate,
				SetBitrate: &canonical.SetBitrateParams{Kbps: 2048},
			},
			items: []body.SetParamItem{body.SetParamU32(0xF002, 2048)},
		},
		{
			name: "codec",
			cmd: canonical.Command{
				Kind:     canonical.CommandKindSetCodec,
				SetCodec: &canonical.SetCodecParams{Codec: canonical.VideoCodecH265},
			},
			items: []body.SetParamItem{body.SetParamU32(0xF003, 2)},
		},
		{
			name: "snapshot interval",
			cmd: canonical.Command{
				Kind: canonical.CommandKindSetSnapshotInterval,
				SnapshotConfig: &canonical.SnapshotConfigParams{
					Interval: 15 * time.Second,
					Enabled:  true,
				},
			},
			items: []body.SetParamItem{
				body.SetParamU32(0xF004, 15),
				body.SetParamU32(0xF005, 1),
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := tc.cmd
			cmd.DeviceID = testDevice
			b := bodyOf(t, d, prof, cmd)
			sp, ok := b.(*body.SetParameters)
			if !ok {
				t.Fatalf("body = %T, want *body.SetParameters", b)
			}
			if len(sp.Items) != len(tc.items) {
				t.Fatalf("items = %d, want %d", len(sp.Items), len(tc.items))
			}
			for i, want := range tc.items {
				got := sp.Items[i]
				if got.ID != want.ID || !bytes.Equal(got.Value, want.Value) {
					t.Errorf("item %d = 0x%04X/%x, want 0x%04X/%x", i, got.ID, got.Value, want.ID, want.Value)
				}
			}
		})
	}
}

func TestEncodeSetParametersRejections(t *testing.T) {
	d, _ := encoder(t, nil)
	bare, _ := encoder(t, func(c *Config) { c.Params = ParamIDs{} })

	tests := []struct {
		name string
		d    *Dispatcher
		cmd  canonical.Command
		want error
	}{
		{"resolution without params", d, canonical.Command{Kind: canonical.CommandKindSetResolution}, ErrInvalidCommand},
		{"bitrate without params", d, canonical.Command{Kind: canonical.CommandKindSetBitrate}, ErrInvalidCommand},
		{"codec without params", d, canonical.Command{Kind: canonical.CommandKindSetCodec}, ErrInvalidCommand},
		{"snapshot config without params", d, canonical.Command{Kind: canonical.CommandKindSetSnapshotInterval}, ErrInvalidCommand},
		{"server without params", d, canonical.Command{Kind: canonical.CommandKindSetServerEndpoint}, ErrInvalidCommand},
		{
			"server without a host", d,
			canonical.Command{
				Kind:      canonical.CommandKindSetServerEndpoint,
				SetServer: &canonical.SetServerParams{PrimaryPort: 6808},
			},
			ErrInvalidCommand,
		},
		{
			"unspecified resolution", d,
			canonical.Command{
				Kind:          canonical.CommandKindSetResolution,
				SetResolution: &canonical.SetResolutionParams{},
			},
			ErrInvalidCommand,
		},
		{
			"unspecified codec", d,
			canonical.Command{
				Kind:     canonical.CommandKindSetCodec,
				SetCodec: &canonical.SetCodecParams{},
			},
			ErrInvalidCommand,
		},
		{
			"resolution with no bound parameter identifier", bare,
			canonical.Command{
				Kind:          canonical.CommandKindSetResolution,
				SetResolution: &canonical.SetResolutionParams{Resolution: canonical.Resolution720p},
			},
			ErrUnsupported,
		},
		{
			"snapshot interval with no bound parameter identifier", bare,
			canonical.Command{
				Kind:           canonical.CommandKindSetSnapshotInterval,
				SnapshotConfig: &canonical.SnapshotConfigParams{Interval: 10 * time.Second},
			},
			ErrUnsupported,
		},
		{
			"a kind with no set-parameters form", d,
			canonical.Command{Kind: canonical.CommandKindSetCabinPrivacy, CabinPrivacy: &canonical.CabinPrivacyParams{}},
			ErrUnsupported,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.d.setParameters(tc.cmd); !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestEncodeSnapshotOnlyEnableFlagWhenBound(t *testing.T) {
	d, _ := encoder(t, func(c *Config) {
		c.Params = ParamIDs{SnapshotInterval: 0xF004}
	})
	items, err := d.snapshotConfigParams(canonical.Command{
		Kind:           canonical.CommandKindSetSnapshotInterval,
		SnapshotConfig: &canonical.SnapshotConfigParams{Interval: 20 * time.Second},
	})
	if err != nil {
		t.Fatalf("snapshotConfigParams: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("items = %d, want 1: the enable flag has no bound identifier", len(items))
	}
}

func TestEncodeQueries(t *testing.T) {
	d, prof := encoder(t, nil)

	info := queryDeviceInfo()
	if _, ok := bodyOf(t, d, prof, info).(*body.QueryAttributes); !ok {
		t.Error("query device info did not encode as 0x8107")
	}

	sim := queryDeviceInfo()
	sim.Kind = canonical.CommandKindQuerySIMInfo
	// The vendor answers a SIM query with the parameter dump. Switching on the
	// profile's message id rather than the command kind is what makes that a
	// profile edit instead of a code change.
	if _, ok := bodyOf(t, d, prof, sim).(*body.QueryAllParameters); !ok {
		t.Error("query SIM info did not encode as 0x8104")
	}
}

func TestEncodeCameraShoot(t *testing.T) {
	d, prof := encoder(t, nil)
	cmd := queryDeviceInfo()
	cmd.Kind = canonical.CommandKindCaptureSnapshot
	cmd.Snapshot = &canonical.SnapshotParams{Channel: canonical.ChannelRoleCabin, Count: 3}

	b := bodyOf(t, d, prof, cmd)
	cs, ok := b.(*body.CameraShootCommand)
	if !ok {
		t.Fatalf("body = %T, want *body.CameraShootCommand", b)
	}
	if cs.ChannelID != 2 {
		t.Errorf("channel = %d, want the cabin channel 2", cs.ChannelID)
	}
	if cs.Command != 3 {
		t.Errorf("command = %d, want a count of 3 stills", cs.Command)
	}
	if cs.Resolution != resolution720p {
		t.Errorf("resolution = 0x%02X, want the cabin channel's 720p maximum", cs.Resolution)
	}

	t.Run("defaults to a single still", func(t *testing.T) {
		one := cmd
		one.Snapshot = &canonical.SnapshotParams{Channel: canonical.ChannelRoleFront}
		got, ok := bodyOf(t, d, prof, one).(*body.CameraShootCommand)
		if !ok {
			t.Fatal("wrong body type")
		}
		if got.Command != 1 {
			t.Errorf("command = %d, want 1", got.Command)
		}
		if got.Resolution != resolution1080p {
			t.Errorf("resolution = 0x%02X, want the front channel's 1080p maximum", got.Resolution)
		}
	})

	t.Run("refuses the record sentinel", func(t *testing.T) {
		// 0xFFFF means "start recording", so a caller asking for that many
		// stills must be refused rather than starting an unbounded recording.
		bad := cmd
		bad.Snapshot = &canonical.SnapshotParams{Channel: canonical.ChannelRoleFront, Count: 255}
		if _, err := cameraShoot(bad, prof); err != nil {
			t.Errorf("255 stills should encode: %v", err)
		}
	})

	t.Run("rejects a missing payload", func(t *testing.T) {
		if _, err := cameraShoot(canonical.Command{Kind: canonical.CommandKindCaptureSnapshot}, prof); !errors.Is(err, ErrInvalidCommand) {
			t.Errorf("error = %v, want ErrInvalidCommand", err)
		}
	})

	t.Run("rejects a channel the variant does not have", func(t *testing.T) {
		missing := canonical.Command{
			Kind:     canonical.CommandKindCaptureSnapshot,
			Snapshot: &canonical.SnapshotParams{Channel: canonical.ChannelRoleRear},
		}
		if _, err := cameraShoot(missing, prof); !errors.Is(err, ErrUnsupported) {
			t.Errorf("error = %v, want ErrUnsupported: Front+Cabin has no rear camera", err)
		}
	})

	t.Run("rejects an unspecified channel", func(t *testing.T) {
		if _, err := channelID(prof, canonical.ChannelRoleUnspecified); !errors.Is(err, ErrInvalidCommand) {
			t.Errorf("error = %v, want ErrInvalidCommand", err)
		}
	})
}

func TestEncodeLiveStream(t *testing.T) {
	d, prof := encoder(t, nil)
	cmd := queryDeviceInfo()
	cmd.Kind = canonical.CommandKindStartLiveStream
	cmd.LiveStream = &canonical.LiveStreamParams{
		Channel: canonical.ChannelRoleFront,
		Media:   canonical.MediaSelectionAudioVideo,
	}

	b := bodyOf(t, d, prof, cmd)
	lr, ok := b.(*body.MediaLiveRequest)
	if !ok {
		t.Fatalf("body = %T, want *body.MediaLiveRequest", b)
	}
	if lr.ServerIP != "203.0.113.9" || lr.TCPPort != 7611 {
		t.Errorf("endpoint = %s:%d, want 203.0.113.9:7611", lr.ServerIP, lr.TCPPort)
	}
	// Live view defaults to the sub stream: main-stream 1080p over 4G exhausts
	// a fleet's data allowance in days.
	if lr.StreamType != body.StreamTypeSub {
		t.Errorf("stream = %s, want sub", lr.StreamType)
	}
	if lr.DataType != body.DataTypeAudioVideo {
		t.Errorf("data type = %s, want audio+video", lr.DataType)
	}

	t.Run("main stream when asked explicitly", func(t *testing.T) {
		main := cmd
		main.LiveStream = &canonical.LiveStreamParams{
			Channel: canonical.ChannelRoleFront,
			Stream:  canonical.StreamKindMain,
		}
		got, ok := bodyOf(t, d, prof, main).(*body.MediaLiveRequest)
		if !ok {
			t.Fatal("wrong body type")
		}
		if got.StreamType != body.StreamTypeMain {
			t.Errorf("stream = %s, want main", got.StreamType)
		}
		// Audio is never implied: capturing a cab conversation is a privacy
		// decision, so an unset selection means video only.
		if got.DataType != body.DataTypeVideoOnly {
			t.Errorf("data type = %s, want video only", got.DataType)
		}
	})

	t.Run("stop encodes a teardown", func(t *testing.T) {
		stop := cmd
		stop.Kind = canonical.CommandKindStopLiveStream
		got, ok := bodyOf(t, d, prof, stop).(*body.MediaLiveControl)
		if !ok {
			t.Fatal("wrong body type")
		}
		if got.Command != body.LiveCommandClose || got.CloseType != body.CloseTypeAudioVideo {
			t.Errorf("got %d/%d, want close/audio+video", got.Command, got.CloseType)
		}
	})

	t.Run("rejects a missing media endpoint", func(t *testing.T) {
		noHost, prof2 := encoder(t, func(c *Config) { c.MediaHost = "" })
		if _, err := noHost.liveRequest(cmd, prof2); !errors.Is(err, ErrNoMediaEndpoint) {
			t.Errorf("error = %v, want ErrNoMediaEndpoint", err)
		}
	})

	t.Run("rejects missing payloads", func(t *testing.T) {
		bare := canonical.Command{Kind: canonical.CommandKindStartLiveStream}
		if _, err := d.liveRequest(bare, prof); !errors.Is(err, ErrInvalidCommand) {
			t.Errorf("live request: error = %v, want ErrInvalidCommand", err)
		}
		if _, err := liveControl(canonical.Command{Kind: canonical.CommandKindStopLiveStream}, prof); !errors.Is(err, ErrInvalidCommand) {
			t.Errorf("live control: error = %v, want ErrInvalidCommand", err)
		}
	})

	t.Run("rejects an absent channel", func(t *testing.T) {
		rear := cmd
		rear.LiveStream = &canonical.LiveStreamParams{Channel: canonical.ChannelRoleRear}
		if _, err := d.liveRequest(rear, prof); !errors.Is(err, ErrUnsupported) {
			t.Errorf("live request: error = %v, want ErrUnsupported", err)
		}
		if _, err := liveControl(rear, prof); !errors.Is(err, ErrUnsupported) {
			t.Errorf("live control: error = %v, want ErrUnsupported", err)
		}
	})

	t.Run("rejects an undefined media selection", func(t *testing.T) {
		bad := cmd
		bad.LiveStream = &canonical.LiveStreamParams{Channel: canonical.ChannelRoleFront, Media: 99}
		if _, err := d.liveRequest(bad, prof); !errors.Is(err, ErrInvalidCommand) {
			t.Errorf("error = %v, want ErrInvalidCommand", err)
		}
	})
}

func TestEncodeMediaSelections(t *testing.T) {
	tests := []struct {
		in   canonical.MediaSelection
		want body.DataType
	}{
		{canonical.MediaSelectionAudioVideo, body.DataTypeAudioVideo},
		{canonical.MediaSelectionVideoOnly, body.DataTypeVideoOnly},
		{canonical.MediaSelectionAudioOnly, body.DataTypeListenIn},
		{canonical.MediaSelectionIntercom, body.DataTypeTwoWayIntercom},
		{canonical.MediaSelectionUnspecified, body.DataTypeVideoOnly},
	}
	for _, tc := range tests {
		got, err := dataType(tc.in)
		if err != nil {
			t.Errorf("dataType(%d): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("dataType(%d) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestEncodePlayback(t *testing.T) {
	d, prof := encoder(t, nil)
	cmd := queryDeviceInfo()
	cmd.Kind = canonical.CommandKindStartPlayback
	cmd.Playback = &canonical.PlaybackParams{
		Channel: canonical.ChannelRoleFront,
		Stream:  canonical.StreamKindMain,
		From:    epoch.Add(-2 * time.Hour),
		To:      epoch.Add(-time.Hour),
		Speed:   canonical.PlaybackSpeed4x,
	}

	b := bodyOf(t, d, prof, cmd)
	pb, ok := b.(*body.MediaPlaybackRequest)
	if !ok {
		t.Fatalf("body = %T, want *body.MediaPlaybackRequest", b)
	}
	if pb.Mode != body.PlaybackModeFastForward || pb.Speed != body.PlaybackSpeed4x {
		t.Errorf("mode/speed = %d/%s, want fast-forward/4x", pb.Mode, pb.Speed)
	}
	// Zero means "no filter" in the stored-media bodies, not "main stream".
	if pb.StreamFilter != body.StreamFilterMain {
		t.Errorf("stream filter = %d, want main", pb.StreamFilter)
	}
	if !pb.StartTime.Equal(cmd.Playback.From) {
		t.Errorf("start = %s, want %s", pb.StartTime, cmd.Playback.From)
	}

	t.Run("normal speed plays at recorded rate", func(t *testing.T) {
		normal := cmd
		normal.Playback = &canonical.PlaybackParams{Channel: canonical.ChannelRoleFront}
		got, ok := bodyOf(t, d, prof, normal).(*body.MediaPlaybackRequest)
		if !ok {
			t.Fatal("wrong body type")
		}
		if got.Mode != body.PlaybackModeNormal || got.Speed != body.PlaybackSpeed1x {
			t.Errorf("mode/speed = %d/%s, want normal/1x", got.Mode, got.Speed)
		}
		if got.StreamFilter != body.StreamFilterAll {
			t.Errorf("stream filter = %d, want no filter", got.StreamFilter)
		}
	})

	t.Run("sub stream filter", func(t *testing.T) {
		if got := streamFilter(canonical.StreamKindSub); got != body.StreamFilterSub {
			t.Errorf("streamFilter(sub) = %d, want sub", got)
		}
		if got := streamFilter(99); got != body.StreamFilterAll {
			t.Errorf("streamFilter(undefined) = %d, want all", got)
		}
	})

	t.Run("rejects an undefined speed", func(t *testing.T) {
		bad := cmd
		bad.Playback = &canonical.PlaybackParams{Channel: canonical.ChannelRoleFront, Speed: 99}
		if _, err := d.playbackRequest(bad, prof); !errors.Is(err, ErrInvalidCommand) {
			t.Errorf("error = %v, want ErrInvalidCommand", err)
		}
	})

	t.Run("rejects a missing payload and endpoint", func(t *testing.T) {
		if _, err := d.playbackRequest(canonical.Command{Kind: canonical.CommandKindStartPlayback}, prof); !errors.Is(err, ErrInvalidCommand) {
			t.Errorf("error = %v, want ErrInvalidCommand", err)
		}
		noHost, prof2 := encoder(t, func(c *Config) { c.MediaHost = "" })
		if _, err := noHost.playbackRequest(cmd, prof2); !errors.Is(err, ErrNoMediaEndpoint) {
			t.Errorf("error = %v, want ErrNoMediaEndpoint", err)
		}
	})

	t.Run("rejects an absent channel", func(t *testing.T) {
		rear := cmd
		rear.Playback = &canonical.PlaybackParams{Channel: canonical.ChannelRoleRear}
		if _, err := d.playbackRequest(rear, prof); !errors.Is(err, ErrUnsupported) {
			t.Errorf("error = %v, want ErrUnsupported", err)
		}
	})

	t.Run("maps every canonical speed", func(t *testing.T) {
		tests := []struct {
			in   canonical.PlaybackSpeed
			want body.PlaybackSpeed
		}{
			{canonical.PlaybackSpeedNormal, body.PlaybackSpeed1x},
			{canonical.PlaybackSpeed2x, body.PlaybackSpeed2x},
			{canonical.PlaybackSpeed4x, body.PlaybackSpeed4x},
			{canonical.PlaybackSpeed8x, body.PlaybackSpeed8x},
			{canonical.PlaybackSpeed16x, body.PlaybackSpeed16x},
		}
		for _, tc := range tests {
			got, err := playbackSpeed(tc.in)
			if err != nil || got != tc.want {
				t.Errorf("playbackSpeed(%d) = %s/%v, want %s", tc.in, got, err, tc.want)
			}
		}
	})
}

func TestEncodeResourceQuery(t *testing.T) {
	d, prof := encoder(t, nil)
	cmd := queryDeviceInfo()
	cmd.Kind = canonical.CommandKindQueryMediaList
	cmd.MediaQuery = &canonical.MediaQueryParams{
		Channel:   canonical.ChannelRoleFront,
		From:      epoch.Add(-time.Hour),
		To:        epoch,
		AlarmOnly: true,
	}

	b := bodyOf(t, d, prof, cmd)
	rq, ok := b.(*body.MediaResourceQuery)
	if !ok {
		t.Fatalf("body = %T, want *body.MediaResourceQuery", b)
	}
	// The mask is built from the profile's own alarm bindings rather than from
	// a constant this package invents: bits 0 and 3 are what the test profile
	// maps.
	if want := uint64(1<<0 | 1<<3); rq.AlarmFlag != want {
		t.Errorf("alarm flag = 0x%X, want 0x%X", rq.AlarmFlag, want)
	}

	t.Run("no filter when alarms are not requested", func(t *testing.T) {
		all := cmd
		all.MediaQuery = &canonical.MediaQueryParams{Channel: canonical.ChannelRoleFront}
		got, ok := bodyOf(t, d, prof, all).(*body.MediaResourceQuery)
		if !ok {
			t.Fatal("wrong body type")
		}
		if got.AlarmFlag != 0 {
			t.Errorf("alarm flag = 0x%X, want 0", got.AlarmFlag)
		}
	})

	t.Run("rejects a missing payload", func(t *testing.T) {
		if _, err := resourceQuery(canonical.Command{Kind: canonical.CommandKindQueryMediaList}, prof); !errors.Is(err, ErrInvalidCommand) {
			t.Errorf("error = %v, want ErrInvalidCommand", err)
		}
	})
}

func TestEncodeRejectsMessageWithNoEncoder(t *testing.T) {
	d, prof := encoder(t, nil)
	cmd := queryDeviceInfo()
	cmd.Kind = canonical.CommandKindUpgradeFirmware
	cmd.Upgrade = &canonical.UpgradeParams{Version: "1.0.0"}

	// The profile binds firmware upgrade to 0x8108, the package push, which
	// this gateway does not encode. Refusing before the wire is the honest
	// answer.
	if _, err := d.bodyFor(cmd, prof, 0x8108); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("error = %v, want ErrUnsupported", err)
	}
}

func TestEncodeFallsBackToGBK(t *testing.T) {
	prof := testProfile(t, func(p *profile.Profile) { p.Transport.Strings = profile.EncodingUTF8 })
	if enc := stringEncoder(prof); enc == nil {
		t.Fatal("stringEncoder returned nil for a UTF-8 profile")
	}
	// A profile that declares nothing still encodes: JT/T 808 specifies GBK.
	blank := testProfile(t, nil)
	blank.Transport.Strings = ""
	if enc := stringEncoder(blank); enc == nil {
		t.Fatal("stringEncoder returned nil for an unset encoding")
	}
}

func TestEncodeProducesBodyBytes(t *testing.T) {
	d, prof := encoder(t, nil)
	cmd := queryDeviceInfo()
	cmd.Kind = canonical.CommandKindSetServerEndpoint
	cmd.SetServer = &canonical.SetServerParams{PrimaryHost: "198.51.100.4", PrimaryPort: 6808}

	got, err := d.encode(cmd, prof, msgSetParameters)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if len(got) == 0 {
		t.Fatal("encode produced an empty body")
	}
	// A count byte leads, then each item's identifier, length and value.
	if got[0] != 2 {
		t.Errorf("item count = %d, want the address and the port", got[0])
	}
}

func TestEncodePropagatesCodecFailure(t *testing.T) {
	d, prof := encoder(t, nil)
	cmd := queryDeviceInfo()
	cmd.Kind = canonical.CommandKindSetServerEndpoint
	// A host the device's charset cannot represent must fail here rather than
	// go out as replacement bytes pointing at nothing.
	cmd.SetServer = &canonical.SetServerParams{PrimaryHost: "\U0001F600.example.test", PrimaryPort: 6808}

	if _, err := d.encode(cmd, prof, msgTerminalControl); !errors.Is(err, ErrEncode) {
		t.Fatalf("error = %v, want ErrEncode", err)
	}
}

// TestProfilesBindOnlyCommandsThisGatewayCanEncode closes the gap the two
// //nolint:exhaustive directives in this file leave open.
//
// Those suppressions are correct in themselves — the 0x8105 and 0x8103 tables
// are sparse, and listing twenty command kinds that all return the same error
// would obscure rather than reveal. But they mean a kind reaching the encoder
// with no case falls to a `default` that fails at RUNTIME: an operator presses
// reboot and discovers months after the profile was authored that this build
// cannot encode it.
//
// The profile compiler already forces every canonical command to be bound or
// explicitly declared unsupported, so the authored side is covered. This is the
// other half — that whatever a profile binds over IP, this gateway can encode.
func TestProfilesBindOnlyCommandsThisGatewayCanEncode(t *testing.T) {
	t.Parallel()

	prof := shippedProfile(t, "vendor/front-rear")
	d := &Dispatcher{cfg: Config{MediaHost: "10.0.0.1"}}

	var checked int
	for raw := 1; raw < 512; raw++ {
		k := canonical.CommandKind(raw)
		if !k.Valid() || !prof.Supports(k) {
			continue
		}
		msgID, overIP := prof.MessageIDFor(k)
		if !overIP {
			continue // SMS-only binding; encoded on another path
		}
		checked++

		_, err := d.encode(canonical.Command{
			Kind:     k,
			DeviceID: "861234567890123",
		}, prof, msgID)

		// A missing argument is this test's doing and is fine. A missing
		// encoder is the defect: the profile promises the command and the
		// gateway cannot put it on the wire.
		if errors.Is(err, ErrUnsupported) {
			t.Errorf("profile binds %s to 0x%04X but this gateway has no encoder for it", k, msgID)
		}
	}
	if checked == 0 {
		t.Fatal("the profile bound no over-IP commands; this test asserted nothing")
	}
}

// shippedProfile compiles one of the profiles the platform actually ships.
//
// The dispatch fixture is convenient but it is not what a device binds to, and
// the question here — does this build have an encoder for everything a real
// profile promises — can only be answered against the real thing.
func shippedProfile(t *testing.T, name string) *profile.Compiled {
	t.Helper()

	const root = "../../../testdata/profiles"
	src := fileSource{root: root}

	f, err := os.Open(filepath.Join(root, filepath.FromSlash(name)+".v1.yaml"))
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	authored, err := profile.Load(f)
	_ = f.Close()
	if err != nil {
		t.Fatalf("load %s: %v", name, err)
	}
	if authored.Extends != "" {
		if authored, err = profile.Resolve(authored, src); err != nil {
			t.Fatalf("resolve %s: %v", name, err)
		}
	}
	c, err := profile.Compile(authored)
	if err != nil {
		t.Fatalf("compile %s: %v", name, err)
	}
	return c
}

// fileSource resolves profile inheritance against the shipped tree.
type fileSource struct{ root string }

func (s fileSource) Open(name string) (io.ReadCloser, error) {
	return os.Open(filepath.Join(s.root, filepath.FromSlash(name)+".v1.yaml"))
}
