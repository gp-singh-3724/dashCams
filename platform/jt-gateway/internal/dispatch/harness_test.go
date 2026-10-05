package dispatch

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
	"github.com/dashcams/platform/jt-protocol/profile"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// epoch is the fake clock's start. A fixed instant keeps every duration in a
// test an exact arithmetic assertion.
var epoch = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

const (
	testDevice   canonical.DeviceID = "860000000000001"
	generalReply uint16             = 0x0001
)

// testProfile compiles a profile binding every command this package encodes.
func testProfile(t *testing.T, mutate func(*profile.Profile)) *profile.Compiled {
	t.Helper()
	p := profile.Profile{
		ID:      "test/dispatch",
		Version: 1,
		Status:  profile.StatusCandidate,
		Variant: canonical.VariantFrontCabin,
		Transport: profile.Transport{
			HeaderDialect:     profile.DialectAuto,
			TerminalIDWidth:   10,
			Timezone:          "UTC",
			MaxBodyLen:        1023,
			Strings:           profile.EncodingGBK,
			HeartbeatInterval: 30 * time.Second,
		},
		Media: profile.Media{
			Network:      "tcp",
			Port:         7611,
			MaxBodyBytes: 950,
			Channels: []profile.Channel{
				{ID: 1, Role: canonical.ChannelRoleFront, MaxResolution: canonical.Resolution1080p},
				{ID: 2, Role: canonical.ChannelRoleCabin, PrivacyCapable: true, MaxResolution: canonical.Resolution720p},
			},
		},
		Capabilities: profile.Capabilities{Channels: 2, CabinPrivacy: true},
		Messages: profile.Messages{
			// Wake is deliberately absent: the Front+Cabin variant has no
			// documented wake command, which is what the unsupported-command
			// test asserts.
			//nolint:exhaustive // an incomplete binding table is the point
			Commands: map[canonical.CommandKind]uint16{
				canonical.CommandKindReboot:              msgTerminalControl,
				canonical.CommandKindQueryDeviceInfo:     msgQueryAttributes,
				canonical.CommandKindQuerySIMInfo:        msgQueryAllParameters,
				canonical.CommandKindSetServerEndpoint:   msgSetParameters,
				canonical.CommandKindSetResolution:       msgSetParameters,
				canonical.CommandKindSetBitrate:          msgSetParameters,
				canonical.CommandKindSetCodec:            msgSetParameters,
				canonical.CommandKindSetSnapshotInterval: msgSetParameters,
				canonical.CommandKindCaptureSnapshot:     msgCameraShoot,
				canonical.CommandKindStartLiveStream:     msgLiveRequest,
				canonical.CommandKindStopLiveStream:      msgLiveControl,
				canonical.CommandKindStartPlayback:       msgPlaybackRequest,
				canonical.CommandKindQueryMediaList:      msgResourceQuery,
				canonical.CommandKindUpgradeFirmware:     0x8108,
				canonical.CommandKindQueryStorageHealth:  msgQueryAllParameters,
				canonical.CommandKindControlPlayback:     msgPlaybackRequest,
				canonical.CommandKindSetCabinPrivacy:     msgSetParameters,
				canonical.CommandKindFormatStorage:       msgTerminalControl,
				canonical.CommandKindUploadMedia:         msgResourceQuery,
				canonical.CommandKindQueryDMSStatus:      msgQueryAllParameters,
			},
			Replies: map[uint16][]uint16{
				msgTerminalControl:    {generalReply},
				msgSetParameters:      {generalReply},
				msgQueryAttributes:    {generalReply, 0x0107},
				msgQueryAllParameters: {0x0104},
				msgCameraShoot:        {generalReply, 0x0805},
				msgLiveRequest:        {generalReply},
				msgPlaybackRequest:    {generalReply},
				msgResourceQuery:      {0x1205},
				// msgLiveControl is deliberately absent: this vendor's firmware
				// does not answer a stream teardown.
			},
		},
		Alarms: profile.Alarms{
			StatusWord: map[int]profile.AlarmBinding{
				0: {Code: canonical.AlarmKindSOS, Severity: canonical.SeverityCritical},
				3: {Code: canonical.AlarmKindOverspeed, Severity: canonical.SeverityWarning},
			},
		},
		SMS: profile.SMS{Commands: unsupportedSMS()},
	}
	if mutate != nil {
		mutate(&p)
	}
	c, err := profile.Compile(p)
	if err != nil {
		t.Fatalf("compile test profile: %v", err)
	}
	return c
}

// unsupportedSMS declares every SMS command unsupported, so that
// Compiled.Supports answers purely from the over-IP bindings.
func unsupportedSMS() map[canonical.CommandKind]profile.SMSCommand {
	m := make(map[canonical.CommandKind]profile.SMSCommand)
	for _, k := range profile.SMSCommandSet() {
		m[k] = profile.SMSCommand{Unsupported: true, Reason: "test profile"}
	}
	return m
}

// recorder captures the frames a session queues.
type recorder struct {
	mu   sync.Mutex
	sent []session.Outbound
}

func (r *recorder) add(o session.Outbound) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, o)
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sent)
}

func (r *recorder) at(i int) session.Outbound {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sent[i]
}

// rig is one dispatcher with one device attached.
type rig struct {
	t    *testing.T
	clk  *clock.Fake
	reg  *session.Registry
	d    *Dispatcher
	sess *session.Session
	rec  *recorder
	id   canonical.DeviceID
}

// rigOptions tunes a rig without every test naming every knob.
type rigOptions struct {
	config    func(*Config)
	profile   func(*profile.Profile)
	queue     int
	noProfile bool
	noDrain   bool
}

func newRig(t *testing.T, opts rigOptions) *rig {
	t.Helper()
	clk := clock.NewFake(epoch)
	reg := session.NewRegistry()

	cfg := Config{
		Clock:        clk,
		Timeout:      30 * time.Second,
		MaxAttempts:  3,
		RetryBackoff: -1,
		MediaHost:    "203.0.113.9",
		Params: ParamIDs{
			Resolution:       0xF001,
			Bitrate:          0xF002,
			Codec:            0xF003,
			SnapshotInterval: 0xF004,
			SnapshotEnabled:  0xF005,
		},
	}
	if opts.config != nil {
		opts.config(&cfg)
	}

	r := &rig{t: t, clk: clk, reg: reg, d: New(cfg, reg), id: testDevice, rec: &recorder{}}
	var prof *profile.Compiled
	if !opts.noProfile {
		prof = testProfile(t, opts.profile)
	}
	r.sess = addDevice(t, reg, testDevice, prof, opts.queue)
	if !opts.noDrain {
		drain(t, r.sess, r.rec)
	}
	return r
}

// addDevice registers an authenticated session for a device.
func addDevice(t *testing.T, reg *session.Registry, id canonical.DeviceID, prof *profile.Compiled, queue int) *session.Session {
	t.Helper()
	s := session.New(string(id), netip.MustParseAddrPort("198.51.100.7:31000"), epoch,
		session.Config{OutboundQueue: queue})
	if prof != nil {
		s.BindProfile(prof)
	}
	s.MarkAuthenticated(id)
	if _, err := reg.Bind(s); err != nil {
		t.Fatalf("bind session: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

// drain empties a session's outbound queue into a recorder, standing in for the
// connection goroutine that would otherwise write the frames to a socket.
func drain(t *testing.T, s *session.Session, rec *recorder) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		for {
			select {
			case o := <-s.Outbound():
				rec.add(o)
			case <-done:
				return
			}
		}
	}()
	t.Cleanup(func() { close(done) })
}

// parseFrame decodes a queued frame back into its header. The delimiters are
// stripped first: frame.Decode takes the bytes between them, which is what the
// transport's splitter hands the handler.
func parseFrame(t *testing.T, encoded []byte) header.Header {
	t.Helper()
	payload, err := frame.Decode(encoded[1 : len(encoded)-1])
	if err != nil {
		t.Fatalf("decode frame: %v", err)
	}
	hdr, _, _, err := header.ParseDetect(payload, profile.DialectAuto)
	if err != nil {
		t.Fatalf("parse header: %v", err)
	}
	return hdr
}

// call is an asynchronous Send's outcome.
type call struct {
	res Result
	err error
}

// sendAsync dispatches on a goroutine so the test can drive the fake clock.
func sendAsync(ctx context.Context, d *Dispatcher, cmd canonical.Command) <-chan call {
	ch := make(chan call, 1)
	go func() {
		res, err := d.Send(ctx, cmd)
		ch <- call{res: res, err: err}
	}()
	return ch
}

// waitFor polls until cond holds, failing the test if it never does. It waits
// on goroutine progress, never on simulated time: every deadline in the
// dispatcher is driven by the fake clock instead.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 4000 {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// awaitCall waits for an asynchronous Send to return.
func awaitCall(t *testing.T, ch <-chan call) call {
	t.Helper()
	select {
	case c := <-ch:
		return c
	case <-time.After(10 * time.Second):
		t.Fatal("Send did not return")
		return call{}
	}
}

// respondGeneral delivers a terminal general response for the nth recorded
// frame.
func (r *rig) respondGeneral(n int, outMsgID uint16, result uint8) bool {
	r.t.Helper()
	out := r.rec.at(n)
	return r.d.Deliver(r.id, generalReply, out.SerialNo, &body.UpGeneralResponse{
		ReplySerialNo: out.SerialNo,
		ReplyMsgID:    outMsgID,
		Result:        result,
	})
}

// queryDeviceInfo is the canonical idempotent command used throughout.
func queryDeviceInfo() canonical.Command {
	return canonical.Command{
		ID:       "cmd-1",
		TenantID: "default",
		DeviceID: testDevice,
		Kind:     canonical.CommandKindQueryDeviceInfo,
		IssuedAt: epoch,
		IssuedBy: "operator@example.test",
	}
}

// reboot is the canonical destructive, non-idempotent command.
func reboot(confirm *canonical.Confirmation) canonical.Command {
	return canonical.Command{
		ID:       "cmd-reboot",
		TenantID: "default",
		DeviceID: testDevice,
		Kind:     canonical.CommandKindReboot,
		IssuedAt: epoch,
		IssuedBy: "operator@example.test",
		Reason:   "device wedged after firmware rollout",
		Confirm:  confirm,
	}
}

// deviceIDFor builds a valid fifteen-digit identifier for the fleet tests.
func deviceIDFor(i int) canonical.DeviceID {
	return canonical.DeviceID(fmt.Sprintf("86000000000%04d", i))
}

// compile-time check that the reply bodies the tests use are message bodies.
var (
	_ message.Body = (*body.UpGeneralResponse)(nil)
	_ message.Body = (*body.MediaResourceList)(nil)
)
