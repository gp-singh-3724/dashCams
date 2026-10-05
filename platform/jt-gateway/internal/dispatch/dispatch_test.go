package dispatch

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
	"github.com/dashcams/platform/jt-protocol/profile"
	"github.com/dashcams/platform/jt-runtime/clock"
)

func TestSendRoundTrip(t *testing.T) {
	r := newRig(t, rigOptions{})
	ch := sendAsync(t.Context(), r.d, queryDeviceInfo())

	waitFor(t, "the command to be sent", func() bool { return r.rec.count() == 1 })
	if !r.respondGeneral(0, msgQueryAttributes, body.UpResultSuccess) {
		t.Fatal("Deliver did not match the pending command")
	}

	c := awaitCall(t, ch)
	if c.err != nil {
		t.Fatalf("Send: %v", c.err)
	}
	if c.res.Outcome != canonical.CommandResultSuccess {
		t.Errorf("outcome = %s, want success", c.res.Outcome)
	}
	if c.res.Attempts != 1 {
		t.Errorf("attempts = %d, want 1", c.res.Attempts)
	}
	if !c.res.Awaited {
		t.Error("Awaited = false, want true: the profile declares a reply for 0x8107")
	}
	if c.res.MsgID != msgQueryAttributes || c.res.ReplyMsgID != generalReply {
		t.Errorf("msg ids = 0x%04X/0x%04X, want 0x8107/0x0001", c.res.MsgID, c.res.ReplyMsgID)
	}
	if c.res.SerialNo != r.rec.at(0).SerialNo {
		t.Errorf("serial = %d, want %d", c.res.SerialNo, r.rec.at(0).SerialNo)
	}
	if r.d.Pending() != 0 {
		t.Errorf("pending = %d after completion, want 0", r.d.Pending())
	}
	if got := r.d.Stats().Delivered.Load(); got != 1 {
		t.Errorf("delivered = %d, want 1", got)
	}
}

func TestSendFramesAValidDownlink(t *testing.T) {
	r := newRig(t, rigOptions{})
	ch := sendAsync(t.Context(), r.d, queryDeviceInfo())
	waitFor(t, "the command to be sent", func() bool { return r.rec.count() == 1 })

	hdr := parseFrame(t, r.rec.at(0).Payload)
	if hdr.MsgID != msgQueryAttributes {
		t.Errorf("msg id = 0x%04X, want 0x8107", hdr.MsgID)
	}
	if hdr.Version != message.V2019 {
		t.Errorf("version = %s, want 2019", hdr.Version)
	}
	if imei, ok := hdr.IMEI(); !ok || imei != string(testDevice) {
		t.Errorf("terminal id = %q/%v, want %q", imei, ok, testDevice)
	}

	r.respondGeneral(0, msgQueryAttributes, body.UpResultSuccess)
	awaitCall(t, ch)
}

func TestSendPurposeBuiltReply(t *testing.T) {
	r := newRig(t, rigOptions{})
	cmd := queryDeviceInfo()
	cmd.Kind = canonical.CommandKindQueryMediaList
	cmd.MediaQuery = &canonical.MediaQueryParams{
		Channel:   canonical.ChannelRoleFront,
		From:      epoch.Add(-time.Hour),
		To:        epoch,
		AlarmOnly: true,
	}
	ch := sendAsync(t.Context(), r.d, cmd)

	waitFor(t, "the query to be sent", func() bool { return r.rec.count() == 1 })
	list := &body.MediaResourceList{}
	if !r.d.Deliver(r.id, 0x1205, r.rec.at(0).SerialNo, list) {
		t.Fatal("Deliver did not match the pending query")
	}

	c := awaitCall(t, ch)
	if c.err != nil {
		t.Fatalf("Send: %v", c.err)
	}
	// A purpose-built reply is itself the answer, so its arrival is the
	// success; there is no result byte to consult.
	if c.res.Outcome != canonical.CommandResultSuccess {
		t.Errorf("outcome = %s, want success", c.res.Outcome)
	}
	if c.res.ReplyBody != list {
		t.Error("reply body was not passed through to the caller")
	}
}

func TestSendRetriesIdempotentCommandAfterTimeout(t *testing.T) {
	r := newRig(t, rigOptions{})
	ch := sendAsync(t.Context(), r.d, queryDeviceInfo())

	waitFor(t, "the first attempt", func() bool { return r.rec.count() == 1 })
	r.clk.Advance(31 * time.Second)

	waitFor(t, "the retry", func() bool { return r.rec.count() == 2 })
	if a, b := r.rec.at(0).SerialNo, r.rec.at(1).SerialNo; a == b {
		t.Errorf("retry reused serial %d; a device echoes the serial, so it must change", a)
	}
	if !r.respondGeneral(1, msgQueryAttributes, body.UpResultSuccess) {
		t.Fatal("Deliver did not match the retried command")
	}

	c := awaitCall(t, ch)
	if c.err != nil {
		t.Fatalf("Send: %v", c.err)
	}
	if c.res.Attempts != 2 {
		t.Errorf("attempts = %d, want 2", c.res.Attempts)
	}
	if c.res.Outcome != canonical.CommandResultSuccess {
		t.Errorf("outcome = %s, want success", c.res.Outcome)
	}
	if got := r.d.Stats().Retried.Load(); got != 1 {
		t.Errorf("retried = %d, want 1", got)
	}
}

// TestSendDoesNotRetryNonIdempotentCommand is the package's most important
// test. A timeout means the reply was lost, not the command: a reboot that is
// resent on a lost acknowledgement lands mid-boot, and doing that across a
// fleet is how one bricks it.
func TestSendDoesNotRetryNonIdempotentCommand(t *testing.T) {
	r := newRig(t, rigOptions{})
	confirm := r.d.IssueConfirmation(testDevice, canonical.CommandKindReboot)
	ch := sendAsync(t.Context(), r.d, reboot(&confirm))

	waitFor(t, "the reboot to be sent", func() bool { return r.rec.count() == 1 })
	r.clk.Advance(31 * time.Second)

	c := awaitCall(t, ch)

	// Exactly one send. Not "at most three", not "usually one".
	if got := r.rec.count(); got != 1 {
		t.Fatalf("sends = %d, want exactly 1: a non-idempotent command must never be resent", got)
	}
	if c.res.Attempts != 1 {
		t.Errorf("attempts = %d, want 1", c.res.Attempts)
	}
	if !errors.Is(c.err, ErrTimeout) {
		t.Errorf("error = %v, want ErrTimeout", c.err)
	}
	if !errors.Is(c.err, ErrNotRetryable) {
		t.Errorf("error = %v, want ErrNotRetryable so the caller knows the outcome is unknown", c.err)
	}
	if c.res.Outcome != canonical.CommandResultTimeout {
		t.Errorf("outcome = %s, want timeout", c.res.Outcome)
	}
	if got := r.d.Stats().NotRetried.Load(); got != 1 {
		t.Errorf("not-retried counter = %d, want 1", got)
	}
	if got := r.d.Stats().Sent.Load(); got != 1 {
		t.Errorf("sent counter = %d, want 1", got)
	}

	// Time keeps passing and still nothing is resent.
	r.clk.Advance(10 * time.Minute)
	time.Sleep(20 * time.Millisecond)
	if got := r.rec.count(); got != 1 {
		t.Fatalf("sends = %d after further time, want 1", got)
	}
	if r.d.Pending() != 0 {
		t.Errorf("pending = %d, want 0", r.d.Pending())
	}
}

func TestSendTimesOutAfterAllAttempts(t *testing.T) {
	r := newRig(t, rigOptions{config: func(c *Config) { c.MaxAttempts = 2 }})
	ch := sendAsync(t.Context(), r.d, queryDeviceInfo())

	waitFor(t, "the first attempt", func() bool { return r.rec.count() == 1 })
	r.clk.Advance(31 * time.Second)
	waitFor(t, "the second attempt", func() bool { return r.rec.count() == 2 })
	r.clk.Advance(31 * time.Second)

	c := awaitCall(t, ch)
	if !errors.Is(c.err, ErrTimeout) {
		t.Fatalf("error = %v, want ErrTimeout", c.err)
	}
	if errors.Is(c.err, ErrNotRetryable) {
		t.Error("an idempotent command must not report ErrNotRetryable")
	}
	if c.res.Attempts != 2 {
		t.Errorf("attempts = %d, want 2", c.res.Attempts)
	}
	if c.res.Outcome != canonical.CommandResultTimeout {
		t.Errorf("outcome = %s, want timeout", c.res.Outcome)
	}
	if got := r.d.Stats().TimedOut.Load(); got != 2 {
		t.Errorf("timed out = %d, want 2", got)
	}
	if r.d.Pending() != 0 {
		t.Errorf("pending = %d after timeout, want 0", r.d.Pending())
	}
}

func TestSendUnawaitedCommandReturnsImmediately(t *testing.T) {
	r := newRig(t, rigOptions{})
	cmd := queryDeviceInfo()
	cmd.Kind = canonical.CommandKindStopLiveStream
	cmd.LiveStream = &canonical.LiveStreamParams{Channel: canonical.ChannelRoleFront}

	c := call{}
	c.res, c.err = r.d.Send(t.Context(), cmd)
	if c.err != nil {
		t.Fatalf("Send: %v", c.err)
	}
	if c.res.Awaited {
		t.Error("Awaited = true, but the profile declares no reply for 0x9102")
	}
	// Reporting success would be a claim the platform cannot support.
	if c.res.Outcome != canonical.CommandResultUnspecified {
		t.Errorf("outcome = %s, want unspecified", c.res.Outcome)
	}
	waitFor(t, "the frame to be queued", func() bool { return r.rec.count() == 1 })
}

func TestDestructiveCommandRejectedWithoutConfirmation(t *testing.T) {
	r := newRig(t, rigOptions{})

	res, err := r.d.Send(t.Context(), reboot(nil))
	if !errors.Is(err, ErrConfirmationRequired) {
		t.Fatalf("error = %v, want ErrConfirmationRequired", err)
	}
	if res.Attempts != 0 || r.rec.count() != 0 {
		t.Errorf("attempts = %d, sends = %d, want 0/0: nothing may reach the wire", res.Attempts, r.rec.count())
	}
	if got := r.d.Stats().Rejected.Load(); got != 1 {
		t.Errorf("rejected = %d, want 1", got)
	}
}

func TestDestructiveCommandAcceptedWithConfirmation(t *testing.T) {
	r := newRig(t, rigOptions{})
	confirm := r.d.IssueConfirmation(testDevice, canonical.CommandKindReboot)
	if confirm.Token == "" {
		t.Fatal("IssueConfirmation returned an empty token")
	}
	if !confirm.ExpiresAt.Equal(epoch.Add(DefaultConfirmationTTL)) {
		t.Errorf("expiry = %s, want %s", confirm.ExpiresAt, epoch.Add(DefaultConfirmationTTL))
	}

	ch := sendAsync(t.Context(), r.d, reboot(&confirm))
	waitFor(t, "the reboot to be sent", func() bool { return r.rec.count() == 1 })
	r.respondGeneral(0, msgTerminalControl, body.UpResultSuccess)

	c := awaitCall(t, ch)
	if c.err != nil {
		t.Fatalf("Send: %v", c.err)
	}
	if c.res.Outcome != canonical.CommandResultSuccess {
		t.Errorf("outcome = %s, want success", c.res.Outcome)
	}
}

func TestExpiredConfirmationRejected(t *testing.T) {
	r := newRig(t, rigOptions{})
	confirm := r.d.IssueConfirmation(testDevice, canonical.CommandKindReboot)
	r.clk.Advance(DefaultConfirmationTTL + time.Second)

	_, err := r.d.Send(t.Context(), reboot(&confirm))
	if !errors.Is(err, ErrConfirmationExpired) {
		t.Fatalf("error = %v, want ErrConfirmationExpired", err)
	}
	if r.rec.count() != 0 {
		t.Errorf("sends = %d, want 0", r.rec.count())
	}
}

func TestConfirmationIsSingleUse(t *testing.T) {
	r := newRig(t, rigOptions{})
	confirm := r.d.IssueConfirmation(testDevice, canonical.CommandKindReboot)

	ch := sendAsync(t.Context(), r.d, reboot(&confirm))
	waitFor(t, "the first reboot", func() bool { return r.rec.count() == 1 })
	r.respondGeneral(0, msgTerminalControl, body.UpResultSuccess)
	awaitCall(t, ch)

	// Replaying the same token — a retry loop upstream, a duplicated API call —
	// must not produce a second reboot.
	_, err := r.d.Send(t.Context(), reboot(&confirm))
	if !errors.Is(err, ErrConfirmationInvalid) {
		t.Fatalf("error = %v, want ErrConfirmationInvalid", err)
	}
	if r.rec.count() != 1 {
		t.Errorf("sends = %d, want 1", r.rec.count())
	}
}

func TestConfirmationTokenMismatchRejected(t *testing.T) {
	r := newRig(t, rigOptions{})
	r.d.IssueConfirmation(testDevice, canonical.CommandKindReboot)

	forged := canonical.Confirmation{
		Token:     "0123456789abcdef",
		IssuedAt:  epoch,
		ExpiresAt: epoch.Add(time.Minute),
	}
	if _, err := r.d.Send(t.Context(), reboot(&forged)); !errors.Is(err, ErrConfirmationInvalid) {
		t.Fatalf("error = %v, want ErrConfirmationInvalid", err)
	}
}

func TestConfirmationForWrongKindRejected(t *testing.T) {
	r := newRig(t, rigOptions{})
	confirm := r.d.IssueConfirmation(testDevice, canonical.CommandKindFormatStorage)

	if _, err := r.d.Send(t.Context(), reboot(&confirm)); !errors.Is(err, ErrConfirmationInvalid) {
		t.Fatalf("error = %v, want ErrConfirmationInvalid: a token authorises one kind", err)
	}
}

func TestIssuedConfirmationExpiresInStore(t *testing.T) {
	r := newRig(t, rigOptions{})
	confirm := r.d.IssueConfirmation(testDevice, canonical.CommandKindReboot)
	// The caller's copy is doctored to look live so that the store's own
	// expiry is what rejects it.
	stale := confirm
	stale.ExpiresAt = epoch.Add(time.Hour)
	r.clk.Advance(DefaultConfirmationTTL + time.Second)

	_, err := r.d.Send(t.Context(), reboot(&stale))
	if !errors.Is(err, ErrConfirmationInvalid) && !errors.Is(err, ErrConfirmationExpired) {
		t.Fatalf("error = %v, want the stale issued token refused", err)
	}
}

func TestIssueConfirmationIsBounded(t *testing.T) {
	r := newRig(t, rigOptions{config: func(c *Config) { c.MaxConfirmations = 1 }})

	first := r.d.IssueConfirmation(testDevice, canonical.CommandKindReboot)
	if first.Token == "" {
		t.Fatal("first token was refused")
	}
	// Re-issuing for the same device and kind replaces rather than overflows.
	if again := r.d.IssueConfirmation(testDevice, canonical.CommandKindReboot); again.Token == "" {
		t.Error("re-issue for the same device and kind was refused")
	}
	if other := r.d.IssueConfirmation("860000000000002", canonical.CommandKindFormatStorage); other.Token != "" {
		t.Error("token issued beyond MaxConfirmations")
	}
}

func TestUnsupportedCommandRejectedBeforeAnySend(t *testing.T) {
	r := newRig(t, rigOptions{})
	cmd := queryDeviceInfo()
	// The Front+Cabin variant genuinely has no wake command.
	cmd.Kind = canonical.CommandKindWake

	_, err := r.d.Send(t.Context(), cmd)
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("error = %v, want ErrUnsupported", err)
	}
	if r.rec.count() != 0 {
		t.Errorf("sends = %d, want 0: the operator must be told, not made to wait for a timeout", r.rec.count())
	}
}

func TestCommandWithSMSOnlyBindingRejected(t *testing.T) {
	r := newRig(t, rigOptions{profile: func(p *profile.Profile) {
		p.SMS.Commands[canonical.CommandKindWake] = profile.SMSCommand{Cmd: "WAKE"}
	}})
	cmd := queryDeviceInfo()
	cmd.Kind = canonical.CommandKindWake

	_, err := r.d.Send(t.Context(), cmd)
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("error = %v, want ErrUnsupported for an SMS-only command", err)
	}
	if r.rec.count() != 0 {
		t.Errorf("sends = %d, want 0", r.rec.count())
	}
}

func TestSendWithoutSession(t *testing.T) {
	r := newRig(t, rigOptions{})
	cmd := queryDeviceInfo()
	cmd.DeviceID = "860000000000999"

	_, err := r.d.Send(t.Context(), cmd)
	if !errors.Is(err, ErrNoSession) {
		t.Fatalf("error = %v, want ErrNoSession", err)
	}
	if !errors.Is(err, session.ErrNoSession) {
		t.Errorf("error = %v, want the session package's sentinel wrapped too", err)
	}
}

func TestSendWithoutProfile(t *testing.T) {
	r := newRig(t, rigOptions{noProfile: true})

	if _, err := r.d.Send(t.Context(), queryDeviceInfo()); !errors.Is(err, ErrNoProfile) {
		t.Fatalf("error = %v, want ErrNoProfile", err)
	}
}

func TestSendRejectsInvalidCommands(t *testing.T) {
	r := newRig(t, rigOptions{})

	tests := []struct {
		name string
		cmd  canonical.Command
	}{
		{"undefined kind", canonical.Command{DeviceID: testDevice}},
		{"empty device", canonical.Command{Kind: canonical.CommandKindQueryDeviceInfo}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := r.d.Send(t.Context(), tc.cmd); !errors.Is(err, ErrInvalidCommand) {
				t.Fatalf("error = %v, want ErrInvalidCommand", err)
			}
		})
	}
}

func TestSendReportsOutboundQueueFull(t *testing.T) {
	// Queue of one, never drained: the first command occupies it and the second
	// has nowhere to go.
	r := newRig(t, rigOptions{
		queue:   1,
		noDrain: true,
		config:  func(c *Config) { c.MaxAttempts = 1 },
	})
	ch := sendAsync(t.Context(), r.d, queryDeviceInfo())
	waitFor(t, "the first command to occupy the queue", func() bool { return r.d.Pending() == 1 })

	_, err := r.d.Send(t.Context(), queryDeviceInfo())
	if !errors.Is(err, session.ErrOutboundFull) {
		t.Fatalf("error = %v, want session.ErrOutboundFull", err)
	}
	// The dispatcher must not close the session: whether an unresponsive device
	// keeps its socket is the connection owner's decision.
	if r.sess.State() == session.StateClosed {
		t.Error("dispatch closed the session on a full queue")
	}

	r.clk.Advance(31 * time.Second)
	awaitCall(t, ch)
}

func TestPendingTableIsBounded(t *testing.T) {
	r := newRig(t, rigOptions{config: func(c *Config) {
		c.MaxPending = 2
		c.MaxAttempts = 1
	}})

	first := sendAsync(t.Context(), r.d, queryDeviceInfo())
	waitFor(t, "the first command", func() bool { return r.d.Pending() == 1 })
	second := sendAsync(t.Context(), r.d, queryDeviceInfo())
	waitFor(t, "the second command", func() bool { return r.d.Pending() == 2 })

	_, err := r.d.Send(t.Context(), queryDeviceInfo())
	if !errors.Is(err, ErrPendingFull) {
		t.Fatalf("error = %v, want ErrPendingFull", err)
	}

	r.clk.Advance(31 * time.Second)
	awaitCall(t, first)
	awaitCall(t, second)
	if r.d.Pending() != 0 {
		t.Errorf("pending = %d after all commands finished, want 0", r.d.Pending())
	}
}

// TestPendingEntriesExpire covers the sweeper directly. Callers remove their own
// entries, so the sweeper only ever fires for a caller that is wedged or gone —
// but "only ever" is not a bound, and the table is reachable by any operator.
func TestPendingEntriesExpire(t *testing.T) {
	clk := clock.NewFake(epoch)
	d := New(Config{Clock: clk, MaxPending: 8}, session.NewRegistry())

	stale := &pendingCall{ch: make(chan reply, 1), expiresAt: clk.Now().Add(time.Second)}
	if err := d.register(pendingKey{testDevice, 1}, stale); err != nil {
		t.Fatalf("register: %v", err)
	}
	if d.Pending() != 1 {
		t.Fatalf("pending = %d, want 1", d.Pending())
	}

	clk.Advance(2 * time.Second)
	live := &pendingCall{ch: make(chan reply, 1), expiresAt: clk.Now().Add(time.Minute)}
	if err := d.register(pendingKey{testDevice, 2}, live); err != nil {
		t.Fatalf("register: %v", err)
	}
	if d.Pending() != 1 {
		t.Errorf("pending = %d, want 1: the stale entry should have been swept", d.Pending())
	}
	if got := d.Stats().Expired.Load(); got != 1 {
		t.Errorf("expired = %d, want 1", got)
	}
}

func TestDeliverIgnoresMessagesThatMatchNothing(t *testing.T) {
	r := newRig(t, rigOptions{})
	ch := sendAsync(t.Context(), r.d, queryDeviceInfo())
	waitFor(t, "the command to be sent", func() bool { return r.rec.count() == 1 })
	serial := r.rec.at(0).SerialNo

	tests := []struct {
		name   string
		device canonical.DeviceID
		msgID  uint16
		serial uint16
		body   message.Body
	}{
		{"unknown serial", testDevice, generalReply, serial + 99, &body.UpGeneralResponse{}},
		{"unknown device", "860000000000777", generalReply, serial, &body.UpGeneralResponse{}},
		{
			"reply id the profile does not declare", testDevice, 0x0704, serial,
			&body.UpGeneralResponse{ReplySerialNo: serial, ReplyMsgID: msgQueryAttributes},
		},
		{
			"general response echoing a different message", testDevice, generalReply, serial,
			&body.UpGeneralResponse{ReplySerialNo: serial, ReplyMsgID: 0x8201},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if r.d.Deliver(tc.device, tc.msgID, tc.serial, tc.body) {
				t.Error("Deliver matched a message it should not have")
			}
		})
	}
	if got := r.d.Stats().Unmatched.Load(); got != int64(len(tests)) {
		t.Errorf("unmatched = %d, want %d", got, len(tests))
	}

	r.respondGeneral(0, msgQueryAttributes, body.UpResultSuccess)
	if c := awaitCall(t, ch); c.err != nil {
		t.Fatalf("Send: %v", c.err)
	}
}

func TestDeliverAfterTimeoutDoesNotBlock(t *testing.T) {
	r := newRig(t, rigOptions{config: func(c *Config) { c.MaxAttempts = 1 }})
	ch := sendAsync(t.Context(), r.d, queryDeviceInfo())
	waitFor(t, "the command to be sent", func() bool { return r.rec.count() == 1 })
	serial := r.rec.at(0).SerialNo

	r.clk.Advance(31 * time.Second)
	awaitCall(t, ch)

	// A late reply from a slow device must be dropped, never block the
	// connection goroutine that carries it.
	if r.d.Deliver(r.id, generalReply, serial, &body.UpGeneralResponse{ReplyMsgID: msgQueryAttributes}) {
		t.Error("a reply arriving after the command was abandoned was matched")
	}
}

func TestSendHonoursContextCancellation(t *testing.T) {
	r := newRig(t, rigOptions{})
	ctx, cancel := context.WithCancel(t.Context())
	ch := sendAsync(ctx, r.d, queryDeviceInfo())

	waitFor(t, "the command to be sent", func() bool { return r.rec.count() == 1 })
	cancel()

	c := awaitCall(t, ch)
	if !errors.Is(c.err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", c.err)
	}
	if r.d.Pending() != 0 {
		t.Errorf("pending = %d, want 0: a cancelled call must not leak its entry", r.d.Pending())
	}
}

func TestSendRejectsAlreadyCancelledContext(t *testing.T) {
	r := newRig(t, rigOptions{})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := r.d.Send(ctx, queryDeviceInfo())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if r.rec.count() != 0 {
		t.Errorf("sends = %d, want 0", r.rec.count())
	}
}

func TestSendCancelledDuringBackoff(t *testing.T) {
	r := newRig(t, rigOptions{config: func(c *Config) { c.RetryBackoff = 5 * time.Second }})
	ctx, cancel := context.WithCancel(t.Context())
	ch := sendAsync(ctx, r.d, queryDeviceInfo())

	waitFor(t, "the first attempt", func() bool { return r.rec.count() == 1 })
	// Cancellation is level-triggered, so arming it before the timeout cannot
	// race the dispatcher's arrival in the backoff select.
	cancel()
	r.clk.Advance(31 * time.Second)

	c := awaitCall(t, ch)
	if !errors.Is(c.err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", c.err)
	}
	if r.rec.count() != 1 {
		t.Errorf("sends = %d, want 1", r.rec.count())
	}
}

func TestSendStopsWhenSessionClosesWhileAwaiting(t *testing.T) {
	r := newRig(t, rigOptions{})
	ch := sendAsync(t.Context(), r.d, queryDeviceInfo())
	waitFor(t, "the command to be sent", func() bool { return r.rec.count() == 1 })

	r.sess.Close()

	c := awaitCall(t, ch)
	if !errors.Is(c.err, ErrNoSession) {
		t.Fatalf("error = %v, want ErrNoSession", c.err)
	}
}

func TestSendStopsWhenSessionClosesDuringBackoff(t *testing.T) {
	r := newRig(t, rigOptions{config: func(c *Config) { c.RetryBackoff = 5 * time.Second }})
	ch := sendAsync(t.Context(), r.d, queryDeviceInfo())

	waitFor(t, "the first attempt", func() bool { return r.rec.count() == 1 })
	r.sess.Close()
	r.clk.Advance(31 * time.Second)

	c := awaitCall(t, ch)
	if !errors.Is(c.err, ErrNoSession) {
		t.Fatalf("error = %v, want ErrNoSession", c.err)
	}
}

func TestSendRetriesAfterBackoff(t *testing.T) {
	r := newRig(t, rigOptions{config: func(c *Config) { c.RetryBackoff = 5 * time.Second }})
	ch := sendAsync(t.Context(), r.d, queryDeviceInfo())

	waitFor(t, "the first attempt", func() bool { return r.rec.count() == 1 })
	r.clk.Advance(31 * time.Second)
	waitFor(t, "the attempt to be abandoned", func() bool { return r.d.Pending() == 0 })

	// Nothing is resent until the backoff elapses.
	if r.rec.count() != 1 {
		t.Fatalf("sends = %d before the backoff elapsed, want 1", r.rec.count())
	}
	waitFor(t, "the backoff timer to be armed", func() bool { return r.rec.count() == 1 })
	r.clk.Advance(6 * time.Second)

	waitFor(t, "the retry", func() bool { return r.rec.count() == 2 })
	r.respondGeneral(1, msgQueryAttributes, body.UpResultSuccess)
	if c := awaitCall(t, ch); c.err != nil {
		t.Fatalf("Send: %v", c.err)
	}
}

func TestConcurrentDispatchAcrossFleet(t *testing.T) {
	const devices = 24

	clk := clock.NewFake(epoch)
	reg := session.NewRegistry()
	d := New(Config{Clock: clk, Timeout: time.Minute, RetryBackoff: -1, MediaHost: "203.0.113.9"}, reg)
	prof := testProfile(t, nil)

	var wg sync.WaitGroup
	for i := range devices {
		id := deviceIDFor(i)
		sess := addDevice(t, reg, id, prof, 4)

		// One responder per device, standing in for the connection goroutine.
		done := make(chan struct{})
		go func() {
			for {
				select {
				case out := <-sess.Outbound():
					d.Deliver(id, generalReply, out.SerialNo, &body.UpGeneralResponse{
						ReplySerialNo: out.SerialNo,
						ReplyMsgID:    msgQueryAttributes,
						Result:        body.UpResultSuccess,
					})
				case <-done:
					return
				}
			}
		}()
		t.Cleanup(func() { close(done) })

		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := queryDeviceInfo()
			cmd.DeviceID = id
			res, err := d.Send(t.Context(), cmd)
			if err != nil {
				t.Errorf("Send to %s: %v", id, err)
				return
			}
			if res.Outcome != canonical.CommandResultSuccess {
				t.Errorf("outcome for %s = %s, want success", id, res.Outcome)
			}
		}()
	}
	wg.Wait()

	if d.Pending() != 0 {
		t.Errorf("pending = %d, want 0", d.Pending())
	}
	if got := d.Stats().Delivered.Load(); got != devices {
		t.Errorf("delivered = %d, want %d", got, devices)
	}
}

func TestOutcomeOfMapsDeviceResults(t *testing.T) {
	tests := []struct {
		name string
		body message.Body
		want canonical.CommandResult
	}{
		{"success", &body.UpGeneralResponse{Result: body.UpResultSuccess}, canonical.CommandResultSuccess},
		{"alarm confirmed", &body.UpGeneralResponse{Result: body.UpResultAlarmConfirmed}, canonical.CommandResultSuccess},
		{"failure", &body.UpGeneralResponse{Result: body.UpResultFailure}, canonical.CommandResultFailure},
		{"wrong message", &body.UpGeneralResponse{Result: body.UpResultWrongMessage}, canonical.CommandResultFailure},
		{"unsupported", &body.UpGeneralResponse{Result: body.UpResultUnsupported}, canonical.CommandResultUnsupported},
		{"undefined result", &body.UpGeneralResponse{Result: 99}, canonical.CommandResultUnspecified},
		{"purpose-built reply", &body.MediaResourceList{}, canonical.CommandResultSuccess},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := outcomeOf(reply{body: tc.body}); got != tc.want {
				t.Errorf("outcomeOf = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestDeviceReportedFailureIsNotAnError(t *testing.T) {
	r := newRig(t, rigOptions{})
	ch := sendAsync(t.Context(), r.d, queryDeviceInfo())
	waitFor(t, "the command to be sent", func() bool { return r.rec.count() == 1 })
	r.respondGeneral(0, msgQueryAttributes, body.UpResultFailure)

	c := awaitCall(t, ch)
	// The device answered. That the answer was "no" is a result, not a
	// dispatch failure, and the caller needs to tell those apart.
	if c.err != nil {
		t.Fatalf("Send: %v", c.err)
	}
	if c.res.Outcome != canonical.CommandResultFailure {
		t.Errorf("outcome = %s, want failure", c.res.Outcome)
	}
}

func TestConfigDefaults(t *testing.T) {
	d := New(Config{}, session.NewRegistry())
	if d.cfg.Timeout != DefaultTimeout || d.cfg.MaxAttempts != DefaultMaxAttempts {
		t.Errorf("timeout/attempts = %s/%d, want %s/%d",
			d.cfg.Timeout, d.cfg.MaxAttempts, DefaultTimeout, DefaultMaxAttempts)
	}
	if d.cfg.RetryBackoff != DefaultRetryBackoff {
		t.Errorf("backoff = %s, want %s", d.cfg.RetryBackoff, DefaultRetryBackoff)
	}
	if d.cfg.MaxPending != DefaultMaxPending || d.cfg.MaxConfirmations != DefaultMaxConfirmations {
		t.Errorf("bounds = %d/%d, want %d/%d",
			d.cfg.MaxPending, d.cfg.MaxConfirmations, DefaultMaxPending, DefaultMaxConfirmations)
	}
	if d.cfg.Clock == nil || d.cfg.Logger == nil {
		t.Error("clock and logger must default rather than be nil")
	}

	neg := New(Config{RetryBackoff: -1}, session.NewRegistry())
	if neg.cfg.RetryBackoff != 0 {
		t.Errorf("negative backoff = %s, want 0", neg.cfg.RetryBackoff)
	}
}

func TestFrameForRejectsAnIMEITooWideForThe2013Header(t *testing.T) {
	// The 2013 terminal identifier is twelve digits. A fifteen-digit IMEI does
	// not fit, which is exactly why the requirement documents mandate 2019.
	r := newRig(t, rigOptions{profile: func(p *profile.Profile) {
		p.Transport.HeaderDialect = profile.Dialect2013
		p.Transport.TerminalIDWidth = 6
	}})

	_, err := r.d.Send(t.Context(), queryDeviceInfo())
	if !errors.Is(err, ErrEncode) {
		t.Fatalf("error = %v, want ErrEncode", err)
	}
}

func TestFrameUsesClaimedTerminalIDWhenPresent(t *testing.T) {
	r := newRig(t, rigOptions{})
	r.sess.SetClaimedID("00000860000000000001")

	ch := sendAsync(t.Context(), r.d, queryDeviceInfo())
	waitFor(t, "the command to be sent", func() bool { return r.rec.count() == 1 })

	hdr := parseFrame(t, r.rec.at(0).Payload)
	if hdr.TerminalID != "00000860000000000001" {
		t.Errorf("terminal id = %q, want the claimed identifier echoed back", hdr.TerminalID)
	}

	r.respondGeneral(0, msgQueryAttributes, body.UpResultSuccess)
	awaitCall(t, ch)
}
