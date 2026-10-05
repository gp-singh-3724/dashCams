//go:build integration

// Integration tests for this package. They run only against a real NATS server
// with JetStream enabled.
//
// They are behind a build tag and an environment check because no broker runs
// on a development machine and none is assumed in CI by default. A test that
// fails when there is no server is a test that gets disabled; a test that skips
// cleanly is one that still runs the day a server appears.
//
//	nats-server -js
//	PLATFORM_NATS_URL=nats://127.0.0.1:4222 go test -tags integration ./internal/bus/
package bus

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/protocol"
)

// natsURLEnv names the environment variable holding the broker URL.
const natsURLEnv = "PLATFORM_NATS_URL"

// integrationBus connects to the configured broker, or skips.
//
// Each run gets its own stream and consumer names so that repeated runs — and
// concurrent ones on a shared broker — do not inherit each other's backlog.
func integrationBus(t *testing.T) (bus *NATSBus, suffix string) {
	t.Helper()

	url := os.Getenv(natsURLEnv)
	if url == "" {
		t.Skipf("set %s to a JetStream-enabled NATS server to run integration tests", natsURLEnv)
	}

	suffix = strconv.FormatInt(time.Now().UnixNano(), 10)
	cfg := NATSConfig{
		URL:            url,
		Name:           "bus-integration-" + suffix,
		ConnectTimeout: 5 * time.Second,
		Streams:        []StreamSpec{},
		Logger:         quietLogger(),
	}
	b, err := Connect(context.Background(), cfg)
	if err != nil {
		t.Fatalf("connect to %s: %v", url, err)
	}
	if b.Conn().Status().String() != "CONNECTED" {
		_ = b.Close()
		t.Fatalf("not connected to %s: %s", url, b.Conn().Status())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// JetStream refuses two streams over the same subjects, and these tests
	// claim the platform-wide subjects under run-scoped names. So a broker that
	// already carries the platform's own streams — because a gateway or media
	// node has been pointed at it — cannot host this suite. Say that plainly
	// here; the raw JetStream error is "subjects overlap with an existing
	// stream", which sends the reader looking for a bug in the test.
	if js, jerr := jetstream.New(b.Conn()); jerr == nil {
		if name, nerr := js.StreamNameBySubject(ctx, SubjectAllEvents); nerr == nil && name != "" {
			_ = b.Close()
			t.Fatalf("broker at %s already has stream %q over %s; these tests need a broker of their own "+
				"(run a throwaway: nats-server -js -sd $(mktemp -d))", url, name, SubjectAllEvents)
		}
	}

	streams := []StreamSpec{
		{Name: StreamEvents + "_" + suffix, Subjects: []string{SubjectAllEvents}},
		{Name: StreamFindings + "_" + suffix, Subjects: []string{SubjectAllFindings}},
		{Name: StreamCommandAcks + "_" + suffix, Subjects: []string{SubjectAllCommandAcks}},
	}
	if err := b.EnsureStreams(ctx, streams); err != nil {
		_ = b.Close()
		t.Fatalf("ensure streams: %v", err)
	}

	// The streams must be deleted, not merely abandoned. JetStream refuses to
	// create a stream whose subjects overlap an existing one, and every test
	// here claims the same platform-wide subjects under a different name — so a
	// single leaked stream makes every later test, and every later run against
	// the same broker, fail with "subjects overlap".
	//
	// Deletion goes through its own connection on purpose. A test that drains
	// the bus has already closed the one above, and deleting through it would
	// fail; tolerating that failure is what leaks the stream and poisons the
	// next run.
	t.Cleanup(func() {
		delCtx, delCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer delCancel()

		nc, cerr := nats.Connect(url, nats.Timeout(5*time.Second))
		if cerr != nil {
			t.Errorf("reconnect to delete streams: %v", cerr)
			_ = b.Close()
			return
		}
		defer nc.Close()

		js, jerr := jetstream.New(nc)
		if jerr != nil {
			t.Errorf("jetstream for cleanup: %v", jerr)
			_ = b.Close()
			return
		}
		for _, spec := range streams {
			if derr := js.DeleteStream(delCtx, spec.Name); derr != nil &&
				!errors.Is(derr, jetstream.ErrStreamNotFound) {
				t.Errorf("delete stream %s: %v", spec.Name, derr)
			}
		}
		_ = b.Close()
	})
	return b, suffix
}

// unsubscribe releases a subscription and fails the test if it errors.
func unsubscribe(t *testing.T, sub Subscription) {
	t.Helper()
	if err := sub.Unsubscribe(); err != nil {
		t.Errorf("unsubscribe %s: %v", sub.Subject(), err)
	}
}

func TestIntegrationEventFanOut(t *testing.T) {
	b, suffix := integrationBus(t)
	ctx := context.Background()

	p, err := NewPublisher(ctx, b, testPublisherConfig())
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}

	got := make(chan canonical.Event, 8)
	sub, err := b.Subscribe(ctx, "evt.acme.*.location", SubscribeOptions{
		Delivery: DeliveryDurable,
		Durable:  "persister_" + suffix,
		Stream:   StreamEvents + "_" + suffix,
	}, func(_ context.Context, msg Message) error {
		env, derr := DecodeEvent(msg.Payload)
		if derr != nil {
			return derr
		}
		ev, cerr := env.Canonical()
		if cerr != nil {
			return cerr
		}
		got <- ev
		return nil
	})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer unsubscribe(t, sub)

	want := fullEvent()
	if perr := p.Publish(ctx, want); perr != nil {
		t.Fatalf("Publish: %v", perr)
	}

	select {
	case ev := <-got:
		if ev.DeviceID != want.DeviceID {
			t.Errorf("device = %q, want %q", ev.DeviceID, want.DeviceID)
		}
		if ev.Position == nil || ev.Position.Latitude != want.Position.Latitude {
			t.Errorf("position = %+v", ev.Position)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no event delivered by the broker")
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if cerr := p.Close(closeCtx); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}
}

// TestIntegrationDurableConsumerReplaysBacklog is the property the in-memory
// bus cannot provide, and therefore the one that must be proved against a real
// server: a consumer that was not running still receives what it missed.
func TestIntegrationDurableConsumerReplaysBacklog(t *testing.T) {
	b, suffix := integrationBus(t)
	ctx := context.Background()

	subject, err := EventSubject(testTenant, testIMEI, EventTopicHealth)
	if err != nil {
		t.Fatalf("EventSubject: %v", err)
	}
	payload, err := EncodeEvent(positionEvent())
	if err != nil {
		t.Fatalf("EncodeEvent: %v", err)
	}
	// Published before any consumer exists.
	for range 3 {
		if perr := b.Publish(ctx, subject, payload); perr != nil {
			t.Fatalf("Publish: %v", perr)
		}
	}

	got := make(chan struct{}, 8)
	sub, err := b.Subscribe(ctx, subject, SubscribeOptions{
		Delivery: DeliveryDurable,
		Durable:  "late_" + suffix,
		Stream:   StreamEvents + "_" + suffix,
	}, func(context.Context, Message) error {
		got <- struct{}{}
		return nil
	})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer unsubscribe(t, sub)

	for i := range 3 {
		select {
		case <-got:
		case <-time.After(10 * time.Second):
			t.Fatalf("replayed only %d of 3 messages", i)
		}
	}
}

func TestIntegrationCommandRoutedToOwningNode(t *testing.T) {
	b, _ := integrationBus(t)
	ctx := context.Background()

	p, err := NewPublisher(ctx, b, testPublisherConfig())
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	defer func() { _ = p.Close(context.Background()) }()
	s, err := NewSubscriber(b, testSubscriberConfig())
	if err != nil {
		t.Fatalf("NewSubscriber: %v", err)
	}

	owner := make(chan canonical.Command, 4)
	ownerSub, err := s.SubscribeCommands(ctx, "gw-1", func(_ context.Context, cmd canonical.Command) error {
		owner <- cmd
		return nil
	})
	if err != nil {
		t.Fatalf("SubscribeCommands gw-1: %v", err)
	}
	defer unsubscribe(t, ownerSub)

	bystander := make(chan canonical.Command, 4)
	otherSub, err := s.SubscribeCommands(ctx, "gw-2", func(_ context.Context, cmd canonical.Command) error {
		bystander <- cmd
		return nil
	})
	if err != nil {
		t.Fatalf("SubscribeCommands gw-2: %v", err)
	}
	defer unsubscribe(t, otherSub)

	cmd := fullCommand()
	if perr := p.PublishCommand(ctx, "gw-1", cmd); perr != nil {
		t.Fatalf("PublishCommand: %v", perr)
	}

	select {
	case got := <-owner:
		if got.ID != cmd.ID {
			t.Errorf("command id = %q, want %q", got.ID, cmd.ID)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("owning node received no command")
	}
	select {
	case got := <-bystander:
		t.Fatalf("command leaked to another node: %+v", got)
	case <-time.After(500 * time.Millisecond):
	}
}

func TestIntegrationFindingsAndAcks(t *testing.T) {
	b, suffix := integrationBus(t)
	ctx := context.Background()

	p, err := NewPublisher(ctx, b, testPublisherConfig())
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	defer func() { _ = p.Close(context.Background()) }()

	findings := make(chan FindingEnvelope, 4)
	fsub, err := b.Subscribe(ctx, "find.acme.*", SubscribeOptions{
		Delivery: DeliveryDurable,
		Durable:  "auditor_" + suffix,
		Stream:   StreamFindings + "_" + suffix,
	}, func(_ context.Context, msg Message) error {
		env, derr := DecodeFinding(msg.Payload)
		if derr != nil {
			return derr
		}
		findings <- env
		return nil
	})
	if err != nil {
		t.Fatalf("Subscribe findings: %v", err)
	}
	defer unsubscribe(t, fsub)

	acks := make(chan CommandAck, 4)
	asub, err := b.Subscribe(ctx, SubjectAllCommandAcks, SubscribeOptions{
		Delivery: DeliveryDurable,
		Durable:  "dispatcher_" + suffix,
		Stream:   StreamCommandAcks + "_" + suffix,
	}, func(_ context.Context, msg Message) error {
		ack, derr := DecodeAck(msg.Payload)
		if derr != nil {
			return derr
		}
		acks <- ack
		return nil
	})
	if err != nil {
		t.Fatalf("Subscribe acks: %v", err)
	}
	defer unsubscribe(t, asub)

	p.Record(ctx, testIMEI, "sess-1", protocol.Finding{
		Kind: protocol.FindingKindUnknownTLV, Key: "tlv:0xE7", Detail: "2 bytes", Offset: -1,
	})
	ack := NewCommandAck(testNode, "cmd-1", fullCommand(), canonical.CommandResultSuccess, "", time.Now().UTC())
	if perr := p.PublishAck(ctx, ack); perr != nil {
		t.Fatalf("PublishAck: %v", perr)
	}

	select {
	case f := <-findings:
		if f.Kind != wireFindingUnknownTLV {
			t.Errorf("finding kind = %q", f.Kind)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no finding delivered")
	}
	select {
	case got := <-acks:
		if got.CommandID != "cmd-1" {
			t.Errorf("ack command id = %q", got.CommandID)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no ack delivered")
	}
}

func TestIntegrationDrainDeliversInFlight(t *testing.T) {
	b, suffix := integrationBus(t)
	ctx := context.Background()

	subject, err := EventSubject(testTenant, testIMEI2, EventTopicAlarm)
	if err != nil {
		t.Fatalf("EventSubject: %v", err)
	}
	payload, err := EncodeEvent(positionEvent())
	if err != nil {
		t.Fatalf("EncodeEvent: %v", err)
	}

	seen := make(chan struct{}, 16)
	if _, serr := b.Subscribe(ctx, subject, SubscribeOptions{
		Delivery: DeliveryDurable,
		Durable:  "drainer_" + suffix,
		Stream:   StreamEvents + "_" + suffix,
	}, func(context.Context, Message) error {
		seen <- struct{}{}
		return nil
	}); serr != nil {
		t.Fatalf("Subscribe: %v", serr)
	}

	const n = 5
	for range n {
		if perr := b.Publish(ctx, subject, payload); perr != nil {
			t.Fatalf("Publish: %v", perr)
		}
	}

	dctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if derr := b.Drain(dctx); derr != nil && !errors.Is(derr, ErrDrainTimeout) {
		t.Fatalf("Drain: %v", derr)
	}
	if len(seen) == 0 {
		t.Error("drain delivered nothing")
	}
}
