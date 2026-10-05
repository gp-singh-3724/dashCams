package bus

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/protocol"
)

// wireResultSuccess is the wire name of a successful command outcome.
const wireResultSuccess = "success"

func testSubscriberConfig() SubscriberConfig {
	return SubscriberConfig{TenantID: testTenant, Logger: quietLogger()}
}

func TestNewSubscriberValidation(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	t.Cleanup(func() { _ = b.Close() })

	if _, err := NewSubscriber(nil, testSubscriberConfig()); err == nil {
		t.Error("nil bus accepted")
	}
	if _, err := NewSubscriber(b, SubscriberConfig{}); !errors.Is(err, ErrNoTenant) {
		t.Errorf("missing tenant = %v, want ErrNoTenant", err)
	}
	if _, err := NewSubscriber(b, SubscriberConfig{TenantID: "a.b"}); !errors.Is(err, ErrInvalidSubject) {
		t.Errorf("bad tenant = %v, want ErrInvalidSubject", err)
	}
}

func TestSubscriberEventRoundTrip(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	ctx := context.Background()
	p, err := NewPublisher(ctx, b, testPublisherConfig())
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	s, err := NewSubscriber(b, testSubscriberConfig())
	if err != nil {
		t.Fatalf("NewSubscriber: %v", err)
	}

	got := make(chan canonical.Event, 4)
	if _, serr := s.SubscribeEvents(ctx, EventTopicLocation, ConsumerOptions{Durable: "persister"}, func(_ context.Context, ev canonical.Event) error {
		got <- ev
		return nil
	}); serr != nil {
		t.Fatalf("SubscribeEvents: %v", serr)
	}

	want := fullEvent()
	if perr := p.Publish(ctx, want); perr != nil {
		t.Fatalf("Publish: %v", perr)
	}

	select {
	case ev := <-got:
		if ev.DeviceID != want.DeviceID || ev.Position == nil || ev.Position.Latitude != want.Position.Latitude {
			t.Errorf("event = %+v", ev)
		}
	case <-time.After(recvTimeout):
		t.Fatal("no event delivered")
	}

	if stats := s.Stats(); stats.Decoded != 1 || stats.Received != 1 {
		t.Errorf("stats = %+v", stats)
	}
	_ = p.Close(context.Background())
	_ = b.Close()
}

func TestSubscriberDeviceEventsAndFindings(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	ctx := context.Background()
	p, err := NewPublisher(ctx, b, testPublisherConfig())
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	s, err := NewSubscriber(b, testSubscriberConfig())
	if err != nil {
		t.Fatalf("NewSubscriber: %v", err)
	}

	events := make(chan canonical.Event, 4)
	if _, serr := s.SubscribeDeviceEvents(ctx, canonical.DeviceID(testIMEI), ConsumerOptions{Durable: "console"}, func(_ context.Context, ev canonical.Event) error {
		events <- ev
		return nil
	}); serr != nil {
		t.Fatalf("SubscribeDeviceEvents: %v", serr)
	}
	findings := make(chan FindingEnvelope, 4)
	if _, serr := s.SubscribeFindings(ctx, ConsumerOptions{Durable: "auditor"}, func(_ context.Context, f FindingEnvelope) error {
		findings <- f
		return nil
	}); serr != nil {
		t.Fatalf("SubscribeFindings: %v", serr)
	}

	if perr := p.Publish(ctx, positionEvent()); perr != nil {
		t.Fatalf("Publish: %v", perr)
	}
	p.Record(ctx, testIMEI, "sess", protocol.Finding{Kind: protocol.FindingKindChecksumMismatch, Key: "frame"})

	select {
	case <-events:
	case <-time.After(recvTimeout):
		t.Fatal("no device event delivered")
	}
	select {
	case f := <-findings:
		if f.Kind != "checksum_mismatch" {
			t.Errorf("finding kind = %q", f.Kind)
		}
	case <-time.After(recvTimeout):
		t.Fatal("no finding delivered")
	}

	_ = p.Close(context.Background())
	_ = b.Close()
}

func TestSubscriberAcksAreTenantFiltered(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	ctx := context.Background()
	p, err := NewPublisher(ctx, b, testPublisherConfig())
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	s, err := NewSubscriber(b, testSubscriberConfig())
	if err != nil {
		t.Fatalf("NewSubscriber: %v", err)
	}

	got := make(chan CommandAck, 4)
	if _, serr := s.SubscribeAcks(ctx, ConsumerOptions{Durable: "dispatcher"}, func(_ context.Context, ack CommandAck) error {
		got <- ack
		return nil
	}); serr != nil {
		t.Fatalf("SubscribeAcks: %v", serr)
	}

	other := CommandAck{Version: WireVersion, CommandID: "other", TenantID: "elsewhere", DeviceID: testIMEI, Result: wireResultSuccess}
	if perr := p.PublishAck(ctx, other); perr != nil {
		t.Fatalf("PublishAck: %v", perr)
	}
	mine := CommandAck{Version: WireVersion, CommandID: "mine", TenantID: testTenant, DeviceID: testIMEI, Result: wireResultSuccess}
	if perr := p.PublishAck(ctx, mine); perr != nil {
		t.Fatalf("PublishAck: %v", perr)
	}

	select {
	case ack := <-got:
		if ack.CommandID != "mine" {
			t.Errorf("delivered %q, want the tenant's own ack", ack.CommandID)
		}
	case <-time.After(recvTimeout):
		t.Fatal("no ack delivered")
	}
	if p.Stats().Acks != 2 {
		t.Errorf("Acks = %d, want 2", p.Stats().Acks)
	}

	_ = p.Close(context.Background())
	_ = b.Close()
}

// TestCommandRoutedToOwningNodeOnly is the node-addressing property that makes
// the gateway horizontally scalable: the command reaches the node holding the
// device's socket and no other node sees it.
func TestCommandRoutedToOwningNodeOnly(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	ctx := context.Background()
	p, err := NewPublisher(ctx, b, testPublisherConfig())
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	s, err := NewSubscriber(b, testSubscriberConfig())
	if err != nil {
		t.Fatalf("NewSubscriber: %v", err)
	}

	owner := make(chan canonical.Command, 4)
	if _, serr := s.SubscribeCommands(ctx, "gw-1", func(_ context.Context, cmd canonical.Command) error {
		owner <- cmd
		return nil
	}); serr != nil {
		t.Fatalf("SubscribeCommands gw-1: %v", serr)
	}
	bystander := make(chan canonical.Command, 4)
	if _, serr := s.SubscribeCommands(ctx, "gw-2", func(_ context.Context, cmd canonical.Command) error {
		bystander <- cmd
		return nil
	}); serr != nil {
		t.Fatalf("SubscribeCommands gw-2: %v", serr)
	}

	cmd := fullCommand()
	if perr := p.PublishCommand(ctx, "gw-1", cmd); perr != nil {
		t.Fatalf("PublishCommand: %v", perr)
	}

	select {
	case got := <-owner:
		if got.ID != cmd.ID || got.DeviceID != cmd.DeviceID {
			t.Errorf("command = %+v", got)
		}
	case <-time.After(recvTimeout):
		t.Fatal("owning node received no command")
	}

	// Drain so that anything mis-routed would have been delivered by now.
	if derr := b.Drain(context.Background()); derr != nil {
		t.Fatalf("Drain: %v", derr)
	}
	select {
	case got := <-bystander:
		t.Fatalf("command leaked to another node: %+v", got)
	default:
	}
	if p.Stats().Commands != 1 {
		t.Errorf("Commands = %d, want 1", p.Stats().Commands)
	}
	_ = p.Close(context.Background())
}

// TestCommandMisaddressedEnvelopeRefused covers the defence in depth: even if a
// message reaches a node's subject, an envelope naming another node is refused.
func TestCommandMisaddressedEnvelopeRefused(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	t.Cleanup(func() { _ = b.Close() })
	ctx := context.Background()
	s, err := NewSubscriber(b, testSubscriberConfig())
	if err != nil {
		t.Fatalf("NewSubscriber: %v", err)
	}

	called := make(chan struct{}, 1)
	if _, serr := s.SubscribeCommands(ctx, "gw-1", func(context.Context, canonical.Command) error {
		called <- struct{}{}
		return nil
	}); serr != nil {
		t.Fatalf("SubscribeCommands: %v", serr)
	}

	// Addressed to gw-2 but published straight onto gw-1's subject.
	payload, err := EncodeCommand(NewCommandEnvelope("gw-2", fullCommand()))
	if err != nil {
		t.Fatalf("EncodeCommand: %v", err)
	}
	if perr := b.Publish(ctx, "cmd.node.gw-1", payload); perr != nil {
		t.Fatalf("Publish: %v", perr)
	}
	if derr := b.Drain(context.Background()); derr != nil {
		t.Fatalf("Drain: %v", derr)
	}

	select {
	case <-called:
		t.Fatal("handler ran for a command addressed to another node")
	default:
	}
	if got := s.Stats().Misrouted; got != 1 {
		t.Errorf("Misrouted = %d, want 1", got)
	}
}

// TestUndecodablePayloadIsAcknowledged proves a poison message is recorded and
// dropped rather than retried forever.
func TestUndecodablePayloadIsAcknowledged(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	t.Cleanup(func() { _ = b.Close() })
	ctx := context.Background()
	s, err := NewSubscriber(b, testSubscriberConfig())
	if err != nil {
		t.Fatalf("NewSubscriber: %v", err)
	}

	called := make(chan struct{}, 1)
	if _, serr := s.SubscribeEvents(ctx, EventTopicLocation, ConsumerOptions{Durable: "poison"}, func(context.Context, canonical.Event) error {
		called <- struct{}{}
		return nil
	}); serr != nil {
		t.Fatalf("SubscribeEvents: %v", serr)
	}
	if _, serr := s.SubscribeFindings(ctx, ConsumerOptions{Durable: "poison-find"}, func(context.Context, FindingEnvelope) error {
		called <- struct{}{}
		return nil
	}); serr != nil {
		t.Fatalf("SubscribeFindings: %v", serr)
	}
	if _, serr := s.SubscribeAcks(ctx, ConsumerOptions{Durable: "poison-ack"}, func(context.Context, CommandAck) error {
		called <- struct{}{}
		return nil
	}); serr != nil {
		t.Fatalf("SubscribeAcks: %v", serr)
	}
	if _, serr := s.SubscribeCommands(ctx, "gw-1", func(context.Context, canonical.Command) error {
		called <- struct{}{}
		return nil
	}); serr != nil {
		t.Fatalf("SubscribeCommands: %v", serr)
	}

	for _, subject := range []string{
		"evt.acme.860123456789012.location",
		"find.acme.860123456789012",
		"cmd.ack.860123456789012",
		"cmd.node.gw-1",
	} {
		if perr := b.Publish(ctx, subject, []byte("not json")); perr != nil {
			t.Fatalf("Publish(%s): %v", subject, perr)
		}
	}
	// A decodable envelope whose canonical form is invalid takes the same path.
	if perr := b.Publish(ctx, "evt.acme.860123456789012.location", []byte(`{"v":1,"kind":"position","device_id":"nope"}`)); perr != nil {
		t.Fatalf("Publish: %v", perr)
	}

	if derr := b.Drain(context.Background()); derr != nil {
		t.Fatalf("Drain: %v", derr)
	}
	select {
	case <-called:
		t.Fatal("handler ran for an undecodable payload")
	default:
	}
	if got := s.Stats().DecodeErrors; got != 5 {
		t.Errorf("DecodeErrors = %d, want 5", got)
	}
	// Acknowledged, not negatively acknowledged: the bus saw no handler errors.
	if got := b.Stats().HandlerErrors; got != 0 {
		t.Errorf("HandlerErrors = %d, want 0", got)
	}
}

func TestSubscriberArgumentValidation(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	t.Cleanup(func() { _ = b.Close() })
	ctx := context.Background()
	s, err := NewSubscriber(b, testSubscriberConfig())
	if err != nil {
		t.Fatalf("NewSubscriber: %v", err)
	}

	if _, err := s.SubscribeEvents(ctx, EventTopicLocation, ConsumerOptions{Durable: "d"}, nil); err == nil {
		t.Error("nil event handler accepted")
	}
	if _, err := s.SubscribeDeviceEvents(ctx, canonical.DeviceID(testIMEI), ConsumerOptions{Durable: "d"}, nil); err == nil {
		t.Error("nil device event handler accepted")
	}
	if _, err := s.SubscribeFindings(ctx, ConsumerOptions{Durable: "d"}, nil); err == nil {
		t.Error("nil finding handler accepted")
	}
	if _, err := s.SubscribeAcks(ctx, ConsumerOptions{Durable: "d"}, nil); err == nil {
		t.Error("nil ack handler accepted")
	}
	if _, err := s.SubscribeCommands(ctx, testNode, nil); err == nil {
		t.Error("nil command handler accepted")
	}
	if _, err := s.SubscribeCommands(ctx, "gw.1", func(context.Context, canonical.Command) error { return nil }); !errors.Is(err, ErrInvalidSubject) {
		t.Errorf("bad node id = %v, want ErrInvalidSubject", err)
	}
	if _, err := s.SubscribeEvents(ctx, "bad.topic", ConsumerOptions{Durable: "d"}, func(context.Context, canonical.Event) error { return nil }); !errors.Is(err, ErrInvalidSubject) {
		t.Errorf("bad topic = %v, want ErrInvalidSubject", err)
	}
	if _, err := s.SubscribeDeviceEvents(ctx, "nope", ConsumerOptions{Durable: "d"}, func(context.Context, canonical.Event) error { return nil }); !errors.Is(err, ErrInvalidSubject) {
		t.Errorf("bad device = %v, want ErrInvalidSubject", err)
	}

	noDurable := ConsumerOptions{}
	if _, err := s.SubscribeEvents(ctx, EventTopicLocation, noDurable, func(context.Context, canonical.Event) error { return nil }); err == nil {
		t.Error("durable subscription without a name accepted")
	}
	if _, err := s.SubscribeEvents(ctx, EventTopicLocation, ConsumerOptions{Durable: "bad.name"}, func(context.Context, canonical.Event) error { return nil }); !errors.Is(err, ErrInvalidSubject) {
		t.Error("durable name with a dot accepted")
	}
}

func TestPublishCommandValidation(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	ctx := context.Background()
	p, err := NewPublisher(ctx, b, testPublisherConfig())
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}

	if perr := p.PublishCommand(ctx, "gw.1", fullCommand()); !errors.Is(perr, ErrInvalidSubject) {
		t.Errorf("bad node id = %v, want ErrInvalidSubject", perr)
	}
	bad := fullCommand()
	bad.DeviceID = "nope"
	if perr := p.PublishCommand(ctx, testNode, bad); !errors.Is(perr, ErrInvalidSubject) {
		t.Errorf("bad device = %v, want ErrInvalidSubject", perr)
	}
	badAck := CommandAck{DeviceID: "nope"}
	if perr := p.PublishAck(ctx, badAck); !errors.Is(perr, ErrInvalidSubject) {
		t.Errorf("bad ack device = %v, want ErrInvalidSubject", perr)
	}

	// A broker that refuses is reported, never swallowed.
	fp, err := NewPublisher(ctx, &failingBus{}, testPublisherConfig())
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	if perr := fp.PublishCommand(ctx, testNode, fullCommand()); perr == nil {
		t.Error("failed command publish reported success")
	}
	ack := CommandAck{Version: WireVersion, DeviceID: testIMEI, TenantID: testTenant, Result: wireResultSuccess}
	if perr := fp.PublishAck(ctx, ack); perr == nil {
		t.Error("failed ack publish reported success")
	}
	if got := fp.Stats().Failed; got != 2 {
		t.Errorf("Failed = %d, want 2", got)
	}

	if cerr := p.Close(context.Background()); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}
	if perr := p.PublishCommand(ctx, testNode, fullCommand()); !errors.Is(perr, ErrPublisherClosed) {
		t.Errorf("command after close = %v, want ErrPublisherClosed", perr)
	}
	ackAfter := CommandAck{Version: WireVersion, DeviceID: testIMEI, TenantID: testTenant, Result: wireResultSuccess}
	if perr := p.PublishAck(ctx, ackAfter); !errors.Is(perr, ErrPublisherClosed) {
		t.Errorf("ack after close = %v, want ErrPublisherClosed", perr)
	}
	_ = fp.Close(context.Background())
	_ = b.Close()
}
