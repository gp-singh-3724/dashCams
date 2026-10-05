package bus

import (
	"context"
	"errors"
	"testing"
	"time"
)

// deadBroker is an address nothing listens on. Connecting to it is how these
// tests exercise the outage path without a server.
const deadBroker = "nats://127.0.0.1:1"

func deadBrokerConfig() NATSConfig {
	return NATSConfig{
		URL:            deadBroker,
		Name:           testNode,
		ConnectTimeout: 100 * time.Millisecond,
		ReconnectWait:  50 * time.Millisecond,
		Logger:         quietLogger(),
		// Empty rather than nil: stream management is skipped, so the test does
		// not wait on three failing round trips.
		Streams: []StreamSpec{},
	}
}

func TestIsCoreSubject(t *testing.T) {
	t.Parallel()

	if !isCoreSubject("cmd.node.gw-1") {
		t.Error("node commands must use core NATS")
	}
	for _, subject := range []string{
		"evt.acme.860123456789012.location",
		"find.acme.860123456789012",
		"cmd.ack.860123456789012",
	} {
		if isCoreSubject(subject) {
			t.Errorf("%s must be persisted in JetStream", subject)
		}
	}
}

func TestDefaultStreamsCoverEverySubjectRoot(t *testing.T) {
	t.Parallel()

	got := map[string][]string{}
	for _, s := range DefaultStreams() {
		got[s.Name] = s.Subjects
	}
	for name, want := range map[string]string{
		StreamEvents:      SubjectAllEvents,
		StreamFindings:    SubjectAllFindings,
		StreamCommandAcks: SubjectAllCommandAcks,
	} {
		subjects, ok := got[name]
		if !ok {
			t.Errorf("missing stream %s", name)
			continue
		}
		if len(subjects) != 1 || subjects[0] != want {
			t.Errorf("stream %s subjects = %v, want [%s]", name, subjects, want)
		}
	}
	// Commands are deliberately absent: they must expire, not be replayed.
	if _, ok := got["COMMANDS"]; ok {
		t.Error("node commands must not be persisted in a stream")
	}
}

func TestConnectValidation(t *testing.T) {
	t.Parallel()

	if _, err := Connect(context.Background(), NATSConfig{}); !errors.Is(err, ErrNotConnected) {
		t.Errorf("empty url = %v, want ErrNotConnected", err)
	}
	if _, err := NewNATSBus(nil, NATSConfig{}); !errors.Is(err, ErrNotConnected) {
		t.Errorf("nil connection = %v, want ErrNotConnected", err)
	}
}

// TestNATSBusStartsWithoutABroker is the degradation requirement: the gateway
// must come up, accept device connections and keep running when the bus is
// down. Every publish fails, nothing blocks, and nothing panics.
func TestNATSBusStartsWithoutABroker(t *testing.T) {
	t.Parallel()

	b, err := Connect(context.Background(), deadBrokerConfig())
	if err != nil {
		t.Fatalf("Connect must degrade rather than fail: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })

	if b.Conn() == nil {
		t.Fatal("Conn() = nil")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	if perr := b.Publish(ctx, "evt.acme.860123456789012.location", []byte("{}")); perr == nil {
		t.Error("stream publish to a dead broker reported success")
	}
	if perr := b.Publish(ctx, "cmd.node.gw-1", []byte("{}")); perr == nil {
		t.Error("command publish to a dead broker reported success")
	}

	// Stream setup cannot succeed, and says so rather than pretending.
	sctx, scancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer scancel()
	if serr := b.EnsureStreams(sctx, DefaultStreams()); serr == nil {
		t.Error("EnsureStreams against a dead broker reported success")
	}

	// A durable consumer cannot be created without a stream to attach to.
	if _, serr := b.Subscribe(ctx, "evt.acme.*.location", durableOpts("persister"), func(context.Context, Message) error {
		return nil
	}); serr == nil {
		t.Error("durable subscribe against a dead broker reported success")
	}
}

// TestNATSBusCoreSubscriptionSurvivesDisconnection proves the command path is
// registered locally and reattaches on reconnect, rather than failing outright
// while the broker is away.
func TestNATSBusCoreSubscriptionSurvivesDisconnection(t *testing.T) {
	t.Parallel()

	b, err := Connect(context.Background(), deadBrokerConfig())
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })

	ctx := context.Background()
	sub, err := b.Subscribe(ctx, "cmd.node.gw-1", SubscribeOptions{Delivery: DeliveryEphemeral},
		func(context.Context, Message) error { return nil })
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	if sub.Subject() != "cmd.node.gw-1" {
		t.Errorf("Subject() = %q", sub.Subject())
	}

	qsub, err := b.Subscribe(ctx, "cmd.node.gw-2", SubscribeOptions{
		Delivery: DeliveryEphemeral, Queue: "nodes", MaxInFlight: 16,
	}, func(context.Context, Message) error { return nil })
	if err != nil {
		t.Fatalf("queue Subscribe: %v", err)
	}

	if uerr := sub.Unsubscribe(); uerr != nil {
		t.Errorf("Unsubscribe: %v", uerr)
	}
	// Idempotent.
	if uerr := sub.Unsubscribe(); uerr != nil {
		t.Errorf("second Unsubscribe: %v", uerr)
	}
	if uerr := qsub.Unsubscribe(); uerr != nil {
		t.Errorf("queue Unsubscribe: %v", uerr)
	}
}

func TestNATSBusSubscribeValidation(t *testing.T) {
	t.Parallel()

	b, err := Connect(context.Background(), deadBrokerConfig())
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	ctx := context.Background()

	if _, serr := b.Subscribe(ctx, "evt.>", durableOpts("d"), nil); serr == nil {
		t.Error("nil handler accepted")
	}
	if _, serr := b.Subscribe(ctx, "", durableOpts("d"), func(context.Context, Message) error { return nil }); !errors.Is(serr, ErrInvalidSubject) {
		t.Errorf("empty subject = %v, want ErrInvalidSubject", serr)
	}
	if _, serr := b.Subscribe(ctx, "evt.>", SubscribeOptions{Delivery: DeliveryDurable}, func(context.Context, Message) error { return nil }); serr == nil {
		t.Error("durable subscription without a name accepted")
	}
	if _, serr := b.Subscribe(ctx, "evt.>", SubscribeOptions{Delivery: Delivery(200)}, func(context.Context, Message) error { return nil }); serr == nil {
		t.Error("unknown delivery mode accepted")
	}

	if cerr := b.Close(); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}
	if perr := b.Publish(ctx, "evt.acme.860123456789012.location", nil); !errors.Is(perr, ErrBusClosed) {
		t.Errorf("publish after close = %v, want ErrBusClosed", perr)
	}
	if _, serr := b.Subscribe(ctx, "evt.>", durableOpts("d"), func(context.Context, Message) error { return nil }); !errors.Is(serr, ErrBusClosed) {
		t.Errorf("subscribe after close = %v, want ErrBusClosed", serr)
	}
}

func TestNATSBusDrain(t *testing.T) {
	t.Parallel()

	b, err := Connect(context.Background(), deadBrokerConfig())
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	ctx := context.Background()
	if _, serr := b.Subscribe(ctx, "cmd.node.gw-1", SubscribeOptions{Delivery: DeliveryEphemeral},
		func(context.Context, Message) error { return nil }); serr != nil {
		t.Fatalf("Subscribe: %v", serr)
	}

	dctx, cancel := context.WithTimeout(context.Background(), recvTimeout)
	defer cancel()
	// Draining a connection that never reached a broker may report an error;
	// what matters is that it returns and leaves the bus closed either way.
	if derr := b.Drain(dctx); derr != nil {
		t.Logf("drain without a broker: %v", derr)
	}
	if derr := b.Drain(context.Background()); derr != nil {
		t.Errorf("second Drain = %v, want nil", derr)
	}
	if cerr := b.Close(); cerr != nil {
		t.Errorf("Close: %v", cerr)
	}
}

// TestPublisherDegradesOverADeadBroker ties the two halves together: with no
// broker at all, device-facing publishes still return immediately and the loss
// is counted rather than hidden.
func TestPublisherDegradesOverADeadBroker(t *testing.T) {
	t.Parallel()

	b, err := Connect(context.Background(), deadBrokerConfig())
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })

	cfg := testPublisherConfig()
	cfg.QueueSize = 8
	cfg.Workers = 1
	cfg.PublishTimeout = 50 * time.Millisecond
	p, err := NewPublisher(context.Background(), b, cfg)
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			if perr := p.Publish(context.Background(), positionEvent()); perr != nil {
				t.Errorf("Publish: %v", perr)
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(recvTimeout):
		t.Fatal("device-facing publish blocked while the broker was down")
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if cerr := p.Close(closeCtx); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}

	stats := p.Stats()
	if stats.Delivered != 0 {
		t.Errorf("Delivered = %d, want 0 with no broker", stats.Delivered)
	}
	if stats.Failed == 0 && stats.Dropped == 0 {
		t.Error("loss during an outage was neither failed nor dropped")
	}
	if stats.Enqueued+stats.Dropped != 100 {
		t.Errorf("enqueued %d + dropped %d != 100", stats.Enqueued, stats.Dropped)
	}
}
