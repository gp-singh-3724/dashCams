package bus

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/protocol"
	"github.com/dashcams/platform/jt-runtime/clock"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func testPublisherConfig() PublisherConfig {
	return PublisherConfig{
		NodeID:   testNode,
		TenantID: testTenant,
		Clock:    clock.NewFake(testTime()),
		Logger:   quietLogger(),
	}
}

// blockingBus holds every publish until released. It stands in for a broker
// that has stopped answering.
type blockingBus struct {
	release   chan struct{}
	published atomic.Int64
}

func newBlockingBus() *blockingBus { return &blockingBus{release: make(chan struct{})} }

func (b *blockingBus) Publish(ctx context.Context, _ string, _ []byte) error {
	select {
	case <-b.release:
		b.published.Add(1)
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *blockingBus) Subscribe(context.Context, string, SubscribeOptions, Handler) (Subscription, error) {
	return nil, errors.New("not supported")
}
func (b *blockingBus) Drain(context.Context) error { return nil }
func (b *blockingBus) Close() error                { return nil }

// failingBus rejects everything, standing in for a broker that is up but
// refusing writes.
type failingBus struct{ calls atomic.Int64 }

func (b *failingBus) Publish(context.Context, string, []byte) error {
	b.calls.Add(1)
	return errors.New("broker refused")
}

func (b *failingBus) Subscribe(context.Context, string, SubscribeOptions, Handler) (Subscription, error) {
	return nil, errors.New("not supported")
}
func (b *failingBus) Drain(context.Context) error { return nil }
func (b *failingBus) Close() error                { return nil }

func positionEvent() canonical.Event {
	now := testTime()
	return canonical.Event{
		TenantID:   testTenant,
		DeviceID:   canonical.DeviceID(testIMEI),
		Kind:       canonical.EventKindPosition,
		OccurredAt: now,
		ReceivedAt: now,
		Position:   &canonical.Position{Latitude: 1, Longitude: 2, Fixed: true},
	}
}

func TestNewPublisherValidation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	b := NewMemoryBus(MemoryConfig{})
	t.Cleanup(func() { _ = b.Close() })

	if _, err := NewPublisher(ctx, nil, testPublisherConfig()); err == nil {
		t.Error("nil bus accepted")
	}

	cfg := testPublisherConfig()
	cfg.TenantID = ""
	if _, err := NewPublisher(ctx, b, cfg); !errors.Is(err, ErrNoTenant) {
		t.Errorf("missing tenant = %v, want ErrNoTenant", err)
	}

	cfg = testPublisherConfig()
	cfg.TenantID = "bad.tenant"
	if _, err := NewPublisher(ctx, b, cfg); !errors.Is(err, ErrInvalidSubject) {
		t.Errorf("bad tenant = %v, want ErrInvalidSubject", err)
	}

	cfg = testPublisherConfig()
	cfg.NodeID = "gw.1"
	if _, err := NewPublisher(ctx, b, cfg); !errors.Is(err, ErrInvalidSubject) {
		t.Errorf("bad node id = %v, want ErrInvalidSubject", err)
	}
}

func TestPublisherRoutesEventsPerTopic(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	ctx := context.Background()
	p, err := NewPublisher(ctx, b, testPublisherConfig())
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}

	cases := []struct {
		kind    canonical.EventKind
		subject string
	}{
		{canonical.EventKindPosition, "evt.acme.860123456789012.location"},
		{canonical.EventKindAlarm, "evt.acme.860123456789012.alarm"},
		{canonical.EventKindTamper, "evt.acme.860123456789012.alarm"},
		{canonical.EventKindHealth, "evt.acme.860123456789012.health"},
		{canonical.EventKindStatus, "evt.acme.860123456789012.health"},
		{canonical.EventKindMedia, "evt.acme.860123456789012.health"},
		{canonical.EventKindLifecycle, "evt.acme.860123456789012.lifecycle"},
	}

	seen := newCollector(64)
	if _, serr := b.Subscribe(ctx, "evt.>", durableOpts("all"), seen.handle); serr != nil {
		t.Fatalf("Subscribe: %v", serr)
	}

	for _, tc := range cases {
		ev := positionEvent()
		ev.Kind = tc.kind
		if perr := p.Publish(ctx, ev); perr != nil {
			t.Fatalf("Publish(%s): %v", tc.kind, perr)
		}
		got := seen.await(t)
		if got.Subject != tc.subject {
			t.Errorf("%s routed to %q, want %q", tc.kind, got.Subject, tc.subject)
		}
		env, derr := DecodeEvent(got.Payload)
		if derr != nil {
			t.Fatalf("DecodeEvent: %v", derr)
		}
		if env.Kind != tc.kind {
			t.Errorf("payload kind = %s, want %s", env.Kind, tc.kind)
		}
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), recvTimeout)
	defer cancel()
	if cerr := p.Close(closeCtx); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}
	if derr := b.Drain(context.Background()); derr != nil {
		t.Fatalf("Drain: %v", derr)
	}
}

func TestPublisherRejectsUnroutableEvent(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	t.Cleanup(func() { _ = b.Close() })
	ctx := context.Background()
	p, err := NewPublisher(ctx, b, testPublisherConfig())
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	if perr := p.Publish(ctx, canonical.Event{}); !errors.Is(perr, ErrUnroutableEvent) {
		t.Errorf("unspecified kind = %v, want ErrUnroutableEvent", perr)
	}

	ev := positionEvent()
	ev.DeviceID = "not-an-imei"
	if perr := p.Publish(ctx, ev); !errors.Is(perr, ErrInvalidSubject) {
		t.Errorf("bad device = %v, want ErrInvalidSubject", perr)
	}

	if got := p.Stats().Rejected; got != 2 {
		t.Errorf("Rejected = %d, want 2", got)
	}
}

func TestPublisherUsesConfiguredTenantWhenEventHasNone(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	ctx := context.Background()
	p, err := NewPublisher(ctx, b, testPublisherConfig())
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	c := newCollector(4)
	if _, serr := b.Subscribe(ctx, "evt.>", durableOpts("t"), c.handle); serr != nil {
		t.Fatalf("Subscribe: %v", serr)
	}

	ev := positionEvent()
	ev.TenantID = ""
	if perr := p.Publish(ctx, ev); perr != nil {
		t.Fatalf("Publish: %v", perr)
	}
	if got := c.await(t); got.Subject != "evt.acme.860123456789012.location" {
		t.Errorf("subject = %q", got.Subject)
	}
	_ = p.Close(context.Background())
	_ = b.Close()
}

// TestPublisherNeverBlocksWhenQueueIsFull is the requirement the whole design
// exists for: the caller is a device's socket goroutine, and it must return
// even when the broker has stopped answering entirely.
func TestPublisherNeverBlocksWhenQueueIsFull(t *testing.T) {
	t.Parallel()

	bb := newBlockingBus()
	cfg := testPublisherConfig()
	cfg.QueueSize = 4
	cfg.Workers = 1
	p, err := NewPublisher(context.Background(), bb, cfg)
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}

	const n = 500
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range n {
			if perr := p.Publish(context.Background(), positionEvent()); perr != nil {
				t.Errorf("Publish: %v", perr)
				return
			}
		}
	}()

	select {
	case <-done:
	case <-time.After(recvTimeout):
		close(bb.release)
		t.Fatal("publisher blocked with a full queue and a stalled broker")
	}

	stats := p.Stats()
	if stats.Dropped == 0 {
		t.Error("expected drops, got none")
	}
	if stats.Enqueued+stats.Dropped != n {
		t.Errorf("enqueued %d + dropped %d != %d published", stats.Enqueued, stats.Dropped, n)
	}
	// The queue plus the one in-flight worker bound what was accepted.
	if stats.Enqueued > int64(cfg.QueueSize)+1 {
		t.Errorf("accepted %d messages, want at most %d", stats.Enqueued, cfg.QueueSize+1)
	}

	close(bb.release)
	closeCtx, cancel := context.WithTimeout(context.Background(), recvTimeout)
	defer cancel()
	if cerr := p.Close(closeCtx); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}
}

// TestPublisherDropLoggingIsRateLimited proves the drop path does not turn a
// broker outage into a logging bill.
func TestPublisherDropLoggingIsRateLimited(t *testing.T) {
	t.Parallel()

	bb := newBlockingBus()
	fake := clock.NewFake(testTime())
	counter := &countingHandler{}
	cfg := testPublisherConfig()
	cfg.QueueSize = 1
	cfg.Workers = 1
	cfg.Clock = fake
	cfg.Logger = slog.New(counter)
	cfg.DropLogInterval = time.Minute

	p, err := NewPublisher(context.Background(), bb, cfg)
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	for range 50 {
		if perr := p.Publish(context.Background(), positionEvent()); perr != nil {
			t.Fatalf("Publish: %v", perr)
		}
	}
	if got := counter.count(); got != 1 {
		t.Errorf("emitted %d drop logs, want 1", got)
	}
	fake.Advance(2 * time.Minute)
	for range 50 {
		if perr := p.Publish(context.Background(), positionEvent()); perr != nil {
			t.Fatalf("Publish: %v", perr)
		}
	}
	if got := counter.count(); got != 2 {
		t.Errorf("emitted %d drop logs after the interval, want 2", got)
	}

	close(bb.release)
	closeCtx, cancel := context.WithTimeout(context.Background(), recvTimeout)
	defer cancel()
	_ = p.Close(closeCtx)
}

// countingHandler counts emitted records without formatting them.
type countingHandler struct {
	mu sync.Mutex
	n  int
}

func (h *countingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *countingHandler) Handle(context.Context, slog.Record) error {
	h.mu.Lock()
	h.n++
	h.mu.Unlock()
	return nil
}

func (h *countingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *countingHandler) WithGroup(string) slog.Handler      { return h }

func (h *countingHandler) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.n
}

func TestPublisherCloseDrainsQueue(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{QueueSize: 1024})
	ctx := context.Background()

	var seen atomic.Int64
	h := func(_ context.Context, _ Message) error {
		seen.Add(1)
		return nil
	}
	if _, err := b.Subscribe(ctx, "evt.>", durableOpts("drain"), h); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	cfg := testPublisherConfig()
	cfg.QueueSize = 512
	p, err := NewPublisher(ctx, b, cfg)
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}

	const n = 200
	for range n {
		if perr := p.Publish(ctx, positionEvent()); perr != nil {
			t.Fatalf("Publish: %v", perr)
		}
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), recvTimeout)
	defer cancel()
	if cerr := p.Close(closeCtx); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}
	if stats := p.Stats(); stats.Delivered != n || stats.Dropped != 0 {
		t.Errorf("stats = %+v, want %d delivered and no drops", stats, n)
	}

	dctx, dcancel := context.WithTimeout(context.Background(), recvTimeout)
	defer dcancel()
	if derr := b.Drain(dctx); derr != nil {
		t.Fatalf("Drain: %v", derr)
	}
	if got := seen.Load(); got != n {
		t.Errorf("subscriber saw %d of %d after shutdown", got, n)
	}

	if perr := p.Publish(context.Background(), positionEvent()); !errors.Is(perr, ErrPublisherClosed) {
		t.Errorf("publish after close = %v, want ErrPublisherClosed", perr)
	}
	if cerr := p.Close(context.Background()); cerr != nil {
		t.Fatalf("second Close: %v", cerr)
	}
}

func TestPublisherCloseTimesOut(t *testing.T) {
	t.Parallel()

	bb := newBlockingBus()
	defer close(bb.release)

	cfg := testPublisherConfig()
	cfg.QueueSize = 8
	cfg.Workers = 1
	cfg.PublishTimeout = time.Hour
	p, err := NewPublisher(context.Background(), bb, cfg)
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	for range 4 {
		if perr := p.Publish(context.Background(), positionEvent()); perr != nil {
			t.Fatalf("Publish: %v", perr)
		}
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if cerr := p.Close(closeCtx); !errors.Is(cerr, ErrDrainTimeout) {
		t.Errorf("Close = %v, want ErrDrainTimeout", cerr)
	}
}

func TestPublisherCountsBusFailures(t *testing.T) {
	t.Parallel()

	fb := &failingBus{}
	p, err := NewPublisher(context.Background(), fb, testPublisherConfig())
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	for range 5 {
		if perr := p.Publish(context.Background(), positionEvent()); perr != nil {
			t.Fatalf("Publish: %v", perr)
		}
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), recvTimeout)
	defer cancel()
	if cerr := p.Close(closeCtx); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}
	if got := p.Stats().Failed; got != 5 {
		t.Errorf("Failed = %d, want 5", got)
	}
}

func TestPublisherRecordsFindings(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	ctx := context.Background()
	p, err := NewPublisher(ctx, b, testPublisherConfig())
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	c := newCollector(4)
	if _, serr := b.Subscribe(ctx, "find.>", durableOpts("find"), c.handle); serr != nil {
		t.Fatalf("Subscribe: %v", serr)
	}

	f := protocol.Finding{Kind: protocol.FindingKindUnknownMessage, Key: "msgid:0x8F01", Detail: "12 bytes", Offset: 0}
	p.Record(ctx, testIMEI, "sess-1", f)
	got := c.await(t)
	if got.Subject != "find.acme.860123456789012" {
		t.Errorf("subject = %q", got.Subject)
	}
	env, derr := DecodeFinding(got.Payload)
	if derr != nil {
		t.Fatalf("DecodeFinding: %v", derr)
	}
	if env.Kind != "unknown_message" || env.SessionID != "sess-1" {
		t.Errorf("finding = %+v", env)
	}
	if !env.ObservedAt.Equal(testTime()) {
		t.Errorf("observed_at = %v, want the injected clock's time", env.ObservedAt)
	}

	// A device identifier that is not an IMEI cannot be a subject token: the
	// finding is counted as rejected rather than published to a wrong subject.
	p.Record(ctx, "not-an-imei", "sess-3", f)
	if got := p.Stats().Rejected; got != 1 {
		t.Errorf("Rejected = %d, want 1", got)
	}

	// An unidentified session still produces a routable finding.
	p.Record(ctx, "", "sess-2", f)
	if got := c.await(t); got.Subject != "find.acme.unknown" {
		t.Errorf("unidentified subject = %q, want find.acme.unknown", got.Subject)
	}

	_ = p.Close(context.Background())
	_ = b.Close()
}

func TestPublisherConcurrentPublish(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{QueueSize: 8192})
	ctx := context.Background()

	var seen atomic.Int64
	if _, err := b.Subscribe(ctx, ">", durableOpts("conc"), func(context.Context, Message) error {
		seen.Add(1)
		return nil
	}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	cfg := testPublisherConfig()
	cfg.QueueSize = 8192
	cfg.Workers = 4
	p, err := NewPublisher(ctx, b, cfg)
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}

	const goroutines, each = 8, 100
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for range goroutines {
		go func() {
			defer wg.Done()
			for range each {
				if perr := p.Publish(context.Background(), positionEvent()); perr != nil {
					t.Errorf("Publish: %v", perr)
					return
				}
				p.Record(context.Background(), testIMEI, "s", protocol.Finding{Kind: protocol.FindingKindQuirkObserved})
			}
		}()
	}
	wg.Wait()

	closeCtx, cancel := context.WithTimeout(context.Background(), recvTimeout)
	defer cancel()
	if cerr := p.Close(closeCtx); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}
	dctx, dcancel := context.WithTimeout(context.Background(), recvTimeout)
	defer dcancel()
	if derr := b.Drain(dctx); derr != nil {
		t.Fatalf("Drain: %v", derr)
	}

	want := int64(goroutines * each * 2)
	if got := p.Stats().Delivered; got != want {
		t.Errorf("Delivered = %d, want %d", got, want)
	}
	if got := seen.Load(); got != want {
		t.Errorf("subscriber saw %d, want %d", got, want)
	}
}
