package bus

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"
)

// recvTimeout bounds how long a test waits for an asynchronous delivery. It is
// generous because it exists to fail a broken test rather than to measure
// anything.
const recvTimeout = 2 * time.Second

// collector accumulates deliveries and signals each one.
type collector struct {
	mu   sync.Mutex
	msgs []Message
	ch   chan Message
}

func newCollector(buf int) *collector {
	return &collector{ch: make(chan Message, buf)}
}

func (c *collector) handle(_ context.Context, msg Message) error {
	c.mu.Lock()
	c.msgs = append(c.msgs, msg)
	c.mu.Unlock()
	select {
	case c.ch <- msg:
	default:
	}
	return nil
}

func (c *collector) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.msgs)
}

func (c *collector) await(t *testing.T) Message {
	t.Helper()
	select {
	case msg := <-c.ch:
		return msg
	case <-time.After(recvTimeout):
		t.Fatal("timed out waiting for delivery")
		return Message{}
	}
}

func durableOpts(name string) SubscribeOptions {
	return SubscribeOptions{Delivery: DeliveryDurable, Durable: name}
}

func TestMemoryBusPublishReceivePerSubject(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	t.Cleanup(func() { _ = b.Close() })
	ctx := context.Background()

	subjects := []string{
		"evt.acme.860123456789012.location",
		"evt.acme.860123456789012.alarm",
		"evt.acme.860123456789012.health",
		"evt.acme.860123456789012.lifecycle",
		"find.acme.860123456789012",
		"cmd.node.gw-1",
		"cmd.ack.860123456789012",
	}

	cols := make([]*collector, len(subjects))
	for i, subject := range subjects {
		c := newCollector(4)
		cols[i] = c
		if _, err := b.Subscribe(ctx, subject, durableOpts(fmt.Sprintf("d%d", i)), c.handle); err != nil {
			t.Fatalf("Subscribe(%s): %v", subject, err)
		}
	}

	for i, subject := range subjects {
		if err := b.Publish(ctx, subject, []byte(subject)); err != nil {
			t.Fatalf("Publish(%s): %v", subject, err)
		}
		got := cols[i].await(t)
		if got.Subject != subject || string(got.Payload) != subject {
			t.Errorf("delivery = %+v, want subject %s", got, subject)
		}
	}

	// Nothing crossed subjects: every collector saw exactly its own message.
	for i, c := range cols {
		if n := c.count(); n != 1 {
			t.Errorf("subject %s received %d messages, want 1", subjects[i], n)
		}
	}
}

func TestMemoryBusWildcardAndTenantIsolation(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	t.Cleanup(func() { _ = b.Close() })
	ctx := context.Background()

	mine := newCollector(4)
	if _, err := b.Subscribe(ctx, "evt.acme.*.location", durableOpts("mine"), mine.handle); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	if err := b.Publish(ctx, "evt.acme.860123456789012.location", []byte("ok")); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	mine.await(t)

	// Another tenant and another topic must not reach it.
	for _, subject := range []string{"evt.other.860123456789012.location", "evt.acme.860123456789012.alarm"} {
		if err := b.Publish(ctx, subject, []byte("no")); err != nil {
			t.Fatalf("Publish(%s): %v", subject, err)
		}
	}
	if err := b.Drain(context.Background()); err != nil {
		t.Fatalf("Drain: %v", err)
	}
	if n := mine.count(); n != 1 {
		t.Errorf("received %d messages, want 1", n)
	}
}

func TestMemoryBusQueueGroupSharesRatherThanDuplicates(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	t.Cleanup(func() { _ = b.Close() })
	ctx := context.Background()

	a, c := newCollector(16), newCollector(16)
	opts := SubscribeOptions{Delivery: DeliveryDurable, Durable: "shared", Queue: "workers"}
	if _, err := b.Subscribe(ctx, "evt.acme.*.location", opts, a.handle); err != nil {
		t.Fatalf("Subscribe a: %v", err)
	}
	if _, err := b.Subscribe(ctx, "evt.acme.*.location", opts, c.handle); err != nil {
		t.Fatalf("Subscribe b: %v", err)
	}
	// A broadcast subscriber on the same subject still gets every message.
	all := newCollector(16)
	if _, err := b.Subscribe(ctx, "evt.acme.*.location", durableOpts("all"), all.handle); err != nil {
		t.Fatalf("Subscribe all: %v", err)
	}

	const n = 8
	for i := range n {
		if err := b.Publish(ctx, "evt.acme.860123456789012.location", fmt.Appendf(nil, "%d", i)); err != nil {
			t.Fatalf("Publish: %v", err)
		}
	}
	if err := b.Drain(context.Background()); err != nil {
		t.Fatalf("Drain: %v", err)
	}

	if got := a.count() + c.count(); got != n {
		t.Errorf("queue group received %d messages, want %d", got, n)
	}
	if a.count() == 0 || c.count() == 0 {
		t.Errorf("queue group unbalanced: a=%d b=%d", a.count(), c.count())
	}
	if all.count() != n {
		t.Errorf("broadcast subscriber received %d, want %d", all.count(), n)
	}
}

// TestMemoryBusSlowConsumerDoesNotStallPublisher is the property that keeps one
// wedged consumer from taking the gateway down with it.
func TestMemoryBusSlowConsumerDoesNotStallPublisher(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{QueueSize: 2})
	ctx := context.Background()

	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	slow := func(_ context.Context, _ Message) error {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return nil
	}
	slowSub, err := b.Subscribe(ctx, "evt.acme.*.location", durableOpts("slow"), slow)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	fast := newCollector(256)
	if _, err := b.Subscribe(ctx, "evt.acme.*.location", durableOpts("fast"), fast.handle); err != nil {
		t.Fatalf("Subscribe fast: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 200 {
			if err := b.Publish(ctx, "evt.acme.860123456789012.location", fmt.Appendf(nil, "%d", i)); err != nil {
				t.Errorf("Publish: %v", err)
				return
			}
		}
	}()

	select {
	case <-done:
	case <-time.After(recvTimeout):
		close(release)
		t.Fatal("publisher stalled behind a slow consumer")
	}

	if got := b.Stats().Dropped; got == 0 {
		t.Error("expected drops for the slow consumer, got none")
	}
	// The drops are attributed to the subscription that caused them, so an
	// operator can name the slow consumer rather than guess at it.
	ms, ok := slowSub.(*memSub)
	if !ok {
		t.Fatalf("subscription is %T, want *memSub", slowSub)
	}
	if got := ms.Dropped(); got == 0 {
		t.Error("slow subscription reported no drops of its own")
	}
	close(release)
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	<-entered
}

func TestMemoryBusDrainDeliversBacklog(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{QueueSize: 128})
	ctx := context.Background()

	gate := make(chan struct{})
	var seen int
	var mu sync.Mutex
	h := func(_ context.Context, _ Message) error {
		<-gate
		mu.Lock()
		seen++
		mu.Unlock()
		return nil
	}
	if _, err := b.Subscribe(ctx, "evt.>", durableOpts("drain"), h); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	const n = 20
	for i := range n {
		if err := b.Publish(ctx, "evt.acme.860123456789012.location", fmt.Appendf(nil, "%d", i)); err != nil {
			t.Fatalf("Publish: %v", err)
		}
	}
	close(gate)

	dctx, cancel := context.WithTimeout(context.Background(), recvTimeout)
	defer cancel()
	if err := b.Drain(dctx); err != nil {
		t.Fatalf("Drain: %v", err)
	}

	mu.Lock()
	got := seen
	mu.Unlock()
	if got != n {
		t.Errorf("drain delivered %d of %d", got, n)
	}
	// Drain is idempotent and the bus is closed afterwards.
	if err := b.Drain(context.Background()); err != nil {
		t.Fatalf("second Drain: %v", err)
	}
	if err := b.Publish(context.Background(), "evt.acme.860123456789012.location", nil); !errors.Is(err, ErrBusClosed) {
		t.Errorf("publish after drain = %v, want ErrBusClosed", err)
	}
}

func TestMemoryBusDrainTimeoutAbandonsBacklog(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{QueueSize: 8})
	ctx := context.Background()

	block := make(chan struct{})
	defer close(block)
	h := func(_ context.Context, _ Message) error {
		<-block
		return nil
	}
	if _, err := b.Subscribe(ctx, "evt.>", durableOpts("stuck"), h); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	for range 4 {
		if err := b.Publish(ctx, "evt.acme.860123456789012.location", nil); err != nil {
			t.Fatalf("Publish: %v", err)
		}
	}

	dctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := b.Drain(dctx); !errors.Is(err, ErrDrainTimeout) {
		t.Errorf("Drain = %v, want ErrDrainTimeout", err)
	}
}

func TestMemoryBusUnsubscribeStopsDelivery(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	t.Cleanup(func() { _ = b.Close() })
	ctx := context.Background()

	c := newCollector(4)
	sub, err := b.Subscribe(ctx, "evt.>", durableOpts("once"), c.handle)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	if sub.Subject() != "evt.>" {
		t.Errorf("Subject() = %q", sub.Subject())
	}
	if err := b.Publish(ctx, "evt.acme.860123456789012.location", nil); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	c.await(t)

	if err := sub.Unsubscribe(); err != nil {
		t.Fatalf("Unsubscribe: %v", err)
	}
	if err := b.Publish(ctx, "evt.acme.860123456789012.location", nil); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if err := b.Drain(context.Background()); err != nil {
		t.Fatalf("Drain: %v", err)
	}
	if n := c.count(); n != 1 {
		t.Errorf("received %d after unsubscribe, want 1", n)
	}
}

func TestMemoryBusHandlerErrorsCounted(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	ctx := context.Background()
	failed := make(chan struct{}, 1)
	h := func(_ context.Context, _ Message) error {
		select {
		case failed <- struct{}{}:
		default:
		}
		return errors.New("boom")
	}
	if _, err := b.Subscribe(ctx, "evt.>", durableOpts("failing"), h); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	if err := b.Publish(ctx, "evt.acme.860123456789012.location", nil); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	<-failed
	if err := b.Drain(context.Background()); err != nil {
		t.Fatalf("Drain: %v", err)
	}
	if got := b.Stats().HandlerErrors; got != 1 {
		t.Errorf("HandlerErrors = %d, want 1", got)
	}
	if got := b.Stats().Delivered; got != 0 {
		t.Errorf("Delivered = %d, want 0", got)
	}
}

func TestMemoryBusSubscribeValidation(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	ctx := context.Background()

	if _, err := b.Subscribe(ctx, "evt.>", durableOpts("x"), nil); err == nil {
		t.Error("nil handler accepted")
	}
	if _, err := b.Subscribe(ctx, "", durableOpts("x"), func(context.Context, Message) error { return nil }); !errors.Is(err, ErrInvalidSubject) {
		t.Errorf("empty subject = %v, want ErrInvalidSubject", err)
	}
	if _, err := b.Subscribe(ctx, "evt.>", SubscribeOptions{Delivery: DeliveryDurable}, func(context.Context, Message) error { return nil }); err == nil {
		t.Error("durable subscription without a name accepted")
	}

	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := b.Subscribe(ctx, "evt.>", durableOpts("x"), func(context.Context, Message) error { return nil }); !errors.Is(err, ErrBusClosed) {
		t.Errorf("subscribe after close = %v, want ErrBusClosed", err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestMemoryBusPublishHonoursCancelledContext(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	t.Cleanup(func() { _ = b.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := b.Publish(ctx, "evt.acme.860123456789012.location", nil); !errors.Is(err, context.Canceled) {
		t.Errorf("Publish = %v, want context.Canceled", err)
	}
}

func TestMemoryBusConcurrentPublish(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{QueueSize: 4096})
	ctx := context.Background()

	var got int
	var mu sync.Mutex
	h := func(_ context.Context, _ Message) error {
		mu.Lock()
		got++
		mu.Unlock()
		return nil
	}
	if _, err := b.Subscribe(ctx, "evt.>", durableOpts("conc"), h); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	const goroutines, each = 8, 100
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := range goroutines {
		go func() {
			defer wg.Done()
			for i := range each {
				if err := b.Publish(ctx, "evt.acme.860123456789012.location", fmt.Appendf(nil, "%d-%d", g, i)); err != nil {
					t.Errorf("Publish: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()

	dctx, cancel := context.WithTimeout(context.Background(), recvTimeout)
	defer cancel()
	if err := b.Drain(dctx); err != nil {
		t.Fatalf("Drain: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if got != goroutines*each {
		t.Errorf("delivered %d of %d", got, goroutines*each)
	}
}

func TestGroupKeyScopesToSubject(t *testing.T) {
	t.Parallel()

	if groupKey("q", "a.b") == groupKey("q", "a.c") {
		t.Error("queue groups must be scoped to their subject")
	}
}

// rrSize reports how many round-robin counters the bus is holding.
func rrSize(b *MemoryBus) int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.rr)
}

// TestMemoryBusUnsubscribePrunesQueueCounters checks that a queue group's
// round-robin counter goes with its last member.
//
// The counter is keyed by (queue, subject), and a long-lived process cycles
// through many distinct pairs — a per-session queue group, a worker pool
// resubscribing after every reconnect. A map that only ever grows is therefore
// a slow leak for the lifetime of the gateway, which is the process that is
// meant never to be restarted.
func TestMemoryBusUnsubscribePrunesQueueCounters(t *testing.T) {
	t.Parallel()

	b := NewMemoryBus(MemoryConfig{})
	t.Cleanup(func() { _ = b.Close() })
	ctx := t.Context()
	noop := func(context.Context, Message) error { return nil }

	// Distinct (queue, subject) pairs, as a per-session group would produce.
	for i := range 50 {
		subject := "jt.v1.acme.sess" + strconv.Itoa(i) + ".event"
		sub, err := b.Subscribe(ctx, subject, SubscribeOptions{Queue: "workers", Delivery: DeliveryEphemeral}, noop)
		if err != nil {
			t.Fatalf("Subscribe %d: %v", i, err)
		}
		if err := sub.Unsubscribe(); err != nil {
			t.Fatalf("Unsubscribe %d: %v", i, err)
		}
	}
	if n := rrSize(b); n != 0 {
		t.Errorf("round-robin counters retained after every subscription went away: %d, want 0", n)
	}

	// A group with members left keeps its counter, so pruning does not break
	// the sharing it exists for.
	const shared = "jt.v1.acme.dev.event"
	first, err := b.Subscribe(ctx, shared, SubscribeOptions{Queue: "workers", Delivery: DeliveryEphemeral}, noop)
	if err != nil {
		t.Fatalf("Subscribe first: %v", err)
	}
	second, err := b.Subscribe(ctx, shared, SubscribeOptions{Queue: "workers", Delivery: DeliveryEphemeral}, noop)
	if err != nil {
		t.Fatalf("Subscribe second: %v", err)
	}
	if err := first.Unsubscribe(); err != nil {
		t.Fatalf("Unsubscribe first: %v", err)
	}
	if n := rrSize(b); n != 1 {
		t.Fatalf("counters = %d after one of two members left, want 1", n)
	}
	if err := second.Unsubscribe(); err != nil {
		t.Fatalf("Unsubscribe second: %v", err)
	}
	if n := rrSize(b); n != 0 {
		t.Errorf("counters = %d after the last member left, want 0", n)
	}
}
