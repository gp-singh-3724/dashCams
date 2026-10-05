package bus

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

// defaultMemoryQueueSize bounds each in-memory subscription's backlog.
//
// Bounded rather than unbounded because an in-memory bus with unbounded
// subscriber queues turns a slow consumer into an out-of-memory kill of the
// gateway — the one process in the platform that must not die. The bound is the
// same behaviour a NATS slow consumer gets, which is the point: code that
// behaves under [MemoryBus] behaves the same against a broker.
const defaultMemoryQueueSize = 256

// MemoryConfig configures a [MemoryBus].
type MemoryConfig struct {
	// QueueSize bounds each subscription's backlog. Zero takes
	// [defaultMemoryQueueSize].
	QueueSize int
}

// MemoryStats is a snapshot of [MemoryBus] activity.
type MemoryStats struct {
	// Published counts accepted publishes, regardless of how many
	// subscriptions matched.
	Published int64
	// Delivered counts handler invocations that returned nil.
	Delivered int64
	// Dropped counts messages discarded because a subscription's queue was
	// full. A non-zero value means a consumer is too slow, not that the bus
	// failed.
	Dropped int64
	// HandlerErrors counts handler invocations that returned an error, which on
	// a durable consumer would mean redelivery.
	HandlerErrors int64
}

// MemoryBus is an in-process [Bus].
//
// It is not a test double. It is the supported way to run the whole platform in
// a single process during bring-up and in the conformance harness, before — or
// without — a broker being deployed. It therefore implements the parts of NATS
// semantics that code can depend on: wildcard subject matching, queue groups
// that share rather than duplicate, bounded per-subscription queues that drop
// instead of blocking the publisher, and a drain that delivers what is already
// queued.
//
// It does not implement persistence. A durable subscription created here starts
// at "now" and a consumer that was not running when a message was published
// never sees it, so a test that depends on replay must use a real broker.
type MemoryBus struct {
	cfg MemoryConfig

	mu     sync.RWMutex
	order  []*memSub // subscription order, so delivery is deterministic
	rr     map[string]*atomic.Uint64
	nextID uint64
	closed bool

	published     atomic.Int64
	delivered     atomic.Int64
	dropped       atomic.Int64
	handlerErrors atomic.Int64
}

// NewMemoryBus returns a ready in-memory bus.
func NewMemoryBus(cfg MemoryConfig) *MemoryBus {
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = defaultMemoryQueueSize
	}
	return &MemoryBus{cfg: cfg, rr: make(map[string]*atomic.Uint64)}
}

// memSub is one in-memory subscription and the goroutine serving it.
type memSub struct {
	bus     *MemoryBus
	id      uint64
	subject string
	queue   string
	h       Handler
	ch      chan Message
	quit    chan struct{}
	done    chan struct{}

	// ctx is the subscription's lifetime context, passed to every handler call.
	// Held on the struct because handlers run on the bus's goroutine, which has
	// no caller to inherit a context from.
	ctx context.Context //nolint:containedctx // subscription lifetime, not a request

	closeOnce sync.Once
	stopOnce  sync.Once
	dropped   atomic.Int64
}

// Subject implements [Subscription].
func (s *memSub) Subject() string { return s.subject }

// Dropped returns the number of messages this subscription discarded because
// its queue was full.
func (s *memSub) Dropped() int64 { return s.dropped.Load() }

// Unsubscribe implements [Subscription]. Queued messages are still delivered,
// because an unsubscribe is not an emergency; use [MemoryBus.Close] for that.
func (s *memSub) Unsubscribe() error {
	s.bus.remove(s)
	s.closeQueue()
	<-s.done
	return nil
}

// closeQueue stops new deliveries and lets the worker finish the backlog.
func (s *memSub) closeQueue() { s.closeOnce.Do(func() { close(s.ch) }) }

// stop abandons the backlog.
func (s *memSub) stop() { s.stopOnce.Do(func() { close(s.quit) }) }

// run serves the subscription until its queue is closed or it is stopped.
func (s *memSub) run() {
	defer close(s.done)
	for {
		// Check for an abandon first, so Close does not process an arbitrary
		// number of further messages just because select picked the other arm.
		select {
		case <-s.quit:
			return
		default:
		}

		select {
		case <-s.quit:
			return
		case msg, ok := <-s.ch:
			if !ok {
				return
			}
			if err := s.h(s.ctx, msg); err != nil {
				s.bus.handlerErrors.Add(1)
				continue
			}
			s.bus.delivered.Add(1)
		}
	}
}

// Publish implements [Bus].
//
// It never blocks on a subscriber. A subscription whose queue is full has its
// copy dropped and counted, because one slow consumer must not be able to stall
// every other consumer and the publisher with it.
func (b *MemoryBus) Publish(ctx context.Context, subject string, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("bus: publish %s: %w", subject, err)
	}

	// One copy per publish: the caller may reuse its buffer once Publish
	// returns, and every subscriber shares this slice.
	buf := make([]byte, len(payload))
	copy(buf, payload)
	msg := Message{Subject: subject, Payload: buf}

	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return ErrBusClosed
	}
	b.published.Add(1)

	// Queue-group members share a message; everyone else gets a copy.
	var groups map[string][]*memSub
	for _, s := range b.order {
		if !SubjectMatches(s.subject, subject) {
			continue
		}
		if s.queue == "" {
			b.offer(s, msg)
			continue
		}
		if groups == nil {
			groups = make(map[string][]*memSub, 1)
		}
		key := groupKey(s.queue, s.subject)
		groups[key] = append(groups[key], s)
	}
	for key, members := range groups {
		c := b.rr[key]
		if c == nil {
			continue // subscription removed concurrently
		}
		// The modulus is taken in the counter's own unsigned width. Narrowing
		// first would turn the index negative once the counter passes the
		// signed range and panic on a bus that has simply been up for a very
		// long time.
		b.offer(members[(c.Add(1)-1)%uint64(len(members))], msg)
	}
	return nil
}

// offer hands a message to one subscription without blocking.
func (b *MemoryBus) offer(s *memSub, msg Message) {
	select {
	case s.ch <- msg:
	default:
		s.dropped.Add(1)
		b.dropped.Add(1)
	}
}

// groupKey identifies a queue group. NATS scopes a group to a subject as well
// as a name, so two subscriptions sharing a name but not a subject are separate
// groups and each receives the message.
func groupKey(queue, subject string) string { return queue + "\x00" + subject }

// Subscribe implements [Bus].
//
// ctx is the subscription's lifetime: it is passed to every handler call, so
// cancelling it tells handlers to stop work, but it does not by itself
// unsubscribe. Call [Subscription.Unsubscribe] for that.
func (b *MemoryBus) Subscribe(ctx context.Context, subject string, opts SubscribeOptions, h Handler) (Subscription, error) {
	if h == nil {
		return nil, errors.New("bus: subscribe: nil handler")
	}
	if subject == "" {
		return nil, fmt.Errorf("%w: subject is empty", ErrInvalidSubject)
	}
	// Enforced even though this bus has no durability, so that a durable
	// consumer missing its name fails in development rather than on the day it
	// first meets a broker.
	if opts.Delivery == DeliveryDurable && opts.Durable == "" {
		return nil, errors.New("bus: subscribe: durable delivery requires a durable name")
	}

	size := b.cfg.QueueSize
	if opts.MaxInFlight > 0 {
		size = opts.MaxInFlight
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, ErrBusClosed
	}
	b.nextID++
	s := &memSub{
		bus:     b,
		id:      b.nextID,
		subject: subject,
		queue:   opts.Queue,
		h:       h,
		ch:      make(chan Message, size),
		quit:    make(chan struct{}),
		done:    make(chan struct{}),
		ctx:     ctx,
	}
	b.order = append(b.order, s)
	if s.queue != "" {
		key := groupKey(s.queue, s.subject)
		if b.rr[key] == nil {
			b.rr[key] = new(atomic.Uint64)
		}
	}
	b.mu.Unlock()

	go s.run()
	return s, nil
}

// remove detaches a subscription from routing.
//
// The round-robin counter for a queue group goes with the last member out. It
// is keyed by (queue, subject), and a long-lived process cycles through many
// distinct pairs — a per-device or per-session queue group, a worker pool
// resubscribing after a reconnect — so a map that only ever grows is a slow
// leak for the lifetime of the gateway, which is the one process meant never to
// be restarted.
func (b *MemoryBus) remove(s *memSub) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, cur := range b.order {
		if cur.id == s.id {
			b.order = append(b.order[:i], b.order[i+1:]...)
			break
		}
	}
	if s.queue == "" {
		return
	}
	key := groupKey(s.queue, s.subject)
	for _, cur := range b.order {
		if cur.queue == s.queue && cur.subject == s.subject {
			return // the group still has members; the counter is still in use
		}
	}
	delete(b.rr, key)
}

// Drain implements [Bus]: stop accepting publishes, deliver the backlog, wait
// for handlers, then close.
func (b *MemoryBus) Drain(ctx context.Context) error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	subs := make([]*memSub, len(b.order))
	copy(subs, b.order)
	b.order = nil
	b.mu.Unlock()

	for _, s := range subs {
		s.closeQueue()
	}
	for _, s := range subs {
		select {
		case <-s.done:
		case <-ctx.Done():
			// Abandon the rest rather than leaking their goroutines past the
			// deadline the caller set.
			for _, rest := range subs {
				rest.stop()
			}
			return fmt.Errorf("%w: %w", ErrDrainTimeout, ctx.Err())
		}
	}
	return nil
}

// Close implements [Bus], abandoning anything still queued.
func (b *MemoryBus) Close() error {
	b.mu.Lock()
	subs := make([]*memSub, len(b.order))
	copy(subs, b.order)
	b.order = nil
	b.closed = true
	b.mu.Unlock()

	for _, s := range subs {
		s.stop()
		s.closeQueue()
	}
	for _, s := range subs {
		<-s.done
	}
	return nil
}

// Stats returns a snapshot of bus activity.
func (b *MemoryBus) Stats() MemoryStats {
	return MemoryStats{
		Published:     b.published.Load(),
		Delivered:     b.delivered.Load(),
		Dropped:       b.dropped.Load(),
		HandlerErrors: b.handlerErrors.Load(),
	}
}

// Compile-time proof MemoryBus is a Bus.
var _ Bus = (*MemoryBus)(nil)
