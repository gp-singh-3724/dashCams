package registry

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"time"
)

// Outcome is how a pending request ended.
type Outcome uint8

// Outcomes.
const (
	// OutcomeWaiting means the device has not dialled back yet and the TTL has
	// not elapsed.
	OutcomeWaiting Outcome = iota
	// OutcomeClaimed means an inbound connection matched the request.
	OutcomeClaimed
	// OutcomeExpired means the TTL elapsed with no connection. The device
	// never dialled back: either it did not receive the 0x9101, it rejected
	// it, or it could not reach this server.
	OutcomeExpired
	// OutcomeCancelled means the requester withdrew the request.
	OutcomeCancelled
)

var outcomeNames = [...]string{
	OutcomeWaiting:   "waiting",
	OutcomeClaimed:   "claimed",
	OutcomeExpired:   "expired",
	OutcomeCancelled: "cancelled",
}

// String implements [fmt.Stringer].
func (o Outcome) String() string {
	if int(o) >= len(outcomeNames) {
		return "outcome " + strconv.Itoa(int(o))
	}
	return outcomeNames[o]
}

// Pending is the handle [Registry.Expect] returns for one 0x9101 request.
//
// It is the only thing tying an operator's action to the anonymous connection
// the device will open some seconds later, so it carries both the request and
// the means to wait for its resolution.
type Pending struct {
	id          string
	req         Request
	norm        string
	requestedAt time.Time
	expiresAt   time.Time

	mu       sync.Mutex
	outcome  Outcome
	streamID string
	done     chan struct{}
}

// ID returns the identifier of this request, unique within the process run.
func (p *Pending) ID() string { return p.id }

// Request returns the request as it was registered.
func (p *Pending) Request() Request { return p.req }

// RequestedAt returns when the request was registered.
func (p *Pending) RequestedAt() time.Time { return p.requestedAt }

// ExpiresAt returns when the request stops waiting for a connection.
func (p *Pending) ExpiresAt() time.Time { return p.expiresAt }

// Outcome returns how the request ended, or [OutcomeWaiting].
func (p *Pending) Outcome() Outcome {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.outcome
}

// StreamID returns the stream the claiming connection opened, once one has
// been attached with [Pending.Attach]. It is empty until then.
func (p *Pending) StreamID() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.streamID
}

// Done returns a channel closed when the request is claimed, expires or is
// cancelled.
func (p *Pending) Done() <-chan struct{} { return p.done }

// Attach records the stream a claiming connection opened, so a requester
// waiting on this handle learns where its video went.
func (p *Pending) Attach(streamID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.streamID = streamID
}

// Wait blocks until the request is claimed, expires, is cancelled, or ctx is
// done, and returns the identifier of the stream that claimed it.
//
// Expiry is driven by the registry's clock rather than by a timer here, so a
// caller that waits must also let something sweep the registry — every
// [Registry.Expect], [Registry.Claim] and [Registry.Expire] call does.
//
// The error wraps [ErrExpired], [ErrCancelled] or the context's error.
func (p *Pending) Wait(ctx context.Context) (string, error) {
	select {
	case <-ctx.Done():
		return "", fmt.Errorf("registry: waiting for %s: %w", p.id, ctx.Err())
	case <-p.done:
	}

	p.mu.Lock()
	outcome, streamID := p.outcome, p.streamID
	p.mu.Unlock()

	switch outcome {
	case OutcomeClaimed:
		return streamID, nil
	case OutcomeExpired:
		return "", fmt.Errorf("registry: request %s for device %s channel %d: %w",
			p.id, p.req.DeviceID, p.req.Channel, ErrExpired)
	case OutcomeCancelled:
		return "", fmt.Errorf("registry: request %s: %w", p.id, ErrCancelled)
	case OutcomeWaiting:
		// Unreachable: done is only closed by settle, which never leaves the
		// outcome waiting. Reported rather than assumed away.
		return "", fmt.Errorf("registry: request %s: %w", p.id, ErrExpired)
	default:
		return "", fmt.Errorf("registry: request %s: %w", p.id, ErrExpired)
	}
}

// settle records a terminal outcome exactly once and wakes every waiter. The
// registry lock is held by the caller; this lock is the handle's own.
func (p *Pending) settle(o Outcome, streamID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.outcome != OutcomeWaiting {
		return
	}
	p.outcome = o
	if streamID != "" {
		p.streamID = streamID
	}
	close(p.done)
}

// snapshot renders the handle for a listing. The registry lock is held.
func (p *Pending) snapshot() PendingSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return PendingSnapshot{
		ID:          p.id,
		Request:     p.req,
		RequestedAt: p.requestedAt,
		ExpiresAt:   p.expiresAt,
		Outcome:     p.outcome,
		StreamID:    p.streamID,
	}
}

// PendingSnapshot is an immutable view of a pending request, suitable for an
// operator listing or a metrics scrape.
type PendingSnapshot struct {
	// ID is the request identifier, unique within this process run.
	ID string
	// Request is the 0x9101 as it was registered.
	Request Request
	// RequestedAt is when the gateway sent it; ExpiresAt is when it stops
	// waiting for the device to dial back.
	RequestedAt time.Time
	ExpiresAt   time.Time
	// Outcome is how it ended, or [OutcomeWaiting].
	Outcome Outcome
	// StreamID is the stream that claimed it, empty until one does.
	StreamID string
}
