package bus

import (
	"context"
	"errors"
)

// Bus errors.
var (
	// ErrBusClosed indicates an operation on a bus that has been closed or
	// drained.
	ErrBusClosed = errors.New("bus: closed")
	// ErrSubscriptionClosed indicates an operation on a subscription that has
	// already been unsubscribed.
	ErrSubscriptionClosed = errors.New("bus: subscription closed")
	// ErrQueueFull indicates a bounded queue rejected a message rather than
	// blocking the caller. It is a load signal, not a failure of the message:
	// see [Publisher] for why dropping beats stalling.
	ErrQueueFull = errors.New("bus: queue full")
	// ErrDrainTimeout indicates a drain did not finish before its context
	// expired. Whatever was still queued has been abandoned.
	ErrDrainTimeout = errors.New("bus: drain timed out")
	// ErrNotConnected indicates the transport has no usable connection to a
	// broker.
	ErrNotConnected = errors.New("bus: not connected")
)

// Message is one delivery.
//
// Payload is owned by the receiving handler for the duration of the call only.
// A handler that keeps it must copy it, because the transport may reuse the
// buffer once the handler returns.
type Message struct {
	// Subject is the concrete subject the message was published to, never the
	// wildcard the subscription was created with.
	Subject string
	// Payload is the encoded message body.
	Payload []byte
	// Redelivered reports whether this message has been delivered before. A
	// durable consumer that failed to process a message will see it again with
	// this set, which is the signal to route it aside rather than fail forever.
	Redelivered bool
}

// Handler processes one message.
//
// Returning nil acknowledges the message; returning an error negatively
// acknowledges it, which for a durable consumer means redelivery. A handler
// must therefore return an error only for a failure that retrying could fix.
// Undecodable payloads are the classic mistake here: they will never decode, so
// they must be recorded and acknowledged, not retried until the end of time.
type Handler func(ctx context.Context, msg Message) error

// Delivery selects a subscription's durability.
type Delivery uint8

// Delivery modes.
const (
	// DeliveryDurable is an at-least-once JetStream consumer with explicit
	// acknowledgement. A consumer that was down catches up on restart. This is
	// what events, findings and command acknowledgements use, because losing a
	// position report loses a vehicle's history.
	DeliveryDurable Delivery = iota
	// DeliveryEphemeral is at-most-once core NATS with no persistence and no
	// acknowledgement. Messages published while the subscriber is down are
	// gone.
	//
	// This is what commands use, and the choice is deliberate: a command that
	// no node could execute must expire, not sit in a stream waiting to be
	// replayed to a node that no longer holds the device's socket. Resending is
	// the dispatcher's decision, made against the command's idempotency, not
	// the broker's.
	DeliveryEphemeral
)

// SubscribeOptions configures a subscription.
type SubscribeOptions struct {
	// Delivery selects durability. The zero value is [DeliveryDurable].
	Delivery Delivery
	// Durable names the JetStream consumer. It must be stable across restarts —
	// it is the identity of the consumer's position in the stream — and is
	// required when Delivery is [DeliveryDurable].
	Durable string
	// Queue is the queue group name. Members of a group share the subject's
	// messages rather than each receiving a copy, which is how a consumer is
	// scaled horizontally.
	Queue string
	// Stream names the JetStream stream to consume from. Empty asks the
	// transport to resolve it from the subject.
	Stream string
	// MaxInFlight bounds unacknowledged messages held by this subscription.
	// Zero takes the transport's default. It is the backpressure knob: a slow
	// handler stops receiving rather than accumulating an unbounded backlog.
	MaxInFlight int
}

// Subscription is a live subscription.
type Subscription interface {
	// Subject returns the subject or wildcard pattern subscribed to.
	Subject() string
	// Unsubscribe stops delivery and releases the subscription. It is safe to
	// call more than once.
	Unsubscribe() error
}

// Bus is the transport seam.
//
// Everything above it deals in subjects and bytes; only the implementations
// know about NATS. Two exist: [NATSBus] for production and [MemoryBus], which
// is not a test double but the supported way to run the whole platform in one
// process during bring-up, before a broker is deployed.
type Bus interface {
	// Publish sends payload to subject. It blocks until the broker has accepted
	// the message or ctx expires, so callers on a latency-sensitive path must
	// go through [Publisher] rather than calling this directly.
	Publish(ctx context.Context, subject string, payload []byte) error

	// Subscribe registers h for messages on subject, which may contain
	// wildcards. Handlers run on the bus's own goroutines, not the caller's.
	Subscribe(ctx context.Context, subject string, opts SubscribeOptions, h Handler) (Subscription, error)

	// Drain stops accepting publishes, delivers what is already queued, waits
	// for in-flight handlers, and then closes. It returns [ErrDrainTimeout] if
	// ctx expires first.
	Drain(ctx context.Context) error

	// Close releases the transport immediately, abandoning anything queued.
	// Prefer Drain on a planned shutdown. Close is idempotent.
	Close() error
}
