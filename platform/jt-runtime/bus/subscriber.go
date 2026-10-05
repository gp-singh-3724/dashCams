package bus

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

// EventHandler consumes a decoded canonical event.
type EventHandler func(ctx context.Context, ev canonical.Event) error

// FindingHandler consumes a decoded protocol finding.
type FindingHandler func(ctx context.Context, f FindingEnvelope) error

// CommandHandler consumes a command addressed to this node.
//
// Returning an error negatively acknowledges the message. For commands, which
// are delivered at most once, that only records the failure — nothing will
// redeliver it. Resending is the dispatcher's decision, made against the
// command's idempotency.
type CommandHandler func(ctx context.Context, cmd canonical.Command) error

// AckHandler consumes a command acknowledgement.
type AckHandler func(ctx context.Context, ack CommandAck) error

// ConsumerOptions configures one typed subscription.
type ConsumerOptions struct {
	// Durable names the consumer and must be stable across restarts: it is the
	// identity of this consumer's position in the stream, and changing it
	// silently starts over.
	Durable string
	// Queue shares a subscription across processes instead of duplicating it.
	// Every replica of a service uses the same queue name, which is how a
	// consumer is scaled without each replica doing the same work.
	Queue string
	// MaxInFlight bounds unacknowledged messages. Zero takes the default.
	MaxInFlight int
}

// SubscriberConfig configures a [Subscriber].
type SubscriberConfig struct {
	// TenantID scopes every subscription this subscriber creates. It is a
	// subject token, so the tenant boundary is enforced by the broker rather
	// than by a filter in the handler.
	TenantID canonical.TenantID
	// Logger receives decode and routing warnings. Nil takes [slog.Default].
	Logger *slog.Logger
}

// SubscriberStats is a snapshot of [Subscriber] activity.
type SubscriberStats struct {
	// Received counts messages delivered to this subscriber.
	Received int64
	// Decoded counts messages that decoded and reached a typed handler.
	Decoded int64
	// DecodeErrors counts undecodable payloads. These are acknowledged rather
	// than retried: a payload that will not decode now will not decode later,
	// and redelivering it forever is how a consumer stops making progress.
	DecodeErrors int64
	// Misrouted counts commands whose envelope named a different node. A
	// non-zero value means a subscription is wider than it should be, and is
	// worth alerting on: the next such message could be a destructive command.
	Misrouted int64
}

// Subscriber creates typed subscriptions over a [Bus].
//
// It exists so that no consumer in the platform formats a subject, decodes a
// payload, or decides what to do with an undecodable one. Those three decisions
// are made once, here.
type Subscriber struct {
	bus Bus
	cfg SubscriberConfig

	received     atomic.Int64
	decoded      atomic.Int64
	decodeErrors atomic.Int64
	misrouted    atomic.Int64
}

// NewSubscriber returns a subscriber over b.
func NewSubscriber(b Bus, cfg SubscriberConfig) (*Subscriber, error) {
	if b == nil {
		return nil, errors.New("bus: subscriber requires a bus")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.TenantID == "" {
		return nil, fmt.Errorf("%w: subscriber config", ErrNoTenant)
	}
	if err := validateTenant(string(cfg.TenantID)); err != nil {
		return nil, err
	}
	return &Subscriber{bus: b, cfg: cfg}, nil
}

// Stats returns a snapshot of subscriber activity.
func (s *Subscriber) Stats() SubscriberStats {
	return SubscriberStats{
		Received:     s.received.Load(),
		Decoded:      s.decoded.Load(),
		DecodeErrors: s.decodeErrors.Load(),
		Misrouted:    s.misrouted.Load(),
	}
}

// SubscribeEvents delivers one topic's events across the tenant's whole fleet.
//
// This is the fan-out entry point: the persister subscribes to every topic, the
// alarm processor to [EventTopicAlarm] alone. Adding a consumer is a call to
// this function in a new process and no change at all to the gateway.
func (s *Subscriber) SubscribeEvents(ctx context.Context, topic EventTopic, opts ConsumerOptions, h EventHandler) (Subscription, error) {
	if h == nil {
		return nil, errors.New("bus: subscribe events: nil handler")
	}
	subject, err := TenantEventSubject(string(s.cfg.TenantID), topic)
	if err != nil {
		return nil, err
	}
	return s.subscribe(ctx, subject, StreamEvents, opts, s.eventHandler(h))
}

// SubscribeDeviceEvents delivers every topic for one device. It is what a
// console session watching a single vehicle subscribes to.
func (s *Subscriber) SubscribeDeviceEvents(ctx context.Context, device canonical.DeviceID, opts ConsumerOptions, h EventHandler) (Subscription, error) {
	if h == nil {
		return nil, errors.New("bus: subscribe device events: nil handler")
	}
	subject, err := DeviceEventSubject(string(s.cfg.TenantID), DeviceToken(device))
	if err != nil {
		return nil, err
	}
	return s.subscribe(ctx, subject, StreamEvents, opts, s.eventHandler(h))
}

// eventHandler adapts a typed event handler to the transport handler.
func (s *Subscriber) eventHandler(h EventHandler) Handler {
	return func(ctx context.Context, msg Message) error {
		s.received.Add(1)
		env, err := DecodeEvent(msg.Payload)
		if err != nil {
			return s.undecodable(ctx, msg, err)
		}
		ev, err := env.Canonical()
		if err != nil {
			return s.undecodable(ctx, msg, err)
		}
		s.decoded.Add(1)
		return h(ctx, ev)
	}
}

// SubscribeFindings delivers the tenant's protocol findings.
func (s *Subscriber) SubscribeFindings(ctx context.Context, opts ConsumerOptions, h FindingHandler) (Subscription, error) {
	if h == nil {
		return nil, errors.New("bus: subscribe findings: nil handler")
	}
	subject, err := TenantFindingSubject(string(s.cfg.TenantID))
	if err != nil {
		return nil, err
	}
	return s.subscribe(ctx, subject, StreamFindings, opts, func(ctx context.Context, msg Message) error {
		s.received.Add(1)
		env, derr := DecodeFinding(msg.Payload)
		if derr != nil {
			return s.undecodable(ctx, msg, derr)
		}
		s.decoded.Add(1)
		return h(ctx, env)
	})
}

// SubscribeAcks delivers command outcomes for every device.
//
// The acknowledgement subject carries no tenant token — it is keyed by device,
// because the issuer of a command does not know which node will answer — so
// tenant scoping is applied from the payload here rather than by the broker.
func (s *Subscriber) SubscribeAcks(ctx context.Context, opts ConsumerOptions, h AckHandler) (Subscription, error) {
	if h == nil {
		return nil, errors.New("bus: subscribe acks: nil handler")
	}
	return s.subscribe(ctx, SubjectAllCommandAcks, StreamCommandAcks, opts, func(ctx context.Context, msg Message) error {
		s.received.Add(1)
		ack, derr := DecodeAck(msg.Payload)
		if derr != nil {
			return s.undecodable(ctx, msg, derr)
		}
		if ack.TenantID != string(s.cfg.TenantID) {
			return nil // another tenant's outcome; acknowledged and ignored
		}
		s.decoded.Add(1)
		return h(ctx, ack)
	})
}

// SubscribeCommands delivers the commands addressed to this gateway node.
//
// This is the subscription that makes the gateway horizontally scalable. Each
// node subscribes to its own subject and to no other, so a command reaches
// exactly the process holding the device's socket without the issuer knowing
// which process that is.
//
// Delivery is at-most-once and there is no queue group: a queue group here
// would hand the command to whichever node answered first, which is precisely
// the wrong node in every case but one. The handler is expected to check that
// it actually holds the named device's session and decline otherwise; a node
// that has just lost the session declines, the dispatcher times out, and the
// command is retried against fresh routing rather than executed against a
// socket that no longer exists.
func (s *Subscriber) SubscribeCommands(ctx context.Context, nodeID string, h CommandHandler) (Subscription, error) {
	if h == nil {
		return nil, errors.New("bus: subscribe commands: nil handler")
	}
	subject, err := NodeCommandSubject(nodeID)
	if err != nil {
		return nil, err
	}
	opts := SubscribeOptions{Delivery: DeliveryEphemeral}
	sub, err := s.bus.Subscribe(ctx, subject, opts, func(ctx context.Context, msg Message) error {
		s.received.Add(1)
		env, derr := DecodeCommand(msg.Payload)
		if derr != nil {
			return s.undecodable(ctx, msg, derr)
		}
		// Defence in depth: the subject already selected this node, so an
		// envelope naming another one means a wildcard subscription exists that
		// nobody intended. Refusing here is what stops a destructive command
		// from executing on every node at once.
		if env.NodeID != nodeID {
			s.misrouted.Add(1)
			s.cfg.Logger.WarnContext(ctx, "command addressed to another node",
				slog.String("subject", msg.Subject),
				slog.String("envelope_node_id", env.NodeID),
				slog.String("node_id", nodeID),
				slog.String("command_id", env.CommandID))
			return nil
		}
		cmd, cerr := env.Canonical()
		if cerr != nil {
			return s.undecodable(ctx, msg, cerr)
		}
		s.decoded.Add(1)
		return h(ctx, cmd)
	})
	if err != nil {
		return nil, fmt.Errorf("bus: subscribe %s: %w", subject, err)
	}
	return sub, nil
}

// subscribe applies the durable-consumer defaults shared by the stream-backed
// subscriptions.
func (s *Subscriber) subscribe(ctx context.Context, subject, stream string, opts ConsumerOptions, h Handler) (Subscription, error) {
	if opts.Durable == "" {
		return nil, errors.New("bus: subscribe: durable name is required")
	}
	if err := ValidateToken("durable name", opts.Durable); err != nil {
		return nil, err
	}
	sub, err := s.bus.Subscribe(ctx, subject, SubscribeOptions{
		Delivery:    DeliveryDurable,
		Durable:     opts.Durable,
		Queue:       opts.Queue,
		Stream:      stream,
		MaxInFlight: opts.MaxInFlight,
	}, h)
	if err != nil {
		return nil, fmt.Errorf("bus: subscribe %s: %w", subject, err)
	}
	return sub, nil
}

// undecodable records a payload that cannot be decoded and acknowledges it.
//
// Acknowledging is the important part. Returning the error would negatively
// acknowledge the message, and a durable consumer would redeliver a payload
// that is never going to decode, forever, at the cost of every message behind
// it. The failure is counted and logged so it is visible; it is not retried.
func (s *Subscriber) undecodable(ctx context.Context, msg Message, err error) error {
	s.decodeErrors.Add(1)
	s.cfg.Logger.ErrorContext(ctx, "undecodable bus payload",
		slog.String("subject", msg.Subject),
		slog.Int("bytes", len(msg.Payload)),
		slog.String("error", err.Error()))
	return nil
}

// TenantFindingSubject returns the wildcard subject for a tenant's findings.
//
//	find.<tenant>.*
func TenantFindingSubject(tenant string) (string, error) {
	if err := validateTenant(tenant); err != nil {
		return "", err
	}
	return strings.Join([]string{SubjectRootFinding, tenant, "*"}, "."), nil
}
